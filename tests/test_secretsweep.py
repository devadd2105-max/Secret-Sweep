import json
import os
import random
import string
import subprocess
import tempfile
import unittest

from secretsweep import report, scan, simulate
from secretsweep.__main__ import main


RNG = random.Random(2026)


def rnd(n, chars=string.ascii_letters + string.digits):
    return "".join(RNG.choice(chars) for _ in range(n))


def write(path, text):
    with open(path, "w") as fh:
        fh.write(text)


# built at run time so no real-looking secret is stored in this file
AK = "AKIA" + rnd(16, string.ascii_uppercase + string.digits)
GH = "ghp_" + rnd(36)


class Rules(unittest.TestCase):
    def sev(self, line):
        return sorted({f.severity for f in scan.scan_text(line, "a.py")})

    def test_known_formats(self):
        self.assertEqual(self.sev(f'k = "{AK}"'), ["high"])
        self.assertEqual(self.sev(f"token: {GH}"), ["high"])
        self.assertEqual(self.sev("-----BEGIN OPENSSH " + "PRIVATE KEY-----"), ["high"])

    def test_generic_password(self):
        self.assertEqual(self.sev('password = "hunter2hunter2"'), ["medium"])

    def test_quiet_cases(self):
        for line in ['password = os.environ["DB_PASSWORD"]', 'api_key = "<YOUR_API_KEY>"', 'password = "changeme"',
                     'password_field = "password_input"', 'secret_name = "prod/db/credentials"',
                     'password_hash = "$2b$12$' + rnd(53) + '"', f'sha256 = "{rnd(64, "0123456789abcdef")}"  # checksum']:
            self.assertEqual([f for f in scan.scan_text(line, "a.py") if f.severity != "low"], [], line)

    def test_doc_example_is_low(self):
        self.assertEqual(self.sev('id = "AKIAIOSFODNN7EXAMPLE"'), ["low"])

    def test_redacted_everywhere(self):
        fs = scan.scan_text(f'k = "{AK}"', "a.py")
        for fmt, fn in report.FORMATS.items():
            self.assertNotIn(AK, fn(fs, "1 file"), fmt)
        self.assertNotIn(AK, report.as_alerts(fs))

    def test_two_secrets_on_one_line(self):
        for line in [f'a = "{AK}"; b = "{GH}"', f'password = "hunter2hunter2"; k = "{AK}"',
                     "x" * 150 + f' k = "{AK}" t = "{GH}"']:  # the last one runs past the 200 character cut
            fs = scan.scan_text(line, "a.py")
            self.assertTrue(fs)
            for f in fs:
                for secret in (AK, GH[:12], "hunter2hunter2"):
                    self.assertNotIn(secret, f.context, line[:20])

    def test_unreported_value_is_still_masked(self):
        fs = scan.scan_text(f'k = "{AK}"; password = "Zk9#qLm2xPv7"  # move to vault', "a.py")
        self.assertTrue(fs)
        for f in fs:
            self.assertNotIn("Zk9#qLm2xPv7", f.context)


class Files(unittest.TestCase):
    def test_project_and_env_file(self):
        with tempfile.TemporaryDirectory() as d:
            truth = simulate.make_project(d, 3)
            write(os.path.join(d, ".env"), "X=1\n")
            fs, n = scan.scan_path(d)
        self.assertTrue(n >= 40)
        self.assertIn("secret-file", {f.rule for f in fs})
        hits = {(f.path, f.line) for f in fs if f.severity != "low"}
        for p, l, _ in truth:
            self.assertIn((p, l), hits)

    def test_git_history_finds_deleted_secret(self):
        with tempfile.TemporaryDirectory() as d:
            g = ["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
            subprocess.run(["git", "init", "-q", d], check=True)
            write(os.path.join(d, "app.py"), f'key = "{AK}"\n')
            subprocess.run(g + ["add", "."], check=True)
            subprocess.run(g + ["commit", "-qm", "add"], check=True)
            write(os.path.join(d, "app.py"), 'key = os.environ["KEY"]\n')
            subprocess.run(g + ["commit", "-qam", "remove"], check=True)
            now, _ = scan.scan_path(d)
            hist, commits = scan.scan_git(d)
        self.assertEqual([f for f in now if f.severity == "high"], [])
        self.assertEqual(commits, 2)
        self.assertEqual([(f.rule, f.line) for f in hist if f.severity == "high"], [("aws-access-key", 1)])


class Cli(unittest.TestCase):
    def test_exit_codes_and_alerts(self):
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "a.py"), f'k = "{AK}"\n')
            self.assertEqual(main(["scan", d, "--format", "json"]), 1)
            self.assertEqual(main(["scan", d, "--fail-on", "none", "--format", "json"]), 0)
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "a.py"), "print(1)\n")
            self.assertEqual(main(["scan", d, "--format", "json"]), 0)

    def test_alert_schema(self):
        fs = scan.scan_text(f'k = "{AK}"', "a.py")
        a = json.loads(report.as_alerts(fs).splitlines()[0])
        self.assertEqual((a["schema"], a["layer"], a["technique"]), ("defence-alert/1", "code", "T1552.001"))


class Regressions(unittest.TestCase):
    def git(self, d, *args):
        subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], check=True, capture_output=True)

    def commit(self, d, message="c"):
        self.git(d, "add", "-A")
        self.git(d, "commit", "-qm", message)

    def test_password_beside_a_known_key_is_reported(self):
        fs = scan.scan_text(f'k = "{AK}"; password = "Zk9#qLm2xPv7"', "a.py")
        self.assertEqual(sorted(f.rule for f in fs), ["assigned-secret", "aws-access-key"])
        # the same text matched by both rules is still reported once
        self.assertEqual([f.rule for f in scan.scan_text(f'api_key = "{GH}"', "a.py")], ["github-token"])

    def test_env_template_is_not_a_secret_file(self):
        with tempfile.TemporaryDirectory() as d:
            for name in (".env.example", ".env.sample", ".env.template", ".env.local"):
                write(os.path.join(d, name), "API_KEY=\n")
            write(os.path.join(d, ".env.production.example"), f"KEY={AK}\n")
            fs, _ = scan.scan_path(d)
        self.assertEqual([f.path for f in fs if f.rule == "secret-file"], [".env.local"])
        self.assertEqual([f.path for f in fs if f.rule == "aws-access-key"], [".env.production.example"])

    def test_unquoted_password_in_config_files_only(self):
        for name in (".env", "app.ini", "ci.yml", "run.sh"):
            fs = scan.scan_text("password=abc123XYZ!", name)
            self.assertEqual([f.rule for f in fs], ["assigned-secret"], name)
            self.assertNotIn("abc123XYZ!", fs[0].context)
        self.assertEqual(scan.scan_text("password=abc123XYZ!", "a.py"), [])
        for line in ("password=$DB_PASSWORD1", "password: ${{ secrets.DB_PASSWORD_2 }}", "password_file: /run/secrets/db1",
                     "secret: my-app-tls-2", "password=changeme123", "api_key_length = 12345678"):
            self.assertEqual(scan.scan_text(line, "app.yml"), [], line)

    def test_key_added_only_in_a_merge_commit(self):
        with tempfile.TemporaryDirectory() as d:
            self.git(d, "init", "-q", "-b", "main")
            write(os.path.join(d, "a.py"), "x = 1\n")
            self.commit(d)
            self.git(d, "checkout", "-qb", "side")
            write(os.path.join(d, "b.py"), "y = 1\n")
            self.commit(d)
            self.git(d, "checkout", "-q", "main")
            self.git(d, "merge", "--no-ff", "--no-commit", "side")
            write(os.path.join(d, "m.py"), f'k = "{AK}"\n')
            self.commit(d, "merge")
            os.remove(os.path.join(d, "m.py"))
            self.commit(d, "remove")
            hist, commits = scan.scan_git(d)
        self.assertEqual([(f.rule, f.path, f.line) for f in hist], [("aws-access-key", "m.py", 1)])
        self.assertEqual(commits, 4)

    def test_keys_that_redact_alike_are_both_kept(self):
        with tempfile.TemporaryDirectory() as d:
            self.git(d, "init", "-q")
            for middle in ("ABCDEFGHIJKLMN", "QRSTUVWXYZ2345"):
                write(os.path.join(d, "a.py"), f'k = "{"AKIA" + middle + "ZZ"}"\n')
                self.commit(d)
            hist, _ = scan.scan_git(d)
        self.assertEqual(len(hist), 2)
        self.assertEqual(len({f.secret for f in hist}), 1)
        self.assertNotIn("digest", report.as_json(hist, "x"))
        for f in hist:
            self.assertNotIn(f.digest, report.as_json(hist, "x"))

    def test_bad_paths_are_errors_not_clean_results(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(main(["scan", os.path.join(d, "missing")]), 2)
            self.assertEqual(main(["scan", d, "--git"]), 2)


if __name__ == "__main__":
    unittest.main()
