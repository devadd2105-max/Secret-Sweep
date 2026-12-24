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


if __name__ == "__main__":
    unittest.main()
