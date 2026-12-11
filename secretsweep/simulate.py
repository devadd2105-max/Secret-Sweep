"""Labelled practice projects: code, config and docs with secrets planted at random,
plus decoys that look like secrets but are not (hashes, IDs, placeholders, lookups).
Every secret is random letters in the right shape, made fresh each run, so none is real."""
import base64
import os
import random
import string
import uuid

A = string.ascii_letters + string.digits
UP = string.ascii_uppercase + string.digits


def rnd(rng, n, chars=A):
    return "".join(rng.choice(chars) for _ in range(n))


def secrets(rng):
    """kind -> a line that leaks it, for several file styles."""
    pw = rnd(rng, rng.randint(10, 20), A + "!#%&")
    return {
        "aws-access-key": f'AWS_ACCESS_KEY_ID = "{"AKIA" + rnd(rng, 16, UP)}"',
        "aws-secret-key": f'aws_secret_access_key = {rnd(rng, 40, A + "/+")}',
        "github-token": f'token: {"ghp_" + rnd(rng, 36)}',
        "gitlab-token": f'GITLAB_TOKEN={"glpat-" + rnd(rng, 20)}',
        "slack-token": f'slack = "{"xoxb-" + rnd(rng, 12, string.digits) + "-" + rnd(rng, 24)}"',
        "slack-webhook": f'WEBHOOK = "https://hooks.slack.com/services/T{rnd(rng, 8, UP)}/B{rnd(rng, 8, UP)}/{rnd(rng, 24)}"',
        "google-api-key": f'const key = "{"AIza" + rnd(rng, 35, A + "_-")}";',
        "stripe-key": f'stripe.api_key = "{"sk_" + "live_" + rnd(rng, 24)}"',
        "npm-token": f'//registry.npmjs.org/:_authToken={"npm_" + rnd(rng, 36)}',
        "private-key": "-----BEGIN RSA " + "PRIVATE KEY-----",
        "url-password": f'DATABASE_URL = "postgres://app:{rnd(rng, 14)}@db.internal:5432/app"',
        "assigned-secret": f'db_password = "{pw}"',
        "jwt": f'auth = "eyJ{rnd(rng, 20)}.eyJ{rnd(rng, 40)}.{rnd(rng, 43, A + "_-")}"',
    }


def decoys(rng):
    return [
        f'sha256 = "{rnd(rng, 64, "0123456789abcdef")}"  # checksum of the release',
        f'"integrity": "sha512-{base64.b64encode(rng.randbytes(64)).decode()}",',
        f'request_id = "{uuid.UUID(int=rng.getrandbits(128))}"',
        'password = "changeme"',
        'api_key = "<YOUR_API_KEY>"',
        'token = "${GITHUB_TOKEN}"',
        "password = os.environ['DB_PASSWORD']",
        "const secret = process.env.SESSION_SECRET;",
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"   # from the AWS docs',
        f'commit = "{rnd(rng, 40, "0123456789abcdef")}"',
        f'logo = "data:image/png;base64,{base64.b64encode(rng.randbytes(48)).decode()}"',
        'password_field = "password_input"',
        'PASSWORD_MIN_LENGTH = "12"',
        f'version = "{rng.randint(1, 9)}.{rng.randint(0, 20)}.{rng.randint(0, 99)}"',
        'secret_name = "prod/db/credentials"',
        "api_key = get_secret('payments-api')",
        f'color = "#{rnd(rng, 6, "0123456789abcdef")}"',
        f'session_cookie_name = "{rnd(rng, 8, string.ascii_lowercase)}_session"',
    ]


FILLER = ["import os", "def main():", "    return 0", "# settings", "name: web", "port: 8080", "", "log_level = 'info'",
          "timeout = 30", "retries = 3", "<div class=\"card\">", "SELECT * FROM users WHERE id = %s", "console.log(user);"]
EXT = [".py", ".js", ".yml", ".json", ".cfg", ".md", ".sh", ".ts"]


def make_project(root, seed, files=40):
    """Write a practice project; return the answer key [(path, line, kind)]."""
    rng = random.Random(seed)
    truth = []
    for i in range(files):
        rel = f"src/mod{i:02d}{rng.choice(EXT)}"
        lines = [rng.choice(FILLER) for _ in range(rng.randint(20, 80))]
        if rng.random() < 0.5:
            for d in rng.sample(decoys(rng), rng.randint(1, 4)):
                lines.insert(rng.randrange(len(lines)), d)
        if rng.random() < 0.35:
            kind, line = rng.choice(list(secrets(rng).items()))
            at = rng.randrange(len(lines))
            lines.insert(at, line)
            truth.append((rel, at + 1, kind))
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write("\n".join(lines) + "\n")
    return truth
