"""Cases built to show where Secret-Sweep stops working. Values are made at run time, so none is real."""
import base64
import random
import string

from . import scan

R = random.Random(7)


def rnd(n, chars=string.ascii_letters + string.digits):
    return "".join(R.choice(chars) for _ in range(n))


AK = "AKIA" + rnd(16, string.ascii_uppercase + string.digits)
CASES = [
    # (what, line, is it a real secret?)
    ("Key split into two strings", f'key = "{AK[:8]}" + "{AK[8:]}"', True),
    ("Key stored base64-encoded", f'blob = "{base64.b64encode(("ghp_" + rnd(36)).encode()).decode()}"', True),
    ("Password in a variable with no telling name", f'x = "{rnd(14)}!"', True),
    ("Short password (under 8 characters)", 'password = "pa55w0"', True),
    ("Password made of plain words", 'password = "correct-horse-battery"', True),
    ("Token in a comment", f"# old token ghp_{rnd(36)} (rotated?)", True),
    ("bcrypt hash of a password (not the password)", f'password_hash = "$2b$12${rnd(53, string.ascii_letters + string.digits + "./")}"', False),
    ("Random-looking test fixture", f'expected = "{rnd(40)}"', False),
    ("Long random cache key named 'secret'", f'cache_secret_prefix = "{rnd(24)}"', False),
]


def run():
    rows = []
    for what, line, real in CASES:
        fs = scan.scan_text(line, "case.py")
        top = min((f.severity for f in fs), key=["high", "medium", "low"].index, default="none")
        caught = top in ("high", "medium")
        rows.append((what, real, top, caught == real))
    return rows


def render():
    out = ["| Case | Real secret? | Secret-Sweep said | Right? |", "|---|---|---|---|"]
    for what, real, top, ok in run():
        out.append(f"| {what} | {'yes' if real else 'no'} | {top} | {'yes' if ok else 'no'} |")
    return "\n".join(out)


if __name__ == "__main__":
    print(render())
