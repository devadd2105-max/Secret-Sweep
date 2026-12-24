"""Walk files (or Git history) and find secrets."""
import os
import re
import subprocess
from dataclasses import dataclass

from .rules import RULES, SECRET_FILES, entropy, is_placeholder

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", "dist", "build", ".mypy_cache"}
MAX_BYTES = 5 * 1024 * 1024


@dataclass
class Finding:
    rule: str
    name: str
    severity: str
    path: str
    line: int
    secret: str                # redacted
    context: str               # the line, with the secret redacted
    note: str = ""
    commit: str = ""

    @property
    def key(self):
        return (self.rule, self.path, self.line, self.secret, self.commit)


NAME_REF = re.compile(r"(?i)(_|-)(name|names|field|label|id|path|file|type|length|len|policy|hint|prompt|input|header|param|column|regex|pattern)[\"']?\s*(=|:|=>|:=)")
WORDY = re.compile(r"[a-z]+(?:[_./#-][a-z]+)*")


def redact(s):
    if len(s) <= 8:
        return s[:1] + "*" * (len(s) - 1)
    return s[:4] + "*" * min(12, len(s) - 6) + s[-2:]


def redact_line(line, spans):
    """Mask every secret found on the line. Done before the line is shortened, so none is cut in half and missed."""
    merged = []
    for a, b in sorted(spans):
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    for a, b in reversed(merged):
        line = line[:a] + redact(line[a:b]) + line[b:]
    return line.strip()[:200]


def scan_text(text, path, commit=""):
    out = []
    for no, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            line = line[:4000]
        found, spans = [], []  # every match on this line, and where each secret sits
        for r in RULES:
            for m in r.pattern.finditer(line):
                val = m.group(r.group)
                if val and r.id != "private-key":
                    spans.append(m.span(r.group))  # masked even if a filter below decides not to report it
                sev, note = r.severity, r.note
                if r.min_entropy and entropy(val) < r.min_entropy:
                    continue
                if is_placeholder(val):
                    if r.id in ("assigned-secret", "url-password"):
                        continue
                    sev, note = "low", "Looks like a documentation example or placeholder."
                if r.id == "assigned-secret" and (re.fullmatch(r"[0-9a-f]{32,128}", val) and re.search(r"(?i)(hash|sha|md5|checksum|digest)", line)):
                    continue
                if r.id == "assigned-secret" and re.match(r"\$(2[abxy]|argon2(id|i|d)|[156]|scrypt|pbkdf2)", val):
                    continue  # a stored password hash (bcrypt, argon2, crypt), not a password
                if r.id == "assigned-secret" and re.search(r"(?i)(os\.environ|getenv|process\.env|ENV\[|vault|secrets\.)", line):
                    continue
                if r.id == "assigned-secret":
                    key = m.group(0)[: m.start(r.group) - m.start(0)]
                    if NAME_REF.search(key):
                        continue  # the variable names a secret (a field, a label, a vault path), it does not hold one
                    if WORDY.fullmatch(val):
                        sev, note = "low", "Reads like a name or path made of words, not a password. Check by eye."
                shown = redact(val) if r.id != "private-key" else val
                found.append((r, sev, shown, note))
        if found:
            context = redact_line(line, spans)
            out += [Finding(r.id, r.name, sev, path, no, shown, context, note, commit) for r, sev, shown, note in found]
    # a later, more specific rule makes the generic one redundant on the same line
    specific = {(f.path, f.line, f.commit) for f in out if f.rule not in ("assigned-secret", "jwt")}
    return [f for f in out if not (f.rule == "assigned-secret" and (f.path, f.line, f.commit) in specific)]


def is_binary(data):
    return b"\x00" in data[:8192]


def scan_path(root):
    findings, files = [], 0
    if os.path.isfile(root):
        walk = [(os.path.dirname(root) or ".", [], [os.path.basename(root)])]
    else:
        walk = os.walk(root)
    for d, dirs, names in walk:
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for n in names:
            p = os.path.join(d, n)
            rel = os.path.relpath(p, root) if os.path.isdir(root) else p
            if os.path.islink(p):
                continue
            if n in SECRET_FILES or n.startswith(".env."):
                findings.append(Finding("secret-file", SECRET_FILES.get(n, "Environment file"), "medium", rel, 0, "",
                                        "This kind of file usually holds secrets and should not be committed.",
                                        "Add it to .gitignore and keep a template such as .env.example instead."))
            try:
                if os.path.getsize(p) > MAX_BYTES:
                    continue
                with open(p, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            if is_binary(data):
                continue
            files += 1
            findings += scan_text(data.decode("utf-8", "replace"), rel)
    return findings, files


def scan_git(repo, max_commits=2000):
    """Secrets in every version of every file, including ones deleted since. Reads `git log -p`."""
    out = subprocess.run(["git", "-C", repo, "log", "--all", f"-n{max_commits}", "-p", "--no-color", "--no-ext-diff", "--no-textconv",
                          "--format=@@commit %H", "--unified=0"], capture_output=True, text=True, errors="replace", check=False)
    findings, commit, path, commits = [], "", "", 0
    added = []

    def flush():
        if added:
            for f in scan_text("\n".join(t for _, t in added), path, commit[:10]):
                f.line = added[f.line - 1][0]
                findings.append(f)
        added.clear()

    lineno = 0
    for line in out.stdout.splitlines():
        if line.startswith("@@commit "):
            flush()
            commit, commits = line[9:], commits + 1
        elif line.startswith("+++ "):
            flush()
            path = line[6:] if line.startswith("+++ b/") else line[4:]
        elif line.startswith("@@ "):
            m = re.search(r"\+(\d+)", line)
            lineno = int(m.group(1)) if m else 0
        elif line.startswith("+") and not line.startswith("+++"):
            added.append((lineno, line[1:]))
            lineno += 1
    flush()
    seen, uniq = set(), []
    for f in findings:
        k = (f.rule, f.path, f.secret)
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    return uniq, commits
