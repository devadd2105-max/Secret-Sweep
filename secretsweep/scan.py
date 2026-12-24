"""Walk files (or Git history) and find secrets."""
import hashlib
import os
import re
import subprocess
from dataclasses import dataclass, field

from .rules import CONFIG_FILE, RULES, SECRET_FILES, UNQUOTED, entropy, is_placeholder, looks_typed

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
    digest: str = field(default="", repr=False)    # tells apart values that redact alike; never written to a report

    @property
    def identity(self):
        return (self.rule, self.path, self.digest)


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
    rules = RULES + [UNQUOTED] if CONFIG_FILE.search(path.replace(os.sep, "/")) else RULES
    for no, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            line = line[:4000]
        found, spans = [], []  # every match on this line, and where each secret sits
        for r in rules:
            for m in r.pattern.finditer(line):
                val = m.group(r.group)
                if val and r.id != "private-key":
                    spans.append(m.span(r.group))  # masked even if a filter below decides not to report it
                sev, note = r.severity, r.note
                if r is UNQUOTED and not looks_typed(val):
                    continue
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
                found.append((r, sev, shown, note, m.span(r.group), val))
        if found:
            context = redact_line(line, spans)
            # a more specific rule makes the generic one redundant only when both matched the same text
            specific = [s for r, _, _, _, s, _ in found if r.id not in ("assigned-secret", "jwt")]
            out += [Finding(r.id, r.name, sev, path, no, shown, context, note, commit,
                            hashlib.sha256(val.encode("utf-8", "surrogatepass")).hexdigest())
                    for r, sev, shown, note, (a, b), val in found
                    if not (r.id == "assigned-secret" and any(a < d and c < b for c, d in specific))]
    return out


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
            template = n.endswith((".example", ".sample", ".template"))    # meant to be committed; its text is still scanned
            if n in SECRET_FILES or n.startswith(".env.") and not template:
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


def git_log(repo, max_commits, *extra):
    run = subprocess.run(["git", "-C", repo, "log", "--all", f"-n{max_commits}", "-p", "--no-color", "--no-ext-diff", "--no-textconv",
                          "--format=@@commit %H", "--unified=0", *extra], capture_output=True, text=True, errors="replace", check=False)
    if run.returncode:
        raise ValueError(f"could not read Git history: {run.stderr.strip().splitlines()[0] if run.stderr.strip() else 'git failed'}")
    return run.stdout


def scan_git(repo, max_commits=2000):
    """Secrets in every version of every file, including ones deleted since. Reads `git log -p`."""
    out = git_log(repo, max_commits)
    # plain `git log -p` shows no changes for merge commits, so compare each merge with each of its parents
    merges = git_log(repo, max_commits, "--merges", "--diff-merges=separate")
    findings, commit, path = [], "", ""
    added = []

    def flush():
        if added:
            for f in scan_text("\n".join(t for _, t in added), path, commit[:10]):
                f.line = added[f.line - 1][0]
                findings.append(f)
        added.clear()

    lineno = 0
    total = out.count("\n@@commit ") + out.startswith("@@commit ")
    for line in (out + "\n" + merges).splitlines():   # merges last, so a value is credited to an ordinary commit first
        if line.startswith("@@commit "):
            flush()
            commit = line[9:].split()[0]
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
        if f.identity not in seen:
            seen.add(f.identity)
            uniq.append(f)
    return uniq, total
