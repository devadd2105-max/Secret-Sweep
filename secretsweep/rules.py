"""What a leaked secret looks like. Each rule has a pattern and, where it helps, a check
that cuts false alarms (randomness, placeholders, documentation examples)."""
import math
import re
from collections import Counter
from dataclasses import dataclass

DOC_EXAMPLES = {"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "AKIAI44QH8DHBEXAMPLE",
                "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY"}
PLACEHOLDER = re.compile(r"(?i)(change.?me|your[_-]|example|sample|dummy|fake|placeholder|redacted|xxxx|\*\*\*\*|<[^>]+>|\$\{|\{\{|%\(|"
                         r"^(test|password|secret|token|none|null|true|false)\d*$|^[a-z]+_?(key|token|secret)$|^(?P<c>.)(?P=c)+$)")


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


@dataclass
class Rule:
    id: str
    name: str
    pattern: re.Pattern
    severity: str = "high"
    group: int = 0             # which regex group is the secret itself
    min_entropy: float = 0.0
    note: str = ""


R = lambda p, f=0: re.compile(p, f)
RULES = [
    Rule("private-key", "Private key", R(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    Rule("aws-access-key", "AWS access key ID", R(r"(?<![A-Z0-9])((?:AKIA|ASIA)[A-Z0-9]{16})(?![A-Z0-9])"), group=1),
    Rule("aws-secret-key", "AWS secret access key", R(r"(?i)aws.{0,25}?(?:secret|sk).{0,25}?['\"=:\s]([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"),
         group=1, min_entropy=4.0),
    Rule("github-token", "GitHub token", R(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b"), group=1),
    Rule("gitlab-token", "GitLab token", R(r"\b(glpat-[A-Za-z0-9_-]{20})\b"), group=1),
    Rule("slack-token", "Slack token", R(r"\b(xox[abprs]-[A-Za-z0-9-]{10,})\b"), group=1),
    Rule("slack-webhook", "Slack webhook", R(r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})"), group=1),
    Rule("discord-webhook", "Discord webhook", R(r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{50,})"), group=1),
    Rule("google-api-key", "Google API key", R(r"\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])"), group=1),
    Rule("stripe-key", "Stripe live key", R(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b"), group=1),
    Rule("openai-key", "OpenAI API key", R(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,})\b"), group=1),
    Rule("anthropic-key", "Anthropic API key", R(r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})\b"), group=1),
    Rule("npm-token", "npm token", R(r"\b(npm_[A-Za-z0-9]{36})\b"), group=1),
    Rule("telegram-bot", "Telegram bot token", R(r"\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b"), group=1),
    Rule("jwt", "JSON Web Token", R(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,})\b"), "medium", group=1,
         note="A JWT can carry a session; check whether it has expired."),
    Rule("url-password", "Password in a connection string",
         R(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|ftp|sftp)://[^\s:/@'\"]+:([^\s@/'\"]{4,})@"), group=1),
    Rule("assigned-secret", "Hard-coded password or key",
         R(r"(?i)\b[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret|private[_-]?key)[\w.-]*"
           r"[\"']?\s*(?:=|:|=>|:=)\s*[\"']([^\"'\s]{8,120})[\"']"), "medium", group=1, min_entropy=2.5,
         note="Found by name and randomness, not by a known format, so check it by eye."),
]
# .env and INI-style files have no quotes. Only these files are read this way: in program code an unquoted
# value is a variable or a function call, not a password.
CONFIG_FILE = re.compile(r"(^|/)(\.env[^/]*|[^/]*\.(env|ini|cfg|conf|properties|toml|ya?ml|sh)|\.npmrc|\.pypirc|credentials)$")
UNQUOTED = Rule("assigned-secret", "Hard-coded password or key",
                R(r"(?i)^\s*(?:export\s+|-\s+)?[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret|private[_-]?key)[\w.-]*"
                  r"\s*[=:]\s*([^\s\"']{8,120})(?:\s+[#;].*)?\s*$"), "medium", group=1, min_entropy=2.5,
                note="Found by name and randomness, not by a known format, so check it by eye.")


def looks_typed(value):
    """An unquoted value counts only if it mixes letters and digits and is not a reference, path, link or resource name."""
    return bool(re.search(r"[A-Za-z]", value) and re.search(r"\d", value)) and value[0] not in "$<{[(&*!|>%/~." \
        and "(" not in value and "://" not in value and not re.fullmatch(r"[a-z0-9]+(?:[._/-][a-z0-9]+)+", value)


SECRET_FILES = {"id_rsa": "SSH private key file", "id_dsa": "SSH private key file", "id_ecdsa": "SSH private key file",
                "id_ed25519": "SSH private key file", ".env": "Environment file", ".npmrc": "npm settings file",
                ".pypirc": "PyPI settings file", "credentials": "Cloud credentials file", ".htpasswd": "Web password file",
                ".git-credentials": "Saved Git passwords"}


def is_placeholder(value):
    return value in DOC_EXAMPLES or bool(PLACEHOLDER.search(value))
