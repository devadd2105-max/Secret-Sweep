"""Turn findings into a text, Markdown, JSON, HTML or shared-alert report. Secrets are always redacted."""
import html
import json
from collections import Counter

from . import alerts

ORDER = {"high": 0, "medium": 1, "low": 2}
ATTACK = {"private-key": ("T1552.004", "Unsecured Credentials: Private Keys")}
DEFAULT_ATTACK = ("T1552.001", "Unsecured Credentials: Credentials In Files")
FIX = {
    "high": "Revoke or rotate it now, at the service that issued it. Deleting the line is not enough, because it stays in Git history.",
    "medium": "Check it by eye. If it is real, rotate it and move it to an environment variable or a secrets manager.",
    "low": "Probably a placeholder or a documentation example. No action unless it turns out to be real.",
}


def ordered(findings):
    return sorted(findings, key=lambda f: (ORDER[f.severity], f.path, f.line))


def where(f):
    s = f"{f.path}:{f.line}" if f.line else f.path
    return s + (f" (commit {f.commit})" if f.commit else "")


def technique(f):
    return ATTACK.get(f.rule, DEFAULT_ATTACK)


def summary(findings, scanned):
    c = Counter(f.severity for f in findings)
    return {"scanned": scanned, "high": c["high"], "medium": c["medium"], "low": c["low"]}


def text(findings, scanned):
    s = summary(findings, scanned)
    out = [f"Secret-Sweep: {s['high']} high, {s['medium']} medium, {s['low']} low in {scanned}", ""]
    for f in ordered(findings):
        out.append(f"[{f.severity.upper():6}] {f.name}  {where(f)}")
        if f.context:
            out.append(f"         {f.context}")
        if f.note:
            out.append(f"         {f.note}")
    if findings:
        out += ["", "What to do:"] + [f"  {k}: {v}" for k, v in FIX.items() if s[k]]
    else:
        out.append("Nothing found.")
    return "\n".join(out) + "\n"


def markdown(findings, scanned):
    s = summary(findings, scanned)
    out = [f"# Secret-Sweep report", "", f"Scanned {scanned}: **{s['high']} high**, {s['medium']} medium, {s['low']} low.", "",
           "| Severity | What | Where | Line (redacted) | ATT&CK |", "|---|---|---|---|---|"]
    for f in ordered(findings):
        t, _ = technique(f)
        ctx = f.context.replace("|", "\\|")
        out.append(f"| {f.severity} | {f.name} | `{where(f)}` | `{ctx}` | {t} |")
    return "\n".join(out) + "\n"


def as_json(findings, scanned):
    return json.dumps({"tool": "secret-sweep", "summary": summary(findings, scanned),
                       "findings": [{"rule": f.rule, "name": f.name, "severity": f.severity, "path": f.path, "line": f.line,
                                     "commit": f.commit, "secret_redacted": f.secret, "context": f.context, "note": f.note,
                                     "technique": technique(f)[0]} for f in ordered(findings)]}, indent=1)


def as_alerts(findings, host=""):
    out = []
    for f in ordered(findings):
        t, tname = technique(f)
        out.append(alerts.make("secret-sweep", "code", f.severity, f"{f.name} in {where(f)}", technique=t, host=host,
                               entity=where(f), evidence=(f.context or f.name) + (f" ({f.note})" if f.note else ""),
                               next_step=FIX[f.severity]))
    return alerts.dumps(out)


def as_html(findings, scanned):
    s = summary(findings, scanned)
    rows = "".join(
        f"<tr class='{f.severity}'><td>{f.severity}</td><td>{html.escape(f.name)}</td><td><code>{html.escape(where(f))}</code></td>"
        f"<td><code>{html.escape(f.context)}</code></td><td>{technique(f)[0]}</td></tr>" for f in ordered(findings))
    return f"""<!doctype html><html lang='en'><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="description" content="Secret-Sweep report: findings and next steps."><link rel="icon" href="data:image/svg+xml,%3Csvg%20xmlns%3D%27http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%27%20viewBox%3D%270%200%2032%2032%27%3E%3Crect%20width%3D%2732%27%20height%3D%2732%27%20rx%3D%277%27%20fill%3D%27%23060b1f%27%2F%3E%3Ctext%20x%3D%2716%27%20y%3D%2721.5%27%20font-family%3D%27monospace%27%20font-size%3D%2715%27%20font-weight%3D%27700%27%20text-anchor%3D%27middle%27%20fill%3D%27%23fdc500%27%3ESS%3C%2Ftext%3E%3C%2Fsvg%3E"><title>Secret-Sweep report</title>
<style>body{{background:#0b1220;color:#dbe7ff;font:14px ui-monospace,Menlo,monospace;padding:24px}}h1{{color:#ffd166}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #22304d;padding:6px;text-align:left;vertical-align:top}}
th{{color:#7fb3ff}}.high td:first-child{{color:#ff6b6b}}.medium td:first-child{{color:#ffd166}}.low td:first-child{{color:#8899bb}}
code{{white-space:pre-wrap;word-break:break-all}}@media(max-width:700px){{body{{margin:12px!important;padding:8px!important}}table{{display:block;overflow-x:auto;max-width:100%}}pre{{white-space:pre-wrap}}}}</style>
<h1>$ secret-sweep</h1><p>Scanned {html.escape(str(scanned))}: {s['high']} high, {s['medium']} medium, {s['low']} low. Secrets are redacted.</p>
<table><tr><th>Severity</th><th>What</th><th>Where</th><th>Line</th><th>ATT&amp;CK</th></tr>{rows}</table>"""


FORMATS = {"text": text, "md": markdown, "json": as_json, "html": as_html}
