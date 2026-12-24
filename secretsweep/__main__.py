"""secret-sweep: find passwords, keys and tokens left in code and in Git history.

  python3 -m secretsweep scan PATH [--git] [--format text|md|json|html|alerts] [--fail-on high|medium|low|none]
  python3 -m secretsweep evaluate dev|heldout
  python3 -m secretsweep hard
  python3 -m secretsweep simulate FOLDER [--seed N]
"""
import argparse
import json
import os
import socket
import sys

from . import evaluate, hard_cases, report, scan, simulate

LEVEL = {"high": 0, "medium": 1, "low": 2}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="secret-sweep", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a folder or file")
    s.add_argument("path")
    s.add_argument("--git", action="store_true", help="also read every commit in the repo's history")
    s.add_argument("--format", default="text", choices=list(report.FORMATS) + ["alerts"])
    s.add_argument("--fail-on", default="high", choices=["high", "medium", "low", "none"],
                   help="exit with code 1 when anything at this level or above is found (for CI and pre-commit)")
    e = sub.add_parser("evaluate", help="score on practice projects")
    e.add_argument("split", choices=["dev", "heldout"])
    sub.add_parser("hard", help="run the hard cases that show its limits")
    m = sub.add_parser("simulate", help="write a practice project with planted, made-up secrets")
    m.add_argument("folder")
    m.add_argument("--seed", type=int, default=7)
    a = ap.parse_args(argv)

    if a.cmd == "evaluate":
        print(json.dumps(evaluate.run(evaluate.DEV if a.split == "dev" else evaluate.HELD_OUT), indent=1))
        return 0
    if a.cmd == "simulate":
        truth = simulate.make_project(a.folder, a.seed)
        print(f"wrote 40 files to {a.folder} with {len(truth)} planted secrets (all random, none real)")
        return 0
    if a.cmd == "hard":
        print(hard_cases.render())
        return 0

    if not os.path.exists(a.path):
        print(f"{a.path}: no such file or folder, so nothing was scanned", file=sys.stderr)
        return 2
    findings, files = scan.scan_path(a.path)
    scanned = f"{files} files"
    if a.git:
        try:
            hist, commits = scan.scan_git(a.path)
        except (OSError, ValueError) as e:
            print(e, file=sys.stderr)
            return 2
        now_keys = {f.identity for f in findings}
        findings += [f for f in hist if f.identity not in now_keys]
        scanned += f" and {commits} commits"
    if a.format == "alerts":
        sys.stdout.write(report.as_alerts(findings, host=socket.gethostname()))
    else:
        sys.stdout.write(report.FORMATS[a.format](findings, scanned))
    if a.fail_on != "none" and any(LEVEL[f.severity] <= LEVEL[a.fail_on] for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
