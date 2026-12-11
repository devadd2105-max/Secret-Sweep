"""Score Secret-Sweep on practice projects. Seeds 1-20 were used while writing the rules;
seeds 101-200 are held out. A planted secret counts as found when a medium or high
finding is on its line; anything else medium or high is a false alarm."""
import json
import sys
import tempfile
from collections import Counter

from . import scan, simulate

DEV = range(1, 21)
HELD_OUT = range(101, 201)


def run(seeds):
    found = Counter()
    total = Counter()
    false_alarms, fa_rules = 0, Counter()
    for s in seeds:
        with tempfile.TemporaryDirectory() as d:
            truth = simulate.make_project(d, s)
            fs, _ = scan.scan_path(d)
        hits = {(f.path, f.line) for f in fs if f.severity in ("high", "medium")}
        tset = {(p, l) for p, l, _ in truth}
        for p, l, k in truth:
            total[k] += 1
            found[k] += (p, l) in hits
        for f in fs:
            if f.severity in ("high", "medium") and (f.path, f.line) not in tset:
                false_alarms += 1
                fa_rules[f.rule] += 1
    return {"projects": len(seeds), "secrets_found": f"{sum(found.values())}/{sum(total.values())}",
            "by_kind": {k: f"{found[k]}/{total[k]}" for k in sorted(total)},
            "false_alarms": false_alarms, "false_alarm_rules": dict(fa_rules)}


if __name__ == "__main__":
    print(json.dumps(run(DEV if (sys.argv[1:] or ["dev"])[0] == "dev" else HELD_OUT), indent=1))
