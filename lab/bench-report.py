# SPDX-License-Identifier: GPL-3.0-or-later
import re
import sys

LOOPED = {"ping", "ping become", "command", "copy", "cleanup"}
ITEMS = 10
LINE = re.compile(r"^(?P<name>.+?) -{3,} (?P<sec>\d+\.\d+)s$")


def parse(path):
    times = {}
    with open(path) as f:
        for line in f:
            m = LINE.match(line.strip())
            if m:
                times[m["name"]] = float(m["sec"])
    return times


modes = sys.argv[1:]
runs = {m: parse(f"/state/bench-{m}.log") for m in modes}
names = [n for n in next(iter(runs.values()))]
print(f"{'task (seconds per item)':26}" + "".join(f"{m:>12}" for m in modes))
for name in names:
    div = ITEMS if name in LOOPED else 1
    print(f"{name:26}" + "".join(f"{runs[m].get(name, float('nan')) / div:12.3f}" for m in modes))
