#!/usr/bin/env python3
import sys
from pathlib import Path

path = Path(sys.argv[1])
limit = 3072
failures = []
rows = []
for raw in path.read_text(errors="strict").splitlines():
    parts = raw.rsplit("\t", 2)
    if len(parts) != 3:
        continue
    where, amount, kind = parts
    try:
        size = int(amount)
    except ValueError:
        continue
    name = where.rsplit(":", 1)[-1]
    rows.append((size, name, kind))
    if kind == "static" and size > limit:
        failures.append((size, name))
for size, name, kind in sorted(rows, reverse=True):
    print(f"STACK {size:5d} {kind:8s} {name}")
if failures:
    for size, name in failures:
        print(f"NO-GO: {name} uses {size} bytes of static stack (limit {limit})", file=sys.stderr)
    raise SystemExit(1)
print(f"PASS: every reported static stack frame is <= {limit} bytes")
