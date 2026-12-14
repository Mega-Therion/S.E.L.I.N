#!/usr/bin/env python3
"""Cross-check the independent Python ES6 number renderer against Node.

This is a development receipt, not the stranger verifier. It compares
``jcs.es6_number`` with JavaScript ``String(number)`` for deterministic finite
binary64 bit patterns, including subnormals and the RFC 8785 notation edges.
"""

from __future__ import annotations

import math
import shutil
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jcs import es6_number  # noqa: E402

MASK = (1 << 64) - 1


def splitmix64(state: int) -> tuple[int, int]:
    state = (state + 0x9E3779B97F4A7C15) & MASK
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK
    return state, z ^ (z >> 31)


def corpus() -> list[float]:
    state = 8785
    out: list[float] = []
    while len(out) < 3996:
        state, bits = splitmix64(state)
        value = struct.unpack(">d", bits.to_bytes(8, "big"))[0]
        if math.isfinite(value):
            out.append(value)
    out.extend(
        [
            0.0,
            -0.0,
            1.0,
            -1.0,
            0.1,
            1e20,
            1e21,
            1e-6,
            1e-7,
            5e-324,
            2.2250738585072014e-308,
            1.7976931348623157e308,
        ]
    )
    return out


def main() -> int:
    node = shutil.which("node")
    if node is None:
        print("node is required for this cross-check", file=sys.stderr)
        return 2
    values = corpus()
    inputs = [repr(x) for x in values]
    script = (
        'const xs=require("fs").readFileSync(0,"utf8").trim().split("\\n");'
        'console.log(xs.map(s=>String(JSON.parse(s))).join("\\n"));'
    )
    proc = subprocess.run(
        [node, "-e", script], input="\n".join(inputs), text=True, capture_output=True
    )
    if proc.returncode != 0:
        print(proc.stderr, file=sys.stderr)
        return proc.returncode
    expected = proc.stdout.splitlines()
    if len(expected) != len(values):
        print(f"node returned {len(expected)} rows for {len(values)} inputs", file=sys.stderr)
        return 1
    mismatches = []
    for source, value, want in zip(inputs, values, expected):
        got = es6_number(value)
        if got != want:
            mismatches.append((source, got, want))
    if mismatches:
        print(f"{len(mismatches)} number-rendering mismatch(es)", file=sys.stderr)
        for source, got, want in mismatches[:20]:
            print(f"input={source} python={got} js={want}", file=sys.stderr)
        return 1
    print(f"number cross-check ok: {len(values)} Python/JS renderings matched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
