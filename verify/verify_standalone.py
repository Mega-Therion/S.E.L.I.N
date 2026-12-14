#!/usr/bin/env python3
"""Check SELIN canonical vectors with the independent Python canonicalizer.

valid/<stem>.json must canonicalize to the bytes in valid/<stem>.bin.
invalid/<stem>.json and invalid/<stem>.in must be refused.
Exit 0 on success, 1 on any mismatch. Missing files are failures, not skips.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jcs import CanonError, canonicalize_bytes  # noqa: E402


def check(root: Path) -> int:
    valid = root / "valid"
    invalid = root / "invalid"
    if not valid.is_dir() or not invalid.is_dir():
        print(f"missing valid/ or invalid/ under {root}", file=sys.stderr)
        return 1
    failures = 0
    jsons = sorted(valid.glob("*.json"))
    if not jsons:
        print(f"no valid vectors in {valid}", file=sys.stderr)
        return 1
    for src in jsons:
        blob = src.with_suffix(".bin")
        if not blob.is_file():
            print(f"missing {blob}", file=sys.stderr)
            failures += 1
            continue
        try:
            got = canonicalize_bytes(src.read_bytes())
        except CanonError as exc:
            print(f"valid refused {src.name}: {exc}", file=sys.stderr)
            failures += 1
            continue
        expect = blob.read_bytes()
        if got != expect:
            print(f"mismatch {src.name}", file=sys.stderr)
            print(f"  got    {got!r}", file=sys.stderr)
            print(f"  expect {expect!r}", file=sys.stderr)
            failures += 1
    bad = sorted(invalid.glob("*.json")) + sorted(invalid.glob("*.in"))
    if not bad:
        print(f"no invalid vectors in {invalid}", file=sys.stderr)
        return 1
    for src in bad:
        try:
            canonicalize_bytes(src.read_bytes())
        except CanonError:
            continue
        print(f"invalid accepted {src.name}", file=sys.stderr)
        failures += 1
    if failures:
        print(f"{failures} vector failure(s)", file=sys.stderr)
        return 1
    print(f"vectors ok: {len(jsons)} valid, {len(bad)} invalid")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <vectors-dir>", file=sys.stderr)
        return 2
    return check(Path(argv[1]))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
