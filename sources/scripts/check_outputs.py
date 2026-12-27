#!/usr/bin/env python3
"""
check_outputs.py — read the finished files back, as a user of the data would.

Runs in the weekly build after everything is written and before the commit;
a problem stops the build, and the last good files stay online.

  - domains_metadata.json, .csv and .yaml hold the same rows, field by field
  - each region list: its count, no invalid name, no domain listed twice
  - every published domain has a row in domains_metadata.*
  - data/stats.json counts what the lists hold
  - no region's list lost 20% or more since the last commit (allowed with
    --allow-shrink, for a list that shrank for a good reason)

    python sources/scripts/check_outputs.py

Needs PyYAML: the YAML file is written without it, so reading it with the
library its users have is a check of its own.
"""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from _source_parser import DOMAIN_RE  # noqa: E402

ROOT = HERE.parents[1]
REGIONS = ("cn", "hk", "mo", "tw", "jp", "kr", "sg")
SHRINK_SHARE = 0.20  # weekly runs lost 3% at most in Nov-Dec 2026
SHRINK_MIN = 10      # domains; MO's list has under 100


def names(text: str) -> list[str]:
    return [x.strip() for x in text.splitlines() if x.strip() and not x.startswith("#")]


def check_metadata(root: Path) -> tuple[list[str], set[str]]:
    """Problems in the three metadata files, and the domains they hold."""
    data = root / "data"
    tables: dict[str, object] = {}
    problems = []
    try:
        tables["json"] = json.loads((data / "domains_metadata.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return [f"domains_metadata.json: {e}"], set()
    try:
        with (data / "domains_metadata.csv").open(encoding="utf-8", newline="") as fh:
            tables["csv"] = list(csv.DictReader(fh))
    except (OSError, csv.Error) as e:
        problems.append(f"domains_metadata.csv: {e}")
    try:
        text = (data / "domains_metadata.yaml").read_text(encoding="utf-8")
        tables["yaml"] = yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    except (OSError, ValueError, yaml.YAMLError) as e:
        problems.append("domains_metadata.yaml: " + " ".join(str(e).split()))
    rows = tables.pop("json")
    for kind, other in tables.items():
        if other == rows:
            continue
        if not isinstance(other, list) or len(other) != len(rows):
            size = len(other) if isinstance(other, list) else type(other).__name__
            problems.append(f"domains_metadata.{kind}: {size} rows, the JSON has {len(rows)}")
        else:
            i = next(i for i, row in enumerate(rows) if other[i] != row)
            problems.append(f"domains_metadata.{kind}: row {i + 1} is {other[i]!r}, the JSON has {rows[i]!r}")
    count = Counter(r["domain"] for r in rows)
    twice = [d for d, n in count.items() if n > 1]
    if twice:
        problems.append(f"domains_metadata: listed twice: {', '.join(twice[:10])}")
    return problems, set(count)


def check_lists(root: Path, known: set[str]) -> list[str]:
    problems, seen = [], {}
    try:
        stats = json.loads((root / "data" / "stats.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        stats = {}
        problems.append(f"stats.json: {e}")
    for r in REGIONS:
        path = root / "dist" / f"domains_{r}.txt"
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as e:
            problems.append(f"{path.name}: {e}")
            continue
        listed = names(text)
        if f"# Count: {len(listed)}\n" not in text:
            problems.append(f"{path.name}: holds {len(listed)} domains, its header says otherwise")
        counted = stats.get("buckets", {}).get(r, {}).get("included")
        if stats and counted != len(listed):
            problems.append(f"stats.json: counts {counted} for {r.upper()}, the list holds {len(listed)}")
        bad = [d for d in listed if not DOMAIN_RE.match(d)]
        if bad:
            problems.append(f"{path.name}: not domain names: {', '.join(bad[:10])}")
        for d in listed:
            if d in seen:
                problems.append(f"{path.name}: {d} is already in {seen[d]}")
            seen[d] = path.name
        missing = [d for d in listed if d not in known]
        if missing:
            problems.append(f"{path.name}: {len(missing)} without a row in domains_metadata: "
                            f"{', '.join(missing[:10])}")
    basis = stats.get("placement_basis")
    if basis and sum(basis.values()) != len(seen):
        problems.append(f"stats.json: placement_basis adds up to {sum(basis.values())}, "
                        f"{len(seen)} domains are published")
    return problems


def committed(root: Path) -> dict[str, int]:
    """Domains per region in the last commit; {} outside a git checkout."""
    out = {}
    for r in REGIONS:
        p = subprocess.run(["git", "-C", str(root), "show", f"HEAD:dist/domains_{r}.txt"],
                           capture_output=True, text=True, encoding="utf-8")
        if p.returncode == 0:
            out[r] = len(names(p.stdout))
    return out


def check_shrink(root: Path, before: dict[str, int]) -> list[str]:
    problems = []
    for r, old in before.items():
        path = root / "dist" / f"domains_{r}.txt"
        new = len(names(path.read_text(encoding="utf-8"))) if path.exists() else 0
        if old - new >= max(SHRINK_MIN, SHRINK_SHARE * old):
            problems.append(f"domains_{r}.txt: {old} -> {new} domains since the last commit "
                            f"({100 * (new - old) / old:.0f}%); --allow-shrink if that is right")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the finished DomainNova files.")
    parser.add_argument("--allow-shrink", action="store_true",
                        help="Accept a region list that lost 20%% or more.")
    args = parser.parse_args(argv)
    problems, known = check_metadata(ROOT)
    problems += check_lists(ROOT, known)
    before = committed(ROOT)
    if not before:
        print("[!] No git history here: the lists' sizes are not compared")
    shrunk = check_shrink(ROOT, before)
    if args.allow_shrink:
        for p in shrunk:
            print(f"[!] {p} (allowed)")
    else:
        problems += shrunk
    for p in problems:
        print(f"::error::{p}" if len(p) < 4000 else f"::error::{p[:4000]}")
    if not problems:
        print(f"[+] Checked: {len(known)} rows alike in JSON, CSV and YAML; "
              "the region lists and stats.json agree")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
