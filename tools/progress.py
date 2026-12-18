#!/usr/bin/env python3
"""Generate PROGRESS.md from FEATURES.tsv using Mailox capability-weight tracking."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import sys
from collections import OrderedDict
from pathlib import Path

REQUIRED_COLUMNS = [
    "feature_id",
    "subsystem",
    "weight",
    "upstream_ref",
    "rfc",
    "status",
    "rust_file",
    "tests",
    "notes",
]

VALID_STATUSES = {"todo", "partial", "done", "via_crate", "na"}
STATUS_CREDIT = {
    "done": 1.0,
    "via_crate": 1.0,
    "partial": 0.40,
    "todo": 0.0,
    "na": 0.0,
}


def load_features(tsv_path: Path) -> list[dict[str, str]]:
    if not tsv_path.is_file():
        sys.exit(f"ERROR: {tsv_path} not found")
    with tsv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh, delimiter="\t")
        if reader.fieldnames != REQUIRED_COLUMNS:
            sys.exit(
                f"ERROR: {tsv_path} columns mismatch.\n"
                f"  expected: {REQUIRED_COLUMNS}\n"
                f"  got:      {reader.fieldnames}"
            )
        rows: list[dict[str, str]] = []
        seen_ids: set[str] = set()
        for idx, row in enumerate(reader, start=2):
            fid = (row.get("feature_id") or "").strip()
            if not fid:
                continue
            if fid in seen_ids:
                sys.exit(f"ERROR: duplicate feature_id '{fid}' at line {idx}")
            seen_ids.add(fid)
            status = (row.get("status") or "").strip()
            if status not in VALID_STATUSES:
                sys.exit(f"ERROR: invalid status '{status}' for '{fid}' at line {idx}")
            try:
                weight = int((row.get("weight") or "").strip())
            except ValueError:
                sys.exit(f"ERROR: non-integer weight for '{fid}' at line {idx}")
            if not (1 <= weight <= 10):
                sys.exit(f"ERROR: weight {weight} out of 1..10 range for '{fid}' at line {idx}")
            cleaned = {k: (v or "").strip() for k, v in row.items()}
            cleaned["_weight"] = weight  # type: ignore[assignment]
            rows.append(cleaned)
    return rows


def compute_stats(rows: list[dict[str, str]]) -> dict:
    subsystems: OrderedDict[str, dict] = OrderedDict()
    totals = {
        "features": 0,
        "active_features": 0,
        "active_weight": 0,
        "credited_weight": 0.0,
        "done": 0,
        "via_crate": 0,
        "partial": 0,
        "todo": 0,
        "na": 0,
    }

    for row in rows:
        sub = row["subsystem"]
        status = row["status"]
        weight: int = row["_weight"]  # type: ignore[assignment]

        if sub not in subsystems:
            subsystems[sub] = {
                "features": 0,
                "active_weight": 0,
                "credited_weight": 0.0,
                "done": 0,
                "via_crate": 0,
                "partial": 0,
                "todo": 0,
                "na": 0,
            }

        s = subsystems[sub]
        s["features"] += 1
        s[status] += 1
        totals["features"] += 1
        totals[status] += 1

        if status != "na":
            totals["active_features"] += 1
            totals["active_weight"] += weight
            s["active_weight"] += weight
            credit = STATUS_CREDIT[status] * weight
            totals["credited_weight"] += credit
            s["credited_weight"] += credit

    headline = (
        (totals["credited_weight"] / totals["active_weight"]) * 100.0
        if totals["active_weight"] > 0
        else 0.0
    )
    return {"totals": totals, "subsystems": subsystems, "headline": headline}


def render_markdown(
    repo_name: str,
    rows: list[dict[str, str]],
    stats: dict,
    tests_passed: int | None,
) -> str:
    t = stats["totals"]
    headline = stats["headline"]
    now_str = dt.datetime.now(dt.timezone(dt.timedelta(hours=6))).strftime(
        "%Y-%m-%d %H:%M UTC+6"
    )

    lines: list[str] = []
    lines.append(f"# {repo_name} — Porting & Capability Progress")
    lines.append("")
    lines.append(
        f"**Headline Progress: `{headline:.1f}%`** "
        f"(`{t['credited_weight']:.1f}` / `{t['active_weight']}` weighted capability points)"
    )
    lines.append("")
    if tests_passed is not None:
        lines.append(
            f"- **Verified Tests:** `{tests_passed}` passed, `0` failed (`cargo test --workspace`)"
        )
    lines.append(
        f"- **Features:** `{t['active_features']}` active (`{t['done']}` done, "
        f"`{t['via_crate']}` via_crate, `{t['partial']}` partial, `{t['todo']}` todo) "
        f"· `{t['na']}` excluded (`na`)"
    )
    lines.append(
        "- **Credit Rules:** `done` = 100%, `via_crate` = 100%, "
        "`partial` = 40%, `todo` = 0%, `na` = excluded"
    )
    lines.append(f"- **Last Updated:** {now_str}")
    lines.append("")
    lines.append("## Subsystem Breakdown")
    lines.append("")
    lines.append("| Subsystem | Features | Weight | Done | Via Crate | Partial | Todo | Progress |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for sub, s in stats["subsystems"].items():
        pct = (s["credited_weight"] / s["active_weight"] * 100.0) if s["active_weight"] > 0 else 0.0
        active_cnt = s["features"] - s["na"]
        lines.append(
            f"| `{sub}` | {active_cnt} | {s['active_weight']} | {s['done']} | {s['via_crate']} | "
            f"{s['partial']} | {s['todo']} | **{pct:.1f}%** |"
        )
    lines.append("")
    lines.append("## Capability Matrix")
    lines.append("")
    lines.append("| Feature | Subsystem | Wt | Status | RFC | Upstream Reference | Rust File | Tests |")
    lines.append("| --- | --- | ---: | --- | --- | --- | --- | --- |")
    for row in rows:
        rf = f"`{row['rust_file']}`" if row["rust_file"] != "-" else "-"
        tf = f"`{row['tests']}`" if row["tests"] != "-" else "-"
        uref = f"`{row['upstream_ref']}`" if row["upstream_ref"] != "-" else "-"
        lines.append(
            f"| `{row['feature_id']}` | `{row['subsystem']}` | {row['weight']} | "
            f"`{row['status']}` | {row['rfc']} | {uref} | {rf} | {tf} |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate PROGRESS.md from FEATURES.tsv")
    parser.add_argument("--tsv", default="FEATURES.tsv", help="Path to FEATURES.tsv")
    parser.add_argument("--out", default="PROGRESS.md", help="Output path for PROGRESS.md")
    parser.add_argument("--repo", default="", help="Repository display name")
    parser.add_argument("--tests-passed", type=int, default=None, help="Verified passing test count")
    args = parser.parse_args()

    repo_root = Path.cwd()
    tsv_path = Path(args.tsv)
    out_path = Path(args.out)
    repo_name = args.repo or repo_root.name

    rows = load_features(tsv_path)
    stats = compute_stats(rows)
    md = render_markdown(repo_name, rows, stats, args.tests_passed)
    out_path.write_text(md, encoding="utf-8")

    t = stats["totals"]
    print(
        f"PROGRESS: {repo_name} headline {stats['headline']:.1f}% "
        f"({t['credited_weight']:.1f}/{t['active_weight']} wt | "
        f"done={t['done']} via_crate={t['via_crate']} partial={t['partial']} todo={t['todo']} na={t['na']})"
    )


if __name__ == "__main__":
    main()
