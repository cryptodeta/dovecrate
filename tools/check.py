#!/usr/bin/env python3
"""Mailox capability porting gate checker.

Enforces:
1. Full `cargo test --workspace` passes with 0 failures.
2. Every `done`, `partial`, and `via_crate` row in FEATURES.tsv points to existing,
   non-trivial Rust source file(s) and >= 1 matching passing test in `cargo test`.
3. Every `done` row has zero stub/placeholder admissions in its top doc comments.
4. Prints final gate line:
   GATE-OK tests: N passed, 0 failed | headline X.X%
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import progress  # noqa: E402

MIN_CODE_LINES = {
    "done": 20,
    "partial": 12,
    "via_crate": 12,
}

STUB_ADMISSION_PATTERNS = [
    re.compile(r"\bstub\b", re.IGNORECASE),
    re.compile(r"\bsimplified\b", re.IGNORECASE),
    re.compile(r"\bplaceholder\b", re.IGNORECASE),
    re.compile(r"\bnot\s+ported\b", re.IGNORECASE),
    re.compile(r"\breduced\s+model\b", re.IGNORECASE),
    re.compile(r"TODO:\s*implement", re.IGNORECASE),
]

TEST_LINE_RE = re.compile(r"^test\s+(\S+)\s+\.\.\.\s+(ok|FAILED|ignored)\s*$")


def split_csv_field(value: str) -> list[str]:
    if not value or value == "-":
        return []
    return [part.strip() for part in re.split(r"[,;\s]+", value) if part.strip()]


def count_rust_code_lines(path: Path) -> int:
    count = 0
    in_block_comment = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        if in_block_comment:
            if "*/" in line:
                in_block_comment = False
            continue
        if line.startswith("/*"):
            if "*/" not in line:
                in_block_comment = True
            continue
        if line.startswith("//"):
            continue
        count += 1
    return count


def find_stub_admissions(path: Path) -> list[str]:
    hits: list[str] = []
    lines = path.read_text(encoding="utf-8").splitlines()
    for lineno, raw in enumerate(lines[:80], start=1):
        stripped = raw.strip()
        is_doc_or_top_comment = (
            stripped.startswith("//!")
            or stripped.startswith("///")
            or (lineno <= 40 and stripped.startswith("//"))
        )
        if not is_doc_or_top_comment:
            continue
        for pat in STUB_ADMISSION_PATTERNS:
            if pat.search(stripped):
                hits.append(f"{path}:{lineno}: {stripped}")
                break
    return hits


def run_cargo_tests(repo_root: Path) -> tuple[list[str], list[str]]:
    env = os.environ.copy()
    cargo_bin = "/home/box/.cargo/bin"
    if cargo_bin not in env.get("PATH", ""):
        env["PATH"] = f"{cargo_bin}:{env.get('PATH', '')}"

    proc = subprocess.run(
        ["cargo", "test", "--workspace"],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
    )
    combined = proc.stdout + "\n" + proc.stderr
    passed: list[str] = []
    failed: list[str] = []
    for line in combined.splitlines():
        m = TEST_LINE_RE.match(line.strip())
        if not m:
            continue
        name, outcome = m.group(1), m.group(2)
        if outcome == "ok":
            passed.append(name)
        elif outcome == "FAILED":
            failed.append(name)

    if proc.returncode != 0 or failed:
        print("ERROR: `cargo test --workspace` failed!", file=sys.stderr)
        print(combined[-4000:], file=sys.stderr)
        sys.exit(1)

    return passed, failed


def resolve_reference_root(repo_root: Path) -> Path | None:
    for candidate in (repo_root / "reference", repo_root.parent / "reference"):
        if candidate.is_dir():
            return candidate
    return None


def check_row(
    row: dict[str, str],
    repo_root: Path,
    passed_tests: list[str],
    ref_root: Path | None,
) -> list[str]:
    errors: list[str] = []
    fid = row["feature_id"]
    status = row["status"]

    if ref_root is not None and row["upstream_ref"] != "-":
        for uref in split_csv_field(row["upstream_ref"]):
            rel = uref[len("reference/"):] if uref.startswith("reference/") else uref
            if not (ref_root / rel).exists():
                errors.append(f"[{fid}] upstream_ref not found: {uref}")

    if status in ("todo", "na"):
        return errors

    rust_files = split_csv_field(row["rust_file"])
    if not rust_files:
        errors.append(f"[{fid}] status='{status}' requires rust_file")
        return errors

    total_code_lines = 0
    for rf in rust_files:
        fpath = repo_root / rf
        if not fpath.is_file():
            errors.append(f"[{fid}] rust_file does not exist: {rf}")
            continue
        total_code_lines += count_rust_code_lines(fpath)
        if status == "done":
            admissions = find_stub_admissions(fpath)
            for hit in admissions:
                errors.append(f"[{fid}] status='done' forbidden stub admission: {hit}")

    min_lines = MIN_CODE_LINES[status]
    if total_code_lines < min_lines:
        errors.append(
            f"[{fid}] status='{status}' has only {total_code_lines} non-comment lines "
            f"(minimum {min_lines}) across {rust_files}"
        )

    test_filters = split_csv_field(row["tests"])
    if not test_filters:
        errors.append(f"[{fid}] status='{status}' requires >= 1 test filter in 'tests'")
    else:
        for tf in test_filters:
            matches = [t for t in passed_tests if tf in t]
            if not matches:
                errors.append(
                    f"[{fid}] test filter '{tf}' matched 0 passing tests in `cargo test --workspace`"
                )

    return errors


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate FEATURES.tsv and run cargo test gate")
    parser.add_argument("--tsv", default="FEATURES.tsv", help="Path to FEATURES.tsv")
    parser.add_argument("--all", action="store_true", help="Validate all rows (default)")
    parser.add_argument("--pr", action="store_true", help="PR gate mode (validates all rows)")
    parser.add_argument("--unit", default="", help="Validate a single feature_id")
    parser.add_argument("--claim", default="", help="Override status for --unit check")
    parser.add_argument("--rust", default="", help="Override rust_file for --unit check")
    parser.add_argument("--tests", default="", help="Override tests filter for --unit check")
    parser.add_argument(
        "--write-progress",
        action="store_true",
        help="Rewrite PROGRESS.md with verified test count",
    )
    args = parser.parse_args()

    repo_root = Path.cwd()
    rows = progress.load_features(repo_root / args.tsv)
    ref_root = resolve_reference_root(repo_root)

    passed_tests, failed_tests = run_cargo_tests(repo_root)

    target_rows = rows
    if args.unit:
        matched = [dict(r) for r in rows if r["feature_id"] == args.unit]
        if not matched:
            sys.exit(f"ERROR: feature_id '{args.unit}' not found in {args.tsv}")
        if args.claim:
            if args.claim not in progress.VALID_STATUSES:
                sys.exit(f"ERROR: invalid --claim '{args.claim}'")
            matched[0]["status"] = args.claim
        if args.rust:
            matched[0]["rust_file"] = args.rust
        if args.tests:
            matched[0]["tests"] = args.tests
        target_rows = matched

    all_errors: list[str] = []
    for row in target_rows:
        all_errors.extend(check_row(row, repo_root, passed_tests, ref_root))

    if all_errors:
        print(f"GATE-FAIL: {len(all_errors)} violation(s) found:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        sys.exit(1)

    stats = progress.compute_stats(rows)
    if args.write_progress:
        md = progress.render_markdown(repo_root.name, rows, stats, len(passed_tests))
        (repo_root / "PROGRESS.md").write_text(md, encoding="utf-8")

    print(
        f"GATE-OK tests: {len(passed_tests)} passed, {len(failed_tests)} failed | "
        f"headline {stats['headline']:.1f}%"
    )


if __name__ == "__main__":
    main()
