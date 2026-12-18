# AGENTS.md — dovecrate Porting & Progress Rules

This repository tracks real porting & capability progress against upstream **Dovecot + Pigeonhole** (`reference/dovecot/, reference/pigeonhole/`, gitignored) using a capability-weighted tracker (`FEATURES.tsv`, `tools/progress.py`, `tools/check.py`).

## Golden Rules

1. **Always inspect upstream reference code first** under `../reference/` (never commit `reference/`).
2. **Never inflate `FEATURES.tsv`**:
   - `todo` (0%): not implemented yet.
   - `partial` (40%): real, non-trivial Rust code + ≥ 1 passing test, but missing protocol/feature completeness.
   - `done` (100%): real, complete Rust implementation + ≥ 1 passing test + **zero** stub/placeholder/simplified admissions in top doc comments.
   - `via_crate` (100%): idiomatic, maintained Rust crate replaces legacy C code (e.g., `rustls`, `hickory-dns`, `tantivy`, `argon2`) + real integration/unit tests.
   - `na` (excluded): legacy architectural glue replaced by Rust/PostgreSQL (must state why in `notes`).
3. **Every change must pass the gate before committing**:
   ```bash
   python3 tools/check.py --all --write-progress
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   ```
4. **Never commit secrets** or `reference/`.
