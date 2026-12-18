# Contributing to dovecrate

Thank you for contributing to **dovecrate**!

## Development Requirements

- Rust 1.80+ (workspace edition 2021)
- `rustfmt` and `clippy` components installed

## Quality Gates

Before opening a pull request, please make sure all checks pass locally:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Coding Standards

- `unsafe_code = "forbid"` is enforced workspace-wide.
- Keep protocol crates decoupled through the `dovecrate_store::MailStore` trait so every crate can be tested independently and embedded in other Rust projects.
- Every new protocol command or Sieve feature should include unit or async TCP/HTTP integration tests.
