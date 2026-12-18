# Contributing to mxshield

Thank you for your interest in contributing to **mxshield**!

## Development Setup

- Install Rust 1.80+ (`rustup toolchain install stable`).
- Clone the repository and run the full check suite:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Coding Standards

- `unsafe_code = "forbid"` is enforced workspace-wide.
- All code must pass `cargo fmt` and `cargo clippy --workspace --all-targets -- -D warnings`.
- New rules should implement `mxshield_core::Rule`, use deterministic mocks for network/DNS/Redis in unit tests, and document emitted symbols in `docs/rules-and-scoring.md`.

## Pull Requests

1. Keep changes focused on a single crate or feature.
2. Include unit/integration tests for every new detection heuristic or protocol parser.
3. Update documentation in `docs/` when adding configuration options or symbols.
