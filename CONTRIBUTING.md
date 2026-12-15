# Contributing

- `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` must pass.
- Line coverage must stay at or above 90 % (`cargo llvm-cov --workspace --all-targets --summary-only`).
- New algorithms need official test vectors in `crates/hashwarden-core/src/algo.rs`.
- Algorithm ids and stored formats never change once released; bump `FORMAT_VERSION` if stored data changes meaning.
- OS specific code lives in `hashwarden-os` behind small functions, so the rest stays testable everywhere.
