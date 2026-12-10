# Contributing

Issues and pull requests are welcome.

- Open an issue first for anything larger than a small fix.
- Keep changes focused, with tests for new behaviour. Test fixtures must be synthetic: use documentation addresses (192.0.2.0/24, 198.51.100.0/24), `example.com` or `example.invalid` hostnames, and never real Qualys data, credentials or customer details.
- Before opening a pull request, run:

```
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo run --locked --bin gen-docs -- --check
```

- By contributing, you agree that your contribution is licensed under the MIT licence in `LICENSE`.
