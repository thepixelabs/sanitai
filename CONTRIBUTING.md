# Contributing to SanitAI

Thank you for your interest in contributing to SanitAI.

## Getting started

```sh
git clone https://github.com/thepixelabs/sanitai.git
cd sanitai
make install-hooks
cargo build --workspace
cargo test --workspace --locked
```

Requires Rust **1.87.0+** (pinned in [`rust-toolchain.toml`](rust-toolchain.toml)).

## Development workflow

1. Create a branch from `main`.
2. Make your changes.
3. Run the full local verification suite before opening a PR:
   ```sh
   cargo fmt --all -- --check
   cargo clippy --all-targets --all-features -- -D warnings
   bash tools/security-lint/check_no_log_secrets.sh
   cargo test --workspace --locked
   ```
4. Open a pull request against `main` using a [Conventional Commits](https://www.conventionalcommits.org/) PR title (e.g., `feat(detectors): ...`, `fix(parsers): ...`, `docs: ...`).

The pre-push hook (`.githooks/pre-push`) runs `sanitai scan` on pushed files to catch accidental secret commits. Install it with `make install-hooks`.

## Integration tests

End-to-end CLI tests (`integration`, `pipe_mode`, `tui_smoke`) build the `sanitai` binary automatically via `CARGO_BIN_EXE_sanitai` and run as part of `cargo test --workspace --locked`:

```sh
cargo test -p sanitai-cli
```

## Adding a detector

1. Add a new `Rule` entry in `crates/sanitai-detectors/src/regex_detector.rs` (or the appropriate domain module: `rules_passwords.rs`, `rules_certs.rs`, `rules_pci.rs`, `rules_onepassword.rs`, or `rules_providers.rs`).
2. Add a corresponding synthetic fixture generator in `crates/sanitai-fixtures/src/lib.rs` (using the `SANITAI_FAKE` marker for canary tests).
3. Write unit tests covering both true positives and false positives.
4. **Never log, print, or include `Finding::matched_raw` in errors or tracing calls** — CI enforces this with `bash tools/security-lint/check_no_log_secrets.sh`.

## Adding a parser

1. Create a new module under `crates/sanitai-parsers/src/`.
2. Implement the `ConversationParser` trait from `sanitai-core` (`crates/sanitai-core/src/traits.rs`).
3. Register it in the parser sniffing order in `crates/sanitai-parsers/src/lib.rs`, and wire local source auto-discovery in `crates/sanitai-parsers/src/discovery.rs` if applicable.
4. Add unit tests covering format sniffing, turn extraction, and corrupt-input resilience.

## Security vulnerabilities

If you discover a security vulnerability, please follow the process in [SECURITY.md](SECURITY.md). Do not open a public issue.

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
