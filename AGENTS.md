# Repository Guidelines

## Project Structure & Module Organization

This repository contains a single Rust command-line binary for decoding, merging, and filtering WeChat `.xlog` files. The main implementation lives in `src/main.rs`, including CLI parsing, decoding logic, filtering, and file handling. Cargo metadata and dependency versions are in `Cargo.toml` and `Cargo.lock`. Release automation is defined in `.github/workflows/rust.yml`, which builds tagged releases for macOS targets. Generated build output belongs under `target/` and should not be committed.

## Build, Test, and Development Commands

- `cargo build` compiles the debug binary for local development.
- `cargo build --release` builds the optimized executable at `target/release/xloge`.
- `cargo run -- <args>` runs the CLI without installing it, for example `cargo run -- --merge ./logs merged.log`.
- `cargo test` runs the Rust test harness.
- `cargo fmt` formats Rust code with `rustfmt`.
- `cargo clippy --all-targets --all-features` checks for common Rust issues before review.

## Coding Style & Naming Conventions

Use standard Rust 2021 style and keep code `rustfmt` clean. Use four-space indentation, `snake_case` for functions and variables, `CamelCase` for structs/enums, and uppercase `SCREAMING_SNAKE_CASE` for constants such as magic bytes. Prefer typed errors using `thiserror` and `Result` over panics in decoding and file-processing paths. Keep comments focused on binary format details, recovery behavior, or non-obvious parsing decisions.

## Testing Guidelines

There are currently no dedicated test modules or fixtures. Add unit tests near the functions they exercise with `#[cfg(test)]`, and create integration tests under `tests/` when validating CLI behavior. Use small synthetic byte buffers or minimal fixture files rather than committing large real log dumps. Run `cargo test` before submitting changes; include regression tests for new decoder formats, filtering behavior, and error recovery when practical.

## Commit & Pull Request Guidelines

Recent history uses short, direct commit subjects, often in Chinese, such as `更新workflow` or `调整workflow参数`. Keep commits focused and describe the user-visible change or maintenance task clearly. Pull requests should include a concise summary, test results such as `cargo test` and `cargo clippy --all-targets --all-features`, and sample commands or output when CLI behavior changes. Link related issues when available and mention any release workflow or artifact-name changes.

## Security & Configuration Tips

Be careful with `--clean`: it permanently deletes decoded `.xlog` inputs after successful processing. Do not commit private logs, generated `.log` outputs, or local sample data. Use `RUST_LOG=debug cargo run -- <args>` for troubleshooting parser behavior without adding temporary print statements.
