# Continuous integration

CI runs on every push to `main` and on every pull request into `main`.

| Job | Runs on | What it does |
|---|---|---|
| Build and clippy | Ubuntu, Windows, macOS | `cargo build --all-targets`, `cargo clippy --all-targets` and `cargo test` |
| Format check | Ubuntu | `cargo fmt --all -- --check` |
| Clippy with warnings denied | Ubuntu, Windows, macOS | `cargo clippy --all-targets -- -D warnings` |
| Check x86_64-pc-windows-gnu | Ubuntu | `cargo check` and `cargo build` for the `x86_64-pc-windows-gnu` target. It does not run the tests. |

The format check and the strict clippy jobs fail the workflow when they find a problem.

## Gaps

- Only debug builds are tested. There is no release build job.
- There are no Linux ARM or Windows ARM jobs.
- The `x86_64-pc-windows-gnu` target is built but its tests are not run.
- No job runs on a real virtual machine or on bare metal, so the detection checks are only covered by unit and sample-data tests.
