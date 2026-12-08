set shell := ["bash", "-euo", "pipefail", "-c"]
export SQLX_OFFLINE := "true"

# List commands.
default:
    @just --list

# Fetch the pinned dependencies and advisory database.
setup:
    cargo fetch --locked
    cargo deny fetch

# Check formatting, workflows, dependency policy, and whitespace.
check:
    just --fmt --check
    cargo fmt --all -- --check
    actionlint
    zizmor --offline --no-progress .github/workflows
    cargo deny --frozen check
    cargo shear --locked --offline --deny-warnings
    git diff --check
    git diff --cached --check

# Apply automatic formatting.
fix:
    just --fmt
    cargo fmt --all

# Lint and test each supported feature combination.
test: (test-features "--no-default-features") (test-features "--no-default-features --features uuid") (test-features "--no-default-features --features serde") (test-features "--no-default-features --features tracing") (test-features "--no-default-features --features audit") (test-features "--no-default-features --features testing") (test-features "--all-features")

[private]
test-features flags:
    CARGO_BUILD_WARNINGS=deny cargo clippy --locked --all-targets {{ flags }}
    cargo nextest run --locked {{ flags }}
    cargo test --locked --doc {{ flags }}

# Exercise transaction guards against a disposable PostgreSQL database.
test-pg:
    cargo nextest run --locked --all-features --test postgres_rls --test postgres_audit_testing --run-ignored only

# Build the library with every feature enabled.
build:
    cargo build --locked --all-features

# Verify the source, tests, API documentation, and publishable package.
verify: check test build
    RUSTC_BOOTSTRAP=oxirls RUSTDOCFLAGS="--cfg docsrs -D warnings" cargo doc --locked --offline --all-features --no-deps
    cargo package --locked --list --target-dir target
    cargo package --locked --target-dir target
    bytes="$(wc -c < target/package/oxirls-0.1.0.crate)"; echo "Package size: ${bytes} bytes"; test "$bytes" -lt 1048576
