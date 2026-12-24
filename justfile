set shell := ["bash", "-euo", "pipefail", "-c"]

default: check

# Format Rust source.
fmt:
    cargo fmt --all -- --check

# Run Clippy with warnings treated as errors.
lint:
    cargo clippy --locked --workspace --all-targets --all-features -- -D warnings

# Run the Rust test suite.
test:
    cargo test --locked --workspace --all-features

# Build the documentation site.
docs:
    uv run --no-project --with zensical==0.1.6 zensical build --clean --strict

# Serve the documentation site with live reload.
docs-serve:
    uv run --no-project --with zensical==0.1.6 zensical serve

# Check and build all project outputs.
check: fmt lint test docs

# Run the configured project hooks against every tracked file.
ci: hooks-all

# Format the Nix flake.
nix-fmt:
    nix fmt

# Install Git hooks for this checkout.
hooks:
    prek install

# Run all configured hooks against every tracked file.
hooks-all:
    prek run --all-files
