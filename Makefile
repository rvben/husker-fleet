.PHONY: check check-worker msrv-toolchain msrv audit

check:
	cargo fmt --all -- --check
	cargo clippy --locked --all-targets -- -D warnings
	cargo build --locked
	cargo test --locked
	$(MAKE) check-worker

check-worker:
	cargo fmt --manifest-path windows-worker/Cargo.toml -- --check
	cargo clippy --manifest-path windows-worker/Cargo.toml --locked --all-targets -- -D warnings
	cargo test --manifest-path windows-worker/Cargo.toml --locked

# The rust-version Cargo.toml declares, checked with that exact toolchain for
# both crates.
MSRV := $(shell sed -n 's/^rust-version *= *"\(.*\)"/\1/p' Cargo.toml)

msrv-toolchain:
	rustup toolchain install $(MSRV) --profile minimal

msrv:
	cargo +$(MSRV) check --locked --all-targets
	cargo +$(MSRV) check --manifest-path windows-worker/Cargo.toml --locked --all-targets

audit:
	cargo audit --file Cargo.lock
	cargo audit --file windows-worker/Cargo.lock

.PHONY: fleet-route
fleet-route:
	python3 examples/fleet-route.py
