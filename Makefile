.PHONY: check check-worker audit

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

audit:
	cargo audit --file Cargo.lock
	cargo audit --file windows-worker/Cargo.lock
