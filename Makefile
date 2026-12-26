# SELIN hardening gate. Each ci-canary-* target is a real check; none is a stub.
# `make ci-canary` runs all of them and stops at the first failure.

.PHONY: ci-canary ci-canary-fmt ci-canary-clippy ci-canary-test ci-canary-node \
	ci-canary-vectors ci-canary-audit ci-canary-health

VECTOR_TMP := $(shell mktemp -d)

ci-canary: ci-canary-fmt ci-canary-clippy ci-canary-test ci-canary-node ci-canary-vectors ci-canary-audit ci-canary-health

ci-canary-fmt:
	cargo fmt --all -- --check

ci-canary-clippy:
	cargo clippy --workspace --all-targets --locked -- -D warnings

ci-canary-test:
	cargo test --workspace --all-targets --locked

ci-canary-node:
	npm ci
	npm test

# Canonical wire vectors: independent Python verifier, then byte-for-byte match with the generator.
# Gate conformance vectors: the committed file must be byte-identical to what the kernel prints.
ci-canary-vectors:
	python3 verify/verify_standalone.py verify/vectors
	cargo run -q --locked -p canon --example emit_vectors -- "$(VECTOR_TMP)/wire"
	diff -r verify/vectors/valid "$(VECTOR_TMP)/wire/valid"
	diff -r verify/vectors/invalid "$(VECTOR_TMP)/wire/invalid"
	cargo run -q --locked -p archon_kernel --example selin_gate_vectors > "$(VECTOR_TMP)/selin_gate_vectors.json"
	diff -u archon_kernel/tests/fixtures/selin_gate_vectors.json "$(VECTOR_TMP)/selin_gate_vectors.json"
	python3 verify/cross_check_js.py

ci-canary-audit:
	cargo audit
	npm audit --audit-level=high

# Default health receipt (no --all): every required invariant must actually run and pass.
ci-canary-health:
	python3 scripts/health_receipt.py
