# Claims ledger: chyren-selin

Pillar: `01-chyren`

Verified against `main` @ `f57b2be45d85d962feb40d0631f34054893ba78f` on 2026-12-26 (Geo, local run: rustc 1.101.0, Node v24.24.0).
Tags follow the README legend: `[P]` Proved · `[D]` Derived · `[E]` Empirical · `[O]` Open · `[X]` Falsified.
A `[P]` row means the named test or command ran and passed at that commit. It does not extend beyond what that test checks.

| ID | Tag | Claim | Evidence (file path or source) | Free params | Last verified |
|----|-----|-------|--------------------------------|-------------|---------------|
| C-01 | [P] | Tier-1 veto is never overridable by any sign-off | `test three_tier_gate::tests::severe_threat_is_refused_with_every_signoff ... ok` via `cargo test --workspace --all-targets --locked` @ f57b2be | none | 2026-12-26 |
| C-02 | [P] | High-risk sign-off is a prompt-bound single-use HMAC token | `test three_tier_gate::tests::token_is_bound_to_prompt_and_key_and_single_use ... ok` via `cargo test --workspace --all-targets --locked` @ f57b2be | none | 2026-12-26 |
| C-03 | [P] | Verifier cannot be the same endpoint as the generator (by default) | `test test_verifier_must_be_independent ... ok` via `cargo test --workspace --all-targets --locked` @ f57b2be | none | 2026-12-26 |
| C-04 | [P] | No output without a stored receipt | `test passing_answer_is_withheld_when_receipt_cannot_be_stored ... ok` via `cargo test --workspace --all-targets --locked` @ f57b2be | none | 2026-12-26 |
| C-05 | [P] | Hash-chained audit detects tampering | `test audit::chain_tests::edited_row_is_caught ... ok`, `test audit::chain_tests::deleted_row_is_caught ... ok` via `cargo test --workspace --all-targets --locked` @ f57b2be | none | 2026-12-26 |
| C-06 | [P] | Database key is derived from passphrase (Argon2id); never stored | `test init::key_tests::same_passphrase_and_salt_give_the_same_key ... ok` via `cargo test --workspace --all-targets --locked` @ f57b2be | none | 2026-12-26 |
| C-07 | [P] | Tier-1 screen normalises invisible characters before keyword match | `test risk::obfuscation_tests::invisible_characters_do_not_hide_a_severe_phrase ... ok` via `cargo test --workspace --all-targets --locked` @ f57b2be | none | 2026-12-26 |
| C-08 | [P] | Non-loopback bind without API key is refused (the real binary exits 1) | `test serve_refuses_network_bind_without_api_key ... ok` via `cargo test --workspace --all-targets --locked` @ f57b2be | none | 2026-12-26 |
| C-09 | [P] | A high-risk sign-off is redeemed, not trusted, end to end | `test high_risk_signoff_is_redeemed_not_trusted_end_to_end ... ok` via `cargo test --workspace --all-targets --locked` @ f57b2be | none | 2026-12-26 |
| C-10 | [P] | Prompt sanitizer strips zero-width injection | `test test_sanitize_prompt_strips_zero_width_injection ... ok` via `cargo test --workspace --all-targets --locked` @ f57b2be | none | 2026-12-26 |
| C-11 | [P] | A sealed verdict altered after RYTT encoding is rejected | `test rytt_seal::tests::a_verdict_altered_after_encoding_is_rejected ... ok` via `cargo test --workspace --all-targets --locked` @ f57b2be | none | 2026-12-26 |
| C-12 | [P] | Only operator-approved nodes complete the Noise XX handshake | `test rytt_seal::tests::only_approved_nodes_complete_the_handshake ... ok` via `cargo test --workspace --all-targets --locked` @ f57b2be | none | 2026-12-26 |
| C-13 | [P] | RYTT envelopes from an unlisted grammar or with non-canonical JSON are rejected | `test rytt_seal::tests::a_vocabulary_not_on_the_allow_list_is_rejected ... ok`, `test rytt_seal::tests::a_non_canonical_payload_is_rejected ... ok` via `cargo test --workspace --all-targets --locked` @ f57b2be | none | 2026-12-26 |
| C-14 | [P] | The Rust kernel and the JS edge gate give the same verdict on every shared gate vector; NaN, ±Infinity or a score outside [0, 1] is refused, never clamped | `test kernel_meets_every_gate_vector ... ok` (`cargo test -p archon_kernel --test gate_conformance`); `npm test` 85/85 pass including `test/gate_vectors.test.mjs`; `cargo run -q --locked -p archon_kernel --example selin_gate_vectors` output byte-identical to `archon_kernel/tests/fixtures/selin_gate_vectors.json` @ f57b2be | none | 2026-12-26 |
| C-15 | [P] | Canonical wire vectors verify independently and match their generator (30 valid, 21 invalid) | `python3 verify/verify_standalone.py verify/vectors` -> `vectors ok: 30 valid, 21 invalid`; `cargo run -q --locked -p canon --example emit_vectors` then `diff -r` against `verify/vectors/valid` and `verify/vectors/invalid` -> no differences; `cargo test -p archon_kernel --test wire_lock --locked` -> `test kernel_canonical_matches_locked_bins ... ok` @ f57b2be | none | 2026-12-26 |
| C-16 | [P] | Python and JavaScript render finite binary64 numbers identically over the cross-check set | `python3 verify/cross_check_js.py` -> `number cross-check ok: 4008 Python/JS renderings matched` @ f57b2be | none | 2026-12-26 |
| C-17 | [P] | The workspace test suite passes at this commit | `cargo test --workspace --all-targets --locked` -> exit 0; 151 passed, 0 failed (archon_kernel 89 + 2 + 1, canon 21 + 2, selin 13 + 6 + 11 + 6) @ f57b2be | none | 2026-12-26 |
| C-18 | [P] | `canon` forbids unsafe code | `canon/src/lib.rs:12` is `#![forbid(unsafe_code)]` @ f57b2be | none | 2026-12-26 |

C-01 through C-14 are the 14 rows of the README "Claims and their tests" table, which name 16 Rust tests plus `test/gate_vectors.test.mjs`.

## Known open items at f57b2be (not claims)

| ID | Tag | Item | Evidence |
|----|-----|------|----------|
| O-01 | [O] | NYT-02, NYT-03, NYT-07 await a decision | `docs/specs/NYT_STATUS_AND_LOCKS.md` |
| O-02 | [O] | Spec §A daemon binding / "NOT LLM" vs container and governance code: reserved for Ryan | `docs/specs/SELIN_PRODUCTION_SPEC.md` §A; not changed here |
