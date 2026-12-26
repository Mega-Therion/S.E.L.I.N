# NYT-01..07 status and locks

Baseline: `main` @ `f57b2be45d85d962feb40d0631f34054893ba78f`. Written by Geo (Grok Bot) on 2026-12-26 for crew review.

`docs/specs/SELIN_PRODUCTION_SPEC.md` line 13 lists: "NYT-01 wire format; 02 signature alg; 03 policy DSL; 04 crate layout; 05 license; 06 repo/domain; 07 installers/UI/WAL targets."
The `f57b2be` commit message says these "remain open". This page records what the repository already settles as fact, and gives proposals for what still needs a decision. It does not decide anything for Ryan.

Tags: `[P]` read directly from the repository or a command run at `f57b2be` · `[D]` derived from `[P]` evidence · `[O]` open, needs Ryan/crew sign-off.

Out of scope: the reserved spec §A conflict (daemon "loopback/UDS never 0.0.0.0" and "NOT LLM" versus the container bind and `cli/src/governance.rs`). This page does not change `SELIN_PRODUCTION_SPEC.md` and does not propose a resolution for §A.

| NYT | Topic | Status |
|---|---|---|
| NYT-01 | wire format | Locked `[P]` in `docs/specs/WIRE_FORMAT_LOCK.md` |
| NYT-02 | signature algorithm | Open `[O]`; proposal below |
| NYT-03 | policy DSL | Open `[O]`; proposal below |
| NYT-04 | crate layout | Current layout recorded `[P]`; target layout is `[TARGET]` in spec §C |
| NYT-05 | license | Locked `[P]`: Apache-2.0 |
| NYT-06 | repo/domain | Repo locked `[P]`: `Mega-Therion/S.E.L.I.N`; public domain status reserved for Ryan |
| NYT-07 | installers/UI/WAL targets | Open `[O]`; proposal below |

## NYT-01 wire format — locked `[P]`

`docs/specs/WIRE_FORMAT_LOCK.md` is titled "Wire format lock (NYT-01)" and locks RFC 8785 JCS as emitted by `serde_jcs` 0.2, with the refusal rules listed there.

Receipts at `f57b2be`:
- `python3 verify/verify_standalone.py verify/vectors` → `vectors ok: 30 valid, 21 invalid`
- `cargo run -q --locked -p canon --example emit_vectors -- <out>` then `diff -r` against `verify/vectors/valid` and `verify/vectors/invalid` → no differences
- `cargo test -p archon_kernel --test wire_lock --locked` → `test kernel_canonical_matches_locked_bins ... ok`

## NYT-04 crate layout — current layout recorded `[P]`

Current workspace (`Cargo.toml` `[workspace] members`), at `f57b2be`:

| Member path | Package name | Role observed in tree |
|---|---|---|
| `canon` | `canon` | Canonical JSON (RFC 8785) with fail-closed domain checks; `#![forbid(unsafe_code)]` (`canon/src/lib.rs:12`) |
| `archon_kernel` | `archon_kernel` | Gate, risk, verifier, basepoint, RYTT seals, memory tiers, staging pool |
| `cli` | `selin` | Binary `selin`: init, run, audit, serve (axum), MVPC bridge |

Spec §C names the target layout "Crates canon/core/store/keys/daemon/cli [TARGET]". Migration map, `[D]` proposal only:

| Target crate | Proposed source today | Note |
|---|---|---|
| `canon` | `canon` | Already matches by name and role |
| `core` | gate, risk and verifier modules of `archon_kernel` (`adccl_gate.rs`, `three_tier_gate.rs`, `risk.rs`, `verifier.rs`) | Split needs a dependency review so the TCB stays free of tokio/HTTP, as §C requires |
| `store` | `cli/src/audit.rs`, `cli/src/memory.rs`, SQLCipher store opened in `cli/src/init.rs` | Storage code lives in the `selin` package today |
| `keys` | `archon_kernel/src/basepoint.rs`, `archon_kernel/src/rytt_seal.rs`, key derivation in `cli/src/init.rs` | Key handling is split across two packages today |
| `daemon` | `cli/src/server.rs` | Its bind address is part of the reserved §A question; not addressed here |
| `cli` | `cli/src/main.rs` and command modules | Package is named `selin` today |

Tradeoff `[D]`: splitting now gives the §C TCB boundary in the build graph, but touches most modules and every test path. Keeping the three-crate layout and enforcing the boundary with module-level rules is cheaper but leaves §C's target unmet. Which one to take is a crew decision; no crate is moved by this page.

## NYT-05 license — locked `[P]`: Apache-2.0

- `LICENSE` begins "Apache License, Version 2.0, January 2004".
- `Cargo.toml` `[workspace.package] license = "Apache-2.0"`, inherited by all three members.
- `package.json` `"license": "Apache-2.0"`.
- GitHub API `gh api repos/Mega-Therion/S.E.L.I.N --jq .license.spdx_id` → `Apache-2.0`.

Note `[P]`: `deny.toml` says "Licence checking is left to item 9 (one licence for the project)" and has no `[licenses]` section, so dependency licenses are not yet checked by `cargo deny`.

## NYT-06 repo/domain — repo locked `[P]`

- Canonical GitHub repository: `Mega-Therion/S.E.L.I.N` (default branch `main`). README: "The GitHub repository is **S.E.L.I.N** (Sovereign Encrypted Localized Identity Nestor; renamed from `chyren-selin`, and old URLs redirect)."
- Domain `[O]`: README names the public site `chyren-selin-chyrho.vercel.app`. The deployment state of the Vercel projects is reserved for Ryan; this page does not record or change it.

## NYT-02 signature algorithm — open `[O]`, proposal

Fact `[P]`: `docs/specs/WIRE_FORMAT_LOCK.md` line 51 says: "NYT-02 is not resolved here. Existing verdict seals keep the current `selin-verdict-v1` domain in `rytt_seal`; no witness signature algorithm is locked by this document."
Fact `[P]`: `archon_kernel/src/rytt_seal.rs` signs verdicts with Ed25519 (`ed25519-dalek`). `seal_verdict` signs `b"selin-verdict-v1"` followed by the JCS canonical bytes (`VERDICT_DOMAIN` at line 23).

Proposal `[D]` for sign-off:
- Option A: lock Ed25519 over `"selin-verdict-v1" || JCS(payload)` as the witness signature, matching what `rytt_seal` already does. Lowest migration cost; existing sealed verdicts stay verifiable. Ed25519 is not post-quantum.
- Option B: lock a different or hybrid post-quantum scheme. Longer-lived audit value, but new dependency, new vectors, and a re-signing or dual-signature path for existing receipts.
- Either way, keep the domain string versioned so a later change is distinguishable, and add signature vectors next to the wire vectors.

## NYT-03 policy DSL — open `[O]`, proposal

Fact `[P]`: spec §B describes "Policy [Never/Always/Ask] who action target, AST read-back, replay diff", and §C says "Policy default-deny first-match ASK-timeout-DENY". No policy DSL parser or policy file format exists in the tracked tree at `f57b2be`; the only `--policy` flag is the MVPC policy `permissive | default | strict` on `selin verify-artifact` (`cli/src/main.rs`).

Proposal `[D]` for sign-off:
- Option A: a small declarative format (JSON or TOML) of rules `{effect: never|always|ask, who, action, target}`, evaluated default-deny, first match, ASK timeout → DENY. Easy to canonicalize with `canon` and to diff; limited expressiveness.
- Option B: a sentence-style text DSL matching the §B "sentence builder". Closer to the UI copy, but needs a grammar, parser and canonical form, and more test surface.
- Either option needs: a canonical encoding, a rule-order rule, conformance vectors, and a fail-closed result for malformed policies.

## NYT-07 installers / UI / WAL targets — open `[O]`, proposal

Fact `[P]` at `f57b2be`: distribution artifacts in the tree are the `Dockerfile` and `docker-compose.yml`. `ui/` contains only `tokens.css`. No installer scripts and no WAL (write-ahead log) implementation were found by `git ls-files` name search and a source search for `journal_mode`/WAL.

Proposal `[D]` for sign-off, one decision per target:
- Installers: start with release binaries built from the existing Dockerfile plus checksums, and add OS packages later. Tradeoff: fastest honest path, but no signed installer yet.
- UI: §B asks for an embedded owner console with zero CDN. `ui/tokens.css` is a starting token set only. Decide whether the console is served by the local binary or stays out of scope for the first release.
- WAL: §C asks for a "Segmented fsync log + rebuildable SQLite". Decide whether the audit store moves to an append-only fsync log with SQLite as a rebuildable index, or keeps the current SQLCipher store with hash chaining. The first matches §C but is new storage code; the second is already tested (`edited_row_is_caught`, `deleted_row_is_caught`).
