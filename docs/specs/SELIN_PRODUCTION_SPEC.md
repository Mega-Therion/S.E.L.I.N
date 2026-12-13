# SELIN Definitive Production Specification (A–E)
Verified baseline: standalone Rust governance node/ARCHON; canonical witness serialization byte-for-byte vs Python. Tags [UNVERIFIED]/[PROPOSED]/[TARGET]/[ESTIMATE]/NYT.
## A Product
Single static Rust binary [TARGET], zero telemetry, offline verifiable. Spine: canonical Witness Certificate signed by node key [UNVERIFIED alg/format = repo]; who/what/policy/evidence. Audiences: Sovereign Owner, Local Operator, External Auditor, Contributor. Surfaces: daemon loopback/UDS never 0.0.0.0 fsync before verdict; owner console embedded zero CDN; Policy Studio sentence builder + read-back + replay; Witness Explorer + Stranger Bundle; CLI --json. NOT cloud, NOT ecosystem-coupled, NOT LLM, NOT classifier, NOT kernel sandbox.
## B UI/UX
Sovereign Instrument light archival + dark parity, AAA target asserted verify, zero external assets. States ALLOWED·WITNESSED (never pre-fsync), BLOCKED·WITNESSED, AWAITING OWNER timeout DENY, UNVERIFIED, INTEGRITY FAILURE halt. Key ceremony signing-stamp metaphor, mandatory backup, loss KEY_GENESIS_RESET, rotation endorsement. Policy [Never/Always/Ask] who action target, AST read-back, replay diff. Explorer: do not trust screen alone; proven vs not-proven card. Degraded: fail-closed/fail-open UNWITNESSED_GAP, clock skew, ENOSPC DENY, LOCKED_READ_ONLY, CHAIN_HALTED fork, hand-edit staged.
## C Hardening
Crates canon/core/store/keys/daemon/cli [TARGET], TCB forbid(unsafe_code), no tokio/HTTP in TCB. Canonical invariants baseline-preserving: reject NaN/Inf, -0→0, int/float distinction, UTF-8 strict, no silent NFC/NFD, duplicate keys reject, UTF-8 byte order, depth≤64, ≤1MiB, full vector set. Cert schema + DSTs [PROPOSED]. Policy default-deny first-match ASK-timeout-DENY, canonicalize symlink target only. Keys 0700/0600 zeroize rotation. Segmented fsync log + rebuildable SQLite. Replay purity. Fuzz, cargo deny, reproducible, SBOM, CI canaries.
## D Copy
One-line: Local-first, standalone AI governance runtime in Rust that produces cryptographically signed, replayable witness certificates for every AI action decision.
## E Plan
Teaching + sneakernet build-now; policy packs + multi-device build-next; federation research-bet, kill tests. M0 honesty/baseline, M1 TCB, M2 storage/keys, M3 daemon/CLI, M4 console/teaching, M5 supply/packs [ESTIMATE ~28 days]. Risks canonical divergence, bypass illusion, key loss, symlink escape, CI rot.
NYT-01 wire format; 02 signature alg; 03 policy DSL; 04 crate layout; 05 license; 06 repo/domain; 07 installers/UI/WAL targets.
