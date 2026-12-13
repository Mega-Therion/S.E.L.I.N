# SELIN Cross-Language Interop Vectors (Rust↔Python)
Baseline: existing format defined by repo Rust+Python; valid/ must pass, invalid/ must reject; do not alter wire format.
Invariants: numbers (0,-0,1,1.0,1e20,1e-7,i64 bounds,2^53+1), unicode NFC/NFD/CJK/RTL/emoji/NUL, duplicate keys reject, UTF-8 byte order, depth≤64, ≤1MiB.
Run: cargo test --workspace --locked; python3 verify/verify_standalone.py [flags UNVERIFIED].
