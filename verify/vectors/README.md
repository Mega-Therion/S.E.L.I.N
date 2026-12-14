# SELIN canonical vectors

These vectors lock the M0 wire format: RFC 8785 JCS bytes as emitted by `serde_jcs` 0.2 for an accepted input. Read `docs/specs/WIRE_FORMAT_LOCK.md` before changing any file here.

- `valid/<stem>.json` is input text.
- `valid/<stem>.bin` is the exact canonical UTF-8 output.
- `invalid/<stem>.json` and `invalid/<stem>.in` must be refused.
- Missing files are failures, not skips.
- Do not change a committed `.bin` unless the wire lock itself is intentionally changed and reviewed.

The set covers number spelling and rounding edges, UTF-16 key order, Unicode escape decoding without normalization, duplicate keys, depth 64/65, malformed JSON, invalid UTF-8, empty input, and a long decimal/exponent cancellation case.

Run from the repository root:

```bash
cargo test -p canon --locked
cargo test -p archon_kernel --test wire_lock --locked
python3 verify/verify_standalone.py verify/vectors
python3 verify/cross_check_js.py
```

Regenerate only after an intentional lock change:

```bash
cargo run -q --locked -p canon --example emit_vectors -- verify/vectors
```
