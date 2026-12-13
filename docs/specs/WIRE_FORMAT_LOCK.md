# Wire format lock (NYT-01)

This page is the M0 baseline reconciliation for SELIN witness bytes. It tells implementers and auditors which bytes are canonical, which inputs are refused, and which checks prove it.

The locked encoding of an accepted JSON value is RFC 8785 JSON Canonicalization Scheme (JCS), as emitted by `serde_jcs` 0.2. That is the encoding `archon_kernel::rytt_seal::canonical` already uses. SELIN does not define a second wire format, and this lock does not change the bytes of any accepted input.

## Locked behavior

- Object keys sort by UTF-16 code units, as RFC 8785 requires. They do not sort by raw UTF-8 bytes. The production-spec phrase "UTF-8 byte order" does not describe the repository baseline; the reconciled lock is the baseline/RFC order. Vector `10-utf16-order` covers the divergence: U+1F600 sorts before U+FFFD because the first UTF-16 code unit of U+1F600 is below U+FFFD.
- `-0` canonicalizes to `0`.
- `1` and `1.0` canonicalize to `1`. JCS has one JSON number type, so lexical int/float spelling is not preserved. The vectors check that collapse instead of implying it.
- Strings are strict UTF-8 and are not Unicode-normalized. `é` and `e` + U+0301 remain different strings. `\u` escapes decode to their scalar before output; output uses literal UTF-8 except for the required escapes for quotation mark, reverse solidus, and control characters. Lone or broken surrogate escapes are refused.
- Duplicate object keys are refused before `serde_json::Value` can collapse them, including duplicates that differ only in `\u` escape spelling.
- Nesting deeper than 64 arrays/objects is refused. Input or canonical output longer than 1 MiB is refused.
- Trailing data, trailing commas, leading zeroes, malformed numbers, raw control characters in strings, empty input, and invalid UTF-8 are refused.

## Numeric domain in front of JCS

`serde_jcs` formats every number as IEEE-754 binary64. Unguarded, that behavior can silently rewrite an integer:

| Input literal | Unguarded JCS bytes |
|---|---|
| `9007199254740993` | `9007199254740992` |
| `9223372036854775807` | `9223372036854776000` |
| `1e-400` | `0` |

`canon` refuses that class of input before calling JCS. An integer-valued literal is admitted only when both checks hold:

1. its decimal value is exactly representable as binary64, and
2. the shortest RFC 8785 rendering denotes the same mathematical integer.

The second check is not redundant. `-9223372036854775808` is exactly representable as binary64, but its RFC 8785 rendering is `-9223372036854776000`, a different mathematical integer, so the input is refused. `9007199254740992`, `9007199254740994`, `18014398509481984`, `1e20`, and `1e21` pass both checks and keep the bytes JCS emits.

Finite non-integer decimal literals keep the binary64 rounding behavior of the existing wire format. A non-zero literal that underflows to zero is refused; a literal that overflows to infinity is refused. NaN and Infinity are not valid JSON input.

This refusal domain narrows what may enter the witness boundary. It does not alter canonical bytes for admitted values.

## Other canonical-looking JSON in the repository

`scripts/health_receipt.py` hashes constellation health receipts with Python `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)`. That is a separate self-attestation format shared across repositories. It is not the SELIN witness wire format, it is not covered by these vectors, and changing it would break the constellation receipt chain contract. Do not use it as evidence that witness canonicalization is interoperable; the witness lock is the Rust/JCS/Python vector set in `verify/vectors`.

CLI memory rows store payload JSON for persistence, while their content and witness hashes are computed by the ARCHON kernel over `rytt_seal::canonical` bytes. Storage spelling is therefore not a second witness wire format.

## M0 enforcement boundary

M0 locks the format and supplies the reference implementation; it does not rewire the whole kernel.

- `canon` is the Rust reference implementation. It is `#![forbid(unsafe_code)]`, has no network dependency, validates external JSON text before `serde_json::Value` can lose lexical information, and exposes `canonicalize_value` for programmatically built values.
- `archon_kernel/tests/wire_lock.rs` proves that the kernel's existing `rytt_seal::canonical` still emits the committed `.bin` bytes for every valid vector.
- Existing kernel APIs still accept `serde_json::Value`. By the time a caller has built that type, duplicate keys and the original numeric lexical forms are already gone. Do not claim verdict sealing enforces every input refusal until the TCB wiring milestone routes external JSON through `canon`.
- NYT-02 is not resolved here. Existing verdict seals keep the current `selin-verdict-v1` domain in `rytt_seal`; no witness signature algorithm is locked by this document.

## Verification commands

Run from the repository root:

```bash
cargo test -p canon --locked
cargo test -p archon_kernel --test wire_lock --locked
python3 verify/verify_standalone.py verify/vectors
python3 verify/cross_check_js.py
```

`verify_standalone.py` uses only the independent Python implementation in `verify/jcs.py`. It does not call Rust. `cross_check_js.py` is a development receipt: it compares the Python number renderer with JavaScript `String(number)` over deterministic finite binary64 bit patterns. Neither command may skip missing vector files.

At this lock revision, the committed vector set is: 30 valid inputs and 21 invalid inputs.
