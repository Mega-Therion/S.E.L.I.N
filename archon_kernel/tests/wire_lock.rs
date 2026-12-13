//! The kernel's existing JCS function must keep matching the locked bins.
//! A drift here is a wire-format change. See docs/specs/WIRE_FORMAT_LOCK.md.

use std::fs;
use std::path::PathBuf;

#[test]
fn kernel_canonical_matches_locked_bins() {
    let valid = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../verify/vectors/valid");
    let mut n = 0usize;
    for entry in fs::read_dir(&valid).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let got = archon_kernel::rytt_seal::canonical(&value).unwrap();
        let expect = fs::read_to_string(path.with_extension("bin")).unwrap();
        assert_eq!(got, expect, "{}", path.display());
        n += 1;
    }
    assert!(n >= 30, "locked valid set shrank to {n}");
}
