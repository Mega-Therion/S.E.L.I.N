use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../verify/vectors")
}

#[test]
fn committed_vectors_match_canon() {
    let valid = root().join("valid");
    let mut n = 0usize;
    for entry in fs::read_dir(&valid).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let input = fs::read(&path).unwrap();
        let got = canon::canonicalize_bytes(&input).unwrap_or_else(|e| {
            panic!("{}: {e}", path.display());
        });
        let expect = fs::read(path.with_extension("bin")).unwrap();
        assert_eq!(got, expect, "{}", path.display());
        n += 1;
    }
    assert!(n >= 30, "locked valid set shrank to {n}");
}

#[test]
fn committed_invalid_vectors_are_refused() {
    let invalid = root().join("invalid");
    let mut n = 0usize;
    for entry in fs::read_dir(&invalid).unwrap() {
        let path = entry.unwrap().path();
        let ext = path.extension().and_then(|s| s.to_str());
        if ext != Some("json") && ext != Some("in") {
            continue;
        }
        let input = fs::read(&path).unwrap();
        assert!(
            canon::canonicalize_bytes(&input).is_err(),
            "{} was accepted",
            path.display()
        );
        n += 1;
    }
    assert!(n >= 21, "locked invalid set shrank to {n}");
}
