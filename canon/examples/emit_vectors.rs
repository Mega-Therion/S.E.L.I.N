//! Write the locked valid/ and invalid/ vector files.
//!
//! Run from the repo root:
//! `cargo run -q --locked -p canon --example emit_vectors -- verify/vectors`

use std::fs;
use std::path::Path;

use canon::canonicalize;

fn write(dir: &Path, name: &str, bytes: &[u8]) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join(name), bytes).unwrap();
}

fn valid(dir: &Path, stem: &str, input: &str) {
    let out = canonicalize(input).unwrap_or_else(|e| panic!("{stem}: {e}"));
    write(dir, &format!("{stem}.json"), input.as_bytes());
    write(dir, &format!("{stem}.bin"), out.as_bytes());
}

fn invalid_text(dir: &Path, stem: &str, input: &str) {
    assert!(canonicalize(input).is_err(), "{stem} should be refused");
    write(dir, &format!("{stem}.json"), input.as_bytes());
}

fn main() {
    let root = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "verify/vectors".into());
    let root = Path::new(&root);
    let valid_dir = root.join("valid");
    let invalid_dir = root.join("invalid");
    fs::create_dir_all(&valid_dir).unwrap();
    fs::create_dir_all(&invalid_dir).unwrap();

    valid(&valid_dir, "00-zero", "0");
    valid(&valid_dir, "01-negzero", "-0");
    valid(&valid_dir, "02-one", "1");
    valid(&valid_dir, "03-one-float", "1.0");
    valid(&valid_dir, "04-exp-20", "1e20");
    valid(&valid_dir, "05-exp-neg7", "1e-7");
    valid(&valid_dir, "06-key-order", r#"{"b":1,"a":2}"#);
    valid(&valid_dir, "07-nfc", "\"é\"");
    valid(&valid_dir, "08-nfd", "\"e\u{0301}\"");
    valid(&valid_dir, "09-nul", r#""\u0000""#);
    valid(
        &valid_dir,
        "10-utf16-order",
        "{\"\u{FFFD}\":2,\"\u{1F600}\":1}",
    );
    valid(&valid_dir, "11-cjk-rtl", r#"{"中":1,"א":2,"b":3}"#);
    valid(
        &valid_dir,
        "12-nested",
        r#"{"a":{"b":[1,true,null]},"c":"x"}"#,
    );
    valid(&valid_dir, "13-whitespace", "  1  ");
    valid(&valid_dir, "14-slash", r#""a/b""#);
    let deep = "[".repeat(64) + &"]".repeat(64);
    valid(&valid_dir, "15-depth64", &deep);
    valid(&valid_dir, "16-two-pow-53", "9007199254740992");
    valid(&valid_dir, "17-emoji-string", "\"😀\"");
    valid(&valid_dir, "18-exp-21", "1e21");
    valid(&valid_dir, "19-exp-neg6", "1e-6");
    valid(&valid_dir, "20-point-one", "0.1");
    valid(&valid_dir, "21-subnormal", "5e-324");
    valid(&valid_dir, "22-two-pow-54", "18014398509481984");
    valid(&valid_dir, "23-empty-object", "{}");
    valid(&valid_dir, "24-empty-array", "[]");
    valid(&valid_dir, "25-escaped-eacute", r#""\u00e9""#);
    valid(&valid_dir, "26-escaped-emoji", r#""\uD83D\uDE00""#);
    valid(&valid_dir, "27-control-escapes", r#""\u0041\n\t""#);
    let long_cancel = format!("0.{}1e5000", "0".repeat(4999));
    valid(&valid_dir, "28-long-cancel", &long_cancel);
    let leading_zero_exponent = format!("1e{}1", "0".repeat(4999));
    valid(
        &valid_dir,
        "29-leading-zero-exponent",
        &leading_zero_exponent,
    );

    invalid_text(&invalid_dir, "dup-key", r#"{"a":1,"a":2}"#);
    invalid_text(&invalid_dir, "dup-escape", r#"{"A":1,"\u0041":2}"#);
    invalid_text(&invalid_dir, "two-pow-53-plus-1", "9007199254740993");
    invalid_text(&invalid_dir, "i64-max", "9223372036854775807");
    invalid_text(&invalid_dir, "i64-min", "-9223372036854775808");
    invalid_text(&invalid_dir, "underflow", "1e-400");
    invalid_text(&invalid_dir, "overflow", "1e309");
    invalid_text(&invalid_dir, "distorted-integer", "1152921504606846976");
    invalid_text(&invalid_dir, "trailing", "1 2");
    invalid_text(&invalid_dir, "leading-zero", "01");
    invalid_text(&invalid_dir, "trailing-comma", r#"{"a":1,}"#);
    let deeper = "[".repeat(65) + &"]".repeat(65);
    invalid_text(&invalid_dir, "depth65", &deeper);
    invalid_text(&invalid_dir, "lone-surrogate", r#""\uD800""#);
    invalid_text(&invalid_dir, "low-surrogate", r#""\uDC00""#);
    invalid_text(&invalid_dir, "broken-surrogate", r#""\uD800\u0041""#);
    invalid_text(&invalid_dir, "dup-nested", r#"{"x":{"a":1,"a":2}}"#);
    invalid_text(&invalid_dir, "raw-control", "\"\u{0001}\"");
    invalid_text(&invalid_dir, "unicode-digit", "١");
    invalid_text(&invalid_dir, "unicode-hex-digit", "\"\\u١٢٣٤\"");
    write(&invalid_dir, "empty.in", &[]);
    write(&invalid_dir, "bad-utf8.in", &[0xff, 0xfe, b'{', b'}']);
}
