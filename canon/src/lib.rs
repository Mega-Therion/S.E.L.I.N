//! Canonical JSON for SELIN witness bytes.
//!
//! Accepted values are encoded with RFC 8785 (JCS), the same function the
//! ARCHON kernel already uses (`serde_jcs` / `rytt_seal::canonical`). This
//! crate does not invent a second wire format. It refuses inputs that JCS
//! would silently change: inexact or distorted integers, non-finite numbers,
//! underflow to zero, duplicate keys, depth above 64, and payloads above 1 MiB.
//!
//! `# Safety`
//! This crate contains no `unsafe` code.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;

use serde_json::Value;

mod exact;

pub use exact::number_literal_ok;

pub const MAX_DEPTH: usize = 64;
pub const MAX_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonError {
    Utf8,
    Syntax(String),
    DuplicateKey(String),
    Depth,
    TooLarge,
    Number(String),
    Trailing,
}

impl fmt::Display for CanonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Utf8 => write!(f, "input is not UTF-8"),
            Self::Syntax(m) => write!(f, "JSON syntax: {m}"),
            Self::DuplicateKey(k) => write!(f, "duplicate key: {k}"),
            Self::Depth => write!(f, "JSON depth exceeds {MAX_DEPTH}"),
            Self::TooLarge => write!(f, "JSON exceeds {MAX_BYTES} bytes"),
            Self::Number(m) => write!(f, "number refused: {m}"),
            Self::Trailing => write!(f, "trailing data after JSON value"),
        }
    }
}

impl std::error::Error for CanonError {}

/// Canonical UTF-8 bytes of one JSON text.
pub fn canonicalize(input: &str) -> Result<String, CanonError> {
    if input.len() > MAX_BYTES {
        return Err(CanonError::TooLarge);
    }
    let mut p = Parser {
        s: input,
        i: 0,
        depth: 0,
    };
    p.skip_ws();
    if p.eof() {
        return Err(CanonError::Syntax("empty input".into()));
    }
    p.parse_value()?;
    p.skip_ws();
    if !p.eof() {
        return Err(CanonError::Trailing);
    }
    let value: Value =
        serde_json::from_str(input).map_err(|e| CanonError::Syntax(e.to_string()))?;
    let out = serde_jcs::to_string(&value).map_err(|e| CanonError::Syntax(e.to_string()))?;
    if out.len() > MAX_BYTES {
        return Err(CanonError::TooLarge);
    }
    Ok(out)
}

pub fn canonicalize_bytes(input: &[u8]) -> Result<Vec<u8>, CanonError> {
    let text = std::str::from_utf8(input).map_err(|_| CanonError::Utf8)?;
    Ok(canonicalize(text)?.into_bytes())
}

/// JCS of a programmatically built value, with the same numeric and depth
/// domain checks as [`canonicalize`]. Duplicate keys cannot be detected here
/// because `serde_json::Value` has already collapsed them; callers accepting
/// external JSON text must use [`canonicalize`] or [`canonicalize_bytes`].
pub fn canonicalize_value(value: &Value) -> Result<String, CanonError> {
    validate_value(value, 0)?;
    let out = serde_jcs::to_string(value).map_err(|e| CanonError::Syntax(e.to_string()))?;
    if out.len() > MAX_BYTES {
        return Err(CanonError::TooLarge);
    }
    Ok(out)
}

fn validate_value(value: &Value, depth: usize) -> Result<(), CanonError> {
    match value {
        Value::Array(items) => {
            enter_depth(depth)?;
            for item in items {
                validate_value(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            enter_depth(depth)?;
            for item in map.values() {
                validate_value(item, depth + 1)?;
            }
        }
        Value::Number(number) => validate_number_value(number)?,
        _ => {}
    }
    Ok(())
}

fn enter_depth(depth: usize) -> Result<(), CanonError> {
    if depth >= MAX_DEPTH {
        Err(CanonError::Depth)
    } else {
        Ok(())
    }
}

fn validate_number_value(number: &serde_json::Number) -> Result<(), CanonError> {
    let lit = if let Some(i) = number.as_i64() {
        i.to_string()
    } else if let Some(u) = number.as_u64() {
        u.to_string()
    } else if let Some(f) = number.as_f64() {
        if !f.is_finite() {
            return Err(CanonError::Number("non-finite".into()));
        }
        let mut buffer = ryu_js::Buffer::new();
        buffer.format_finite(f).to_string()
    } else {
        return Err(CanonError::Number("unsupported number".into()));
    };
    if number_literal_ok(&lit) {
        Ok(())
    } else {
        Err(CanonError::Number(lit))
    }
}

struct Parser<'a> {
    s: &'a str,
    i: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn eof(&self) -> bool {
        self.i >= self.s.len()
    }

    fn rest(&self) -> &'a str {
        &self.s[self.i..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let mut cs = self.rest().chars();
        let c = cs.next()?;
        self.i += c.len_utf8();
        Some(c)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.bump();
        }
    }

    fn eat(&mut self, want: char) -> bool {
        if self.peek() == Some(want) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, want: char) -> Result<(), CanonError> {
        if self.eat(want) {
            Ok(())
        } else {
            Err(CanonError::Syntax(format!("expected {want}")))
        }
    }

    fn consume(&mut self, lit: &str) -> Result<(), CanonError> {
        if self.rest().starts_with(lit) {
            self.i += lit.len();
            Ok(())
        } else {
            Err(CanonError::Syntax(format!("expected {lit}")))
        }
    }

    fn parse_value(&mut self) -> Result<(), CanonError> {
        self.skip_ws();
        match self.peek() {
            Some('{') => self.parse_object(),
            Some('[') => self.parse_array(),
            Some('"') => {
                self.parse_string()?;
                Ok(())
            }
            Some('t') => self.consume("true"),
            Some('f') => self.consume("false"),
            Some('n') => self.consume("null"),
            Some('-') | Some('0'..='9') => self.parse_number(),
            Some(c) => Err(CanonError::Syntax(format!("unexpected {c}"))),
            None => Err(CanonError::Syntax("unexpected end".into())),
        }
    }

    fn enter(&mut self) -> Result<(), CanonError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            Err(CanonError::Depth)
        } else {
            Ok(())
        }
    }

    fn leave(&mut self) {
        self.depth -= 1;
    }

    fn parse_object(&mut self) -> Result<(), CanonError> {
        self.enter()?;
        self.bump();
        let mut keys = HashSet::new();
        self.skip_ws();
        if self.eat('}') {
            self.leave();
            return Ok(());
        }
        loop {
            let key = self.parse_string()?;
            if !keys.insert(key.clone()) {
                return Err(CanonError::DuplicateKey(key));
            }
            self.skip_ws();
            self.expect(':')?;
            self.parse_value()?;
            self.skip_ws();
            if self.eat(',') {
                self.skip_ws();
                if self.peek() == Some('}') {
                    return Err(CanonError::Syntax("trailing comma".into()));
                }
                continue;
            }
            if self.eat('}') {
                self.leave();
                return Ok(());
            }
            return Err(CanonError::Syntax("expected , or }".into()));
        }
    }

    fn parse_array(&mut self) -> Result<(), CanonError> {
        self.enter()?;
        self.bump();
        self.skip_ws();
        if self.eat(']') {
            self.leave();
            return Ok(());
        }
        loop {
            self.parse_value()?;
            self.skip_ws();
            if self.eat(',') {
                self.skip_ws();
                if self.peek() == Some(']') {
                    return Err(CanonError::Syntax("trailing comma".into()));
                }
                continue;
            }
            if self.eat(']') {
                self.leave();
                return Ok(());
            }
            return Err(CanonError::Syntax("expected , or ]".into()));
        }
    }

    fn parse_number(&mut self) -> Result<(), CanonError> {
        let start = self.i;
        if self.eat('-') && self.peek().is_none() {
            return Err(CanonError::Syntax("dangling minus".into()));
        }
        match self.peek() {
            Some('0') => {
                self.bump();
            }
            Some('1'..='9') => {
                while matches!(self.peek(), Some('0'..='9')) {
                    self.bump();
                }
            }
            _ => return Err(CanonError::Syntax("expected digit".into())),
        }
        if self.eat('.') {
            if !matches!(self.peek(), Some('0'..='9')) {
                return Err(CanonError::Syntax("expected fraction digit".into()));
            }
            while matches!(self.peek(), Some('0'..='9')) {
                self.bump();
            }
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            self.bump();
            if matches!(self.peek(), Some('+' | '-')) {
                self.bump();
            }
            if !matches!(self.peek(), Some('0'..='9')) {
                return Err(CanonError::Syntax("expected exponent digit".into()));
            }
            while matches!(self.peek(), Some('0'..='9')) {
                self.bump();
            }
        }
        let lit = &self.s[start..self.i];
        if !number_literal_ok(lit) {
            return Err(CanonError::Number(lit.to_string()));
        }
        Ok(())
    }

    fn parse_string(&mut self) -> Result<String, CanonError> {
        self.expect('"')?;
        let mut out = String::new();
        loop {
            let Some(c) = self.bump() else {
                return Err(CanonError::Syntax("unterminated string".into()));
            };
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let esc = self
                        .bump()
                        .ok_or_else(|| CanonError::Syntax("truncated escape".into()))?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => out.push(self.hex4()?),
                        other => {
                            return Err(CanonError::Syntax(format!("bad escape {other}")));
                        }
                    }
                }
                c if (c as u32) < 0x20 => {
                    return Err(CanonError::Syntax("raw control character in string".into()));
                }
                c => out.push(c),
            }
        }
    }

    fn hex4(&mut self) -> Result<char, CanonError> {
        let unit = self.hex_unit()?;
        if (0xD800..=0xDBFF).contains(&unit) {
            if !self.rest().starts_with("\\u") {
                return Err(CanonError::Syntax("lone high surrogate".into()));
            }
            self.i += 2;
            let low = self.hex_unit()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(CanonError::Syntax("broken surrogate pair".into()));
            }
            let cp = 0x10000 + (((unit - 0xD800) << 10) | (low - 0xDC00));
            return char::from_u32(cp)
                .ok_or_else(|| CanonError::Syntax("bad surrogate scalar".into()));
        }
        if (0xDC00..=0xDFFF).contains(&unit) {
            return Err(CanonError::Syntax("lone low surrogate".into()));
        }
        char::from_u32(unit).ok_or_else(|| CanonError::Syntax("bad code point".into()))
    }

    fn hex_unit(&mut self) -> Result<u32, CanonError> {
        let mut n = 0u32;
        for _ in 0..4 {
            let c = self
                .bump()
                .ok_or_else(|| CanonError::Syntax("truncated hex escape".into()))?;
            let d = c
                .to_digit(16)
                .ok_or_else(|| CanonError::Syntax("bad hex digit".into()))?;
            n = (n << 4) | d;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(s: &str) -> String {
        canonicalize(s).unwrap_or_else(|e| panic!("{s:?} -> {e}"))
    }

    #[test]
    fn negative_zero_canonicalizes_to_zero() {
        assert_eq!(canon("-0"), "0");
        assert_eq!(canon("-0.0"), "0");
        assert_eq!(canon("0"), "0");
    }

    #[test]
    fn one_and_one_point_zero_share_canonical_bytes() {
        assert_eq!(canon("1"), "1");
        assert_eq!(canon("1.0"), "1");
        assert_eq!(canon("10e-1"), "1");
    }

    #[test]
    fn scientific_boundaries_match_jcs() {
        assert_eq!(canon("1e-7"), "1e-7");
        assert_eq!(canon("1e-6"), "0.000001");
        assert_eq!(canon("1e20"), "100000000000000000000");
        assert_eq!(canon("1e21"), "1e+21");
    }

    #[test]
    fn inexact_integer_is_refused() {
        assert!(matches!(
            canonicalize("9007199254740993"),
            Err(CanonError::Number(_))
        ));
        assert!(matches!(
            canonicalize("9223372036854775807"),
            Err(CanonError::Number(_))
        ));
        assert!(matches!(
            canonicalize("-9223372036854775808"),
            Err(CanonError::Number(_))
        ));
    }

    #[test]
    fn exact_integer_past_two_pow_53_is_kept() {
        assert_eq!(canon("9007199254740992"), "9007199254740992");
        assert_eq!(canon("9007199254740994"), "9007199254740994");
        assert_eq!(canon("18014398509481984"), "18014398509481984");
        assert_eq!(canon("1e21"), "1e+21");
    }

    #[test]
    fn integer_with_distorted_canonical_rendering_is_refused() {
        for lit in [
            "-9223372036854775808",
            "1152921504606846976",
            "1.7976931348623157e308",
        ] {
            assert!(
                matches!(canonicalize(lit), Err(CanonError::Number(_))),
                "{lit}"
            );
        }
    }

    #[test]
    fn underflow_to_zero_is_refused() {
        assert!(matches!(canonicalize("1e-400"), Err(CanonError::Number(_))));
    }

    #[test]
    fn duplicate_key_is_rejected() {
        assert!(matches!(
            canonicalize(r#"{"a":1,"a":2}"#),
            Err(CanonError::DuplicateKey(_))
        ));
        assert!(matches!(
            canonicalize(r#"{"A":1,"\u0041":2}"#),
            Err(CanonError::DuplicateKey(_))
        ));
    }

    #[test]
    fn object_keys_sort_by_utf16_code_units() {
        assert_eq!(canon(r#"{"b":1,"a":2}"#), r#"{"a":2,"b":1}"#);
        let raw = "{\"\u{FFFD}\":2,\"\u{1F600}\":1}";
        let out = canon(raw);
        let emoji = out.find('\u{1F600}').unwrap();
        let repl = out.find('\u{FFFD}').unwrap();
        assert!(emoji < repl, "{out}");
    }

    #[test]
    fn nfc_and_nfd_stay_distinct() {
        let nfc = canon("\"é\"");
        let nfd = canon("\"e\u{0301}\"");
        assert_ne!(nfc, nfd);
    }

    #[test]
    fn nul_round_trips_as_a_short_escape() {
        assert_eq!(canon(r#""\u0000""#), r#""\u0000""#);
    }

    #[test]
    fn depth_64_is_accepted_and_65_is_refused() {
        let ok = "[".repeat(64) + &"]".repeat(64);
        assert!(canonicalize(&ok).is_ok());
        let bad = "[".repeat(65) + &"]".repeat(65);
        assert_eq!(canonicalize(&bad), Err(CanonError::Depth));
    }

    #[test]
    fn one_mebibyte_boundary() {
        let inside = format!("\"{}\"", "a".repeat(MAX_BYTES - 2));
        assert_eq!(inside.len(), MAX_BYTES);
        assert!(canonicalize(&inside).is_ok());
        let over = format!("\"{}\"", "a".repeat(MAX_BYTES - 1));
        assert_eq!(canonicalize(&over), Err(CanonError::TooLarge));
    }

    #[test]
    fn invalid_utf8_is_refused() {
        assert_eq!(
            canonicalize_bytes(&[0xff, 0xfe, b'{', b'}']),
            Err(CanonError::Utf8)
        );
    }

    #[test]
    fn canonical_form_is_idempotent() {
        for s in [r#"{"b":1,"a":[1,2]}"#, "1e20", r#""café""#, "null"] {
            let once = canon(s);
            assert_eq!(canon(&once), once);
        }
    }

    #[test]
    fn value_api_applies_the_numeric_domain() {
        assert_eq!(
            canonicalize_value(&serde_json::json!(9007199254740992_u64)).unwrap(),
            "9007199254740992"
        );
        assert!(matches!(
            canonicalize_value(&serde_json::json!(9007199254740993_u64)),
            Err(CanonError::Number(_))
        ));
        assert!(matches!(
            canonicalize_value(&serde_json::json!(i64::MIN)),
            Err(CanonError::Number(_))
        ));
        assert_eq!(canonicalize_value(&serde_json::json!(0.1)).unwrap(), "0.1");
    }

    #[test]
    fn value_api_enforces_depth() {
        let mut value = serde_json::json!(null);
        for _ in 0..=MAX_DEPTH {
            value = serde_json::json!([value]);
        }
        assert!(matches!(canonicalize_value(&value), Err(CanonError::Depth)));
    }

    #[test]
    fn trailing_junk_is_refused() {
        assert_eq!(canonicalize("1 2"), Err(CanonError::Trailing));
    }
}
