//! Exact decimal-vs-f64 comparison for JSON number literals.
//!
//! Integer-valued literals that are not exactly representable as binary64 are
//! refused. Even an exactly representable integer is refused when its shortest
//! RFC 8785 rendering denotes a different mathematical integer. Those are the
//! domain checks in front of JCS: `serde_jcs` formats every number through f64,
//! so otherwise an integer could be emitted as a different integer. Non-integer
//! literals keep the IEEE value JCS already emits.

use std::cmp::Ordering;

#[derive(Clone)]
pub struct Big {
    limbs: Vec<u32>,
}

impl Big {
    pub fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    pub fn from_u64(mut n: u64) -> Self {
        let mut limbs = Vec::new();
        while n > 0 {
            limbs.push(n as u32);
            n >>= 32;
        }
        Self { limbs }
    }

    pub fn from_digits(s: &str) -> Self {
        let mut out = Self::zero();
        for b in s.bytes() {
            out.mul_small(10);
            out.add_small((b - b'0') as u32);
        }
        out
    }

    fn mul_small(&mut self, m: u32) {
        if self.is_zero() || m == 0 {
            self.limbs.clear();
            return;
        }
        let mut carry = 0u64;
        for limb in &mut self.limbs {
            let v = u64::from(*limb) * u64::from(m) + carry;
            *limb = v as u32;
            carry = v >> 32;
        }
        if carry > 0 {
            self.limbs.push(carry as u32);
        }
    }

    fn add_small(&mut self, add: u32) {
        let mut carry = u64::from(add);
        for limb in &mut self.limbs {
            let v = u64::from(*limb) + carry;
            *limb = v as u32;
            carry = v >> 32;
            if carry == 0 {
                return;
            }
        }
        if carry > 0 {
            self.limbs.push(carry as u32);
        }
    }

    pub fn div10(&mut self) -> u32 {
        let mut rem = 0u64;
        for limb in self.limbs.iter_mut().rev() {
            let cur = (rem << 32) | u64::from(*limb);
            *limb = (cur / 10) as u32;
            rem = cur % 10;
        }
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
        rem as u32
    }

    pub fn shl_bits(&mut self, bits: u32) {
        if self.is_zero() || bits == 0 {
            return;
        }
        let words = (bits / 32) as usize;
        if words > 0 {
            let mut next = vec![0u32; words];
            next.extend_from_slice(&self.limbs);
            self.limbs = next;
        }
        let b = bits % 32;
        if b == 0 {
            return;
        }
        let mut carry = 0u32;
        for limb in &mut self.limbs {
            let next = *limb >> (32 - b);
            *limb = (*limb << b) | carry;
            carry = next;
        }
        if carry > 0 {
            self.limbs.push(carry);
        }
    }

    pub fn mul_pow10(&mut self, k: u32) {
        for _ in 0..k {
            self.mul_small(10);
        }
    }

    pub fn cmp_big(&self, other: &Self) -> Ordering {
        match self.limbs.len().cmp(&other.limbs.len()) {
            Ordering::Equal => {}
            ord => return ord,
        }
        for i in (0..self.limbs.len()).rev() {
            match self.limbs[i].cmp(&other.limbs[i]) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

pub struct Dec {
    pub neg: bool,
    pub sig: Big,
    pub power: i32,
}

pub fn parse_dec(lit: &str) -> Option<Dec> {
    let (neg, rest) = match lit.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, lit),
    };
    if rest.is_empty() {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    if bytes[0] == b'0' {
        i = 1;
    } else if bytes[0].is_ascii_digit() {
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        return None;
    }
    let int_end = i;
    let mut frac_len = 0usize;
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let start = i;
        if i >= bytes.len() || !bytes[i].is_ascii_digit() {
            return None;
        }
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        frac_len = i - start;
    }
    let mut exp: i32 = 0;
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        i += 1;
        let mut sign = 1i32;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            if bytes[i] == b'-' {
                sign = -1;
            }
            i += 1;
        }
        if i >= bytes.len() || !bytes[i].is_ascii_digit() {
            return None;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let e: i32 = rest[start..i].parse().ok()?;
        exp = sign.checked_mul(e)?;
    }
    if i != bytes.len() {
        return None;
    }
    let mut digits = String::with_capacity(int_end + frac_len);
    digits.push_str(&rest[..int_end]);
    if frac_len > 0 {
        digits.push_str(&rest[int_end + 1..int_end + 1 + frac_len]);
    }
    let mut sig = Big::from_digits(&digits);
    let mut power = exp.checked_sub(i32::try_from(frac_len).ok()?)?;
    while !sig.is_zero() && sig.div10_peek_zero() {
        sig.div10();
        power = power.checked_add(1)?;
    }
    Some(Dec { neg, sig, power })
}

impl Big {
    fn div10_peek_zero(&self) -> bool {
        let mut rem = 0u64;
        for limb in self.limbs.iter().rev() {
            let cur = (rem << 32) | u64::from(*limb);
            rem = cur % 10;
        }
        rem == 0
    }
}

fn split_f64(f: f64) -> Option<(u64, i32)> {
    let bits = f.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & 0x000f_ffff_ffff_ffff;
    if exp == 0x7ff {
        return None;
    }
    if exp == 0 {
        if frac == 0 {
            return None;
        }
        Some((frac, -1074))
    } else {
        Some((frac | (1u64 << 52), exp - 1023 - 52))
    }
}

fn dec_eq(a: &Dec, b: &Dec) -> bool {
    if a.sig.is_zero() || b.sig.is_zero() {
        return a.sig.is_zero() && b.sig.is_zero();
    }
    a.neg == b.neg && a.power == b.power && a.sig.cmp_big(&b.sig) == Ordering::Equal
}

/// Does the canonical binary64 rendering denote the same decimal integer as
/// the input literal? This catches exact powers of two such as -2^63 whose
/// shortest RFC 8785 rendering is a different decimal integer
/// (`-9223372036854776000`), even though both decimals round to the same f64.
fn canonical_integer_fidelity(dec: &Dec, f: f64) -> bool {
    if !f.is_finite() {
        return false;
    }
    let mut buffer = ryu_js::Buffer::new();
    let rendered = buffer.format_finite(f);
    let Some(out) = parse_dec(rendered) else {
        return false;
    };
    dec_eq(dec, &out)
}

fn exact_eq(dec: &Dec, f: f64) -> bool {
    if dec.sig.is_zero() {
        return f == 0.0;
    }
    if f == 0.0 || !f.is_finite() {
        return false;
    }
    if f.is_sign_negative() != dec.neg {
        return false;
    }
    let (mant, e2) = match split_f64(f.abs()) {
        Some(v) => v,
        None => return false,
    };
    let mut left = Big::from_u64(mant);
    let mut right = dec.sig.clone();
    if e2 >= 0 {
        left.shl_bits(e2 as u32);
    } else {
        right.shl_bits((-e2) as u32);
    }
    if dec.power >= 0 {
        right.mul_pow10(dec.power as u32);
    } else {
        left.mul_pow10((-dec.power) as u32);
    }
    left.cmp_big(&right) == Ordering::Equal
}

/// `Ok(())` when this literal may be handed to JCS.
/// Integer-valued literals must equal their f64 image, and the canonical
/// rendering of that image must denote the same mathematical integer.
/// A non-zero literal that underflows to zero is refused.
pub fn number_literal_ok(lit: &str) -> bool {
    let Some(dec) = parse_dec(lit) else {
        return false;
    };
    let Ok(f) = lit.parse::<f64>() else {
        return false;
    };
    if !f.is_finite() {
        return false;
    }
    if dec.sig.is_zero() {
        return f == 0.0;
    }
    if f == 0.0 {
        return false;
    }
    if dec.power >= 0 && (!exact_eq(&dec, f) || !canonical_integer_fidelity(&dec, f)) {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::number_literal_ok;

    #[test]
    fn exact_integers_and_ordinary_floats_pass() {
        for lit in [
            "0",
            "-0",
            "1",
            "1.0",
            "1.5",
            "0.1",
            "1e20",
            "1e-7",
            "-1.2e-7",
            "1.2e1",
            "9007199254740992",
            "9007199254740994",
            "-0.0",
            "10e-1",
        ] {
            assert!(number_literal_ok(lit), "{lit}");
        }
    }

    #[test]
    fn inexact_integers_and_underflow_fail() {
        for lit in [
            "9007199254740993",
            "9223372036854775807",
            "-9223372036854775808",
            "1e-400",
            "01",
            "+1",
            "1.",
            "1e",
            "1e309",
            "1152921504606846976",
        ] {
            assert!(!number_literal_ok(lit), "{lit}");
        }
    }

    #[test]
    fn canonical_integer_rendering_must_denote_the_same_integer() {
        assert!(number_literal_ok("18014398509481984")); // 2^54 renders exactly.
        assert!(number_literal_ok("1e21"));
        assert!(!number_literal_ok("1152921504606846976")); // 2^60 renders as ...847000.
        assert!(!number_literal_ok("-9223372036854775808")); // -2^63 renders as ...776000.
    }
}
