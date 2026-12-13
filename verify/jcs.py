"""Independent RFC 8785 canonical JSON.

The number formatter is checked against JavaScript ``String(number)`` on a
deterministic finite binary64 corpus by ``verify/cross_check_js.py``. Key order
is UTF-16 code units. This module does not import the Rust crate.
"""

from __future__ import annotations

import math
import re
import struct
import sys

MAX_DEPTH = 64
MAX_BYTES = 1_048_576

_REPR = re.compile(r"(\d+)(?:\.(\d+))?(?:e([+-]?\d+))?")


class CanonError(Exception):
    pass


def _ascii_digit(c) -> bool:
    return c is not None and "0" <= c <= "9"


def es6_number(n: float) -> str:
    if n == 0.0:
        return "0"
    sign = "-" if math.copysign(1.0, n) < 0 else ""
    raw = repr(abs(n))
    match = _REPR.fullmatch(raw)
    if match is None:
        raise CanonError(f"unparsed float repr {raw!r}")
    whole, frac, exp = match.group(1), match.group(2) or "", match.group(3)
    sig = int(whole + frac)
    power = (int(exp) if exp is not None else 0) - len(frac)
    while sig % 10 == 0:
        sig //= 10
        power += 1
    digits = str(sig)
    k = len(digits)
    nexp = power + k
    if k <= nexp <= 21:
        out = digits + ("0" * (nexp - k))
    elif 0 < nexp <= 21:
        out = digits[:nexp] + "." + digits[nexp:]
    elif -6 < nexp <= 0:
        out = "0." + ("0" * (-nexp)) + digits
    else:
        e = nexp - 1
        esign = "+" if e >= 0 else "-"
        if k == 1:
            out = digits + "e" + esign + str(abs(e))
        else:
            out = digits[0] + "." + digits[1:] + "e" + esign + str(abs(e))
    return sign + out


def _split_f64(f: float):
    bits = struct.unpack(">Q", struct.pack(">d", abs(f)))[0]
    exp = (bits >> 52) & 0x7FF
    frac = bits & ((1 << 52) - 1)
    if exp == 0x7FF:
        return None
    if exp == 0:
        if frac == 0:
            return None
        return frac, -1074
    return frac | (1 << 52), exp - 1023 - 52


def _exact_eq(neg: bool, sig: int, power: int, f: float) -> bool:
    if sig == 0:
        return f == 0.0
    if f == 0.0 or not math.isfinite(f):
        return False
    if (math.copysign(1.0, f) < 0) != neg:
        return False
    parts = _split_f64(abs(f))
    if parts is None:
        return False
    mant, e2 = parts
    left = mant
    right = sig
    if e2 >= 0:
        left <<= e2
    else:
        right <<= -e2
    if power >= 0:
        right *= 10**power
    else:
        left *= 10 ** (-power)
    return left == right


def _int_digits(digits: str) -> int:
    """Parse a bounded digit string without tripping Python's security cap.

    Inputs are already capped at 1 MiB. Raising the conversion limit only for
    this conversion keeps long-but-legitimate decimal literals behaviorally
    identical to the Rust implementation.
    """
    if not digits:
        return 0
    if not hasattr(sys, "set_int_max_str_digits"):
        return int(digits)
    old = sys.get_int_max_str_digits()
    need = len(digits) + 1
    if need <= old:
        return int(digits)
    sys.set_int_max_str_digits(need)
    try:
        return int(digits)
    finally:
        sys.set_int_max_str_digits(old)


def _parse_dec(lit: str):
    neg = False
    rest = lit
    if rest.startswith("-"):
        neg = True
        rest = rest[1:]
    if not rest:
        return None
    i = 0
    if rest[0] == "0":
        i = 1
    elif "0" <= rest[0] <= "9":
        while i < len(rest) and "0" <= rest[i] <= "9":
            i += 1
    else:
        return None
    int_end = i
    frac_len = 0
    if i < len(rest) and rest[i] == ".":
        i += 1
        start = i
        if i >= len(rest) or not "0" <= rest[i] <= "9":
            return None
        while i < len(rest) and "0" <= rest[i] <= "9":
            i += 1
        frac_len = i - start
    exp = 0
    if i < len(rest) and rest[i] in "eE":
        i += 1
        sign = 1
        if i < len(rest) and rest[i] in "+-":
            if rest[i] == "-":
                sign = -1
            i += 1
        if i >= len(rest) or not "0" <= rest[i] <= "9":
            return None
        start = i
        while i < len(rest) and "0" <= rest[i] <= "9":
            i += 1
        try:
            exp_digits = rest[start:i].lstrip("0") or "0"
            exp_magnitude = _int_digits(exp_digits)
            if exp_magnitude > 2_147_483_647:
                return None
            exp = sign * exp_magnitude
        except ValueError:
            return None
    if i != len(rest):
        return None
    digits = rest[:int_end] + (
        rest[int_end + 1 : int_end + 1 + frac_len] if frac_len else ""
    )
    power = exp - frac_len
    digits = digits.lstrip("0") or "0"
    trimmed = digits.rstrip("0")
    power += len(digits) - len(trimmed)
    if power < -2_147_483_648 or power > 2_147_483_647:
        return None
    digits = trimmed or "0"
    sig = _int_digits(digits)
    return neg, sig, power


def _dec_eq(a, b) -> bool:
    aneg, asig, apower = a
    bneg, bsig, bpower = b
    if asig == 0 or bsig == 0:
        return asig == 0 and bsig == 0
    return aneg == bneg and asig == bsig and apower == bpower


def _canonical_integer_fidelity(dec, f: float) -> bool:
    if not math.isfinite(f):
        return False
    rendered = es6_number(f)
    out = _parse_dec(rendered)
    if out is None:
        return False
    return _dec_eq(dec, out)


def number_literal_ok(lit: str) -> bool:
    dec = _parse_dec(lit)
    if dec is None:
        return False
    neg, sig, power = dec
    try:
        f = float(lit)
    except ValueError:
        return False
    if not math.isfinite(f):
        return False
    if sig == 0:
        return f == 0.0
    if f == 0.0:
        return False
    if power >= 0 and (
        not _exact_eq(neg, sig, power, f) or not _canonical_integer_fidelity(dec, f)
    ):
        return False
    return True


def _escape(s: str) -> str:
    out = []
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _dump(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, float):
        return es6_number(value)
    if isinstance(value, str):
        return _escape(value)
    if isinstance(value, list):
        return "[" + ",".join(_dump(v) for v in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(_escape(k) + ":" + _dump(v) for k, v in items) + "}"
    raise CanonError(f"bad value type {type(value)}")


class _Parser:
    def __init__(self, text: str):
        self.s = text
        self.i = 0
        self.depth = 0

    def eof(self) -> bool:
        return self.i >= len(self.s)

    def peek(self):
        if self.eof():
            return None
        return self.s[self.i]

    def bump(self):
        if self.eof():
            return None
        c = self.s[self.i]
        self.i += 1
        return c

    def skip_ws(self) -> None:
        while True:
            c = self.peek()
            if c is None or c not in " \t\n\r":
                return
            self.bump()

    def eat(self, want: str) -> bool:
        if self.peek() == want:
            self.bump()
            return True
        return False

    def expect(self, want: str) -> None:
        if not self.eat(want):
            raise CanonError(f"expected {want}")

    def consume(self, lit: str):
        if self.s.startswith(lit, self.i):
            self.i += len(lit)
            return
        raise CanonError(f"expected {lit}")

    def parse_value(self):
        self.skip_ws()
        c = self.peek()
        if c == "{":
            return self.parse_object()
        if c == "[":
            return self.parse_array()
        if c == '"':
            return self.parse_string()
        if c == "t":
            self.consume("true")
            return True
        if c == "f":
            self.consume("false")
            return False
        if c == "n":
            self.consume("null")
            return None
        if c == "-" or (c is not None and "0" <= c <= "9"):
            return self.parse_number()
        raise CanonError(f"unexpected {c!r}")

    def enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise CanonError("depth")

    def leave(self) -> None:
        self.depth -= 1

    def parse_object(self):
        self.enter()
        self.bump()
        self.skip_ws()
        obj = {}
        if self.eat("}"):
            self.leave()
            return obj
        while True:
            key = self.parse_string()
            if key in obj:
                raise CanonError(f"duplicate key: {key}")
            self.skip_ws()
            self.expect(":")
            obj[key] = self.parse_value()
            self.skip_ws()
            if self.eat(","):
                self.skip_ws()
                if self.peek() == "}":
                    raise CanonError("trailing comma")
                continue
            if self.eat("}"):
                self.leave()
                return obj
            raise CanonError("expected , or }")

    def parse_array(self):
        self.enter()
        self.bump()
        self.skip_ws()
        arr = []
        if self.eat("]"):
            self.leave()
            return arr
        while True:
            arr.append(self.parse_value())
            self.skip_ws()
            if self.eat(","):
                self.skip_ws()
                if self.peek() == "]":
                    raise CanonError("trailing comma")
                continue
            if self.eat("]"):
                self.leave()
                return arr
            raise CanonError("expected , or ]")

    def parse_number(self):
        start = self.i
        if self.eat("-") and self.peek() is None:
            raise CanonError("dangling minus")
        c = self.peek()
        if c == "0":
            self.bump()
        elif _ascii_digit(c):
            while _ascii_digit(self.peek()):
                self.bump()
        else:
            raise CanonError("expected digit")
        if self.eat("."):
            if not _ascii_digit(self.peek()):
                raise CanonError("expected fraction digit")
            while _ascii_digit(self.peek()):
                self.bump()
        c = self.peek()
        if c is not None and c in "eE":
            self.bump()
            c = self.peek()
            if c is not None and c in "+-":
                self.bump()
            if not _ascii_digit(self.peek()):
                raise CanonError("expected exponent digit")
            while _ascii_digit(self.peek()):
                self.bump()
        lit = self.s[start : self.i]
        if not number_literal_ok(lit):
            raise CanonError(f"number refused: {lit}")
        return float(lit)

    def parse_string(self) -> str:
        self.expect('"')
        out = []
        while True:
            c = self.bump()
            if c is None:
                raise CanonError("unterminated string")
            if c == '"':
                return "".join(out)
            if c == "\\":
                esc = self.bump()
                if esc is None:
                    raise CanonError("truncated escape")
                mapping = {
                    '"': '"',
                    "\\": "\\",
                    "/": "/",
                    "b": "\b",
                    "f": "\f",
                    "n": "\n",
                    "r": "\r",
                    "t": "\t",
                }
                if esc in mapping:
                    out.append(mapping[esc])
                elif esc == "u":
                    out.append(self.hex4())
                else:
                    raise CanonError(f"bad escape {esc}")
            elif ord(c) < 0x20:
                raise CanonError("raw control")
            else:
                out.append(c)

    def hex4(self) -> str:
        unit = self.hex_unit()
        if 0xD800 <= unit <= 0xDBFF:
            if not self.s.startswith("\\u", self.i):
                raise CanonError("lone high surrogate")
            self.i += 2
            low = self.hex_unit()
            if not (0xDC00 <= low <= 0xDFFF):
                raise CanonError("broken surrogate pair")
            cp = 0x10000 + (((unit - 0xD800) << 10) | (low - 0xDC00))
            return chr(cp)
        if 0xDC00 <= unit <= 0xDFFF:
            raise CanonError("lone low surrogate")
        return chr(unit)

    def hex_unit(self) -> int:
        n = 0
        for _ in range(4):
            c = self.bump()
            if c is None:
                raise CanonError("truncated hex")
            if not ("0" <= c <= "9" or "a" <= c.lower() <= "f"):
                raise CanonError("bad hex")
            d = int(c, 16)
            n = (n << 4) | d
        return n


def canonicalize(text: str) -> str:
    if not isinstance(text, str):
        raise CanonError("expected str")
    raw = text.encode("utf-8")
    if len(raw) > MAX_BYTES:
        raise CanonError("too large")
    p = _Parser(text)
    p.skip_ws()
    if p.eof():
        raise CanonError("empty")
    value = p.parse_value()
    p.skip_ws()
    if not p.eof():
        raise CanonError("trailing")
    out = _dump(value)
    if len(out.encode("utf-8")) > MAX_BYTES:
        raise CanonError("too large")
    return out


def canonicalize_bytes(data: bytes) -> bytes:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CanonError("utf-8") from exc
    return canonicalize(text).encode("utf-8")
