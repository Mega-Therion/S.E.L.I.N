#!/usr/bin/env python3
"""Zero-dependency verification harness for HERO-13 (SELIN Private Luminous Meridian).

Checks, for docs/assets/hero-dark.svg and hero-light.svg:
  exact palette hexes, viewBox 1280x420, byte size <= 4096,
  >= 78% open area and < 2% lunar-blue crescent (analytic upper bounds from geometry),
  WCAG AAA >= 7:1 for every text node against its ground,
  placeholder seal (data-seal-status="placeholder", outer diameter <= 21px),
  zero XML comments, zero URLs (other than the SVG xmlns), zero <metadata>/EXIF,
  zero JS / event handlers / foreignObject / external references,
  no Hebrew, Chi-Rho or seal-math wording while SEAL_APPROVED=false,
  README.md <picture> embed with prefers-color-scheme dark.
"""
from __future__ import annotations

import math
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "docs" / "assets"
README = ROOT / "README.md"
MAX_BYTES = 4096
W, H = 1280, 420
AREA = W * H
NS = {"svg": "http://www.w3.org/2000/svg"}

PALETTE = {
    "dark": {"ground": "#0C0E11", "ink": "#CFCBC2", "required": ["#0C0E11", "#CFCBC2", "#5E748B"]},
    "light": {"ground": "#F3F2EE", "ink": "#16181C", "required": ["#F3F2EE", "#16181C", "#5E748B"]},
}
LUNAR = "#5E748B"
ALLOWED_HEX = {"#0C0E11", "#F3F2EE", "#CFCBC2", "#16181C", "#5E748B"}

FORBIDDEN = [
    (r"<!--", "XML comment forbidden"),
    (r"<metadata\b", "metadata block forbidden"),
    (r"exif", "EXIF marker forbidden"),
    (r"<script\b", "script forbidden"),
    (r"<foreignObject\b", "foreignObject forbidden"),
    (r"\son[a-z]+\s*=", "inline event handler forbidden"),
    (r"javascript:", "javascript URL forbidden"),
    (r"@import\b", "CSS @import forbidden"),
    (r"url\(", "url() reference forbidden"),
    (r"<(image|use|iframe|embed|object|link)\b", "external/embedded reference element forbidden"),
    (r"mailto:", "mailto URL forbidden"),
    (r"[\u0590-\u05FF]", "Hebrew glyph forbidden while SEAL_APPROVED=false"),
    (r"[\u2627\u03A7\u03A1\u03C7\u03C1]", "Chi-Rho glyph forbidden while SEAL_APPROVED=false"),
    (r"\bsamekh\b|\b1:1\b", "held seal wording forbidden while SEAL_APPROVED=false"),
]


def lum(h: str) -> float:
    h = h.lstrip("#")
    c = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def f(el, k, d=0.0):
    return float(el.attrib.get(k, d))


def crescent_area_upper(d: str) -> float:
    """Upper bound on crescent fill area by supersampled point-in-crescent counting.

    Supports the crescent form M x y a rx ry 0 1 0 0 dy a rx2 ry 0 1 1 0 -dy z,
    i.e. an outer arc and an inner arc sharing the two tips. Falls back to the
    outer-circle bounding box if the path is not of that form.
    """
    m = re.fullmatch(
        r"\s*M\s*(-?[\d.]+)[ ,]+(-?[\d.]+)\s*a\s*([\d.]+)[ ,]+([\d.]+)[ ,]+0[ ,]+1[ ,]+0[ ,]+0[ ,]+(-?[\d.]+)"
        r"\s*a\s*([\d.]+)[ ,]+([\d.]+)[ ,]+0[ ,]+1[ ,]+1[ ,]+0[ ,]*(-?[\d.]+)\s*z\s*", d)
    if not m:
        nums = [float(x) for x in re.findall(r"-?\d+(?:\.\d+)?", d)]
        xs, ys = nums[0::2], nums[1::2]
        return (max(xs) - min(xs) + 60) * (max(ys) - min(ys) + 60)
    x0, y0, rx, ry, dy, rx2, ry2, dy2 = (float(v) for v in m.groups())
    y1 = y0 + dy
    cy = (y0 + y1) / 2
    half = abs(y1 - y0) / 2
    # outer arc bulges left (sweep 0), inner arc also bulges left (sweep 1 from bottom tip)
    def left_x(cx_r, rad_x, rad_y, y):
        t = 1 - ((y - cy) / rad_y) ** 2
        return None if t < 0 else rad_x * math.sqrt(t)
    step = 0.25
    count = 0
    y = y0
    while y <= y1:
        outer = left_x(rx, rx, ry, y)
        inner = left_x(rx2, rx2, ry2, y)
        if outer is not None and inner is not None and outer > inner:
            count += (outer - inner) / step
        y += step
    return count * step * step


def check(path: Path, mode: str) -> list[str]:
    errs: list[str] = []
    name = path.name
    if not path.exists():
        return [f"missing {path}"]
    raw = path.read_bytes()
    size = len(raw)
    if size > MAX_BYTES:
        errs.append(f"{name}: {size} B exceeds {MAX_BYTES} B")
    if raw[:3] == b"\xef\xbb\xbf":
        errs.append(f"{name}: BOM present")
    if b"Exif" in raw or b"xmpmeta" in raw:
        errs.append(f"{name}: EXIF/XMP bytes present")
    text = raw.decode("utf-8")
    for pat, msg in FORBIDDEN:
        if re.search(pat, text, flags=re.I):
            errs.append(f"{name}: {msg}")
    stripped = text.replace('xmlns="http://www.w3.org/2000/svg"', "")
    if re.search(r"https?://|//", stripped):
        errs.append(f"{name}: URL other than the SVG xmlns present")
    for hx in set(h.upper() for h in re.findall(r"#[0-9a-fA-F]{6}\b", text)):
        if hx not in ALLOWED_HEX:
            errs.append(f"{name}: hex {hx} outside HERO-13 palette")
    for hx in PALETTE[mode]["required"]:
        if hx.lower() not in text.lower():
            errs.append(f"{name}: missing required palette hex {hx}")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return errs + [f"{name}: XML parse error {exc}"]
    if root.attrib.get("viewBox") != f"0 0 {W} {H}":
        errs.append(f"{name}: viewBox must be '0 0 {W} {H}', got {root.attrib.get('viewBox')!r}")

    ground = PALETTE[mode]["ground"]
    rects = root.findall("svg:rect", NS)
    if not rects or rects[0].attrib.get("fill", "").upper() != ground or rects[0].attrib.get("width") != str(W):
        errs.append(f"{name}: first rect must be full-canvas ground {ground}")

    drawn = 0.0
    crescent = 0.0
    for ln in root.iter("{http://www.w3.org/2000/svg}line"):
        L = math.hypot(f(ln, "x2") - f(ln, "x1"), f(ln, "y2") - f(ln, "y1"))
        drawn += L * max(f(ln, "stroke-width", 1), 1) + 4
    for rc in rects[1:]:
        drawn += (f(rc, "width") + 2) * (f(rc, "height") + 2)
    for c in root.iter("{http://www.w3.org/2000/svg}circle"):
        rr = f(c, "r") + max(f(c, "stroke-width", 0), 0)
        drawn += math.pi * rr * rr
    for p in root.iter("{http://www.w3.org/2000/svg}path"):
        a = crescent_area_upper(p.attrib.get("d", ""))
        if p.attrib.get("fill", "").upper() == LUNAR:
            crescent += a
        drawn += a
    texts = []
    min_cr = 99.0
    for t in root.iter("{http://www.w3.org/2000/svg}text"):
        s = "".join(t.itertext()).strip()
        texts.append(s)
        cls = t.attrib.get("class", "")
        m = re.search(r"\." + re.escape(cls.split()[0]) + r"\{([^}]*)\}", text) if cls else None
        fs = 12.0
        ls = 0.0
        if m:
            mfs = re.search(r"font-size:\s*([\d.]+)px", m.group(1))
            mls = re.search(r"letter-spacing:\s*([\d.]+)em", m.group(1))
            fs = float(mfs.group(1)) if mfs else fs
            ls = float(mls.group(1)) if mls else ls
        drawn += (len(s) * fs * (0.7 + ls) + fs) * fs * 1.3
        fill = t.attrib.get("fill", "").upper()
        if not re.fullmatch(r"#[0-9A-F]{6}", fill):
            errs.append(f"{name}: text {s!r} has no explicit hex fill")
            continue
        cr = contrast(fill, ground)
        min_cr = min(min_cr, cr)
        if cr < 7.0:
            errs.append(f"{name}: text {s!r} {fill} on {ground} contrast {cr:.2f}:1 < 7:1 AAA")
    if "SELIN" not in texts or "PRIVATE" not in texts:
        errs.append(f"{name}: expected visible labels SELIN and PRIVATE, got {texts}")
    for s in texts:
        if re.search(r"https?://|www\.|\.com|\.app", s, re.I):
            errs.append(f"{name}: label {s!r} leaks a URL")

    open_pct = 100 * (1 - drawn / AREA)
    cres_pct = 100 * crescent / AREA
    if open_pct < 78:
        errs.append(f"{name}: open area lower bound {open_pct:.2f}% < 78%")
    if cres_pct >= 2:
        errs.append(f"{name}: crescent upper bound {cres_pct:.3f}% >= 2%")

    seal = root.find(".//*[@data-seal-status='placeholder']")
    seal_d = None
    if seal is None:
        errs.append(f"{name}: missing data-seal-status='placeholder'")
    else:
        circ = seal.find("svg:circle", NS)
        if circ is None:
            errs.append(f"{name}: placeholder seal has no circle")
        else:
            seal_d = 2 * f(circ, "r") + f(circ, "stroke-width", 0)
            if seal_d > 0.05 * H:
                errs.append(f"{name}: seal diameter {seal_d}px > 5% of {H}px")
    print(f"OK? {name}: {size} B (<= {MAX_BYTES}); open >= {open_pct:.2f}% (>= 78%); "
          f"crescent <= {cres_pct:.3f}% (< 2%); min text contrast {min_cr:.2f}:1 (>= 7); "
          f"seal outer diameter {seal_d}px; labels {texts}")
    return errs


def check_readme() -> list[str]:
    t = README.read_text(encoding="utf-8")
    errs = []
    for needle in ["<picture>", 'media="(prefers-color-scheme: dark)"',
                   'srcset="docs/assets/hero-dark.svg"', 'src="docs/assets/hero-light.svg"', "</picture>"]:
        if needle not in t:
            errs.append(f"README.md: missing {needle}")
    if not t.lstrip().startswith("<picture>"):
        errs.append("README.md: <picture> hero is not at the top")
    return errs


def main() -> int:
    errs = check(ASSETS / "hero-dark.svg", "dark") + check(ASSETS / "hero-light.svg", "light") + check_readme()
    if errs:
        for e in errs:
            print("FAIL:", e, file=sys.stderr)
        return 1
    print("ALL HERO-13 CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
