"""CSS/SVG color parsing and WCAG 2.1 contrast math (standard library only)."""

from __future__ import annotations

import colorsys
import re

# CSS named colors (SVG 1.1 / CSS Color Module Level 4 keyword set).
NAMED_COLORS: dict[str, str] = {
    "aliceblue": "f0f8ff", "antiquewhite": "faebd7", "aqua": "00ffff", "aquamarine": "7fffd4", "azure": "f0ffff",
    "beige": "f5f5dc", "bisque": "ffe4c4", "black": "000000", "blanchedalmond": "ffebcd", "blue": "0000ff",
    "blueviolet": "8a2be2", "brown": "a52a2a", "burlywood": "deb887", "cadetblue": "5f9ea0", "chartreuse": "7fff00",
    "chocolate": "d2691e", "coral": "ff7f50", "cornflowerblue": "6495ed", "cornsilk": "fff8dc", "crimson": "dc143c",
    "cyan": "00ffff", "darkblue": "00008b", "darkcyan": "008b8b", "darkgoldenrod": "b8860b", "darkgray": "a9a9a9",
    "darkgreen": "006400", "darkgrey": "a9a9a9", "darkkhaki": "bdb76b", "darkmagenta": "8b008b", "darkolivegreen": "556b2f",
    "darkorange": "ff8c00", "darkorchid": "9932cc", "darkred": "8b0000", "darksalmon": "e9967a", "darkseagreen": "8fbc8f",
    "darkslateblue": "483d8b", "darkslategray": "2f4f4f", "darkslategrey": "2f4f4f", "darkturquoise": "00ced1",
    "darkviolet": "9400d3", "deeppink": "ff1493", "deepskyblue": "00bfff", "dimgray": "696969", "dimgrey": "696969",
    "dodgerblue": "1e90ff", "firebrick": "b22222", "floralwhite": "fffaf0", "forestgreen": "228b22", "fuchsia": "ff00ff",
    "gainsboro": "dcdcdc", "ghostwhite": "f8f8ff", "gold": "ffd700", "goldenrod": "daa520", "gray": "808080",
    "green": "008000", "greenyellow": "adff2f", "grey": "808080", "honeydew": "f0fff0", "hotpink": "ff69b4",
    "indianred": "cd5c5c", "indigo": "4b0082", "ivory": "fffff0", "khaki": "f0e68c", "lavender": "e6e6fa",
    "lavenderblush": "fff0f5", "lawngreen": "7cfc00", "lemonchiffon": "fffacd", "lightblue": "add8e6", "lightcoral": "f08080",
    "lightcyan": "e0ffff", "lightgoldenrodyellow": "fafad2", "lightgray": "d3d3d3", "lightgreen": "90ee90",
    "lightgrey": "d3d3d3", "lightpink": "ffb6c1", "lightsalmon": "ffa07a", "lightseagreen": "20b2aa", "lightskyblue": "87cefa",
    "lightslategray": "778899", "lightslategrey": "778899", "lightsteelblue": "b0c4de", "lightyellow": "ffffe0",
    "lime": "00ff00", "limegreen": "32cd32", "linen": "faf0e6", "magenta": "ff00ff", "maroon": "800000",
    "mediumaquamarine": "66cdaa", "mediumblue": "0000cd", "mediumorchid": "ba55d3", "mediumpurple": "9370db",
    "mediumseagreen": "3cb371", "mediumslateblue": "7b68ee", "mediumspringgreen": "00fa9a", "mediumturquoise": "48d1cc",
    "mediumvioletred": "c71585", "midnightblue": "191970", "mintcream": "f5fffa", "mistyrose": "ffe4e1", "moccasin": "ffe4b5",
    "navajowhite": "ffdead", "navy": "000080", "oldlace": "fdf5e6", "olive": "808000", "olivedrab": "6b8e23",
    "orange": "ffa500", "orangered": "ff4500", "orchid": "da70d6", "palegoldenrod": "eee8aa", "palegreen": "98fb98",
    "paleturquoise": "afeeee", "palevioletred": "db7093", "papayawhip": "ffefd5", "peachpuff": "ffdab9", "peru": "cd853f",
    "pink": "ffc0cb", "plum": "dda0dd", "powderblue": "b0e0e6", "purple": "800080", "rebeccapurple": "663399",
    "red": "ff0000", "rosybrown": "bc8f8f", "royalblue": "4169e1", "saddlebrown": "8b4513", "salmon": "fa8072",
    "sandybrown": "f4a460", "seagreen": "2e8b57", "seashell": "fff5ee", "sienna": "a0522d", "silver": "c0c0c0",
    "skyblue": "87ceeb", "slateblue": "6a5acd", "slategray": "708090", "slategrey": "708090", "snow": "fffafa",
    "springgreen": "00ff7f", "steelblue": "4682b4", "tan": "d2b48c", "teal": "008080", "thistle": "d8bfd8",
    "tomato": "ff6347", "turquoise": "40e0d0", "violet": "ee82ee", "wheat": "f5deb3", "white": "ffffff",
    "whitesmoke": "f5f5f5", "yellow": "ffff00", "yellowgreen": "9acd32",
}

RGBA = tuple[float, float, float, float]  # r, g, b in 0..255, a in 0..1

_HEX_RE = re.compile(r"^#([0-9a-fA-F]{3,4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
_FUNC_RE = re.compile(r"^(rgba?|hsla?)\((.*)\)$", re.IGNORECASE | re.DOTALL)
_NUM_RE = re.compile(r"^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$", re.IGNORECASE)


class Unevaluable(Exception):
    """Color cannot be resolved deterministically (gradient, pattern, var(), unresolved currentColor)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _num(tok: str, pct_of: float = 255.0) -> float:
    tok = tok.strip()
    if tok.endswith("%"):
        v = tok[:-1]
        if not _NUM_RE.match(v):
            raise ValueError(tok)
        return float(v) / 100.0 * pct_of
    if not _NUM_RE.match(tok):
        raise ValueError(tok)
    return float(tok)


def _alpha(tok: str | None) -> float:
    if tok is None or tok == "":
        return 1.0
    tok = tok.strip()
    if tok.lower() == "none":
        return 0.0
    a = _num(tok, 1.0)
    return max(0.0, min(1.0, a))


def _split_args(body: str) -> tuple[list[str], str | None]:
    body = body.strip()
    alpha = None
    if "/" in body:
        body, alpha = body.split("/", 1)
    parts = [p for p in re.split(r"[\s,]+", body.strip()) if p]
    if alpha is None and len(parts) == 4:
        alpha = parts[3]
        parts = parts[:3]
    return parts, alpha


def _hue(tok: str) -> float:
    t = tok.strip().lower()
    for suf, mul in (("deg", 1.0), ("grad", 0.9), ("rad", 180.0 / 3.141592653589793), ("turn", 360.0)):
        if t.endswith(suf):
            t = t[: -len(suf)]
            if not _NUM_RE.match(t):
                raise ValueError(tok)
            return float(t) * mul
    if not _NUM_RE.match(t):
        raise ValueError(tok)
    return float(t)


def parse_color(value: str) -> RGBA | None:
    """Return (r, g, b, a) or None for 'none'. Raise Unevaluable for gradients/var/currentColor, ValueError if invalid."""
    if not isinstance(value, str):
        raise ValueError("color must be a string")
    v = value.strip()
    if len(v) > 200:
        raise ValueError("color too long")
    low = v.lower()
    if low in ("none",):
        return None
    if low == "transparent":
        return (0.0, 0.0, 0.0, 0.0)
    if low == "currentcolor":
        raise Unevaluable("currentColor")
    if low.startswith("url("):
        raise Unevaluable("paint server (gradient/pattern) reference")
    if low.startswith("var(") or low.startswith("color(") or low.startswith("oklch") or low.startswith("lab("):
        raise Unevaluable("unsupported CSS color syntax")
    if low in ("inherit", "initial", "unset", "context-fill", "context-stroke"):
        raise Unevaluable(f"dynamic color keyword '{low}'")
    m = _HEX_RE.match(v)
    if m:
        h = m.group(1)
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h)
        r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
        a = int(h[6:8], 16) / 255.0 if len(h) == 8 else 1.0
        return (float(r), float(g), float(b), a)
    if low in NAMED_COLORS:
        h = NAMED_COLORS[low]
        return (float(int(h[0:2], 16)), float(int(h[2:4], 16)), float(int(h[4:6], 16)), 1.0)
    m = _FUNC_RE.match(v)
    if m:
        fn = m.group(1).lower()
        parts, alpha = _split_args(m.group(2))
        if len(parts) != 3:
            raise ValueError(v)
        a = _alpha(alpha)
        if fn.startswith("rgb"):
            r, g, b = (_num(p) for p in parts)
            return tuple(max(0.0, min(255.0, c)) for c in (r, g, b)) + (a,)  # type: ignore[return-value]
        h = _hue(parts[0]) % 360.0
        p1 = parts[1] if parts[1].endswith("%") else parts[1] + "%"
        p2 = parts[2] if parts[2].endswith("%") else parts[2] + "%"
        s = max(0.0, min(1.0, _num(p1, 1.0)))
        l = max(0.0, min(1.0, _num(p2, 1.0)))
        r, g, b = colorsys.hls_to_rgb(h / 360.0, l, s)
        return (r * 255.0, g * 255.0, b * 255.0, a)
    raise ValueError(v)


def composite(fg: RGBA, bg: tuple[float, float, float], extra_alpha: float = 1.0) -> tuple[float, float, float]:
    a = max(0.0, min(1.0, fg[3] * extra_alpha))
    return tuple(a * fg[i] + (1 - a) * bg[i] for i in range(3))  # type: ignore[return-value]


def relative_luminance(rgb: tuple[float, float, float]) -> float:
    def lin(c: float) -> float:
        cs = max(0.0, min(1.0, c / 255.0))
        return cs / 12.92 if cs <= 0.04045 else ((cs + 0.055) / 1.055) ** 2.4

    r, g, b = (lin(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast_ratio(c1: tuple[float, float, float], c2: tuple[float, float, float]) -> float:
    l1, l2 = relative_luminance(c1), relative_luminance(c2)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def to_hex(rgb: tuple[float, float, float]) -> str:
    return "#" + "".join(f"{int(round(max(0.0, min(255.0, c)))):02x}" for c in rgb)
