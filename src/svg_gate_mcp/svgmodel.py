"""Shared SVG tree helpers: names, style cascade, references, path complexity, serialization."""

from __future__ import annotations

import re
import threading
import xml.etree.ElementTree as ET

from .svgparse import SVG_NS, XLINK_NS, XML_NS, local_name

EDITOR_NS_PREFIXES = {
    "http://www.inkscape.org/namespaces/inkscape": "inkscape",
    "http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd": "sodipodi",
    "http://creativecommons.org/ns#": "cc",
    "http://purl.org/dc/elements/1.1/": "dc",
    "http://www.w3.org/1999/02/22-rdf-syntax-ns#": "rdf",
    "http://ns.adobe.com/AdobeIllustrator/10.0/": "i",
    "http://ns.adobe.com/AdobeSVGViewerExtensions/3.0/": "a",
    "http://ns.adobe.com/Graphs/1.0/": "graph",
    "http://ns.adobe.com/Extensibility/1.0/": "x",
    "http://ns.adobe.com/Flows/1.0/": "flow",
    "http://ns.adobe.com/ImageReplacement/1.0/": "img",
    "http://ns.adobe.com/SaveForWeb/1.0/": "sfw",
    "http://ns.adobe.com/Variables/1.0/": "v",
    "http://www.bohemiancoding.com/sketch/ns": "sketch",
    "http://www.serif.com/": "serif",
    "https://www.vectornator.io": "vectornator",
}
EDITOR_ATTR_NS = {
    "http://www.inkscape.org/namespaces/inkscape",
    "http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd",
    "http://ns.adobe.com/AdobeIllustrator/10.0/",
    "http://ns.adobe.com/AdobeSVGViewerExtensions/3.0/",
    "http://ns.adobe.com/SaveForWeb/1.0/",
    "http://www.bohemiancoding.com/sketch/ns",
    "http://www.serif.com/",
    "https://www.vectornator.io",
}

NON_RENDERED_CONTAINERS = {"defs", "symbol", "clippath", "mask", "pattern", "marker", "lineargradient", "radialgradient", "filter", "metadata", "style", "title", "desc", "script"}
SHAPE_TAGS = {"path", "rect", "circle", "ellipse", "line", "polyline", "polygon"}
GRAPHIC_TAGS = SHAPE_TAGS | {"text", "image", "use"}

PRESENTATION = {
    "fill", "stroke", "fill-opacity", "stroke-opacity", "opacity", "color", "display", "visibility",
    "stroke-width", "stroke-linecap", "stroke-linejoin", "font-size", "font-weight", "font-family",
}

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CSS_ESC_RE = re.compile(r"\\([0-9a-fA-F]{1,6})[ \t\n\r\f]?|\\([^\n0-9a-fA-F])")
_RULE_RE = re.compile(r"([^{}]+)\{([^{}]*)\}")
_SIMPLE_SEL_RE = re.compile(r"^(\*|[A-Za-z_][\w-]*)?((?:[.#][\w-]+)*)$")


def lname(el: ET.Element) -> str:
    return local_name(el.tag).lower() if isinstance(el.tag, str) else ""


def ns_of(name: str) -> str:
    return name[1:].split("}", 1)[0] if name.startswith("{") else ""


def attr_local(name: str) -> str:
    return name.rsplit("}", 1)[-1] if name.startswith("{") else name


def is_element(el: ET.Element) -> bool:
    return isinstance(el.tag, str)


def iter_elements(root: ET.Element):
    for el in root.iter():
        if isinstance(el.tag, str):
            yield el


def parent_map(root: ET.Element) -> dict:
    return {c: p for p in root.iter() for c in p}


def parse_style(style: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if not style:
        return out
    s = _CSS_COMMENT_RE.sub("", style)
    for decl in s.split(";"):
        if ":" not in decl:
            continue
        k, v = decl.split(":", 1)
        k = k.strip().lower()
        v = v.strip()
        if v.lower().endswith("!important"):
            v = v[: -len("!important")].strip()
        if k:
            out[k] = v
    return out


def decode_css(css: str) -> str:
    s = _CSS_COMMENT_RE.sub("", css)

    def rep(m: re.Match) -> str:
        if m.group(1):
            try:
                cp = int(m.group(1), 16)
                return chr(cp) if 0 < cp < 0x110000 else ""
            except ValueError:
                return ""
        return m.group(2)

    return _CSS_ESC_RE.sub(rep, s)


class Stylesheet:
    """Very small CSS subset: type, .class, #id and combinations, grouped selectors. Unsupported selectors are kept as 'complex'."""

    def __init__(self, root: ET.Element) -> None:
        self.rules: list[tuple[int, int, tuple, dict[str, str], str]] = []
        self.raw: list[str] = []
        self.complex_selectors = False
        order = 0
        for el in iter_elements(root):
            if lname(el) != "style":
                continue
            css = "".join(el.itertext())
            self.raw.append(css)
            for m in _RULE_RE.finditer(_CSS_COMMENT_RE.sub("", css)):
                sel_text, body = m.group(1), m.group(2)
                if "@" in sel_text:
                    continue
                decls = parse_style(body)
                for sel in sel_text.split(","):
                    sel = sel.strip()
                    if not sel:
                        continue
                    order += 1
                    parsed = self._parse_selector(sel)
                    if parsed is None:
                        self.complex_selectors = True
                        continue
                    spec, parts = parsed
                    self.rules.append((spec, order, parts, decls, sel))

    @staticmethod
    def _parse_selector(sel: str):
        # descendant combinators only; child/sibling combinators -> complex
        if any(c in sel for c in ">+~[:*"):
            if not (sel == "*" or sel.startswith("*.")):
                return None
        tokens = sel.split()
        parts = []
        spec = 0
        for tok in tokens:
            m = _SIMPLE_SEL_RE.match(tok)
            if not m:
                return None
            tag = m.group(1)
            rest = m.group(2) or ""
            classes = re.findall(r"\.([\w-]+)", rest)
            ids = re.findall(r"#([\w-]+)", rest)
            if tag == "*":
                tag = None
            if tag:
                spec += 1
            spec += 10 * len(classes) + 100 * len(ids)
            parts.append(((tag or "").lower() or None, tuple(classes), tuple(ids)))
        return spec, tuple(parts)

    @staticmethod
    def _match_simple(el: ET.Element, part: tuple) -> bool:
        tag, classes, ids = part
        if tag and lname(el) != tag:
            return False
        if ids and (el.get("id") not in ids or len(ids) > 1):
            return False
        if classes:
            have = set((el.get("class") or "").split())
            if not set(classes) <= have:
                return False
        return True

    def declarations_for(self, el: ET.Element, parents: dict) -> dict[str, str]:
        if not self.rules:
            return {}
        matched = []
        chain = [el]
        p = parents.get(el)
        while p is not None:
            chain.append(p)
            p = parents.get(p)
        for spec, order, parts, decls, _sel in self.rules:
            # match rightmost part on el, remaining parts on ancestors in order
            if not self._match_simple(el, parts[-1]):
                continue
            idx = 1  # ancestor index in chain
            ok = True
            for part in reversed(parts[:-1]):
                found = False
                while idx < len(chain):
                    if self._match_simple(chain[idx], part):
                        found = True
                        idx += 1
                        break
                    idx += 1
                if not found:
                    ok = False
                    break
            if ok:
                matched.append((spec, order, decls))
        out: dict[str, str] = {}
        for _s, _o, decls in sorted(matched, key=lambda t: (t[0], t[1])):
            out.update(decls)
        return out

    @property
    def text(self) -> str:
        return "\n".join(self.raw)


def own_props(el: ET.Element, sheet: Stylesheet | None, parents: dict) -> dict[str, str]:
    props: dict[str, str] = {}
    for k, v in el.attrib.items():
        lk = attr_local(k).lower()
        if not k.startswith("{") and lk in PRESENTATION:
            props[lk] = v.strip()
    if sheet is not None:
        for k, v in sheet.declarations_for(el, parents).items():
            if k in PRESENTATION:
                props[k] = v
    for k, v in parse_style(el.get("style")).items():
        if k in PRESENTATION:
            props[k] = v
    return props


class Computed:
    __slots__ = ("fill", "stroke", "fill_opacity", "stroke_opacity", "opacity_product", "color", "hidden", "stroke_width", "linecap", "linejoin", "font_size", "font_weight", "fill_explicit", "stroke_explicit")

    def __init__(self) -> None:
        self.fill = "#000000"
        self.stroke = "none"
        self.fill_opacity = 1.0
        self.stroke_opacity = 1.0
        self.opacity_product = 1.0
        self.color = None
        self.hidden = False
        self.stroke_width = "1"
        self.linecap = "butt"
        self.linejoin = "miter"
        self.font_size = 16.0
        self.font_weight = 400.0
        self.fill_explicit = False
        self.stroke_explicit = False


def _opacity(v: str | None, default: float = 1.0) -> float:
    if v is None:
        return default
    v = v.strip()
    try:
        if v.endswith("%"):
            return max(0.0, min(1.0, float(v[:-1]) / 100.0))
        return max(0.0, min(1.0, float(v)))
    except ValueError:
        return default


_LEN_RE = re.compile(r"^\s*([+-]?(?:\d+\.?\d*|\.\d+))(px|pt|pc|em|rem|%)?\s*$")


def font_size_px(v: str | None, parent_size: float) -> float:
    if not v:
        return parent_size
    m = _LEN_RE.match(v)
    if not m:
        kw = {"xx-small": 9, "x-small": 10, "small": 13, "medium": 16, "large": 18, "x-large": 24, "xx-large": 32}
        if v.strip().lower() in kw:
            return float(kw[v.strip().lower()])
        if v.strip().lower() == "larger":
            return parent_size * 1.2
        if v.strip().lower() == "smaller":
            return parent_size / 1.2
        return parent_size
    n = float(m.group(1))
    unit = m.group(2) or "px"
    return {"px": n, "pt": n * 96 / 72, "pc": n * 16, "em": n * parent_size, "rem": n * 16, "%": n * parent_size / 100}[unit]


def font_weight_num(v: str | None, parent: float) -> float:
    if not v:
        return parent
    v = v.strip().lower()
    if v == "bold":
        return 700.0
    if v == "normal":
        return 400.0
    if v == "bolder":
        return min(900.0, parent + 300)
    if v == "lighter":
        return max(100.0, parent - 300)
    try:
        return float(v)
    except ValueError:
        return parent


def compute_styles(root: ET.Element, sheet: Stylesheet) -> dict:
    """Return {element: Computed} with inherited presentation properties."""
    parents = parent_map(root)
    result: dict = {}

    def visit(el: ET.Element, parent_c: Computed | None) -> None:
        c = Computed()
        if parent_c is not None:
            for s in Computed.__slots__:
                setattr(c, s, getattr(parent_c, s))
            c.opacity_product = parent_c.opacity_product
        props = own_props(el, sheet, parents)
        if "fill" in props:
            c.fill = props["fill"]
            c.fill_explicit = True
        if "stroke" in props:
            c.stroke = props["stroke"]
            c.stroke_explicit = True
        if "fill-opacity" in props:
            c.fill_opacity = _opacity(props["fill-opacity"])
        if "stroke-opacity" in props:
            c.stroke_opacity = _opacity(props["stroke-opacity"])
        if "opacity" in props:
            c.opacity_product = c.opacity_product * _opacity(props["opacity"])
        if "color" in props and props["color"].lower() != "currentcolor":
            c.color = props["color"]
        if props.get("display", "").lower() == "none" or props.get("visibility", "").lower() in ("hidden", "collapse"):
            c.hidden = True
        if "stroke-width" in props:
            c.stroke_width = props["stroke-width"]
        if "stroke-linecap" in props:
            c.linecap = props["stroke-linecap"].lower()
        if "stroke-linejoin" in props:
            c.linejoin = props["stroke-linejoin"].lower()
        c.font_size = font_size_px(props.get("font-size"), c.font_size)
        c.font_weight = font_weight_num(props.get("font-weight"), c.font_weight)
        result[el] = c
        for ch in el:
            if isinstance(ch.tag, str):
                visit(ch, c)

    visit(root, None)
    return result


# ------------------------------------------------------------------ references

_URL_REF_RE = re.compile(r"url\(\s*['\"]?\s*#([^'\"\s)]+)\s*['\"]?\s*\)", re.IGNORECASE)
_CSS_URL_RE = re.compile(r"url\(\s*(['\"]?)([^'\")]*)\1\s*\)", re.IGNORECASE)
_CSS_ID_SEL_RE = re.compile(r"#([A-Za-z_][\w.:-]*)")

REF_ATTRS = {"fill", "stroke", "filter", "clip-path", "mask", "marker-start", "marker-mid", "marker-end", "cursor", "marker"}


def element_ids(root: ET.Element) -> dict[str, list[ET.Element]]:
    ids: dict[str, list[ET.Element]] = {}
    for el in iter_elements(root):
        for k, v in el.attrib.items():
            if k == "id" or (ns_of(k) == XML_NS and attr_local(k) == "id"):
                if v:
                    ids.setdefault(v, []).append(el)
    return ids


def collect_references(root: ET.Element) -> list[tuple[ET.Element, str, str]]:
    """Internal fragment references: (element, referenced_id, kind)."""
    refs: list[tuple[ET.Element, str, str]] = []
    for el in iter_elements(root):
        for k, v in el.attrib.items():
            lk = attr_local(k).lower()
            if lk == "href":
                vv = v.strip()
                if vv.startswith("#") and len(vv) > 1:
                    refs.append((el, vv[1:], "href"))
            for m in _URL_REF_RE.finditer(v):
                refs.append((el, m.group(1), lk))
            if lk in ("aria-labelledby", "aria-describedby"):
                for tok in v.split():
                    refs.append((el, tok, lk))
        if lname(el) == "style":
            css = decode_css("".join(el.itertext()))
            for m in _URL_REF_RE.finditer(css):
                refs.append((el, m.group(1), "style"))
    return refs


def style_id_selectors(root: ET.Element) -> set[str]:
    out: set[str] = set()
    for el in iter_elements(root):
        if lname(el) == "style":
            css = _CSS_COMMENT_RE.sub("", "".join(el.itertext()))
            css = re.sub(r"url\([^)]*\)", "", css)
            out.update(_CSS_ID_SEL_RE.findall(css))
        st = el.get("style")
        if st:
            for m in _URL_REF_RE.finditer(st):
                out.add(m.group(1))
    return out


def css_urls(css: str) -> list[str]:
    """Extract url() arguments with a linear scan; quoted arguments may contain parentheses."""
    s = decode_css(css)
    low = s.lower()
    out: list[str] = []
    i = 0
    n = len(s)
    while True:
        j = low.find("url(", i)
        if j < 0:
            break
        k = j + 4
        while k < n and s[k] in " \t\r\n\f":
            k += 1
        if k < n and s[k] in ('"', "'"):
            q = s[k]
            end = s.find(q, k + 1)
            if end < 0:
                break
            out.append(s[k + 1:end].strip())
            close = s.find(")", end + 1)
            i = (close + 1) if close >= 0 else end + 1
        else:
            end = s.find(")", k)
            if end < 0:
                break
            out.append(s[k:end].strip())
            i = end + 1
    return out


# ------------------------------------------------------------------ path complexity

_PATH_TOKEN_RE = re.compile(r"[MmZzLlHhVvCcSsQqTtAa]|[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")


def path_commands(d: str) -> int:
    if len(d) > 2_000_000:
        d = d[:2_000_000]
    return sum(1 for t in _PATH_TOKEN_RE.findall(d) if t.isalpha())


# ------------------------------------------------------------------ serialization

_SER_LOCK = threading.Lock()


def serialize(root: ET.Element, ns_decls: list[tuple[str, str]], drop_ns: set[str] | None = None) -> str:
    drop_ns = drop_ns or set()
    with _SER_LOCK:
        snapshot = dict(ET._namespace_map)  # type: ignore[attr-defined]
        try:
            ET.register_namespace("", SVG_NS)
            seen = set()
            for prefix, uri in ns_decls:
                if uri in seen or uri in drop_ns or uri == SVG_NS:
                    continue
                seen.add(uri)
                if prefix == "xml":
                    continue
                try:
                    ET.register_namespace(prefix, uri)
                except ValueError:
                    pass
            body = ET.tostring(root, encoding="unicode")
        finally:
            ET._namespace_map.clear()  # type: ignore[attr-defined]
            ET._namespace_map.update(snapshot)  # type: ignore[attr-defined]
    return body
