"""The 5 svg-gate tool implementations and the common response envelope."""

from __future__ import annotations

import copy
import math
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from . import colors as col
from .security import (
    SecurityError,
    _is_link_or_junction,
    atomic_write_bytes,
    relative_display,
    resolve_dir,
    resolve_input_file,
    resolve_output_file,
    safe_read_bytes,
)
from .svgmodel import (
    EDITOR_ATTR_NS,
    EDITOR_NS_PREFIXES,
    GRAPHIC_TAGS,
    NON_RENDERED_CONTAINERS,
    own_props,
    SHAPE_TAGS,
    Stylesheet,
    attr_local,
    collect_references,
    compute_styles,
    css_urls,
    decode_css,
    element_ids,
    iter_elements,
    lname,
    ns_of,
    parent_map,
    parse_style,
    path_commands,
    serialize,
    style_id_selectors,
)
from .svgparse import SVG_NS, XLINK_NS, XML_NS, SafeDoc, parse_svg_bytes

SCHEMA_VERSION = "1.0.0"
DEFAULT_LIMIT = 20
VERBOSE_LIMIT = 200
SVG_EXTS = (".svg", ".svgz")


class InputError(ValueError):
    def __init__(self, code: str, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint


# ---------------------------------------------------------------- envelope

def issue(code: str, severity: str, file: str | None, element: str | None, message: str, hint: str, attribute: str | None = None) -> dict:
    loc: dict = {"file": file, "element": element}
    if attribute is not None:
        loc["attribute"] = attribute
    return {"code": code, "severity": severity, "location": loc, "message": message, "fix_hint": hint}


def error_envelope(tool: str, code: str, message: str, hint: str = "") -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": False,
        "tool": tool,
        "status": "FAIL",
        "summary": {"headline": message, "counts": {"error_count": 1, "warning_count": 0}},
        "issues": [issue(code, "error", None, None, message, hint or "Check the path, allowed directories and input options.")],
        "data": {},
        "next_action": hint or "Fix the reported input problem and call the tool again.",
        "truncated": False,
    }


def run_guarded(tool: str, fn, **kw) -> dict:
    try:
        return fn(**kw)
    except SecurityError as e:
        return error_envelope(tool, e.code, e.message, e.hint)
    except InputError as e:
        return error_envelope(tool, e.code, e.message, e.hint)
    except RecursionError:
        return error_envelope(tool, "SVG_S008", "Input nesting is too deep to process safely.")
    except Exception:
        return error_envelope(tool, "SVG_E999", "Internal error while processing the request.")


def _limit(verbose: bool, max_issues: int | None) -> int:
    lim = VERBOSE_LIMIT if verbose else DEFAULT_LIMIT
    if isinstance(max_issues, int) and not isinstance(max_issues, bool) and max_issues > 0:
        lim = min(lim, max_issues)
    return lim


def envelope(tool: str, issues: list[dict], summary: dict, data: dict, next_action: str, strict: bool = False, verbose: bool = False, max_issues: int | None = None, status_override: str | None = None) -> dict:
    has_err = any(i["severity"] == "error" for i in issues)
    has_warn = any(i["severity"] == "warning" for i in issues)
    status = "FAIL" if has_err or (strict and has_warn) else ("WARN" if has_warn else "PASS")
    if status_override:
        status = status_override
    lim = _limit(verbose, max_issues)
    truncated = False
    out_issues = issues
    if len(issues) > lim:
        out_issues = issues[:lim]
        truncated = True
    data = dict(data)
    for k, v in list(data.items()):
        if isinstance(v, list) and len(v) > lim:
            data[k] = v[:lim]
            data[k + "_truncated"] = True
            truncated = True
        elif isinstance(v, dict):
            nd = dict(v)
            changed = False
            for kk, vv in v.items():
                if isinstance(vv, list) and len(vv) > lim:
                    nd[kk] = vv[:lim]
                    nd[kk + "_truncated"] = True
                    truncated = True
                    changed = True
            if changed:
                data[k] = nd
    counts = summary.setdefault("counts", {})
    counts.setdefault("error_count", sum(1 for i in issues if i["severity"] == "error"))
    counts.setdefault("warning_count", sum(1 for i in issues if i["severity"] == "warning"))
    counts.setdefault("info_count", sum(1 for i in issues if i["severity"] == "info"))
    counts.setdefault("issue_count_total", len(issues))
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": status != "FAIL",
        "tool": tool,
        "status": status,
        "summary": summary,
        "issues": out_issues,
        "data": data,
        "next_action": next_action,
        "truncated": truncated,
    }


# ---------------------------------------------------------------- loading

def _bool(v: object, name: str) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.lower() in ("true", "false"):
        return v.lower() == "true"
    raise InputError("SVG_E005", f"Option '{name}' must be a boolean.")


def load_svg(path: object, allow_svgz: bool = False) -> tuple[SafeDoc, str, Path]:
    if not isinstance(path, str):
        raise InputError("SVG_E005", "Option 'path' must be a string.")
    real = resolve_input_file(path)
    disp = relative_display(real)
    ext = real.suffix.lower()
    if ext not in SVG_EXTS:
        raise SecurityError("SVG_S009", f"File '{disp}' is not an .svg or .svgz file.", "Pass a path ending in .svg.")
    if ext == ".svgz" and not allow_svgz:
        raise SecurityError("SVG_S009", "Compressed SVGZ input is not enabled.", "Pass allow_svgz=true to accept gzip-compressed SVG.")
    data = safe_read_bytes(real)
    return parse_svg_bytes(data, allow_svgz=allow_svgz, name=real.name), disp, real


def _elem_path(el: ET.Element, parents: dict, root: ET.Element) -> str:
    parts = []
    cur: ET.Element | None = el
    while cur is not None:
        p = parents.get(cur)
        name = lname(cur)
        if p is not None:
            same = [c for c in p if isinstance(c.tag, str) and lname(c) == name]
            idx = same.index(cur) + 1 if len(same) > 1 else 0
            parts.append(f"{name}[{idx}]" if idx else name)
        else:
            parts.append(name)
        cur = p
    return "/" + "/".join(reversed(parts))


class Ctx:
    def __init__(self, doc: SafeDoc, disp: str) -> None:
        self.doc = doc
        self.root = doc.root
        self.disp = disp
        self.parents = parent_map(doc.root)
        self.sheet = Stylesheet(doc.root)
        self.ids = element_ids(doc.root)

    def loc(self, el: ET.Element) -> str:
        s = _elem_path(el, self.parents, self.root)
        i = el.get("id")
        return f"{s}#{i}" if i else s


# ---------------------------------------------------------------- security scanning

DANGEROUS_ELEMENTS = {
    "script": "SVG_X001", "handler": "SVG_X001", "listener": "SVG_X001",
    "foreignobject": "SVG_X004", "iframe": "SVG_X004", "embed": "SVG_X004", "object": "SVG_X004", "applet": "SVG_X004",
    "frame": "SVG_X004", "frameset": "SVG_X004", "base": "SVG_X006", "meta": "SVG_X004", "link": "SVG_X004",
}
DANGEROUS_SCHEMES = ("javascript:", "vbscript:", "livescript:", "mocha:", "file:", "blob:", "data:text/html", "data:application/xhtml", "data:image/svg+xml", "data:text/javascript", "data:application/javascript", "data:application/ecmascript", "data:text/ecmascript", "data:text/xml", "data:application/xml")
EXTERNAL_SCHEMES = ("http:", "https:", "ftp:", "ftps:", "ws:", "wss:", "//")
RASTER_DATA = ("data:image/png", "data:image/jpeg", "data:image/jpg", "data:image/gif", "data:image/webp", "data:image/bmp", "data:image/avif")
URI_ATTRS = {"href", "src", "action", "formaction", "poster", "background", "data", "cite", "longdesc", "usemap", "dynsrc", "lowsrc"}
_ON_RE = re.compile(r"^on[a-z]")
_STRIP_URI_RE = re.compile("[\x00-\x20\x7f-\xa0\u200b-\u200f\u2028-\u202f\ufeff]")
_CSS_DANGER_RE = re.compile(r"@import|expression\s*\(|-moz-binding|behavior\s*:|-o-link|-o-link-source", re.IGNORECASE)
SMIL_TAGS = {"set", "animate", "animatemotion", "animatetransform", "animatecolor"}


def normalize_uri(v: str) -> str:
    return _STRIP_URI_RE.sub("", v).lower()


def classify_uri(v: str) -> str:
    """Return 'fragment', 'empty', 'dangerous', 'external', 'raster_data', 'data_other' or 'relative'."""
    raw = v.strip()
    if raw == "":
        return "empty"
    if raw.startswith("#"):
        return "fragment"
    n = normalize_uri(raw)
    if n.startswith("#"):
        return "fragment"
    for s in DANGEROUS_SCHEMES:
        if n.startswith(s):
            return "dangerous"
    if n.startswith("data:"):
        for s in RASTER_DATA:
            if n.startswith(s) and n[len(s):len(s) + 1] in (";", ","):
                return "raster_data"
        return "data_other"
    for s in EXTERNAL_SCHEMES:
        if n.startswith(s):
            return "external"
    if re.match(r"^[a-z][a-z0-9+.-]*:", n):
        return "external"
    return "relative"


def security_findings(ctx: Ctx, allow_data_image: bool = True, allow_external_refs: bool = False) -> tuple[list[dict], dict, list[tuple[ET.Element, str | None]]]:
    issues: list[dict] = []
    counts = {"scripts": 0, "event_handlers": 0, "dangerous_uris": 0, "foreign_objects": 0, "external_refs": 0, "smil_risks": 0, "css_risks": 0, "xml_base": 0, "processing_instructions": 0, "embedded_raster": 0}
    unsafe: list[tuple[ET.Element, str | None]] = []
    f = ctx.disp

    def add(code, sev, el, msg, hint, attr=None, mark=True, key="__display__"):
        issues.append(issue(code, sev, f, ctx.loc(el) if el is not None else None, msg, hint, attr))
        if mark and el is not None:
            unsafe.append((el, attr if key == "__display__" else key))

    for target in ctx.doc.pis:
        if target.lower() not in ("xml",):
            counts["processing_instructions"] += 1
            sev = "error" if target.lower() == "xml-stylesheet" else "warning"
            issues.append(issue("SVG_X010", sev, f, None, f"Processing instruction '<?{target[:40]}?>' found.", "Remove processing instructions such as xml-stylesheet from SVG assets."))

    def check_uri(el: ET.Element, attr: str, value: str, source: str = "attr", key="__display__") -> None:
        kind = classify_uri(value)
        tag = lname(el)
        if kind in ("fragment", "empty"):
            return
        if kind == "dangerous":
            counts["dangerous_uris"] += 1
            add("SVG_X003", "error", el, f"Dangerous URI scheme in {source} '{attr}'.", "Remove script-capable or local-file URIs (javascript:, data:text/html, data:image/svg+xml, file: ...).", attr, key=key)
        elif kind == "raster_data":
            counts["embedded_raster"] += 1
            if allow_data_image:
                add("SVG_X009", "info", el, f"Embedded raster image (data:image/*) in '{attr}'.", "Acceptable for self-contained SVGs; watch file size.", attr, mark=False, key=key)
            else:
                add("SVG_X009", "warning", el, f"Embedded raster image (data:image/*) in '{attr}' while allow_data_image=false.", "Inline the image as vector shapes or allow embedded raster images.", attr, mark=False, key=key)
        elif kind == "data_other":
            counts["dangerous_uris"] += 1
            add("SVG_X003", "error", el, f"Non-raster data: URI in '{attr}'.", "Remove data: URIs other than raster images.", attr, key=key)
        elif kind in ("external", "relative"):
            if kind == "relative" and source == "css":
                counts["external_refs"] += 1
                add("SVG_X005", "warning" if allow_external_refs else "error", el, f"CSS url() loads a local relative resource in '{attr}'.", "Inline the resource or use an internal #fragment reference.", attr, key=key)
                return
            if kind == "relative" and tag not in ("image", "use", "feimage", "script", "a"):
                return
            counts["external_refs"] += 1
            if tag == "a" or allow_external_refs:
                add("SVG_X005", "warning", el, f"External reference in '{attr}'" + (" (hyperlink)" if tag == "a" else " (allowed by option)") + ".", "Keep external links intentional; external resources are not loaded by this tool.", attr, mark=(tag != "a"), key=key)
            else:
                add("SVG_X005", "error", el, f"External or local resource reference in '{attr}'.", "Inline the referenced content or use an internal #fragment reference.", attr, key=key)

    for el in iter_elements(ctx.root):
        tag = lname(el)
        if tag in DANGEROUS_ELEMENTS:
            code = DANGEROUS_ELEMENTS[tag]
            key = {"SVG_X001": "scripts", "SVG_X004": "foreign_objects", "SVG_X006": "xml_base"}[code]
            # <base>/<link>/<meta> in SVG namespace are unusual but risky; HTML-ish embeds always flagged
            counts[key] += 1
            add(code, "error", el, f"Unsafe element <{tag}> found.", "Remove script, foreignObject, HTML embedding or base/link/meta elements from SVG assets.")
        if tag == "style":
            css_raw = "".join(el.itertext())
            css = decode_css(css_raw)
            if _CSS_DANGER_RE.search(css):
                counts["css_risks"] += 1
                add("SVG_X008", "error", el, "Dangerous CSS construct (@import, expression(), -moz-binding or behavior) in <style>.", "Remove @import and script-capable CSS constructs.", key=None)
            for u in css_urls(css_raw):
                check_uri(el, "style", u, "css", key=None)
        for k, v in el.attrib.items():
            lk = attr_local(k).lower()
            ns = ns_of(k)
            if ns == XML_NS and lk == "base":
                counts["xml_base"] += 1
                add("SVG_X006", "error", el, "xml:base attribute can redirect relative references.", "Remove xml:base.", k)
                continue
            if _ON_RE.match(lk) and not ns:
                counts["event_handlers"] += 1
                add("SVG_X002", "error", el, f"Inline event handler attribute '{lk}'.", "Remove event handler attributes; attach behaviour in application code.", k)
                continue
            if lk in URI_ATTRS:
                check_uri(el, lk if not ns else f"{'xlink' if ns == XLINK_NS else 'ns'}:{lk}", v, key=k)
            if lk == "style":
                css = decode_css(v)
                if _CSS_DANGER_RE.search(css):
                    counts["css_risks"] += 1
                    add("SVG_X008", "error", el, "Dangerous CSS construct in style attribute.", "Remove @import and script-capable CSS constructs.", k)
                for u in css_urls(v):
                    check_uri(el, "style", u, "css", key=k)
            elif lk in ("fill", "stroke", "filter", "clip-path", "mask", "cursor", "marker", "marker-start", "marker-mid", "marker-end"):
                for u in css_urls(v):
                    if not u.startswith("#"):
                        check_uri(el, lk, u, "css", key=k)
        if tag in SMIL_TAGS:
            an = (el.get("attributeName") or "").strip().rsplit(":", 1)[-1].lower()
            risky_target = an == "href" or an == "style" or an == "base" or bool(_ON_RE.match(an))
            bad_value = False
            for a in ("to", "from", "by", "values"):
                val = el.get(a)
                if val is None:
                    continue
                for piece in val.split(";"):
                    if classify_uri(piece) in ("dangerous", "data_other", "external"):
                        bad_value = True
                    for u in css_urls(piece):
                        if classify_uri(u) in ("dangerous", "data_other", "external", "relative"):
                            bad_value = True
                    if _CSS_DANGER_RE.search(decode_css(piece)):
                        bad_value = True
            if risky_target or bad_value:
                counts["smil_risks"] += 1
                add("SVG_X007", "error", el, f"SMIL <{tag}> animation targets '{an or '?'}' or injects a dangerous value.", "Remove animations that change href, event handlers, style or xml:base.")
    return issues, counts, unsafe


# ---------------------------------------------------------------- structure

_NUM = r"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?"
_VIEWBOX_RE = re.compile(rf"^\s*({_NUM})[\s,]+({_NUM})[\s,]+({_NUM})[\s,]+({_NUM})\s*$")
_LEN_ATTR_RE = re.compile(rf"^\s*({_NUM})\s*(px|pt|pc|mm|cm|in|em|ex|%)?\s*$")


def parse_viewbox(v: str | None) -> tuple[float, float, float, float] | None:
    if v is None:
        return None
    m = _VIEWBOX_RE.match(v)
    if not m:
        return None
    vals = tuple(float(x) for x in m.groups())
    if not all(math.isfinite(x) for x in vals) or vals[2] <= 0 or vals[3] <= 0:
        return None
    return vals  # type: ignore[return-value]


def norm_viewbox(v: str | None) -> str | None:
    vb = parse_viewbox(v)
    if vb is None:
        return None
    return " ".join(f"{x:g}" for x in vb)


def _len_px(v: str | None) -> tuple[float | None, str | None]:
    if v is None:
        return None, None
    m = _LEN_ATTR_RE.match(v)
    if not m:
        return None, None
    return float(m.group(1)), (m.group(2) or "px")


def _in_non_rendered(el: ET.Element, parents: dict, root: ET.Element) -> bool:
    cur = parents.get(el)
    while cur is not None:
        if lname(cur) in NON_RENDERED_CONTAINERS:
            return True
        cur = parents.get(cur)
    return False


def unused_defs(ctx: Ctx) -> list[ET.Element]:
    refs = {r[1] for r in collect_references(ctx.root)}
    refs |= style_id_selectors(ctx.root)
    out = []
    for defs in iter_elements(ctx.root):
        if lname(defs) != "defs":
            continue
        for ch in defs:
            if not isinstance(ch.tag, str):
                continue
            ids_in = [i for i, els in ctx.ids.items() if any(e is ch or _is_desc(ch, e) for e in els)]
            if not ids_in:
                if lname(ch) in ("style", "title", "desc", "metadata"):
                    continue
                out.append(ch)
                continue
            if not any(i in refs for i in ids_in):
                out.append(ch)
    return out


def _is_desc(anc: ET.Element, el: ET.Element) -> bool:
    return any(x is el for x in anc.iter())


def empty_groups(ctx: Ctx) -> list[ET.Element]:
    out = []
    for el in iter_elements(ctx.root):
        if lname(el) not in ("g", "defs", "a", "switch"):
            continue
        if any(isinstance(c.tag, str) for c in el):
            continue
        if (el.text or "").strip():
            continue
        out.append(el)
    return out


def structure_findings(ctx: Ctx, max_path_commands: int = 500) -> tuple[list[dict], dict]:
    issues: list[dict] = []
    f = ctx.disp
    root = ctx.root
    vb_raw = root.get("viewBox")
    vb = parse_viewbox(vb_raw)
    if vb_raw is None and root.get("viewbox") is not None:
        issues.append(issue("SVG_M001", "error", f, "svg", "Root uses lowercase 'viewbox'; SVG attribute names are case-sensitive, so it is ignored by renderers.", "Rename 'viewbox' to 'viewBox'.", "viewbox"))
    elif vb_raw is None:
        issues.append(issue("SVG_M001", "error", f, "svg", "Root <svg> has no viewBox.", "Add viewBox=\"minX minY width height\" so the icon scales correctly."))
    elif vb is None:
        issues.append(issue("SVG_M001", "error", f, "svg", "Root viewBox is invalid (needs four numbers with width > 0 and height > 0).", "Fix the viewBox value.", "viewBox"))
    dups = sorted(i for i, els in ctx.ids.items() if len(els) > 1)
    for i in dups:
        issues.append(issue("SVG_M002", "error", f, None, f"Duplicate id '{i[:80]}' ({len(ctx.ids[i])} occurrences).", "Make every id unique within the document.", "id"))
    broken = []
    seen = set()
    for el, rid, kind in collect_references(root):
        if rid not in ctx.ids and (rid, kind, ctx.loc(el)) not in seen:
            seen.add((rid, kind, ctx.loc(el)))
            broken.append(rid)
            issues.append(issue("SVG_M003", "error", f, ctx.loc(el), f"Reference to missing id '#{rid[:80]}' ({kind}).", "Point the reference at an existing id or remove it.", kind))
    unused = unused_defs(ctx)
    for el in unused:
        issues.append(issue("SVG_M004", "warning", f, ctx.loc(el), f"<{lname(el)}> in <defs> is never referenced.", "Remove unused definitions or reference them.", "id"))
    empties = empty_groups(ctx)
    for el in empties:
        issues.append(issue("SVG_M005", "warning", f, ctx.loc(el), f"Empty <{lname(el)}> element.", "Remove empty containers."))
    w, wu = _len_px(root.get("width"))
    h, hu = _len_px(root.get("height"))
    responsive = vb is not None and (root.get("width") is None or wu == "%" or root.get("height") is None or hu == "%")
    if vb is not None and w is not None and h is not None and wu != "%" and hu != "%" and h > 0 and w > 0:
        if abs((w / h) - (vb[2] / vb[3])) / (vb[2] / vb[3]) > 0.01:
            issues.append(issue("SVG_M006", "warning", f, "svg", "width/height aspect ratio differs from the viewBox aspect ratio.", "Make width/height proportional to the viewBox, or omit them for responsive sizing."))
    if vb is None and w is not None and h is not None:
        issues.append(issue("SVG_M006", "warning", f, "svg", "Only hard-coded width/height are present; the SVG is not responsive.", "Add a viewBox."))
    editor_ns = sorted({p or EDITOR_NS_PREFIXES.get(u, "ns") for p, u in ctx.doc.ns_decls if u in EDITOR_NS_PREFIXES and EDITOR_NS_PREFIXES.get(u) in ("inkscape", "sodipodi", "i", "a", "sketch", "serif", "vectornator")})
    editor_attrs = 0
    for el in iter_elements(root):
        for k in el.attrib:
            if ns_of(k) in EDITOR_ATTR_NS:
                editor_attrs += 1
    editor_comments = sum(1 for c in root.iter() if c.tag is ET.Comment and _EDITOR_COMMENT_RE.search(c.text or ""))
    if editor_ns or editor_attrs or editor_comments:
        bits = []
        if editor_ns:
            bits.append("editor namespaces " + ", ".join(editor_ns))
        if editor_attrs:
            bits.append(f"{editor_attrs} editor attributes")
        if editor_comments:
            bits.append(f"{editor_comments} editor comments")
        issues.append(issue("SVG_M007", "warning", f, "svg", "Leftover editor metadata: " + "; ".join(bits) + ".", "Run svg_optimize_safe to remove comments and editor metadata."))
    complex_paths = 0
    for el in iter_elements(root):
        if lname(el) == "path":
            n = path_commands(el.get("d") or "")
            if n > max_path_commands:
                complex_paths += 1
                issues.append(issue("SVG_M007", "warning", f, ctx.loc(el), f"Path has {n} commands (threshold {max_path_commands}).", "Simplify the path geometry.", "d"))
    fonts = set()
    for el in iter_elements(root):
        if lname(el) in ("text", "tspan", "textpath"):
            fonts.add(el.get("font-family") or parse_style(el.get("style")).get("font-family") or "(default)")
    if fonts:
        issues.append(issue("SVG_M008", "warning", f, "svg", "Text elements depend on fonts (" + ", ".join(sorted(fonts))[:120] + ").", "Convert text to outlines for portable icons."))
    summary = {
        "has_view_box": vb is not None,
        "responsive": responsive,
        "duplicate_ids": dups,
        "broken_refs": sorted(set(broken)),
        "unused_defs": [ctx.loc(e) for e in unused],
        "empty_groups": len(empties),
        "editor_namespaces": editor_ns,
        "text_fonts": sorted(fonts),
        "complex_paths": complex_paths,
    }
    return issues, summary


# ---------------------------------------------------------------- tool 1: inspect

def svg_inspect(path: str, allow_svgz: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    tool = "svg_inspect"
    allow_svgz = _bool(allow_svgz, "allow_svgz")
    doc, disp, real = load_svg(path, allow_svgz)
    ctx = Ctx(doc, disp)
    root = doc.root
    by_tag: dict[str, int] = {}
    max_depth = 0
    total = 0
    paths = shapes = texts = groups = 0
    total_cmds = 0
    max_cmds = 0
    max_d = 0
    high_prec = False
    palette: list[str] = []
    uses_cc = False
    grads = patterns = False
    fonts: set[str] = set()
    ext_refs: list[str] = []
    data_uris = 0
    internal = set()
    for el in iter_elements(root):
        total += 1
        t = lname(el)
        by_tag[t] = by_tag.get(t, 0) + 1
        d = 1
        p = ctx.parents.get(el)
        while p is not None:
            d += 1
            p = ctx.parents.get(p)
        max_depth = max(max_depth, d)
        if t == "path":
            paths += 1
            dd = el.get("d") or ""
            n = path_commands(dd)
            total_cmds += n
            max_cmds = max(max_cmds, n)
            max_d = max(max_d, len(dd))
            if re.search(r"\.\d{4,}", dd):
                high_prec = True
        if t in SHAPE_TAGS:
            shapes += 1
        if t in ("text", "tspan"):
            texts += 1
            ff = el.get("font-family") or parse_style(el.get("style")).get("font-family")
            if ff:
                fonts.add(ff[:60])
        if t == "g":
            groups += 1
        if t in ("lineargradient", "radialgradient"):
            grads = True
        if t == "pattern":
            patterns = True
        vals = []
        for k, v in el.attrib.items():
            lk = attr_local(k).lower()
            if lk in ("fill", "stroke", "stop-color", "flood-color", "lighting-color", "color"):
                vals.append(v.strip())
            if lk == "style":
                st = parse_style(v)
                vals.extend(st[x] for x in ("fill", "stroke", "stop-color", "color") if x in st)
            if lk == "href":
                kind = classify_uri(v)
                if kind == "fragment":
                    internal.add(v.strip()[1:])
                elif kind == "raster_data" or kind == "data_other" or kind == "dangerous" and normalize_uri(v).startswith("data:"):
                    data_uris += 1
                elif kind in ("external", "relative") and not v.strip().startswith("#"):
                    ext_refs.append(v.strip()[:120])
            for m in re.finditer(r"url\(\s*['\"]?\s*#([^'\")\s]+)", v):
                internal.add(m.group(1))
        for v in vals:
            lv = v.lower()
            if lv == "currentcolor":
                uses_cc = True
            if lv in ("none", "inherit", "transparent") or lv.startswith("url("):
                continue
            try:
                c = col.parse_color(v)
            except (ValueError, col.Unevaluable):
                continue
            if c is None:
                continue
            hx = col.to_hex(c[:3])
            if hx not in palette:
                palette.append(hx)
    for css in ctx.sheet.raw:
        clean = decode_css(css)
        for m in re.finditer(r"(?:^|[;{\s])(fill|stroke|stop-color|color|font-family)\s*:\s*([^;}]+)", clean, re.IGNORECASE):
            prop, val = m.group(1).lower(), m.group(2).strip()
            if prop == "font-family":
                fonts.add(val[:60])
                continue
            lv = val.lower()
            if lv == "currentcolor":
                uses_cc = True
                continue
            if lv in ("none", "inherit", "transparent") or lv.startswith("url("):
                continue
            try:
                c = col.parse_color(val)
            except (ValueError, col.Unevaluable):
                continue
            if c is not None:
                hx = col.to_hex(c[:3])
                if hx not in palette:
                    palette.append(hx)
        for u in css_urls(clean):
            if classify_uri(u) in ("external", "relative") and not u.startswith("#"):
                ext_refs.append(u[:120])
    defs_children = sum(1 for d in iter_elements(root) if lname(d) == "defs" for c in d if isinstance(c.tag, str))
    dup = sum(1 for els in ctx.ids.values() if len(els) > 1)
    w = root.get("width")
    h = root.get("height")
    vb = parse_viewbox(root.get("viewBox"))
    ar = round(vb[2] / vb[3], 4) if vb else None
    nslist = []
    seen = set()
    for p, u in doc.ns_decls:
        if (p, u) in seen:
            continue
        seen.add((p, u))
        nslist.append({"prefix": p, "uri": u[:120], "is_editor_ns": u in EDITOR_NS_PREFIXES})
    data = {
        "file": {"name": disp, "bytes": doc.raw_bytes, "encoding": doc.encoding, "compressed": doc.compressed},
        "dimensions": {"view_box": root.get("viewBox"), "width": w, "height": h, "aspect_ratio": ar, "responsive": vb is not None and (w is None or h is None or str(w).strip().endswith("%"))},
        "counts": {"elements_total": total, "max_depth": max_depth, "paths": paths, "shapes": shapes, "text_nodes": texts, "groups": groups, "defs_children": defs_children, "comments": doc.comments, "by_tag": dict(sorted(by_tag.items(), key=lambda kv: -kv[1]))},
        "path_complexity": {"total_commands": total_cmds, "max_commands_single_path": max_cmds, "max_d_length": max_d, "has_high_precision_floats": high_prec},
        "colors": {"unique_count": len(palette), "palette": palette, "uses_current_color": uses_cc, "has_gradients": grads, "has_patterns": patterns},
        "fonts_and_refs": {"font_families": sorted(fonts), "internal_refs": sorted(internal), "external_refs": ext_refs, "data_uri_count": data_uris},
        "namespaces": nslist,
        "ids": {"total_count": sum(len(v) for v in ctx.ids.values()), "duplicate_count": dup, "items": sorted(ctx.ids)},
    }
    headline = f"{disp}: {total} elements, {paths} paths, viewBox={root.get('viewBox')!r}, {len(palette)} colors."
    return envelope(tool, [], {"headline": headline, "counts": {}}, data, "Call svg_audit for security and structure checks, or svg_check_a11y_contrast for accessibility.", verbose=verbose, max_issues=max_issues)


# ---------------------------------------------------------------- tool 2: audit

def svg_audit(path: str, allow_data_image: bool = True, allow_external_refs: bool = False, allow_svgz: bool = False, max_path_commands: int = 500, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    tool = "svg_audit"
    allow_data_image = _bool(allow_data_image, "allow_data_image")
    allow_external_refs = _bool(allow_external_refs, "allow_external_refs")
    allow_svgz = _bool(allow_svgz, "allow_svgz")
    strict = _bool(strict, "strict")
    if not isinstance(max_path_commands, int) or isinstance(max_path_commands, bool) or max_path_commands < 1:
        raise InputError("SVG_E005", "Option 'max_path_commands' must be a positive integer.")
    doc, disp, real = load_svg(path, allow_svgz)
    ctx = Ctx(doc, disp)
    sec, scounts, _ = security_findings(ctx, allow_data_image, allow_external_refs)
    st, ssum = structure_findings(ctx, max_path_commands)
    issues = sec + st
    sec_err = sum(1 for i in sec if i["severity"] == "error")
    st_err = sum(1 for i in st if i["severity"] == "error")
    data = {
        "file": disp,
        "security_summary": scounts,
        "structure_summary": ssum,
        "score": {"security_pass": sec_err == 0, "structure_pass": st_err == 0},
    }
    errs = sum(1 for i in issues if i["severity"] == "error")
    warns = sum(1 for i in issues if i["severity"] == "warning")
    headline = f"{disp}: {errs} errors, {warns} warnings ({len(sec)} security findings, {len(st)} structure findings)."
    nxt = "Fix error findings before shipping; use svg_optimize_safe(strip_unsafe=true) for safe cleanup." if errs else ("Review warnings or run svg_optimize_safe." if warns else "No action needed; optionally run svg_check_a11y_contrast.")
    return envelope(tool, issues, {"headline": headline, "counts": {}}, data, nxt, strict=strict, verbose=verbose, max_issues=max_issues)


# ---------------------------------------------------------------- tool 3: optimize

_EDITOR_COMMENT_RE = re.compile(r"inkscape|sodipodi|illustrator|adobe|sketch|figma|generator|created with|corel|affinity|serif", re.IGNORECASE)
_LICENSE_RE = re.compile(r"spdx|copyright|©|\(c\)|licen[cs]e", re.IGNORECASE)
_NUM_TOKEN_RE = re.compile(r"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")
_PATH_PIECE_RE = re.compile(r"[MmZzLlHhVvCcSsQqTtAa]|[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")
ROUND_ATTRS = {"d", "points", "x", "y", "x1", "y1", "x2", "y2", "cx", "cy", "r", "rx", "ry", "dx", "dy", "width", "height", "fx", "fy", "offset", "stroke-width", "stroke-dashoffset", "stroke-miterlimit", "opacity", "fill-opacity", "stroke-opacity", "stdDeviation", "stroke-dasharray"}
REMOVABLE_ATTRS = {"version", "enable-background", "data-name", "baseProfile"}
PROTECTED_EMPTY_ATTRS = {"id", "class", "role", "filter", "mask", "clip-path", "style", "transform", "aria-label", "aria-labelledby"}


def _fmt_num(tok: str, precision: int) -> str:
    try:
        v = float(tok)
    except ValueError:
        return tok
    if not math.isfinite(v):
        return tok
    from decimal import Decimal, ROUND_HALF_UP, InvalidOperation
    try:
        r = float(Decimal(tok).quantize(Decimal(1).scaleb(-precision), rounding=ROUND_HALF_UP))
    except (InvalidOperation, ValueError):
        r = round(v, precision)
    if r == 0:
        if v != 0 or tok.lstrip("+-").lstrip("0").lstrip(".").lstrip("0")[:1].isdigit():
            return tok
        r = 0.0
    s = f"{r:.{precision}f}" if precision > 0 else f"{r:.0f}"
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    if s in ("-0", ""):
        s = "0"
    if s.startswith("0."):
        s = s[1:]
    elif s.startswith("-0."):
        s = "-" + s[2:]
    return s if len(s) <= len(tok) else tok


def _round_numbers(value: str, precision: int) -> str:
    return _NUM_TOKEN_RE.sub(lambda m: _fmt_num(m.group(0), precision), value)


def round_path(d: str, precision: int) -> str:
    """Round numbers in path data with a command-aware linear tokenizer.

    Arc commands consume their large-arc and sweep flags as single '0'/'1'
    characters, which may be written without separators (e.g. "014").
    Unrecognized characters make the function return the input unchanged.
    """
    n = len(d)
    i = 0
    pieces: list[str] = []
    cmd = ""
    argi = 0

    def skip_sep(j: int) -> int:
        while j < n and d[j] in " \t\r\n,":
            j += 1
        return j

    while True:
        i = skip_sep(i)
        if i >= n:
            break
        ch = d[i]
        if ch in "MmZzLlHhVvCcSsQqTtAa":
            cmd = ch
            argi = 0
            pieces.append(ch)
            i += 1
            continue
        if not cmd or cmd in "Zz":
            return d
        if cmd in "Aa" and (argi % 7) in (3, 4):
            if ch not in "01":
                return d
            pieces.append(ch)
            argi += 1
            i += 1
            continue
        m = _NUM_TOKEN_RE.match(d, i)
        if not m:
            return d
        pieces.append(_fmt_num(m.group(0), precision))
        argi += 1
        i = m.end()

    res = ""
    prev_num: str | None = None
    for p in pieces:
        if p[:1].isalpha():
            res += p
            prev_num = None
            continue
        if prev_num is not None and not p.startswith("-") and not (p.startswith(".") and "." in prev_num and "e" not in prev_num.lower()):
            res += " "
        res += p
        prev_num = p
    return res


def _render_count(root: ET.Element) -> int:
    pm = parent_map(root)
    n = 0
    for el in iter_elements(root):
        if lname(el) not in GRAPHIC_TAGS:
            continue
        if lname(el) in NON_RENDERED_CONTAINERS or _in_non_rendered(el, pm, root):
            continue
        n += 1
    return n


def _broken_count(root: ET.Element) -> int:
    ids = element_ids(root)
    return sum(1 for _e, rid, _k in collect_references(root) if rid not in ids)


def _a11y_names(root: ET.Element) -> tuple[bool, bool, bool]:
    has_title = any(lname(e) == "title" and "".join(e.itertext()).strip() for e in root)
    return has_title, bool((root.get("aria-label") or "").strip()), bool((root.get("aria-labelledby") or "").strip())


def _has_style_or_css(root: ET.Element) -> bool:
    return any(lname(e) == "style" for e in iter_elements(root))


def svg_optimize_safe(path: str, output_path: str | None = None, precision: int = 2, strip_metadata: bool = True, preserve_license_comments: bool = True, remove_unused_defs: bool = True, remove_empty_groups: bool = True, strip_unsafe: bool = False, dry_run: bool = True, allow_overwrite: bool = False, allow_svgz: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    tool = "svg_optimize_safe"
    strip_metadata = _bool(strip_metadata, "strip_metadata")
    preserve_license_comments = _bool(preserve_license_comments, "preserve_license_comments")
    remove_unused_defs = _bool(remove_unused_defs, "remove_unused_defs")
    remove_empty_groups = _bool(remove_empty_groups, "remove_empty_groups")
    strip_unsafe = _bool(strip_unsafe, "strip_unsafe")
    dry_run = _bool(dry_run, "dry_run")
    allow_overwrite = _bool(allow_overwrite, "allow_overwrite")
    allow_svgz = _bool(allow_svgz, "allow_svgz")
    if not isinstance(precision, int) or isinstance(precision, bool) or not 0 <= precision <= 6:
        raise InputError("SVG_E005", "Option 'precision' must be an integer between 0 and 6.")
    doc, disp, real = load_svg(path, allow_svgz)
    before = doc.raw_bytes
    ctx = Ctx(doc, disp)
    root = doc.root
    orig_root = copy.deepcopy(doc.root)
    issues: list[dict] = []
    removed = {"comments": 0, "editor_attrs": 0, "editor_elements": 0, "metadata_blocks": 0, "empty_groups": 0, "unused_defs": 0, "unsafe_nodes": 0, "unsafe_attrs": 0, "other_attrs": 0, "rounded_values": 0}
    conservative = _has_style_or_css(root) or ctx.sheet.complex_selectors

    stripped_unsafe = False
    if strip_unsafe:
        _sec, _c, unsafe = security_findings(ctx, True, False)
        parents = parent_map(root)
        removed_ids = set()
        for el, attr in unsafe:
            if attr is None:
                p = parents.get(el)
                if p is not None and el in list(p) and id(el) not in removed_ids:
                    p.remove(el)
                    removed_ids.add(id(el))
                    removed["unsafe_nodes"] += 1
            elif attr in el.attrib:
                del el.attrib[attr]
                removed["unsafe_attrs"] += 1
        for p in list(iter_elements(root)):
            for c in list(p):
                if c.tag is ET.ProcessingInstruction:
                    tgt = (c.text or "").split(None, 1)[0] if (c.text or "").strip() else ""
                    if tgt.lower() != "xml":
                        p.remove(c)
                        removed["unsafe_nodes"] += 1
        # iterate to a fixpoint (bounded) in case nested removals expose more findings
        for _round in range(3):
            again, _c2, more = security_findings(Ctx(doc, disp), True, False)
            more = [m for m in more if m[0] in list(iter_elements(root))]
            if not more:
                break
            parents = parent_map(root)
            for el, attr in more:
                if attr is None:
                    p = parents.get(el)
                    if p is not None and el in list(p):
                        p.remove(el)
                        removed["unsafe_nodes"] += 1
                elif attr in el.attrib:
                    del el.attrib[attr]
                    removed["unsafe_attrs"] += 1
        stripped_unsafe = bool(removed["unsafe_nodes"] or removed["unsafe_attrs"])
    else:
        sec, _c, _u = security_findings(ctx, True, False)
        if any(i["severity"] == "error" for i in sec):
            issues.append(issue("SVG_O003", "warning", disp, None, "The SVG contains unsafe content that was kept because strip_unsafe=false.", "Run svg_audit, then svg_optimize_safe(strip_unsafe=true) if removal is intended."))

    # comments, editor metadata
    parents = parent_map(root)
    if strip_metadata:
        for p in list(iter_elements(root)):
            for c in list(p):
                if c.tag is ET.Comment:
                    if preserve_license_comments and _LICENSE_RE.search(c.text or ""):
                        continue
                    p.remove(c)
                    removed["comments"] += 1
                elif isinstance(c.tag, str):
                    ns = ns_of(c.tag)
                    ln = lname(c)
                    if ns in EDITOR_ATTR_NS or (ns and ns in EDITOR_NS_PREFIXES and EDITOR_NS_PREFIXES[ns] in ("inkscape", "sodipodi", "sketch", "serif", "vectornator", "i", "a")):
                        p.remove(c)
                        removed["editor_elements"] += 1
                    elif ln == "metadata" and not ns_of(c.tag) or ln == "metadata" and ns_of(c.tag) in ("", SVG_NS):
                        p.remove(c)
                        removed["metadata_blocks"] += 1
        for el in iter_elements(root):
            for k in list(el.attrib):
                if ns_of(k) in EDITOR_ATTR_NS:
                    del el.attrib[k]
                    removed["editor_attrs"] += 1
                elif not k.startswith("{") and (k in REMOVABLE_ATTRS or (k in ("class", "style", "transform") and not el.attrib[k].strip())):
                    if k == "data-name" and conservative:
                        continue
                    del el.attrib[k]
                    removed["other_attrs"] += 1

    if remove_unused_defs:
        if conservative:
            issues.append(issue("SVG_O005", "info", disp, None, "Unused <defs> cleanup skipped because the SVG contains <style> or complex CSS selectors.", "Remove unused definitions manually if needed."))
        else:
            for _ in range(3):
                ctx2 = Ctx(doc, disp)
                un = unused_defs(ctx2)
                if not un:
                    break
                pm = parent_map(root)
                for el in un:
                    p = pm.get(el)
                    if p is not None:
                        p.remove(el)
                        removed["unused_defs"] += 1

    if remove_empty_groups:
        changed = True
        while changed:
            changed = False
            pm = parent_map(root)
            for el in empty_groups(Ctx(doc, disp)):
                if any(k in PROTECTED_EMPTY_ATTRS or attr_local(k).startswith("aria-") for k in el.attrib):
                    continue
                if conservative and el.get("class"):
                    continue
                p = pm.get(el)
                if p is not None:
                    p.remove(el)
                    removed["empty_groups"] += 1
                    changed = True

    for el in iter_elements(root):
        for k, v in list(el.attrib.items()):
            lk = attr_local(k)
            if k.startswith("{") or lk not in ROUND_ATTRS:
                continue
            if lk == "d":
                nv = round_path(v, precision)
            elif lk in ("width", "height") and not re.fullmatch(rf"\s*{_NUM}\s*", v):
                continue
            else:
                nv = _round_numbers(v, precision)
            if nv != v:
                el.attrib[k] = nv
                removed["rounded_values"] += 1
    tp = max(precision, 4)
    for el in iter_elements(root):
        for k in ("transform", "gradientTransform", "patternTransform"):
            v = el.get(k)
            if v is None or k.startswith("{"):
                continue
            nv = _round_numbers(v, tp)
            if nv != v:
                el.attrib[k] = nv
                removed["rounded_values"] += 1

    # namespaces: drop editor prefixes no longer used
    used_ns = set()
    for el in iter_elements(root):
        used_ns.add(ns_of(el.tag))
        used_ns.update(ns_of(k) for k in el.attrib)
    drop_ns = {u for _p, u in doc.ns_decls if u in EDITOR_NS_PREFIXES and u not in used_ns}
    body = serialize(root, doc.ns_decls, drop_ns)
    decl = ""
    m = re.match(r"\s*<\?xml[^>]*\?>", doc.text)
    if m:
        decl = re.sub(r"encoding\s*=\s*(['\"])[^'\"]*\1", 'encoding="UTF-8"', m.group(0).strip()) + "\n"
    out_text = decl + body + "\n"
    out_bytes = out_text.encode("utf-8")

    # integrity
    integrity = {"reparsed_ok": False, "view_box_preserved": False, "renderable_elements_before": _render_count(doc.root), "renderable_elements_after": None, "broken_refs_added": None, "a11y_preserved": False}
    orig_doc = type("Snap", (), {"root": orig_root})()
    integrity["renderable_elements_before"] = _render_count(orig_doc.root)
    try:
        new_doc = parse_svg_bytes(out_bytes)
        integrity["reparsed_ok"] = True
    except SecurityError:
        new_doc = None
    ok = new_doc is not None
    if new_doc is not None:
        integrity["view_box_preserved"] = norm_viewbox(new_doc.root.get("viewBox")) == norm_viewbox(orig_doc.root.get("viewBox")) and (new_doc.root.get("viewBox") is None) == (orig_doc.root.get("viewBox") is None)
        integrity["renderable_elements_after"] = _render_count(new_doc.root)
        added = _broken_count(new_doc.root) - _broken_count(orig_doc.root)
        integrity["broken_refs_added"] = max(0, added)
        integrity["a11y_preserved"] = all((not a) or b for a, b in zip(_a11y_names(orig_doc.root), _a11y_names(new_doc.root)))
        ok = integrity["view_box_preserved"] and integrity["broken_refs_added"] == 0 and integrity["a11y_preserved"]
        if not strip_unsafe and integrity["renderable_elements_after"] != integrity["renderable_elements_before"]:
            ok = False
        if strip_unsafe:
            sec_after, _cs, _us = security_findings(Ctx(new_doc, disp), True, False)
            integrity["unsafe_remaining"] = sum(1 for i in sec_after if i["severity"] == "error")
            if integrity["unsafe_remaining"]:
                ok = False
    if not ok:
        raise SecurityError("SVG_E006", "Optimized output failed the re-parse integrity check; nothing was written.", "Retry with fewer cleanup options or report the SVG pattern.")

    after = len(out_bytes)
    saved = before - after
    pct = round(saved * 100.0 / before, 2) if before else 0.0

    written = False
    target_disp = None
    if not dry_run:
        if output_path is None:
            if not allow_overwrite:
                raise SecurityError("SVG_S006", "In-place optimization needs allow_overwrite=true, or pass output_path.", "Use dry_run=true to preview, output_path for a new file, or allow_overwrite=true.")
            target = real
            if target.suffix.lower() == ".svgz":
                raise InputError("SVG_E005", "In-place overwrite of .svgz is not supported; pass output_path ending in .svg.")
        else:
            if not isinstance(output_path, str):
                raise InputError("SVG_E005", "Option 'output_path' must be a string.")
            same_input = False
            target = resolve_output_file(output_path, allow_overwrite)
            if target.suffix.lower() != ".svg":
                raise SecurityError("SVG_S009", "output_path must end in .svg.")
            if os.path.realpath(target) == os.path.realpath(real) and not allow_overwrite:
                raise SecurityError("SVG_S006", "output_path is the input file and allow_overwrite is false.")
        atomic_write_bytes(target, out_bytes, allow_overwrite)
        written = True
        target_disp = relative_display(target)
    elif output_path is not None:
        if not isinstance(output_path, str):
            raise InputError("SVG_E005", "Option 'output_path' must be a string.")
        chk = resolve_output_file(output_path, True)
        if chk.suffix.lower() != ".svg":
            raise SecurityError("SVG_S009", "output_path must end in .svg.")

    issues.insert(0, issue("SVG_O002" if dry_run else "SVG_O001", "info", disp, None, ("Dry run: " if dry_run else "Optimized: ") + f"{before} -> {after} bytes ({pct}% saved).", "Set dry_run=false with output_path (or allow_overwrite=true) to write the result." if dry_run else "Run svg_audit on the output to confirm."))
    if strip_unsafe and (removed["unsafe_nodes"] or removed["unsafe_attrs"]):
        issues.append(issue("SVG_O004", "info", disp, None, f"Removed {removed['unsafe_nodes']} unsafe elements and {removed['unsafe_attrs']} unsafe attributes.", "Re-run svg_audit to confirm."))
    data = {
        "written": written,
        "dry_run": dry_run,
        "target_file": target_disp,
        "bytes": {"before": before, "after": after, "saved": saved, "saved_percent": pct},
        "removed": removed,
        "integrity": integrity,
        "preview_snippet": body[:400],
    }
    headline = f"{disp}: {before} -> {after} bytes ({pct}% saved)" + (" (dry run, nothing written)." if dry_run else f", written to {target_disp}.")
    return envelope(tool, issues, {"headline": headline, "counts": {}}, data, "Call svg_audit on the optimized file to verify." if written else "Review the preview; write with dry_run=false and output_path.", verbose=verbose, max_issues=max_issues)


# ---------------------------------------------------------------- tool 4: a11y + contrast

TEXT_TAGS = {"text", "tspan", "textpath"}
GRAPHIC_CONTRAST_TAGS = SHAPE_TAGS | {"use"}


def _title_text(root: ET.Element) -> str:
    for c in root:
        if isinstance(c.tag, str) and lname(c) == "title":
            return "".join(c.itertext()).strip()
    return ""


def _has_title_child(root: ET.Element) -> bool:
    return any(isinstance(c.tag, str) and lname(c) == "title" for c in root)


def _parse_bg(value: str) -> tuple[float, float, float]:
    try:
        c = col.parse_color(value)
    except col.Unevaluable:
        raise InputError("SVG_E005", "Option 'background' must be a concrete color.") from None
    except ValueError:
        raise InputError("SVG_E005", "Option 'background' is not a valid color.") from None
    if c is None:
        raise InputError("SVG_E005", "Option 'background' must not be 'none'.")
    return col.composite(c, (255.0, 255.0, 255.0))


def _detect_canvas(ctx: Ctx, computed: dict, vb) -> tuple:
    if vb is None:
        return None, None, None
    for c in ctx.root:
        if not isinstance(c.tag, str):
            continue
        t = lname(c)
        if t in ("title", "desc", "metadata", "defs", "style"):
            continue
        if t != "rect":
            return None, None, None
        cs = computed.get(c)
        if cs is None or cs.hidden:
            return None, None, None
        xv, xu = _len_px(c.get("x", "0") or "0")
        yv, yu = _len_px(c.get("y", "0") or "0")
        wv, wu = _len_px(c.get("width"))
        hv, hu = _len_px(c.get("height"))
        if None in (xv, yv, wv, hv) or c.get("transform") or any(u not in (None, "px", "%") for u in (xu, yu, wu, hu)):
            return None, None, None
        if xu == "%":
            xv = vb[0] + vb[2] * xv / 100
        if yu == "%":
            yv = vb[1] + vb[3] * yv / 100
        if wu == "%":
            wv = vb[2] * wv / 100
        if hu == "%":
            hv = vb[3] * hv / 100
        ix = max(0.0, min(xv + wv, vb[0] + vb[2]) - max(xv, vb[0]))
        iy = max(0.0, min(yv + hv, vb[1] + vb[3]) - max(yv, vb[1]))
        if ix * iy < 0.95 * vb[2] * vb[3]:
            return None, None, None
        try:
            fc = col.parse_color(cs.fill)
        except (ValueError, col.Unevaluable):
            return None, None, None
        if fc is None:
            return None, None, None
        if fc[3] * cs.fill_opacity * cs.opacity_product < 0.999:
            return None, None, None
        return (fc[0], fc[1], fc[2]), cs.fill, c
    return None, None, None


def svg_check_a11y_contrast(path: str, background: str = "#ffffff", current_color: str | None = None, level: str = "AA", decorative: bool | None = None, detect_canvas_bg: bool = True, strict: bool = False, allow_svgz: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    tool = "svg_check_a11y_contrast"
    detect_canvas_bg = _bool(detect_canvas_bg, "detect_canvas_bg")
    strict = _bool(strict, "strict")
    allow_svgz = _bool(allow_svgz, "allow_svgz")
    if decorative is not None:
        decorative = _bool(decorative, "decorative")
    if not isinstance(level, str) or level.upper() not in ("AA", "AAA"):
        raise InputError("SVG_E005", "Option 'level' must be 'AA' or 'AAA'.")
    level = level.upper()
    if not isinstance(background, str):
        raise InputError("SVG_E005", "Option 'background' must be a color string.")
    bg_param = _parse_bg(background)
    cc_rgb = None
    if current_color is not None:
        if not isinstance(current_color, str):
            raise InputError("SVG_E005", "Option 'current_color' must be a color string.")
        cc_rgb = _parse_bg(current_color)
    doc, disp, real = load_svg(path, allow_svgz)
    ctx = Ctx(doc, disp)
    root = doc.root
    f = disp
    issues: list[dict] = []

    aria_hidden = (root.get("aria-hidden") or "").strip().lower() == "true"
    role = (root.get("role") or "").strip().lower()
    title = _title_text(root)
    aria_label = (root.get("aria-label") or "").strip()
    labelledby = (root.get("aria-labelledby") or "").strip()
    labelledby_valid = None
    lb_text = ""
    if labelledby:
        missing = [t for t in labelledby.split() if t not in ctx.ids]
        labelledby_valid = not missing
        if missing:
            issues.append(issue("SVG_A003", "error", f, "svg", "aria-labelledby references missing id(s): " + ", ".join(missing)[:120] + ".", "Point aria-labelledby at an existing <title> id.", "aria-labelledby"))
        else:
            lb_text = " ".join("".join(ctx.ids[t][0].itertext()).strip() for t in labelledby.split()).strip()
    name = aria_label or lb_text or title
    source = "aria-label" if aria_label else ("aria-labelledby" if lb_text else ("title" if title else None))
    is_dec = aria_hidden if decorative is None else decorative
    focusable = (root.get("focusable") or "").strip().lower() == "true" or root.get("tabindex") is not None or any(lname(e) == "a" for e in iter_elements(root))
    if is_dec:
        if not aria_hidden:
            issues.append(issue("SVG_A004", "warning", f, "svg", "Decorative SVG is not marked aria-hidden=\"true\".", "Add aria-hidden=\"true\" (and focusable=\"false\" for legacy IE) to decorative icons.", "aria-hidden"))
        if aria_hidden and focusable:
            issues.append(issue("SVG_A002", "warning", f, "svg", "aria-hidden=\"true\" conflicts with a focusable SVG (focusable/tabindex/link).", "Remove focusability from hidden decorative SVGs."))
    else:
        if aria_hidden:
            issues.append(issue("SVG_A002", "warning", f, "svg", "Meaningful SVG (decorative=false) is hidden from assistive technology with aria-hidden=\"true\".", "Remove aria-hidden or mark the SVG decorative.", "aria-hidden"))
        if not name:
            if _has_title_child(root):
                issues.append(issue("SVG_A004", "warning", f, "svg", "<title> is empty, so the SVG has no accessible name.", "Give <title> descriptive text or mark the SVG decorative.", "title"))
            issues.append(issue("SVG_A001", "error", f, "svg", "Meaningful SVG has no accessible name (<title>, aria-label or aria-labelledby).", "Add a <title> as the first child, or aria-label; for decorative icons set aria-hidden=\"true\"."))
        if role != "img" and not aria_hidden:
            issues.append(issue("SVG_A002", "warning", f, "svg", "Meaningful SVG has no role=\"img\".", "Add role=\"img\" so assistive technology treats the SVG as a single image.", "role"))

    computed = compute_styles(root, ctx.sheet)
    vb = parse_viewbox(root.get("viewBox"))
    canvas, canvas_raw, canvas_el = (_detect_canvas(ctx, computed, vb) if detect_canvas_bg else (None, None, None))
    base_bg = canvas if canvas is not None else bg_param

    samples: list[dict] = []
    unevaluable: list[dict] = []

    def resolve(value: str, cs) -> tuple | None:
        v = value.strip()
        if v.lower() == "currentcolor":
            if cs.color:
                v = cs.color
                if v.lower() == "currentcolor":
                    v = ""
            if v.lower() == "currentcolor" or not v:
                if cc_rgb is None:
                    raise col.Unevaluable("currentColor without a known CSS color (pass current_color)")
                return (cc_rgb[0], cc_rgb[1], cc_rgb[2], 1.0)
        return col.parse_color(v)

    def eval_channel(el, cs, channel: str, category: str, threshold: float, bg):
        raw = cs.fill if channel == "fill" else cs.stroke
        try:
            c = resolve(raw, cs)
        except col.Unevaluable as e:
            return ("uneval", raw, e.reason)
        except ValueError:
            return ("uneval", raw, "unrecognized color value")
        if c is None:
            return ("invisible", raw, "")
        paint_op = cs.fill_opacity if channel == "fill" else cs.stroke_opacity
        alpha = c[3] * paint_op * cs.opacity_product
        if alpha <= 0.001:
            return ("invisible", raw, "")
        comp = col.composite(c, bg, paint_op * cs.opacity_product)
        ratio = col.contrast_ratio(comp, bg)
        return ("ok", raw, (comp, ratio, alpha))

    for el in iter_elements(root):
        t = lname(el)
        if t not in TEXT_TAGS and t not in GRAPHIC_CONTRAST_TAGS:
            continue
        if canvas_el is not None and el is canvas_el:
            continue
        if _in_non_rendered(el, ctx.parents, root) and not _only_in_symbol_use(el, ctx):
            continue
        cs = computed.get(el)
        if cs is None or cs.hidden:
            continue
        if t in ("tspan", "textpath") and not "".join(el.itertext()).strip():
            continue
        if t == "text":
            direct = (el.text or "").strip() or any(isinstance(ch.tag, str) and lname(ch) not in ("tspan", "textpath") and "".join(ch.itertext()).strip() for ch in el) or any((ch.tail or "").strip() for ch in el)
            if not direct:
                continue
        if t == "tspan":
            # evaluated through its own computed style; skip if identical to parent text and no own paint
            pass
        if t in TEXT_TAGS:
            large = cs.font_size >= 24.0 or (cs.font_weight >= 700 and cs.font_size >= 18.66)
            if large:
                category = "large_text"
                thr = 4.5 if level == "AAA" else 3.0
            else:
                category = "normal_text"
                thr = 7.0 if level == "AAA" else 4.5
            channels = ["fill"]
            if cs.stroke.strip().lower() != "none":
                channels.append("stroke")
        else:
            category = "ui_graphic"
            thr = 3.0
            channels = ["fill", "stroke"]
        eval_cs = cs
        if t == "use":
            ref = None
            for k, v in el.attrib.items():
                if attr_local(k).lower() == "href" and v.strip().startswith("#"):
                    ref = v.strip()[1:]
            targets = ctx.ids.get(ref) if ref else None
            if targets:
                tgt = targets[0]
                tcs = computed.get(tgt)
                if tcs is not None:
                    inner = [x for x in iter_elements(tgt) if lname(x) in SHAPE_TAGS or lname(x) in ("g", "text", "use")]
                    explicit = [computed[x] for x in inner if x in computed and (computed[x].fill_explicit or computed[x].stroke_explicit)]
                    if computed.get(tgt) is not None and (tcs.fill_explicit or tcs.stroke_explicit):
                        explicit.insert(0, tcs)
                    if explicit:
                        eval_cs = copy.copy(cs)
                        src = explicit[0]
                        own = own_props(el, ctx.sheet, ctx.parents)
                        if src.fill_explicit and "fill" not in own:
                            eval_cs.fill = src.fill
                            eval_cs.fill_opacity = src.fill_opacity
                        if src.stroke_explicit and "stroke" not in own:
                            eval_cs.stroke = src.stroke
                            eval_cs.stroke_opacity = src.stroke_opacity
        sw = _stroke_width_num(eval_cs.stroke_width)
        results = []
        for ch in channels:
            if ch == "stroke" and sw is not None and sw <= 0:
                continue
            results.append((ch, eval_channel(el, eval_cs, ch, category, thr, base_bg)))
        visible = [(ch, r) for ch, r in results if r[0] == "ok"]
        uneval = [(ch, r) for ch, r in results if r[0] == "uneval"]
        for ch, r in uneval:
            unevaluable.append({"location": ctx.loc(el), "channel": ch, "raw_value": str(r[1])[:60], "reason": r[2]})
        if not visible:
            continue
        passing = [(ch, r) for ch, r in visible if r[2][1] + 1e-9 >= thr]
        best_fail = min(visible, key=lambda x: x[1][2][1])
        for ch, r in visible:
            comp, ratio, alpha = r[2]
            samples.append({"location": ctx.loc(el), "category": category, "channel": ch, "fg_raw": str(r[1])[:60], "fg_composited": col.to_hex(comp), "bg_used": col.to_hex(base_bg), "opacity": round(alpha, 3), "ratio": math.floor(ratio * 100) / 100, "threshold": thr, "pass": ratio + 1e-9 >= thr})
        if category == "ui_graphic":
            if passing:
                continue
            if uneval:
                continue
            ch, r = best_fail
            ratio = r[2][1]
            issues.append(issue("SVG_A007", "error", f, ctx.loc(el), f"Graphic contrast {math.floor(ratio*100)/100}:1 is below 3.0:1 against {col.to_hex(base_bg)}.", "Darken or lighten the fill/stroke so non-text contrast is at least 3:1.", ch))
        else:
            for ch, r in visible:
                ratio = r[2][1]
                if ratio + 1e-9 < thr:
                    code = "SVG_A006" if category == "large_text" else "SVG_A005"
                    issues.append(issue(code, "error", f, ctx.loc(el), f"Text contrast {math.floor(ratio*100)/100}:1 is below {thr}:1 ({level}, {category.replace('_', ' ')}) against {col.to_hex(base_bg)}.", "Increase contrast between text and background.", ch))
    if unevaluable:
        issues.append(issue("SVG_A008", "info", f, None, f"{len(unevaluable)} paint(s) could not be evaluated (gradient, pattern, var() or unresolved currentColor).", "Pass current_color for currentColor icons, or check gradients manually."))

    checked = len(samples)
    fails = sum(1 for s in samples if not s["pass"])
    data = {
        "file": f,
        "a11y": {"decorative": is_dec, "role": role or None, "has_role_img": role == "img", "aria_hidden": aria_hidden, "accessible_name": name[:120] if name else None, "accessible_name_source": source, "has_title": bool(title), "labelledby_valid": labelledby_valid, "focusable_conflict": bool(aria_hidden and focusable)},
        "contrast_summary": {"level": level, "base_background": col.to_hex(bg_param), "detected_canvas_bg": canvas_raw, "checked_count": checked, "pass_count": checked - fails, "fail_count": fails, "unevaluable_count": len(unevaluable), "min_ratio": min((s["ratio"] for s in samples), default=None)},
        "samples": samples,
        "unevaluable": unevaluable,
    }
    errs = sum(1 for i in issues if i["severity"] == "error")
    headline = f"{f}: accessibility {'decorative' if is_dec else 'meaningful'}, accessible name {'present' if name else 'missing'}; contrast checked {checked}, failed {fails}, unevaluable {len(unevaluable)}."
    return envelope(tool, issues, {"headline": headline, "counts": {}}, data, "Fix accessibility names and contrast failures, then re-run." if errs else "No blocking accessibility issues.", strict=strict, verbose=verbose, max_issues=max_issues)


def _stroke_width_num(v: str | None) -> float | None:
    if not v:
        return None
    m = _LEN_ATTR_RE.match(v)
    if not m or m.group(2) == "%":
        return None
    return float(m.group(1))


def _only_in_symbol_use(el: ET.Element, ctx: Ctx) -> bool:
    return False


# ---------------------------------------------------------------- tool 5: batch consistency

def _list_svgs(d: Path, recursive: bool) -> tuple[list[Path], int]:
    out: list[Path] = []
    skipped_links = 0
    base_depth = len(d.parts)
    stack = [d]
    while stack:
        cur = stack.pop()
        try:
            entries = sorted(os.scandir(cur), key=lambda e: e.name)
        except OSError:
            continue
        for e in entries:
            p = Path(e.path)
            if _is_link_or_junction(p):
                skipped_links += 1
                continue
            if e.is_dir(follow_symlinks=False):
                if recursive and len(p.parts) - base_depth < 10:
                    stack.append(p)
            elif e.is_file(follow_symlinks=False) and p.suffix.lower() == ".svg":
                out.append(p)
    return sorted(out), skipped_links


def _mode(values: list):
    counts: dict = {}
    for v in values:
        if v is None:
            continue
        counts[v] = counts.get(v, 0) + 1
    if not counts:
        return None
    return sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))[0][0]


def svg_batch_consistency(directory: str, recursive: bool = True, expected_viewbox: str | None = None, expected_stroke_width: str | float | None = None, require_current_color: bool = False, max_files: int = 500, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    tool = "svg_batch_consistency"
    recursive = _bool(recursive, "recursive")
    require_current_color = _bool(require_current_color, "require_current_color")
    strict = _bool(strict, "strict")
    if not isinstance(max_files, int) or isinstance(max_files, bool) or max_files < 1:
        raise InputError("SVG_E005", "Option 'max_files' must be a positive integer.")
    max_files = min(max_files, 2000)
    if expected_viewbox is not None:
        if not isinstance(expected_viewbox, str) or parse_viewbox(expected_viewbox) is None:
            raise InputError("SVG_E005", "Option 'expected_viewbox' must be four numbers with width > 0 and height > 0.")
    exp_sw = None
    if expected_stroke_width is not None:
        try:
            exp_sw = float(str(expected_stroke_width).strip().removesuffix("px"))
        except ValueError:
            raise InputError("SVG_E005", "Option 'expected_stroke_width' must be a number.") from None
        if not math.isfinite(exp_sw) or exp_sw <= 0:
            raise InputError("SVG_E005", "Option 'expected_stroke_width' must be a finite number greater than 0.")
    d = resolve_dir(directory)
    files, skipped_links = _list_svgs(d, recursive)
    total = len(files)
    skipped = max(0, total - max_files)
    files = files[:max_files]
    issues: list[dict] = []
    recs = []
    failed = 0
    for p in files:
        disp = relative_display(p)
        try:
            doc = parse_svg_bytes(safe_read_bytes(p), allow_svgz=False, name=p.name)
        except SecurityError as e:
            failed += 1
            issues.append(issue(e.code if e.code.startswith("SVG_S") else "SVG_E003", "error", disp, None, f"Could not parse safely: {e.message}", "Fix or remove this file, then re-run."))
            continue
        ctx = Ctx(doc, disp)
        root = doc.root
        computed = compute_styles(root, ctx.sheet)
        vbs = norm_viewbox(root.get("viewBox"))
        sws: list[str] = []
        caps: list[str] = []
        joins: list[str] = []
        stroked = False
        filled_shapes = 0
        stroked_shapes = 0
        uses_cc = False
        hardcoded = False
        for el in iter_elements(root):
            t = lname(el)
            cs = computed.get(el)
            if lname(el) in NON_RENDERED_CONTAINERS or _in_non_rendered(el, ctx.parents, root) or (cs is not None and cs.hidden and el is not root):
                continue
            for k, v in el.attrib.items():
                if attr_local(k).lower() in ("fill", "stroke", "color") and v.strip().lower() == "currentcolor":
                    uses_cc = True
            if "currentcolor" in (el.get("style") or "").lower():
                uses_cc = True
            if t in SHAPE_TAGS and cs is not None:
                st = cs.stroke.strip().lower()
                fl = cs.fill.strip().lower()
                if st != "none":
                    stroked = True
                    stroked_shapes += 1
                    sws.append(cs.stroke_width.strip().lower().removesuffix("px"))
                    caps.append(cs.linecap)
                    joins.append(cs.linejoin)
                if fl != "none":
                    filled_shapes += 1
                for val in (st, fl):
                    if val not in ("none", "currentcolor", "") and not val.startswith("url("):
                        hardcoded = True
        if "currentcolor" in ctx.sheet.text.lower():
            uses_cc = True
        style_mode = "outline" if stroked_shapes and stroked_shapes >= filled_shapes else ("solid" if filled_shapes else "none")
        recs.append({
            "file": disp, "view_box": vbs, "stroke_width": _mode(sws), "linecap": _mode(caps), "linejoin": _mode(joins),
            "uses_current_color": uses_cc, "hardcoded_colors": hardcoded, "style_mode": style_mode, "ids": sorted(ctx.ids),
        })
    parsed = len(recs)
    base_vb = norm_viewbox(expected_viewbox) if expected_viewbox else _mode([r["view_box"] for r in recs])
    base_sw = (f"{exp_sw:g}" if exp_sw is not None else _mode([r["stroke_width"] for r in recs]))
    base_cap = _mode([r["linecap"] for r in recs])
    base_join = _mode([r["linejoin"] for r in recs])
    outliers = []
    for r in recs:
        diffs = []
        if r["view_box"] != base_vb:
            diffs.append("viewBox")
            issues.append(issue("SVG_B001", "warning", r["file"], "svg", f"viewBox {r['view_box']!r} differs from the set baseline {base_vb!r}.", "Normalize icons to the same viewBox.", "viewBox"))
        if base_sw is not None and r["stroke_width"] is not None:
            try:
                same = abs(float(r["stroke_width"]) - float(base_sw)) < 1e-9
            except ValueError:
                same = r["stroke_width"] == base_sw
            if not same:
                diffs.append("stroke-width")
                issues.append(issue("SVG_B002", "warning", r["file"], "svg", f"stroke-width {r['stroke_width']} differs from the set baseline {base_sw}.", "Use one stroke-width across the icon set.", "stroke-width"))
        if r["linecap"] is not None and base_cap is not None and r["linecap"] != base_cap:
            diffs.append("stroke-linecap")
            issues.append(issue("SVG_B003", "warning", r["file"], "svg", f"stroke-linecap '{r['linecap']}' differs from the set baseline '{base_cap}'.", "Use one stroke-linecap across the icon set.", "stroke-linecap"))
        if r["linejoin"] is not None and base_join is not None and r["linejoin"] != base_join:
            diffs.append("stroke-linejoin")
            issues.append(issue("SVG_B003", "warning", r["file"], "svg", f"stroke-linejoin '{r['linejoin']}' differs from the set baseline '{base_join}'.", "Use one stroke-linejoin across the icon set.", "stroke-linejoin"))
        if require_current_color and (not r["uses_current_color"] or r["hardcoded_colors"]):
            diffs.append("currentColor")
            issues.append(issue("SVG_B004", "warning", r["file"], "svg", "Icon does not consistently use currentColor" + (" (hard-coded colors present)" if r["hardcoded_colors"] else "") + ".", "Replace hard-coded colors with currentColor for themeable icons."))
        if diffs:
            outliers.append({"file": r["file"], "diffs": diffs})
    modes = [r["style_mode"] for r in recs if r["style_mode"] != "none"]
    if "outline" in modes and "solid" in modes:
        issues.append(issue("SVG_B006", "warning", relative_display(d), None, "Icon set mixes outline and solid styles.", "Keep one style family per icon set."))
    id_files: dict[str, list[str]] = {}
    for r in recs:
        for i in r["ids"]:
            id_files.setdefault(i, []).append(r["file"])
    collisions = [{"id": i, "count": len(fs), "files": fs} for i, fs in sorted(id_files.items()) if len(fs) > 1]
    for c in collisions:
        issues.append(issue("SVG_B005", "warning", None, None, f"id '{c['id'][:80]}' is used in {c['count']} files; inlining them together causes id collisions.", "Prefix ids per icon (e.g. with the file name) before building an inline sprite.", "id"))
    if total == 0:
        issues.append(issue("SVG_B007", "info", relative_display(d), None, "No .svg files found in the directory.", "Pass a directory containing SVG icons."))
    dist = lambda key: {str(k): sum(1 for r in recs if r[key] == k) for k in sorted({r[key] for r in recs}, key=str)}
    using_cc = sum(1 for r in recs if r["uses_current_color"])
    data = {
        "directory": relative_display(d),
        "scanned": {"files_total": total, "files_parsed": parsed, "files_failed": failed, "skipped_by_limit": skipped, "skipped_links": skipped_links},
        "baseline": {"view_box": base_vb, "stroke_width": base_sw, "stroke_linecap": base_cap, "stroke_linejoin": base_join, "baseline_source": "expected" if (expected_viewbox or exp_sw is not None) else "most_common"},
        "distributions": {"view_boxes": dist("view_box"), "stroke_widths": dist("stroke_width"), "linecaps": dist("linecap"), "linejoins": dist("linejoin"), "style_modes": dist("style_mode")},
        "current_color": {"using_count": using_cc, "hardcoded_count": sum(1 for r in recs if r["hardcoded_colors"]), "ratio": round(using_cc / parsed, 3) if parsed else None},
        "id_collisions": collisions,
        "outliers": outliers,
        "files": [{k: r[k] for k in ("file", "view_box", "stroke_width", "linecap", "linejoin", "uses_current_color", "style_mode")} for r in recs],
    }
    headline = f"{relative_display(d)}: {parsed} SVG files parsed, {len(outliers)} outliers, {len(collisions)} cross-file id collisions."
    return envelope(tool, issues, {"headline": headline, "counts": {}}, data, "Normalize outlier icons to the baseline and prefix colliding ids." if (outliers or collisions) else "Icon set is consistent.", strict=strict, verbose=verbose, max_issues=max_issues)
