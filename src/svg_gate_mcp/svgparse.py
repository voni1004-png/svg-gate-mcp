"""Safe SVG loading: encoding detection, DOCTYPE/entity rejection and bounded parsing.

Uses only the standard library. A document is rejected before any entity can be
expanded: DOCTYPE/ENTITY declarations are detected in the decoded text, and the
expat parser is additionally hooked so that any DTD or entity event aborts parsing.
"""

from __future__ import annotations

import gzip
import io
import re
import xml.etree.ElementTree as ET
from xml.parsers import expat

from .security import SecurityError, get_max_file_bytes

SVG_NS = "http://www.w3.org/2000/svg"
XLINK_NS = "http://www.w3.org/1999/xlink"
XML_NS = "http://www.w3.org/XML/1998/namespace"

MAX_DEPTH = 64
MAX_ELEMENTS = 20000
MAX_ATTRS_PER_ELEMENT = 128
MAX_ATTR_CHARS = 5 * 1024 * 1024
SVGZ_MAX_RATIO = 20

_ALLOWED_ENCODINGS = {
    "utf-8": "utf-8", "utf8": "utf-8", "ascii": "ascii", "us-ascii": "ascii",
    "latin-1": "latin-1", "latin1": "latin-1", "iso-8859-1": "latin-1", "iso8859-1": "latin-1",
    "utf-16": "utf-16", "utf-16le": "utf-16-le", "utf-16-le": "utf-16-le", "utf-16be": "utf-16-be", "utf-16-be": "utf-16-be",
    "utf-32": "utf-32", "utf-32le": "utf-32-le", "utf-32-le": "utf-32-le", "utf-32be": "utf-32-be", "utf-32-be": "utf-32-be",
    "cp1252": "cp1252", "windows-1252": "cp1252", "euc-kr": "euc-kr", "cp949": "cp949", "ks_c_5601-1987": "cp949",
}

_DECL_SCAN_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)\b", re.IGNORECASE)
_XML_DECL_ENC_RE = re.compile(r"<\?xml[^>]{0,500}?encoding\s*=\s*['\"]([A-Za-z0-9._\-]+)['\"]")


class _LimitError(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class _DtdError(Exception):
    pass


def _detect_encoding(data: bytes) -> tuple[str, str]:
    if data.startswith(b"\xff\xfe\x00\x00"):
        return "utf-32", "utf-32"
    if data.startswith(b"\x00\x00\xfe\xff"):
        return "utf-32", "utf-32"
    if data.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig", "utf-8"
    if data.startswith(b"\xff\xfe"):
        return "utf-16", "utf-16"
    if data.startswith(b"\xfe\xff"):
        return "utf-16", "utf-16"
    head = data[:4]
    if len(head) == 4:
        if head[:4] == b"\x3c\x00\x00\x00" or head[:4] == b"\x00\x00\x00\x3c":
            return ("utf-32-le" if head[0] == 0x3C else "utf-32-be"), "utf-32"
        if head[:2] == b"\x3c\x00" or head[:2] == b"\x00\x3c":
            return ("utf-16-le" if head[0] == 0x3C else "utf-16-be"), "utf-16"
    return "utf-8", "utf-8"


def decode_svg(data: bytes) -> tuple[str, str]:
    codec, label = _detect_encoding(data)
    try:
        text = data.decode(codec)
    except UnicodeDecodeError:
        if codec == "utf-8":
            # Fall back to the declared encoding when it is on the allow-list.
            m = _XML_DECL_ENC_RE.search(data[:1024].decode("latin-1"))
            declared = m.group(1).lower() if m else ""
            if declared in _ALLOWED_ENCODINGS and _ALLOWED_ENCODINGS[declared] != "utf-8":
                try:
                    return data.decode(_ALLOWED_ENCODINGS[declared]), declared
                except (UnicodeDecodeError, LookupError):
                    pass
        raise SecurityError("SVG_E002", "SVG content could not be decoded as text.", "Save the SVG as UTF-8.") from None
    if codec.startswith("utf-8") or codec == "ascii":
        m = _XML_DECL_ENC_RE.search(text[:1024])
        if m:
            declared = m.group(1).lower()
            if declared not in _ALLOWED_ENCODINGS:
                raise SecurityError("SVG_E002", "SVG declares an unsupported character encoding.", "Save the SVG as UTF-8.")
            target = _ALLOWED_ENCODINGS[declared]
            if target not in ("utf-8", "ascii"):
                try:
                    text = data.decode(target)
                except (UnicodeDecodeError, LookupError):
                    raise SecurityError("SVG_E002", "SVG content does not match its declared encoding.") from None
                label = declared
    if text.startswith("\ufeff"):
        text = text[1:]
    return text, label


def _gunzip_limited(data: bytes, limit: int) -> bytes:
    out = bytearray()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            while True:
                chunk = gz.read(65536)
                if not chunk:
                    break
                out.extend(chunk)
                if len(out) > limit:
                    raise SecurityError("SVG_S005", "Decompressed SVGZ exceeds the size limit.")
                if len(data) and len(out) / max(1, len(data)) > SVGZ_MAX_RATIO and len(out) > 65536:
                    raise SecurityError("SVG_S005", "SVGZ compression ratio exceeds the safety limit.")
    except SecurityError:
        raise
    except (OSError, EOFError, Exception):
        raise SecurityError("SVG_E002", "SVGZ content could not be decompressed.") from None
    return bytes(out)


def _strip_sections(text: str) -> str:
    """Replace comments and CDATA sections with spaces in one linear pass.

    If an opener is never closed, the rest of the document is kept as markup
    (fail closed), and no further searching for that closer is attempted.
    """
    out: list[str] = []
    pos = 0
    n = len(text)
    dead = {"-->": False, "]]>": False}
    while pos < n:
        c = text.find("<!--", pos)
        d = text.find("<![CDATA[", pos)
        if c < 0 and d < 0:
            out.append(text[pos:])
            break
        if d < 0 or (0 <= c < d):
            start, olen, closer = c, 4, "-->"
        else:
            start, olen, closer = d, 9, "]]>"
        out.append(text[pos:start])
        out.append(" ")
        end = -1 if dead[closer] else text.find(closer, start + olen)
        if end < 0:
            dead[closer] = True
            out.append(text[start + olen:])
            pos = n
            break
        pos = end + len(closer)
    return "".join(out)


def check_no_dtd(text: str) -> None:
    if "<!" not in text:
        return
    if _DECL_SCAN_RE.search(_strip_sections(text)):
        raise SecurityError(
            "SVG_S007",
            "DOCTYPE or entity declarations are not permitted in SVG input (XXE / entity expansion protection).",
            "Remove the <!DOCTYPE ...> block and any entity declarations, then retry.",
        )


class SafeDoc:
    def __init__(self, root: ET.Element, text: str, encoding: str, compressed: bool, raw_bytes: int, comments: int, pis: list[str], ns_decls: list[tuple[str, str]]) -> None:
        self.root = root
        self.text = text
        self.encoding = encoding
        self.compressed = compressed
        self.raw_bytes = raw_bytes
        self.comments = comments
        self.pis = pis
        self.ns_decls = ns_decls


def _local(tag: object) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1] if tag.startswith("{") else tag


def parse_svg_bytes(data: bytes, allow_svgz: bool = False, name: str = "") -> SafeDoc:
    limit = get_max_file_bytes()
    raw_len = len(data)
    compressed = False
    if data[:2] == b"\x1f\x8b" or name.lower().endswith(".svgz"):
        if not allow_svgz:
            raise SecurityError("SVG_S009", "Compressed SVGZ input is not enabled.", "Pass allow_svgz=true to accept gzip-compressed SVG.")
        data = _gunzip_limited(data, limit)
        compressed = True
    if len(data) > limit:
        raise SecurityError("SVG_S005", "SVG content exceeds the size limit.")
    text, encoding = decode_svg(data)
    check_no_dtd(text)

    comments = [0]
    pis: list[str] = []
    ns_decls: list[tuple[str, str]] = []
    state: dict = {"depth": 0, "count": 0, "stack": [], "root": None}

    px = expat.ParserCreate(namespace_separator="}")

    def _dtd(*_a):
        raise _DtdError()

    def _ext(*_a):
        raise _DtdError()

    def _q(name_: str) -> str:
        return "{" + name_ if "}" in name_ else name_

    def _start(name_, attrs):
        state["depth"] += 1
        state["count"] += 1
        if state["depth"] > MAX_DEPTH:
            raise _LimitError(f"XML nesting depth exceeds {MAX_DEPTH}.")
        if state["count"] > MAX_ELEMENTS:
            raise _LimitError(f"Element count exceeds {MAX_ELEMENTS}.")
        if len(attrs) > MAX_ATTRS_PER_ELEMENT:
            raise _LimitError(f"An element has more than {MAX_ATTRS_PER_ELEMENT} attributes.")
        a = {}
        for k, v in attrs.items():
            if len(v) > MAX_ATTR_CHARS:
                raise _LimitError("An attribute value exceeds the length limit.")
            a[_q(k)] = v
        el = ET.Element(_q(name_), a)
        if state["stack"]:
            state["stack"][-1].append(el)
        else:
            state["root"] = el
        state["stack"].append(el)

    def _end(_name):
        state["depth"] -= 1
        state["stack"].pop()

    def _data(d):
        st = state["stack"]
        if not st:
            return
        parent = st[-1]
        if len(parent):
            last = parent[-1]
            last.tail = (last.tail or "") + d
        else:
            parent.text = (parent.text or "") + d

    def _comment(d):
        comments[0] += 1
        st = state["stack"]
        if st:
            st[-1].append(ET.Comment(d))

    def _pi(target, d):
        pis.append(target)
        st = state["stack"]
        if st:
            st[-1].append(ET.ProcessingInstruction(target, d))

    def _ns(prefix, uri):
        ns_decls.append((prefix or "", uri or ""))

    px.StartDoctypeDeclHandler = _dtd
    px.EntityDeclHandler = _dtd
    px.UnparsedEntityDeclHandler = _dtd
    px.NotationDeclHandler = _dtd
    px.ExternalEntityRefHandler = _ext
    px.StartElementHandler = _start
    px.EndElementHandler = _end
    px.CharacterDataHandler = _data
    px.CommentHandler = _comment
    px.ProcessingInstructionHandler = _pi
    px.StartNamespaceDeclHandler = _ns
    try:
        px.Parse(text, True)
    except _DtdError:
        raise SecurityError("SVG_S007", "DOCTYPE or entity declarations are not permitted in SVG input.") from None
    except _LimitError as e:
        raise SecurityError("SVG_S008", e.message) from None
    except expat.ExpatError as e:
        raise SecurityError("SVG_E003", f"SVG is not well-formed XML (line {e.lineno}).") from None
    except RecursionError:
        raise SecurityError("SVG_S008", "XML nesting is too deep to process safely.") from None
    root = state["root"]
    if root is None:
        raise SecurityError("SVG_E003", "SVG contains no root element.")
    if _local(root.tag).lower() != "svg":
        raise SecurityError("SVG_E004", "Root element is not <svg>.")
    return SafeDoc(root, text, encoding, compressed, raw_len, comments[0], pis, ns_decls)


def local_name(tag: object) -> str:
    return _local(tag)
