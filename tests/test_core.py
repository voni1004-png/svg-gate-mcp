from __future__ import annotations

from pathlib import Path

import pytest

from conftest import GOOD_ICON, NS, codes, write
from svg_gate_mcp import service as svc
from svg_gate_mcp.colors import contrast_ratio, parse_color
from svg_gate_mcp.service import round_path

ENV = ["schema_version", "ok", "tool", "status", "summary", "issues", "data", "next_action", "truncated"]


def check_env(res: dict, tool: str) -> None:
    for k in ENV:
        assert k in res, k
    assert res["tool"] == tool


# ------------------------------------------------------------------ normal files: 0 false positives

@pytest.mark.parametrize("name", ["good.svg", "solid.svg", "titled.svg", "gradient.svg"])
def test_normal_icons_audit_pass(ws: Path, name: str) -> None:
    res = svc.run_guarded("svg_audit", svc.svg_audit, path=name)
    check_env(res, "svg_audit")
    assert res["status"] == "PASS", res["issues"]


def test_normal_with_internal_refs_and_style(ws: Path) -> None:
    write(ws, "styled.svg", f'<svg {NS} viewBox="0 0 24 24"><style>.a{{fill:#111827}} #x{{stroke:#000}}</style><defs><clipPath id="c"><rect width="5" height="5"/></clipPath></defs><path id="x" class="a" clip-path="url(#c)" d="M0 0h5"/></svg>')
    res = svc.svg_audit("styled.svg")
    assert res["status"] == "PASS", res["issues"]


def test_inspect_summary(ws: Path) -> None:
    res = svc.svg_inspect("good.svg")
    check_env(res, "svg_inspect")
    d = res["data"]
    assert d["dimensions"]["view_box"] == "0 0 24 24"
    assert d["counts"]["paths"] == 2
    assert d["colors"]["uses_current_color"] is True
    assert d["path_complexity"]["total_commands"] == 3
    assert "<path" not in str(d)


# ------------------------------------------------------------------ security defects

SEC_CASES = {
    "script": (f'<svg {NS} viewBox="0 0 24 24"><script>alert(1)</script></svg>', "SVG_X001"),
    "prefixed_script": (f'<svg {NS} xmlns:s="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><s:script>alert(1)</s:script></svg>', "SVG_X001"),
    "onload": (f'<svg {NS} viewBox="0 0 24 24" onload="alert(1)"><path d="M0 0h1"/></svg>', "SVG_X002"),
    "onclick": (f'<svg {NS} viewBox="0 0 24 24"><rect onclick="x()" width="1" height="1"/></svg>', "SVG_X002"),
    "js_href": (f'<svg {NS} viewBox="0 0 24 24"><a href="javascript:alert(1)"><text>x</text></a></svg>', "SVG_X003"),
    "js_entity_tab": (f'<svg {NS} xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 24 24"><a xlink:href="java&#x09;script:alert(1)"><text>x</text></a></svg>', "SVG_X003"),
    "js_mixed_case_space": (f'<svg {NS} viewBox="0 0 24 24"><a href="  JaVaScRiPt:alert(1)"><text>x</text></a></svg>', "SVG_X003"),
    "js_newline": (f'<svg {NS} viewBox="0 0 24 24"><a href="java&#10;script:alert(1)"><text>x</text></a></svg>', "SVG_X003"),
    "data_html": (f'<svg {NS} viewBox="0 0 24 24"><a href="data:text/html;base64,PHNjcmlwdD4="><text>x</text></a></svg>', "SVG_X003"),
    "data_svg_image": (f'<svg {NS} viewBox="0 0 24 24"><image href="data:image/svg+xml;base64,PHN2Zz4=" width="1" height="1"/></svg>', "SVG_X003"),
    "foreign": (f'<svg {NS} viewBox="0 0 24 24"><foreignObject><div xmlns="http://www.w3.org/1999/xhtml">x</div></foreignObject></svg>', "SVG_X004"),
    "iframe": (f'<svg {NS} viewBox="0 0 24 24"><iframe src="x"/></svg>', "SVG_X004"),
    "ext_image": (f'<svg {NS} viewBox="0 0 24 24"><image href="https://example.invalid/a.png" width="1" height="1"/></svg>', "SVG_X005"),
    "ext_use": (f'<svg {NS} viewBox="0 0 24 24"><use href="http://example.invalid/s.svg#a"/></svg>', "SVG_X005"),
    "ext_css_url": (f'<svg {NS} viewBox="0 0 24 24"><rect width="1" height="1" fill="url(https://example.invalid/p.svg#g)"/></svg>', "SVG_X005"),
    "ext_style_import": (f'<svg {NS} viewBox="0 0 24 24"><style>@import url("https://example.invalid/x.css");</style></svg>', "SVG_X008"),
    "css_escaped": (f'<svg {NS} viewBox="0 0 24 24"><style>rect{{fill:u\\72l("https://example.invalid/x")}}</style></svg>', "SVG_X005"),
    "xml_base": (f'<svg {NS} viewBox="0 0 24 24" xml:base="https://example.invalid/"><path d="M0 0h1"/></svg>', "SVG_X006"),
    "smil_href": (f'<svg {NS} viewBox="0 0 24 24"><a href="#x"><set attributeName="href" to="javascript:alert(1)"/><text>x</text></a></svg>', "SVG_X007"),
    "animate_on": (f'<svg {NS} viewBox="0 0 24 24"><rect width="1" height="1"><animate attributeName="onload" to="alert(1)"/></rect></svg>', "SVG_X007"),
    "pi_stylesheet": (f'<?xml-stylesheet href="https://example.invalid/x.css"?><svg {NS} viewBox="0 0 24 24"><path d="M0 0h1"/></svg>', "SVG_X010"),
}


@pytest.mark.parametrize("case", sorted(SEC_CASES))
def test_security_defects_detected(ws: Path, case: str) -> None:
    content, code = SEC_CASES[case]
    write(ws, "s.svg", content)
    res = svc.svg_audit("s.svg")
    assert code in codes(res), (case, res["issues"], res["summary"])
    assert res["status"] == "FAIL"


def test_external_anchor_is_warning_and_raster_data_info(ws: Path) -> None:
    write(ws, "a.svg", f'<svg {NS} viewBox="0 0 24 24"><a href="https://example.invalid/"><text>x</text></a><image href="data:image/png;base64,iVBORw0KGgo=" width="1" height="1"/></svg>')
    res = svc.svg_audit("a.svg")
    sev = {i["code"]: i["severity"] for i in res["issues"]}
    assert sev.get("SVG_X005") == "warning"
    assert sev.get("SVG_X009") == "info"


def test_allow_external_refs_downgrades(ws: Path) -> None:
    write(ws, "e.svg", f'<svg {NS} viewBox="0 0 24 24"><image href="https://example.invalid/a.png" width="1" height="1"/></svg>')
    assert svc.svg_audit("e.svg")["status"] == "FAIL"
    assert svc.svg_audit("e.svg", allow_external_refs=True)["status"] == "WARN"


# ------------------------------------------------------------------ structure defects

def test_missing_viewbox(ws: Path) -> None:
    write(ws, "nv.svg", f'<svg {NS} width="24" height="24"><path d="M0 0h1"/></svg>')
    res = svc.svg_audit("nv.svg")
    assert "SVG_M001" in codes(res) and res["status"] == "FAIL"


def test_invalid_viewbox(ws: Path) -> None:
    write(ws, "iv.svg", f'<svg {NS} viewBox="0 0 0 24"><path d="M0 0h1"/></svg>')
    assert "SVG_M001" in codes(svc.svg_audit("iv.svg"))


def test_duplicate_ids(ws: Path) -> None:
    write(ws, "dup.svg", f'<svg {NS} viewBox="0 0 24 24"><circle id="c" r="1"/><circle id="c" r="2"/></svg>')
    res = svc.svg_audit("dup.svg")
    assert "SVG_M002" in codes(res) and res["status"] == "FAIL"


def test_broken_ref(ws: Path) -> None:
    write(ws, "br.svg", f'<svg {NS} viewBox="0 0 24 24"><rect width="1" height="1" fill="url(#nope)"/><use href="#gone"/></svg>')
    res = svc.svg_audit("br.svg")
    assert codes(res).count("SVG_M003") == 2


def test_unused_defs_and_empty_group(ws: Path) -> None:
    write(ws, "u.svg", f'<svg {NS} viewBox="0 0 24 24"><defs><clipPath id="unused"><rect width="1" height="1"/></clipPath></defs><g></g><path d="M0 0h1"/></svg>')
    res = svc.svg_audit("u.svg")
    assert "SVG_M004" in codes(res) and "SVG_M005" in codes(res) and res["status"] == "WARN"


def test_aspect_ratio_mismatch(ws: Path) -> None:
    write(ws, "ar.svg", f'<svg {NS} viewBox="0 0 24 24" width="48" height="24"><path d="M0 0h1"/></svg>')
    assert "SVG_M006" in codes(svc.svg_audit("ar.svg"))


def test_editor_metadata_warning(ws: Path) -> None:
    write(ws, "ink.svg", f'<!-- Generator -->\n<svg {NS} xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape" viewBox="0 0 24 24" inkscape:version="1.0"><path d="M0 0h1"/></svg>')
    assert "SVG_M007" in codes(svc.svg_audit("ink.svg"))


# ------------------------------------------------------------------ parsing / XXE

def test_doctype_blocked(ws: Path) -> None:
    write(ws, "d.svg", f'<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY x "y">]><svg {NS} viewBox="0 0 24 24">&x;</svg>')
    res = svc.run_guarded("svg_audit", svc.svg_audit, path="d.svg")
    assert res["ok"] is False and codes(res) == ["SVG_S007"]


def test_billion_laughs_utf16_blocked(ws: Path) -> None:
    ents = '<!ENTITY a "1234567890">' + "".join(f'<!ENTITY {c} "&{p};&{p};&{p};&{p};&{p};&{p};&{p};&{p};&{p};&{p};">' for p, c in zip("abcdefghi", "bcdefghij"))
    xml = f'<!DOCTYPE svg [{ents}]><svg {NS}>&j;</svg>'
    write(ws, "bl.svg", xml.encode("utf-16"))
    res = svc.run_guarded("svg_inspect", svc.svg_inspect, path="bl.svg")
    assert codes(res) == ["SVG_S007"]


def test_external_entity_blocked(ws: Path) -> None:
    write(ws, "xxe.svg", f'<!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/hostname">]><svg {NS}>&x;</svg>')
    assert codes(svc.run_guarded("svg_audit", svc.svg_audit, path="xxe.svg")) == ["SVG_S007"]


def test_doctype_in_comment_ok(ws: Path) -> None:
    write(ws, "c.svg", f'<svg {NS} viewBox="0 0 24 24"><!-- <!DOCTYPE svg --> <path d="M0 0h1"/></svg>')
    assert svc.svg_audit("c.svg")["status"] == "PASS"


def test_depth_limit(ws: Path) -> None:
    write(ws, "deep.svg", f'<svg {NS} viewBox="0 0 24 24">' + "<g>" * 70 + "</g>" * 70 + "</svg>")
    assert codes(svc.run_guarded("svg_audit", svc.svg_audit, path="deep.svg")) == ["SVG_S008"]


def test_malformed_and_wrong_root(ws: Path) -> None:
    write(ws, "m.svg", f'<svg {NS}><path></svg>')
    assert codes(svc.run_guarded("svg_audit", svc.svg_audit, path="m.svg")) == ["SVG_E003"]
    write(ws, "h.svg", "<html><body/></html>")
    assert codes(svc.run_guarded("svg_audit", svc.svg_audit, path="h.svg")) == ["SVG_E004"]


def test_svgz(ws: Path) -> None:
    import gzip
    write(ws, "z.svgz", gzip.compress(GOOD_ICON.encode()))
    assert codes(svc.run_guarded("svg_audit", svc.svg_audit, path="z.svgz")) == ["SVG_S009"]
    assert svc.svg_audit("z.svgz", allow_svgz=True)["status"] == "PASS"
    write(ws, "bomb.svgz", gzip.compress(b"<svg>" + b" " * (3 * 1024 * 1024) + b"</svg>"))
    assert codes(svc.run_guarded("svg_audit", svc.svg_audit, path="bomb.svgz", allow_svgz=True)) == ["SVG_S005"]


# ------------------------------------------------------------------ optimize

INK = f'''<?xml version="1.0" encoding="UTF-8"?>
<!-- Created with Inkscape -->
<svg {NS} xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape" xmlns:sodipodi="http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd" viewBox="0 0 24 24" inkscape:version="1.2">
  <sodipodi:namedview id="nv" />
  <metadata>meta</metadata>
  <!-- SPDX-License-Identifier: MIT -->
  <defs><linearGradient id="used"><stop offset="0.123456" stop-color="#ff0000"/></linearGradient><clipPath id="unused"><rect width="1" height="1"/></clipPath></defs>
  <g id="layer1"><path fill="url(#used)" d="M 1.23456 2.34567 A 5.55555 5.55555 0 0 1 10.98765 12.00001 L 0.1000 0.2500 z"/></g>
  <g></g>
</svg>
'''


def test_optimize_dry_run_default(ws: Path) -> None:
    write(ws, "ink.svg", INK)
    before = (ws / "ink.svg").read_bytes()
    res = svc.svg_optimize_safe("ink.svg")
    check_env(res, "svg_optimize_safe")
    d = res["data"]
    assert d["dry_run"] is True and d["written"] is False
    assert (ws / "ink.svg").read_bytes() == before
    assert d["bytes"]["saved_percent"] > 30
    pv = d["preview_snippet"]
    assert "inkscape" not in pv and "sodipodi" not in pv and "metadata" not in pv
    assert "SPDX" in pv and "unused" not in pv
    assert "M1.23 2.35A5.56 5.56 0 0 1 10.99 12" in pv
    assert d["integrity"]["reparsed_ok"] and d["integrity"]["view_box_preserved"]
    assert sorted(p.name for p in ws.iterdir() if p.name.startswith(".")) == []


def test_optimize_write_and_overwrite(ws: Path) -> None:
    write(ws, "ink.svg", INK)
    res = svc.svg_optimize_safe("ink.svg", output_path="out.svg", dry_run=False)
    assert res["data"]["written"] is True and (ws / "out.svg").exists()
    assert svc.svg_audit("out.svg")["status"] == "PASS"
    res = svc.run_guarded("svg_optimize_safe", svc.svg_optimize_safe, path="ink.svg", output_path="out.svg", dry_run=False)
    assert codes(res) == ["SVG_S006"]
    res = svc.svg_optimize_safe("ink.svg", output_path="out.svg", dry_run=False, allow_overwrite=True)
    assert res["data"]["written"] is True
    res = svc.run_guarded("svg_optimize_safe", svc.svg_optimize_safe, path="ink.svg", dry_run=False)
    assert codes(res) == ["SVG_S006"]
    res = svc.svg_optimize_safe("ink.svg", dry_run=False, allow_overwrite=True)
    assert res["data"]["written"] is True and res["data"]["target_file"] == "ink.svg"


def test_optimize_strip_unsafe(ws: Path) -> None:
    write(ws, "bad.svg", f'<svg {NS} viewBox="0 0 24 24" onload="x()"><script>alert(1)</script><a href="javascript:alert(1)"><text>x</text></a><path d="M0 0h1"/></svg>')
    res = svc.svg_optimize_safe("bad.svg")
    assert "SVG_O003" in codes(res) and "<script>" in res["data"]["preview_snippet"]
    res = svc.svg_optimize_safe("bad.svg", strip_unsafe=True, output_path="clean.svg", dry_run=False)
    assert res["data"]["written"] is True
    txt = (ws / "clean.svg").read_text()
    assert "<script" not in txt and "onload" not in txt and "javascript" not in txt
    assert "SVG_O004" in codes(res)
    a = svc.svg_audit("clean.svg")
    assert not any(c.startswith("SVG_X") for c in codes(a))


def test_optimize_idempotent_and_deterministic(ws: Path) -> None:
    write(ws, "ink.svg", INK)
    svc.svg_optimize_safe("ink.svg", output_path="o1.svg", dry_run=False)
    svc.svg_optimize_safe("ink.svg", output_path="o2.svg", dry_run=False)
    assert (ws / "o1.svg").read_bytes() == (ws / "o2.svg").read_bytes()
    r = svc.svg_optimize_safe("o1.svg", output_path="o3.svg", dry_run=False)
    assert (ws / "o3.svg").read_bytes() == (ws / "o1.svg").read_bytes()
    assert r["status"] == "PASS"


def test_optimize_preserves_namespaces_and_text(ws: Path) -> None:
    write(ws, "ns.svg", f'<svg {NS} xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 24 24"><defs><path id="p" d="M0 0h1"/></defs><use xlink:href="#p"/><text x="1.23456" xml:space="preserve">a  b</text></svg>')
    r = svc.svg_optimize_safe("ns.svg")
    pv = r["data"]["preview_snippet"]
    assert "xlink:href" in pv and "ns0" not in pv
    assert 'xml:space="preserve"' in pv and "a  b" in pv


@pytest.mark.parametrize("d,expect", [
    ("M 1.23456 2.34567 A 5.55555 5.55555 0 0 1 10.98765 12.00001 L 0.1000 0.2500 z", "M1.23 2.35A5.56 5.56 0 0 1 10.99 12L.1.25z"),
    ("M0.5.5L1.25.75", "M.5.5L1.25.75"),
    ("m10-5.123456 3 4", "m10-5.12 3 4"),
    ("M1e-3 2.5e2", "M1e-3 250"),
    ("M.123456-.987654", "M.12-.99"),
    ("M0 0a1.005 1.005 0 1 0 2.3456 0", "M0 0a1.01 1.01 0 1 0 2.35 0"),
])
def test_round_path(d: str, expect: str) -> None:
    assert round_path(d, 2) == expect


# ------------------------------------------------------------------ a11y & contrast

def test_contrast_formula_known_values() -> None:
    assert round(contrast_ratio((0, 0, 0), (255, 255, 255)), 2) == 21.0
    assert round(contrast_ratio(parse_color("#767676")[:3], (255, 255, 255)), 2) == 4.54
    assert round(contrast_ratio(parse_color("#949494")[:3], (255, 255, 255)), 2) == 3.03
    assert parse_color("hsl(120, 100%, 25%)")[:3] == pytest.approx((0, 127.5, 0))
    assert parse_color("#0008")[3] == pytest.approx(0x88 / 255)


def test_a11y_missing_name(ws: Path) -> None:
    res = svc.svg_check_a11y_contrast("good.svg", decorative=False)
    check_env(res, "svg_check_a11y_contrast")
    assert "SVG_A001" in codes(res) and "SVG_A002" in codes(res) and res["status"] == "FAIL"


def test_a11y_decorative_ok(ws: Path) -> None:
    write(ws, "dec.svg", f'<svg {NS} viewBox="0 0 24 24" aria-hidden="true" fill="#111827"><circle cx="12" cy="12" r="10"/></svg>')
    res = svc.svg_check_a11y_contrast("dec.svg")
    assert res["status"] == "PASS", res["issues"]
    assert res["data"]["a11y"]["decorative"] is True


def test_a11y_titled_ok(ws: Path) -> None:
    res = svc.svg_check_a11y_contrast("titled.svg")
    assert res["status"] == "PASS", res["issues"]
    assert res["data"]["a11y"]["accessible_name"] == "Search"


def test_a11y_labelledby_broken(ws: Path) -> None:
    write(ws, "lb.svg", f'<svg {NS} viewBox="0 0 24 24" role="img" aria-labelledby="nope"><circle cx="12" cy="12" r="10"/></svg>')
    assert "SVG_A003" in codes(svc.svg_check_a11y_contrast("lb.svg"))


def test_contrast_failures(ws: Path) -> None:
    write(ws, "lowtext.svg", f'<svg {NS} viewBox="0 0 100 30" role="img" aria-label="x"><text x="0" y="20" fill="#aaaaaa">Hello</text></svg>')
    res = svc.svg_check_a11y_contrast("lowtext.svg")
    assert "SVG_A005" in codes(res) and res["status"] == "FAIL"
    write(ws, "lowicon.svg", f'<svg {NS} viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="#cccccc"/></svg>')
    assert "SVG_A007" in codes(svc.svg_check_a11y_contrast("lowicon.svg"))
    write(ws, "okicon.svg", f'<svg {NS} viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="#949494"/></svg>')
    assert svc.svg_check_a11y_contrast("okicon.svg")["status"] == "PASS"
    # large text threshold 3.0
    write(ws, "large.svg", f'<svg {NS} viewBox="0 0 200 40" role="img" aria-label="x"><text x="0" y="30" font-size="30" fill="#949494">Big</text></svg>')
    assert svc.svg_check_a11y_contrast("large.svg")["status"] == "PASS"
    assert "SVG_A006" in codes(svc.svg_check_a11y_contrast("large.svg", level="AAA"))
    # AAA normal text 7:1
    write(ws, "aaa.svg", f'<svg {NS} viewBox="0 0 100 30" role="img" aria-label="x"><text x="0" y="20" fill="#767676">Hello</text></svg>')
    assert svc.svg_check_a11y_contrast("aaa.svg")["status"] == "PASS"
    assert "SVG_A005" in codes(svc.svg_check_a11y_contrast("aaa.svg", level="AAA"))


def test_contrast_background_param_opacity_and_canvas(ws: Path) -> None:
    write(ws, "white.svg", f'<svg {NS} viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="#ffffff"/></svg>')
    assert svc.svg_check_a11y_contrast("white.svg")["status"] == "FAIL"
    assert svc.svg_check_a11y_contrast("white.svg", background="#000000")["status"] == "PASS"
    write(ws, "canvas.svg", f'<svg {NS} viewBox="0 0 24 24" aria-hidden="true"><rect width="24" height="24" fill="#000000"/><circle cx="12" cy="12" r="8" fill="#ffffff"/></svg>')
    r = svc.svg_check_a11y_contrast("canvas.svg")
    assert r["status"] == "PASS" and r["data"]["contrast_summary"]["detected_canvas_bg"] == "#000000"
    write(ws, "op.svg", f'<svg {NS} viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="#000000" opacity="0.2"/></svg>')
    assert "SVG_A007" in codes(svc.svg_check_a11y_contrast("op.svg"))


def test_contrast_current_color_and_gradient(ws: Path) -> None:
    r = svc.svg_check_a11y_contrast("good.svg", decorative=True)
    assert "SVG_A008" in codes(r)
    r = svc.svg_check_a11y_contrast("good.svg", decorative=True, current_color="#000000")
    assert r["data"]["contrast_summary"]["checked_count"] == 2 and r["status"] != "FAIL"
    r = svc.svg_check_a11y_contrast("gradient.svg", decorative=True)
    assert r["data"]["contrast_summary"]["unevaluable_count"] >= 1
    assert not any(c in ("SVG_A005", "SVG_A007") for c in codes(r))


def test_contrast_style_class(ws: Path) -> None:
    write(ws, "cls.svg", f'<svg {NS} viewBox="0 0 24 24" aria-hidden="true"><style>.faint {{ fill: #dddddd; }}</style><rect class="faint" width="10" height="10"/></svg>')
    assert "SVG_A007" in codes(svc.svg_check_a11y_contrast("cls.svg"))


# ------------------------------------------------------------------ batch

def _icon(vb="0 0 24 24", sw="2", cap="round", color="currentColor", extra="") -> str:
    return f'<svg {NS} viewBox="{vb}" fill="none" stroke="{color}" stroke-width="{sw}" stroke-linecap="{cap}" stroke-linejoin="round"><path d="M5 12h14"/>{extra}</svg>\n'


def test_batch_consistent_set(ws: Path) -> None:
    for n in "abc":
        write(ws, f"set/{n}.svg", _icon())
    res = svc.svg_batch_consistency("set")
    check_env(res, "svg_batch_consistency")
    assert res["status"] == "PASS", res["issues"]
    assert res["data"]["scanned"]["files_parsed"] == 3


def test_batch_violations(ws: Path) -> None:
    write(ws, "set/a.svg", _icon(extra='<clipPath id="clip"><rect width="1" height="1"/></clipPath>'))
    write(ws, "set/b.svg", _icon(extra='<clipPath id="clip"><rect width="1" height="1"/></clipPath>'))
    write(ws, "set/c.svg", _icon(vb="0 0 16 16"))
    write(ws, "set/d.svg", _icon(sw="1.5"))
    write(ws, "set/sub/e.svg", _icon(cap="butt", color="#ff0000"))
    res = svc.svg_batch_consistency("set", require_current_color=True)
    cs = codes(res)
    for c in ("SVG_B001", "SVG_B002", "SVG_B003", "SVG_B004", "SVG_B005"):
        assert c in cs, (c, res["issues"])
    assert res["data"]["id_collisions"][0]["id"] == "clip"
    res2 = svc.svg_batch_consistency("set", recursive=False)
    assert res2["data"]["scanned"]["files_total"] == 4


def test_batch_empty_and_bad_file(ws: Path) -> None:
    (ws / "empty").mkdir()
    assert "SVG_B007" in codes(svc.svg_batch_consistency("empty"))
    write(ws, "mix/a.svg", _icon())
    write(ws, "mix/b.svg", "<svg><g></svg>")
    res = svc.svg_batch_consistency("mix")
    assert "SVG_E003" in codes(res) and res["data"]["scanned"]["files_failed"] == 1
