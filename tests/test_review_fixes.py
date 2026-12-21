"""Regression tests for findings from the R2 review."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from conftest import NS, codes, write
from svg_gate_mcp import service as svc
from svg_gate_mcp.service import round_path
from svg_gate_mcp.svgparse import parse_svg_bytes
from svg_gate_mcp.security import SecurityError

XL = 'xmlns:xlink="http://www.w3.org/1999/xlink"'


@pytest.mark.parametrize("content", [
    f'<svg {NS} viewBox="0 0 24 24"><style>rect{{fill:url("javascript:alert(1)")}}</style><rect width="1" height="1"/></svg>',
    f"""<svg {NS} viewBox="0 0 24 24"><rect style="fill:url('javascript:alert(1)')" width="1" height="1"/></svg>""",
    f"""<svg {NS} viewBox="0 0 24 24"><rect fill="url('javascript:alert(1)')" width="1" height="1"/></svg>""",
])
def test_css_url_with_parentheses_detected(ws: Path, content: str) -> None:
    write(ws, "c.svg", content)
    res = svc.svg_audit("c.svg")
    assert "SVG_X003" in codes(res) and res["status"] == "FAIL"


@pytest.mark.parametrize("content", [
    f'<svg {NS} {XL} viewBox="0 0 24 24"><use><set attributeName="xlink:href" to="https://evil.invalid/x.svg#a"/></use></svg>',
    f'<svg {NS} viewBox="0 0 24 24"><g><set attributeName="xml:base" to="https://evil.invalid/"/></g></svg>',
    f'<svg {NS} viewBox="0 0 24 24"><rect width="1" height="1"><set attributeName="fill" to="url(https://evil.invalid/a.svg#g)"/></rect></svg>',
])
def test_smil_prefix_and_external_values(ws: Path, content: str) -> None:
    write(ws, "s.svg", content)
    res = svc.svg_audit("s.svg")
    assert "SVG_X007" in codes(res) and res["status"] == "FAIL"


def test_smil_benign_animation_ok(ws: Path) -> None:
    write(ws, "s.svg", f'<svg {NS} viewBox="0 0 24 24"><rect width="1" height="1"><animate attributeName="opacity" values="0;1" dur="1s"/></rect></svg>')
    assert svc.svg_audit("s.svg")["status"] == "PASS"


@pytest.mark.parametrize("content", [
    f'<svg {NS} {XL} viewBox="0 0 24 24"><a href="#ok" xlink:href="javascript:alert(1)"><text>x</text></a></svg>',
    f'<svg {NS} viewBox="0 0 24 24"><style>rect{{fill:url("https://evil.invalid/x")}}</style><rect width="1" height="1"/></svg>',
    f'<svg {NS} viewBox="0 0 24 24"><?xml-stylesheet href="https://evil.invalid/x.css"?><path d="M0 0h1"/></svg>',
    f'<svg {NS} viewBox="0 0 24 24"><style>rect{{fill:url("javascript:alert(1)")}}</style><rect width="1" height="1"/></svg>',
    f'<svg {NS} viewBox="0 0 24 24" onload="x()"><script>alert(1)</script><foreignObject/><path d="M0 0h1"/></svg>',
])
def test_strip_unsafe_leaves_no_security_errors(ws: Path, content: str) -> None:
    write(ws, "u.svg", content)
    res = svc.svg_optimize_safe("u.svg", strip_unsafe=True, output_path="u.out.svg", dry_run=False)
    assert res["data"]["written"] is True, res
    after = svc.svg_audit("u.out.svg")
    assert not [c for c in codes(after) if c.startswith("SVG_X") and c != "SVG_X009"], after["issues"]
    txt = (ws / "u.out.svg").read_text()
    assert "javascript" not in txt and "evil.invalid" not in txt and "<script" not in txt


def test_unterminated_comment_scan_is_linear() -> None:
    t0 = time.monotonic()
    for n in (40000, 500000):
        try:
            parse_svg_bytes(("<!--" * n).encode())
        except SecurityError:
            pass
        try:
            parse_svg_bytes(("<![CDATA[" * n).encode())
        except SecurityError:
            pass
    assert time.monotonic() - t0 < 5


@pytest.mark.parametrize("d,expect", [
    ("M0 0a4 4 0 014 4 4 4 0 01-4 4", "M0 0a4 4 0 0 1 4 4 4 4 0 0 1-4 4"),
    ("M1.5e-3 .5", "M1.5e-3 .5"),
    ("M0 0a5 5 0 11 5 5", "M0 0a5 5 0 1 1 5 5"),
])
def test_round_path_arc_flags_and_exponents(d: str, expect: str) -> None:
    assert round_path(d, 2) == expect


def test_optimize_viewbox_decimals_and_utf16(ws: Path) -> None:
    write(ws, "v.svg", f'<svg {NS} viewBox="0 0 24.125 24.125"><path d="M0 0h1"/></svg>')
    assert svc.run_guarded("o", svc.svg_optimize_safe, path="v.svg")["status"] == "PASS"
    write(ws, "u.svg", f'<?xml version="1.0" encoding="utf-16"?><svg {NS} viewBox="0 0 24 24"><path d="M0 0h1.23456"/></svg>'.encode("utf-16"))
    r = svc.run_guarded("o", svc.svg_optimize_safe, path="u.svg", output_path="u.out.svg", dry_run=False)
    assert r["data"]["written"] is True, r
    assert 'encoding="UTF-8"' in (ws / "u.out.svg").read_text(encoding="utf-8")


def test_optimize_external_ref_warns_when_kept(ws: Path) -> None:
    write(ws, "e.svg", f'<svg {NS} viewBox="0 0 24 24"><image href="https://evil.invalid/a.png" width="1" height="1"/></svg>')
    assert "SVG_O003" in codes(svc.svg_optimize_safe("e.svg"))


def test_dry_run_output_extension_checked(ws: Path) -> None:
    r = svc.run_guarded("o", svc.svg_optimize_safe, path="good.svg", output_path="x.txt")
    assert codes(r) == ["SVG_S009"]


def test_lowercase_viewbox_and_nested_defs(ws: Path) -> None:
    write(ws, "lv.svg", f'<svg {NS} viewbox="0 0 24 24"><path d="M0 0h1"/></svg>')
    assert "SVG_M001" in codes(svc.svg_audit("lv.svg"))
    write(ws, "nd.svg", f'<svg {NS} viewBox="0 0 24 24"><g><defs><clipPath id="zz"><rect width="1" height="1"/></clipPath></defs></g><path d="M0 0h1"/></svg>')
    assert "SVG_M004" in codes(svc.svg_audit("nd.svg"))


def test_inspect_reads_style_block(ws: Path) -> None:
    write(ws, "st.svg", f'<svg {NS} viewBox="0 0 24 24"><style>.a{{fill:#ff0000;stroke:rgb(0,0,255)}}</style><path class="a" d="M0 0h1"/></svg>')
    assert svc.svg_inspect("st.svg")["data"]["colors"]["palette"] == ["#ff0000", "#0000ff"]


def test_a11y_use_tspan_stroke_width_canvas(ws: Path) -> None:
    write(ws, "use.svg", f'<svg {NS} viewBox="0 0 24 24" aria-hidden="true"><defs><circle id="c" cx="12" cy="12" r="8" fill="#eeeeee"/></defs><use href="#c"/></svg>')
    assert "SVG_A007" in codes(svc.svg_check_a11y_contrast("use.svg"))
    write(ws, "ts.svg", f'<svg {NS} viewBox="0 0 100 30" role="img" aria-label="Hi"><text x="0" y="20" fill="#aaaaaa"><tspan fill="#111111">Hi</tspan></text></svg>')
    assert svc.svg_check_a11y_contrast("ts.svg")["status"] == "PASS"
    write(ws, "sw.svg", f'<svg {NS} viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8" fill="#111111" stroke="#cccccc" stroke-width="0"/></svg>')
    assert svc.svg_check_a11y_contrast("sw.svg")["status"] == "PASS"
    write(ws, "cv.svg", f'<svg {NS} viewBox="0 0 24 24" aria-hidden="true"><rect x="100" y="100" width="24" height="24" fill="#000000"/><circle cx="12" cy="12" r="8" fill="#ffffff"/></svg>')
    r = svc.svg_check_a11y_contrast("cv.svg")
    assert r["data"]["contrast_summary"]["detected_canvas_bg"] is None and "SVG_A007" in codes(r)


def test_batch_ignores_clip_defs_colors(ws: Path) -> None:
    fig = f'<svg {NS} viewBox="0 0 24 24"><defs><clipPath id="c_a"><rect width="24" height="24" fill="#ffffff"/></clipPath></defs><path fill="none" stroke="currentColor" stroke-width="2" d="M5 12h14" clip-path="url(#c_a)"/></svg>'
    for n in "ab":
        write(ws, f"bs/{n}.svg", fig)
    res = svc.svg_batch_consistency("bs", require_current_color=True)
    assert "SVG_B004" not in codes(res) and "SVG_B006" not in codes(res)


def test_batch_expected_stroke_width_validation(ws: Path) -> None:
    write(ws, "bs/a.svg", f'<svg {NS} viewBox="0 0 24 24"><path d="M0 0h1"/></svg>')
    for bad in ("nan", "-1", "inf"):
        assert codes(svc.run_guarded("b", svc.svg_batch_consistency, directory="bs", expected_stroke_width=bad)) == ["SVG_E005"]


def test_cli_exit_codes_after_review(ws: Path) -> None:
    import os, subprocess, sys
    env = dict(os.environ)
    env["SVG_GATE_ALLOWED_DIRS"] = str(ws)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    write(ws, "mix/a.svg", f'<svg {NS} viewBox="0 0 24 24"><path d="M0 0h1"/></svg>')
    write(ws, "mix/b.svg", "<svg><g></svg>")
    p = subprocess.run([sys.executable, "-m", "svg_gate_mcp.cli", "batch", "mix", "--json"], cwd=ws, env=env, capture_output=True, text=True)
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr)


def test_rounding_runs_when_empty_groups_kept(ws: Path) -> None:
    write(ws, "num.svg", f'<svg {NS} viewBox="0 0 24 24"><path d="M 1.23456 2.34567 L 3.45678 4.56789" transform="translate(1.234567, 2.345678)"/></svg>')
    a = svc.svg_optimize_safe("num.svg", remove_empty_groups=True)["data"]["removed"]["rounded_values"]
    b = svc.svg_optimize_safe("num.svg", remove_empty_groups=False)["data"]["removed"]["rounded_values"]
    assert a == b == 2


def test_use_target_paint_overrides_inherited(ws: Path) -> None:
    write(ws, "use2.svg", f'<svg {NS} viewBox="0 0 24 24" aria-hidden="true" fill="#111111"><defs><circle id="c" cx="12" cy="12" r="8" fill="#eeeeee"/></defs><use href="#c"/></svg>')
    assert "SVG_A007" in codes(svc.svg_check_a11y_contrast("use2.svg"))
    write(ws, "use3.svg", f'<svg {NS} viewBox="0 0 24 24" aria-hidden="true" fill="#eeeeee"><defs><circle id="c" cx="12" cy="12" r="8"/></defs><use href="#c" fill="#111111"/></svg>')
    assert svc.svg_check_a11y_contrast("use3.svg")["status"] == "PASS"
