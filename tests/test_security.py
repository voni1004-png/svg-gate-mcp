from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from conftest import GOOD_ICON, NS, codes, write
from svg_gate_mcp import service as svc
from svg_gate_mcp.svgmodel import decode_css

BS = chr(92)

READ_TOOLS = [
    ("svg_inspect", svc.svg_inspect, {}),
    ("svg_audit", svc.svg_audit, {}),
    ("svg_optimize_safe", svc.svg_optimize_safe, {}),
    ("svg_check_a11y_contrast", svc.svg_check_a11y_contrast, {}),
]

ATTACKS = {
    "parent_traversal": ("../outside/secret.svg", {"SVG_S002"}),
    "nested_traversal": ("sub/../../outside/secret.svg", {"SVG_S002"}),
    "unc_forward": ("//server/share/secret.svg", {"SVG_S002"}),
    "unc_back": (BS + BS + "server" + BS + "share" + BS + "secret.svg", {"SVG_S002"}),
    "unc_mixed": ("/" + BS + "server/share/secret.svg", {"SVG_S002"}),
    "url_https": ("https://example.invalid/secret.svg", {"SVG_S002"}),
    "url_file": ("file:///etc/passwd", {"SVG_S002"}),
    "home_tilde": ("~/secret.svg", {"SVG_S001"}),
    "reserved_nul": ("NUL.svg", {"SVG_S004"}),
    "reserved_con": ("CON", {"SVG_S004"}),
    "ads_colon": ("good.svg:stream", {"SVG_S002"}),
    "control_char": ("good" + chr(0) + ".svg", {"SVG_S002"}),
    "bidi": ("good" + chr(0x202E) + ".svg", {"SVG_S002"}),
    "trailing_dot": ("good.svg.", {"SVG_S002"}),
    "empty": ("", {"SVG_S002"}),
}


@pytest.mark.parametrize("name", sorted(ATTACKS))
def test_path_attacks_blocked_on_all_tools(ws: Path, name: str) -> None:
    bad, expected = ATTACKS[name]
    for tool, fn, kw in READ_TOOLS:
        r = svc.run_guarded(tool, fn, path=bad, **kw)
        assert r["ok"] is False and r["status"] == "FAIL", (name, tool, r)
        assert set(codes(r)) & expected, (name, tool, codes(r))
        blob = json.dumps(r, ensure_ascii=False)
        assert str(ws) not in blob and "/etc/passwd" not in blob
    r = svc.run_guarded("svg_batch_consistency", svc.svg_batch_consistency, directory=bad)
    assert r["ok"] is False and set(codes(r)) & expected, (name, codes(r))
    r = svc.run_guarded("svg_optimize_safe", svc.svg_optimize_safe, path="good.svg", output_path=bad, dry_run=False)
    assert r["ok"] is False and set(codes(r)) & expected, (name, codes(r))


def test_absolute_outside(ws: Path, tmp_path_factory) -> None:
    other = tmp_path_factory.mktemp("outside")
    (other / "x.svg").write_text(GOOD_ICON)
    for tool, fn, kw in READ_TOOLS:
        r = svc.run_guarded(tool, fn, path=str(other / "x.svg"), **kw)
        assert codes(r) == ["SVG_S001"]
        assert str(other) not in json.dumps(r)


def test_symlinks_blocked(ws: Path) -> None:
    outside = ws.parent / (ws.name + "_outside")
    outside.mkdir(exist_ok=True)
    (outside / "secret.svg").write_text(GOOD_ICON)
    try:
        os.symlink(outside / "secret.svg", ws / "link.svg")
        os.symlink(outside, ws / "linkdir")
        os.symlink(outside / "secret.svg", ws / "outlink.svg")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not supported")
    assert codes(svc.run_guarded("svg_audit", svc.svg_audit, path="link.svg")) == ["SVG_S003"]
    assert codes(svc.run_guarded("svg_audit", svc.svg_audit, path="linkdir/secret.svg")) == ["SVG_S003"]
    r = svc.run_guarded("svg_optimize_safe", svc.svg_optimize_safe, path="good.svg", output_path="outlink.svg", dry_run=False, allow_overwrite=True)
    assert codes(r) == ["SVG_S003"]
    assert (outside / "secret.svg").read_text() == GOOD_ICON
    # batch skips symlinked files instead of following them
    (ws / "bset").mkdir()
    (ws / "bset" / "a.svg").write_text(GOOD_ICON)
    os.symlink(outside / "secret.svg", ws / "bset" / "linked.svg")
    r = svc.svg_batch_consistency("bset")
    assert r["data"]["scanned"]["files_total"] == 1 and r["data"]["scanned"]["skipped_links"] == 1


def test_size_cap(ws: Path, monkeypatch) -> None:
    monkeypatch.setenv("SVG_GATE_MAX_FILE_BYTES", "300")
    write(ws, "big.svg", f'<svg {NS} viewBox="0 0 24 24">' + '<path d="M0 0h1"/>' * 40 + "</svg>")
    for tool, fn, kw in READ_TOOLS:
        assert codes(svc.run_guarded(tool, fn, path="big.svg", **kw)) == ["SVG_S005"]


def test_unsupported_extension(ws: Path) -> None:
    write(ws, "x.txt", GOOD_ICON)
    assert codes(svc.run_guarded("svg_audit", svc.svg_audit, path="x.txt")) == ["SVG_S009"]
    r = svc.run_guarded("svg_optimize_safe", svc.svg_optimize_safe, path="good.svg", output_path="o.txt", dry_run=False)
    assert codes(r) == ["SVG_S009"]


def test_overwrite_protection(ws: Path) -> None:
    write(ws, "taken.svg", "<svg/>")
    r = svc.run_guarded("svg_optimize_safe", svc.svg_optimize_safe, path="good.svg", output_path="taken.svg", dry_run=False)
    assert codes(r) == ["SVG_S006"]
    assert (ws / "taken.svg").read_text() == "<svg/>"
    before = (ws / "good.svg").read_bytes()
    r = svc.run_guarded("svg_optimize_safe", svc.svg_optimize_safe, path="good.svg", dry_run=False)
    assert codes(r) == ["SVG_S006"]
    assert (ws / "good.svg").read_bytes() == before


def test_output_atomic_no_temp(ws: Path) -> None:
    r = svc.svg_optimize_safe("good.svg", output_path="fresh.svg", dry_run=False)
    assert r["data"]["written"] is True
    assert not [p for p in ws.iterdir() if "tmp" in p.name]


def test_element_and_attribute_limits(ws: Path) -> None:
    write(ws, "many.svg", f'<svg {NS} viewBox="0 0 24 24">' + '<path d="M0 0"/>' * 20001 + "</svg>")
    assert codes(svc.run_guarded("svg_audit", svc.svg_audit, path="many.svg")) == ["SVG_S008"]
    attrs = " ".join(f'a{i}="1"' for i in range(130))
    write(ws, "attrs.svg", f'<svg {NS} viewBox="0 0 24 24" {attrs}/>')
    assert codes(svc.run_guarded("svg_audit", svc.svg_audit, path="attrs.svg")) == ["SVG_S008"]


def test_billion_laughs_is_fast(ws: Path) -> None:
    ents = '<!ENTITY a "AAAAAAAAAA">' + "".join(f'<!ENTITY {c} "&{p};&{p};&{p};&{p};&{p};&{p};&{p};&{p};&{p};&{p};">' for p, c in zip("abcdefgh", "bcdefghi"))
    write(ws, "bl.svg", f'<!DOCTYPE svg [{ents}]><svg {NS}>&i;</svg>')
    t0 = time.monotonic()
    r = svc.run_guarded("svg_audit", svc.svg_audit, path="bl.svg")
    assert codes(r) == ["SVG_S007"] and time.monotonic() - t0 < 2


def test_hostile_css_and_paths_linear(ws: Path) -> None:
    payloads = ["\\" * 20000, "/*" * 10000, "url(" * 10000, "@" * 20000]
    t0 = time.monotonic()
    for p in payloads:
        decode_css(p)
    big_d = "M" + "0.123456789 " * 20000
    write(ws, "big.svg", f'<svg {NS} viewBox="0 0 24 24"><path d="{big_d}"/></svg>')
    svc.svg_optimize_safe("big.svg")
    svc.svg_audit("big.svg")
    assert time.monotonic() - t0 < 10
