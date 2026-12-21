from __future__ import annotations

from pathlib import Path

import pytest

NS = 'xmlns="http://www.w3.org/2000/svg"'

GOOD_ICON = f'<svg {NS} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>\n'
GOOD_SOLID = f'<svg {NS} viewBox="0 0 24 24" fill="#1f2937"><circle cx="12" cy="12" r="10"/></svg>\n'
GOOD_TITLED = f'<svg {NS} viewBox="0 0 24 24" role="img" aria-labelledby="t1"><title id="t1">Search</title><circle cx="11" cy="11" r="7" fill="none" stroke="#111827" stroke-width="2"/></svg>\n'
GOOD_GRADIENT = f'<svg {NS} viewBox="0 0 24 24"><defs><linearGradient id="g"><stop offset="0" stop-color="#000"/><stop offset="1" stop-color="#333"/></linearGradient></defs><rect width="24" height="24" fill="url(#g)"/><use href="#g" opacity="0"/></svg>\n'


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("SVG_GATE_ALLOWED_DIRS", str(tmp_path))
    (tmp_path / "good.svg").write_text(GOOD_ICON, encoding="utf-8")
    (tmp_path / "solid.svg").write_text(GOOD_SOLID, encoding="utf-8")
    (tmp_path / "titled.svg").write_text(GOOD_TITLED, encoding="utf-8")
    (tmp_path / "gradient.svg").write_text(GOOD_GRADIENT, encoding="utf-8")
    return tmp_path


def write(ws: Path, name: str, content: str | bytes) -> Path:
    p = ws / name
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        p.write_bytes(content)
    else:
        p.write_text(content, encoding="utf-8")
    return p


def codes(res: dict) -> list[str]:
    return [i["code"] for i in res["issues"]]
