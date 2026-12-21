"""Real MCP stdio client-server end-to-end tests for svg-gate-mcp."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from conftest import NS, codes, write

TOOLS = ["svg_audit", "svg_batch_consistency", "svg_check_a11y_contrast", "svg_inspect", "svg_optimize_safe"]


def _payload(result) -> dict:
    if getattr(result, "structuredContent", None):
        sc = result.structuredContent
        if isinstance(sc, dict) and "result" in sc and isinstance(sc["result"], str):
            return json.loads(sc["result"])
    return json.loads(result.content[0].text)


def test_mcp_stdio_all_5_tools_e2e(ws: Path) -> None:
    write(ws, "bad.svg", f'<svg {NS} width="24" height="24"><script>alert(1)</script><circle id="c" r="1"/><circle id="c" r="2"/></svg>')
    write(ws, "low.svg", f'<svg {NS} viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="#cccccc"/></svg>')
    for n in ("a", "b"):
        write(ws, f"icons/{n}.svg", (ws / "good.svg").read_text())
    write(ws, "icons/c.svg", (ws / "good.svg").read_text().replace("0 0 24 24", "0 0 16 16"))

    async def _run() -> None:
        env = dict(os.environ)
        env["SVG_GATE_ALLOWED_DIRS"] = str(ws)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        params = StdioServerParameters(command=sys.executable, args=["-m", "svg_gate_mcp"], env=env, cwd=str(ws))
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert sorted(t.name for t in tools.tools) == TOOLS
                for t in tools.tools:
                    assert t.description and t.inputSchema

                res = _payload(await session.call_tool("svg_inspect", {"path": "good.svg"}))
                assert res["status"] == "PASS" and res["data"]["counts"]["paths"] == 2
                res = _payload(await session.call_tool("svg_audit", {"path": "good.svg"}))
                assert res["status"] == "PASS", res
                res = _payload(await session.call_tool("svg_audit", {"path": "bad.svg"}))
                assert res["status"] == "FAIL"
                assert {"SVG_X001", "SVG_M001", "SVG_M002"} <= set(codes(res))
                res = _payload(await session.call_tool("svg_optimize_safe", {"path": "good.svg"}))
                assert res["data"]["dry_run"] is True and not (ws / "good.opt.svg").exists()
                res = _payload(await session.call_tool("svg_optimize_safe", {"path": "bad.svg", "strip_unsafe": True, "output_path": "bad.clean.svg", "dry_run": False}))
                assert res["data"]["written"] is True and "<script" not in (ws / "bad.clean.svg").read_text()
                res = _payload(await session.call_tool("svg_check_a11y_contrast", {"path": "low.svg"}))
                assert "SVG_A007" in codes(res)
                res = _payload(await session.call_tool("svg_check_a11y_contrast", {"path": "titled.svg"}))
                assert res["status"] == "PASS", res
                res = _payload(await session.call_tool("svg_batch_consistency", {"directory": "icons"}))
                assert "SVG_B001" in codes(res)
                res = _payload(await session.call_tool("svg_audit", {"path": "../good.svg"}))
                assert res["ok"] is False and codes(res) == ["SVG_S002"]

    import asyncio

    asyncio.run(_run())


def test_cli_exit_codes_and_json(ws: Path) -> None:
    env = dict(os.environ)
    env["SVG_GATE_ALLOWED_DIRS"] = str(ws)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    write(ws, "bad.svg", f'<svg {NS} width="24" height="24"><path d="M0 0h1"/></svg>')

    def run(*args):
        return subprocess.run([sys.executable, "-m", "svg_gate_mcp.cli", *args], cwd=ws, env=env, capture_output=True, text=True)

    p = run("audit", "good.svg", "--json")
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["status"] == "PASS"
    p = run("audit", "bad.svg", "--json")
    assert p.returncode == 2
    p = run("audit", "../x.svg", "--json")
    assert p.returncode == 3
    p = run("optimize", "good.svg", "--json")
    assert json.loads(p.stdout)["data"]["dry_run"] is True
    p = run("inspect", "good.svg")
    assert p.returncode == 0 and "[PASS]" in p.stdout
    p = run("a11y", "titled.svg", "--json")
    assert json.loads(p.stdout)["status"] == "PASS"
    p = run("--version")
    assert "0.1.0" in p.stdout
