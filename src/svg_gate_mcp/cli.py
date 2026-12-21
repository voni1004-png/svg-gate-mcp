"""CLI for svg-gate-mcp."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from . import service as svc


def _common(p: argparse.ArgumentParser, strict: bool = True) -> None:
    p.add_argument("--json", action="store_true", help="print the machine-readable JSON envelope")
    p.add_argument("--verbose", action="store_true", help="return more issues")
    p.add_argument("--allow-svgz", action="store_true", help="accept gzip-compressed .svgz input")
    if strict:
        p.add_argument("--strict", action="store_true", help="treat warnings as failures")
    p.add_argument("--allowed-dir", action="append", default=None, help="allowed directory (repeatable; sets SVG_GATE_ALLOWED_DIRS)")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="svg-gate", description="SVG/icon optimization, accessibility and security gate for AI agents.")
    ap.add_argument("--version", action="version", version=f"svg-gate {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("inspect", help="compact summary of an SVG")
    p.add_argument("path")
    _common(p, strict=False)

    p = sub.add_parser("audit", help="security and structure audit")
    p.add_argument("path")
    p.add_argument("--no-data-image", action="store_true", help="warn about embedded raster data: images")
    p.add_argument("--allow-external-refs", action="store_true", help="downgrade external references to warnings")
    p.add_argument("--max-path-commands", type=int, default=500)
    _common(p)

    p = sub.add_parser("optimize", help="safe deterministic optimization (dry run by default)")
    p.add_argument("path")
    p.add_argument("--output", default=None, help="output .svg path")
    p.add_argument("--precision", type=int, default=2)
    p.add_argument("--keep-metadata", action="store_true")
    p.add_argument("--keep-unused-defs", action="store_true")
    p.add_argument("--keep-empty-groups", action="store_true")
    p.add_argument("--strip-unsafe", action="store_true")
    p.add_argument("--write", action="store_true", help="actually write (default is dry run)")
    p.add_argument("--allow-overwrite", action="store_true")
    _common(p, strict=False)

    p = sub.add_parser("a11y", help="accessibility and WCAG contrast check")
    p.add_argument("path")
    p.add_argument("--background", default="#ffffff")
    p.add_argument("--current-color", default=None)
    p.add_argument("--level", default="AA", choices=["AA", "AAA"])
    g = p.add_mutually_exclusive_group()
    g.add_argument("--decorative", dest="decorative", action="store_true", default=None)
    g.add_argument("--meaningful", dest="decorative", action="store_false", default=None)
    _common(p)

    p = sub.add_parser("batch", help="icon folder consistency audit")
    p.add_argument("directory")
    p.add_argument("--no-recursive", action="store_true")
    p.add_argument("--expected-viewbox", default=None)
    p.add_argument("--expected-stroke-width", default=None)
    p.add_argument("--require-current-color", action="store_true")
    p.add_argument("--max-files", type=int, default=500)
    p.add_argument("--json", action="store_true", help="print the machine-readable JSON envelope")
    p.add_argument("--verbose", action="store_true", help="return more issues")
    p.add_argument("--strict", action="store_true", help="treat warnings as failures")
    p.add_argument("--allowed-dir", action="append", default=None, help="allowed directory (repeatable; sets SVG_GATE_ALLOWED_DIRS)")

    sub.add_parser("serve", help="run the MCP stdio server")
    return ap


def _print_human(res: dict) -> None:
    print(f"[{res['status']}] {res['tool']}: {res['summary'].get('headline', '')}")
    for i in res.get("issues", []):
        loc = i.get("location", {})
        where = " ".join(f"{k}={v}" for k, v in loc.items() if v is not None)
        print(f"  - {i['severity'].upper():7} {i['code']} {where} {i['message']}")
    if res.get("next_action"):
        print(f"  next: {res['next_action']}")
    if res.get("truncated"):
        print("  (output truncated; use --verbose or --json)")


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    if a.cmd == "serve":
        from .server import main as serve

        serve()
        return 0
    if a.allowed_dir:
        os.environ["SVG_GATE_ALLOWED_DIRS"] = os.pathsep.join(a.allowed_dir)
    common = {"verbose": a.verbose, "allow_svgz": getattr(a, "allow_svgz", False)}
    strict = getattr(a, "strict", False)
    if a.cmd == "inspect":
        res = svc.run_guarded("svg_inspect", svc.svg_inspect, path=a.path, **common)
    elif a.cmd == "audit":
        res = svc.run_guarded("svg_audit", svc.svg_audit, path=a.path, allow_data_image=not a.no_data_image, allow_external_refs=a.allow_external_refs, max_path_commands=a.max_path_commands, strict=strict, **common)
    elif a.cmd == "optimize":
        res = svc.run_guarded("svg_optimize_safe", svc.svg_optimize_safe, path=a.path, output_path=a.output, precision=a.precision, strip_metadata=not a.keep_metadata, remove_unused_defs=not a.keep_unused_defs, remove_empty_groups=not a.keep_empty_groups, strip_unsafe=a.strip_unsafe, dry_run=not a.write, allow_overwrite=a.allow_overwrite, **common)
    elif a.cmd == "a11y":
        res = svc.run_guarded("svg_check_a11y_contrast", svc.svg_check_a11y_contrast, path=a.path, background=a.background, current_color=a.current_color, level=a.level, decorative=a.decorative, strict=strict, **common)
    else:
        res = svc.run_guarded("svg_batch_consistency", svc.svg_batch_consistency, directory=a.directory, recursive=not a.no_recursive, expected_viewbox=a.expected_viewbox, expected_stroke_width=a.expected_stroke_width, require_current_color=a.require_current_color, max_files=a.max_files, strict=strict, verbose=a.verbose)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        _print_human(res)
    # Exit 3 only when the call itself was rejected (error envelope has empty data).
    if not res.get("ok") and res.get("data") == {} and res.get("issues"):
        return 3
    if res["status"] == "FAIL":
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
