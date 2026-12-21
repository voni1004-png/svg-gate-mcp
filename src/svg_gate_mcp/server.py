"""MCP stdio server for svg-gate-mcp."""

from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from . import service as svc

mcp = FastMCP("svg-gate-mcp")


def _dump(res: dict) -> str:
    return json.dumps(res, ensure_ascii=False)


@mcp.tool()
def svg_inspect(path: str, allow_svgz: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Summarize an SVG file as compact JSON: byte size, viewBox/width/height, element counts, path complexity, color palette, fonts, internal/external references, namespaces and ids. Never dumps the raw SVG source."""
    return _dump(svc.run_guarded("svg_inspect", svc.svg_inspect, path=path, allow_svgz=allow_svgz, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def svg_audit(path: str, allow_data_image: bool = True, allow_external_refs: bool = False, allow_svgz: bool = False, max_path_commands: int = 500, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Audit an SVG for security defects (script, on* handlers, javascript:/data:text/html URIs, foreignObject, external references, xml:base, SMIL href animation, dangerous CSS, DOCTYPE/ENTITY XXE which is blocked before parsing) and structure defects (missing viewBox, duplicate ids, broken url(#id) references, unused defs, empty groups, non-responsive sizing, editor metadata)."""
    return _dump(svc.run_guarded("svg_audit", svc.svg_audit, path=path, allow_data_image=allow_data_image, allow_external_refs=allow_external_refs, allow_svgz=allow_svgz, max_path_commands=max_path_commands, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def svg_optimize_safe(path: str, output_path: str | None = None, precision: int = 2, strip_metadata: bool = True, preserve_license_comments: bool = True, remove_unused_defs: bool = True, remove_empty_groups: bool = True, strip_unsafe: bool = False, dry_run: bool = True, allow_overwrite: bool = False, allow_svgz: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Deterministically optimize an SVG without changing its appearance: drop comments (license comments kept), editor metadata (inkscape/sodipodi/adobe), empty groups and unused defs, round numeric precision, optionally strip unsafe content. dry_run=true by default; writing over an existing file needs allow_overwrite=true; writes are atomic and the output is re-parsed and integrity-checked."""
    return _dump(svc.run_guarded("svg_optimize_safe", svc.svg_optimize_safe, path=path, output_path=output_path, precision=precision, strip_metadata=strip_metadata, preserve_license_comments=preserve_license_comments, remove_unused_defs=remove_unused_defs, remove_empty_groups=remove_empty_groups, strip_unsafe=strip_unsafe, dry_run=dry_run, allow_overwrite=allow_overwrite, allow_svgz=allow_svgz, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def svg_check_a11y_contrast(path: str, background: str = "#ffffff", current_color: str | None = None, level: str = "AA", decorative: bool | None = None, detect_canvas_bg: bool = True, strict: bool = False, allow_svgz: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Check SVG accessibility (role="img", <title>, aria-label/aria-labelledby, decorative aria-hidden="true") and compute WCAG 2.1 contrast ratios of fills/strokes against the background (AA 4.5:1 normal text, 3:1 large text and UI graphics, AAA 7:1)."""
    return _dump(svc.run_guarded("svg_check_a11y_contrast", svc.svg_check_a11y_contrast, path=path, background=background, current_color=current_color, level=level, decorative=decorative, detect_canvas_bg=detect_canvas_bg, strict=strict, allow_svgz=allow_svgz, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def svg_batch_consistency(directory: str, recursive: bool = True, expected_viewbox: str | None = None, expected_stroke_width: str | float | None = None, require_current_color: bool = False, max_files: int = 500, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Audit a folder of SVG icons for consistent viewBox, stroke-width, stroke-linecap/linejoin, currentColor usage, mixed outline/solid styles, and ids reused across files (collision risk when inlined as a sprite)."""
    return _dump(svc.run_guarded("svg_batch_consistency", svc.svg_batch_consistency, directory=directory, recursive=recursive, expected_viewbox=expected_viewbox, expected_stroke_width=expected_stroke_width, require_current_color=require_current_color, max_files=max_files, strict=strict, verbose=verbose, max_issues=max_issues))


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
