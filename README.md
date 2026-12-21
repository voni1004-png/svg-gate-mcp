<!-- mcp-name: io.github.voni1004-png/svg-gate-mcp -->
# svg-gate-mcp

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-svg-gate-mcp-eca74a11/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-svg-gate-mcp-eca74a11)

[![svg-gate-mcp on Glama](https://glama.ai/mcp/servers/voni1004-png/svg-gate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/voni1004-png/svg-gate-mcp)

**SVG and icon asset gate for AI agents.** Audit SVG files for security problems (scripts, event handlers, `javascript:` URIs, `foreignObject`, external references, XXE/DOCTYPE), structural defects (missing `viewBox`, duplicate ids, broken `url(#id)` references, unused `defs`, empty groups, editor leftovers), accessibility names and WCAG 2.1 color contrast, check icon-set consistency across a folder, and optimize SVGs safely and deterministically.

Design and front-end agents often paste whole SVG sources into context, miss active content hidden behind entity or CSS obfuscation, or "clean up" SVGs in ways that break references. `svg-gate-mcp` parses SVG locally with a hardened standard-library XML parser (DOCTYPE and entity declarations are rejected before parsing) and returns compact PASS/WARN/FAIL findings with element locations and fix hints, never the raw SVG dump.

## For AI Agents (Instant Run via GitHub)

```bash
# Works before PyPI publication. No clone, no build step.
uvx --from git+https://github.com/voni1004-png/svg-gate-mcp.git svg-gate-mcp     # MCP server (stdio)
uvx --from git+https://github.com/voni1004-png/svg-gate-mcp.git svg-gate audit icons/home.svg --json
```

Agent metadata: [`llms.txt`](llms.txt), [`skills/svg-gate/SKILL.md`](skills/svg-gate/SKILL.md), [`server.json`](server.json) (`io.github.voni1004-png/svg-gate-mcp`), [`smithery.yaml`](smithery.yaml), [`mcp.json`](mcp.json), [`.mcp.json`](.mcp.json).

```json
{
  "mcpServers": {
    "svg-gate": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/voni1004-png/svg-gate-mcp.git", "svg-gate-mcp"],
      "env": { "SVG_GATE_ALLOWED_DIRS": "/absolute/path/to/project" }
    }
  }
}
```

## Recommended agent loop

`svg_inspect` -> `svg_audit` -> fix or `svg_optimize_safe` (dry run, then write) -> `svg_check_a11y_contrast` -> `svg_batch_consistency` (icon folders) -> `svg_audit` again.

## MCP Tools (5)

| Tool | Purpose |
| :--- | :--- |
| `svg_inspect` | Compact summary: byte size, encoding, `viewBox`/`width`/`height`, element counts by tag, path complexity, color palette, `currentColor` use, fonts, internal/external references, namespaces, ids. Never dumps the SVG source. |
| `svg_audit` | Security: `<script>`, `on*` handlers, `javascript:`/`vbscript:`/`data:text/html`/`data:image/svg+xml` URIs (including entity, whitespace and case obfuscation), `foreignObject` and HTML embeds, external `href`/`url()`, `xml:base`, SMIL animations of `href`/`on*`, `@import`/`expression()`, `xml-stylesheet`. Structure: missing/invalid `viewBox`, duplicate ids, broken internal references, unused `defs`, empty groups, aspect-ratio mismatch, editor metadata, complex paths, text/font dependence. DOCTYPE/ENTITY input is blocked before parsing. |
| `svg_optimize_safe` | Deterministic optimization that keeps appearance: removes comments (license comments kept), Inkscape/Sodipodi/Adobe metadata, empty groups and unreferenced `defs`, rounds numeric precision (arc flags preserved, nonzero values never rounded to zero). `strip_unsafe=true` removes detected unsafe content. `dry_run=true` by default; overwriting needs `allow_overwrite=true`; writes are atomic and the result is re-parsed and integrity-checked (viewBox, references, accessibility names). |
| `svg_check_a11y_contrast` | Accessibility: `role="img"`, `<title>`, `aria-label`, `aria-labelledby` (target must exist) or decorative `aria-hidden="true"`. Contrast: WCAG 2.1 relative luminance, fills/strokes (including `style`, simple CSS class rules, inherited values, opacity compositing, optional canvas background detection) against the background. Thresholds: normal text AA 4.5:1 / AAA 7:1, large text 3:1 / 4.5:1, UI graphics 3:1. Gradients, patterns and unresolved `currentColor` are reported as not evaluable instead of failing. |
| `svg_batch_consistency` | Folder audit of icon sets: `viewBox`, `stroke-width`, `stroke-linecap`/`stroke-linejoin` against the most common value (or an expected value), `currentColor` policy, mixed outline/solid styles, and ids reused across files (collision risk when inlined together). |

## CLI

```bash
svg-gate inspect icons/home.svg --json
svg-gate audit icons/home.svg --json
svg-gate optimize icons/home.svg --json                          # dry run
svg-gate optimize icons/home.svg --output icons/home.min.svg --write --json
svg-gate a11y icons/home.svg --background "#ffffff" --level AA --decorative --json
svg-gate batch icons/ --require-current-color --json
svg-gate serve                                                   # MCP stdio server
```

Exit codes: `0` PASS/WARN, `2` FAIL, `3` security block or input error.

## Response format

Every tool returns JSON with `schema_version`, `ok`, `tool`, `status` (`PASS`/`WARN`/`FAIL`), `summary`, `issues[]` (`code`, `severity`, `location{file,element,attribute}`, `message`, `fix_hint`), `data`, `next_action`, `truncated`. Lists are capped at 20 entries by default (200 with `verbose=true`).

Code families: `SVG_S0xx` security blocks (paths, size, DOCTYPE/XXE, limits), `SVG_E0xx` input/parse errors, `SVG_X0xx` SVG active-content findings, `SVG_M0xx` structure, `SVG_A0xx` accessibility and contrast, `SVG_B0xx` icon-set consistency, `SVG_O0xx` optimization notices.

## Security defaults

- Paths are confined to `SVG_GATE_ALLOWED_DIRS` (default: current working directory). `..`, symbolic links/junctions, UNC paths, URLs, `~`, Windows reserved names, NTFS ADS colons and control characters are rejected.
- Size cap: 5 MiB per file (`SVG_GATE_MAX_FILE_BYTES`); SVGZ only with `allow_svgz=true` and bounded decompression.
- DOCTYPE, ENTITY and external DTD declarations are rejected before parsing (XXE / billion laughs), including UTF-16/UTF-32 encoded files; XML nesting depth 64, 20,000 elements, 128 attributes per element.
- Symlinked files inside scanned folders are skipped.
- Error messages never include absolute host paths.
- Only `.svg` and `.svgz` files are accepted.

## Scope and limitations

v0.1.0 is static analysis without raster rendering. Contrast uses declared paints; overlapping shapes, filters, masks and gradients are not simulated. CSS support covers type, class and id selectors (with descendant combinators) in `<style>`; other selectors are ignored for style resolution. Pure Python; only the `mcp` SDK is required, no system binaries.

## License

MIT
