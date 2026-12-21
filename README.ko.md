# svg-gate-mcp
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-svg-gate-mcp-eca74a11/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-svg-gate-mcp-eca74a11)


[English README](README.md)

**AI 에이전트를 위한 SVG·아이콘 에셋 게이트.** SVG의 보안 문제(스크립트, 이벤트 핸들러, `javascript:` URI, `foreignObject`, 외부 참조, XXE/DOCTYPE), 구조 결함(`viewBox` 누락, 중복 ID, 깨진 `url(#id)` 참조, 미사용 `defs`, 빈 그룹, 에디터 잔재), 접근성 이름과 WCAG 2.1 색 대비를 점검하고, 아이콘 폴더의 일관성을 확인하며, SVG를 안전하고 결정론적으로 최적화합니다.

## AI 에이전트용 즉시 실행 (GitHub)

```bash
uvx --from git+https://github.com/voni1004-png/svg-gate-mcp.git svg-gate-mcp     # MCP 서버 (stdio)
uvx --from git+https://github.com/voni1004-png/svg-gate-mcp.git svg-gate audit icons/home.svg --json
```

에이전트 메타데이터: [`llms.txt`](llms.txt), [`skills/svg-gate/SKILL.md`](skills/svg-gate/SKILL.md), [`server.json`](server.json), [`smithery.yaml`](smithery.yaml), [`mcp.json`](mcp.json), [`.mcp.json`](.mcp.json).

## MCP 툴 (5종)

| 툴 | 설명 |
| :--- | :--- |
| `svg_inspect` | 파일 크기, `viewBox`/크기, 요소 수, 경로 복잡도, 색상 팔레트, 폰트, 참조, 네임스페이스, ID를 저토큰 JSON으로 요약 (원본 SVG 전문 미출력) |
| `svg_audit` | 보안 결함(XSS·외부 참조·XXE 차단)과 구조 결함 감사 |
| `svg_optimize_safe` | 외형을 유지하는 결정론적 최적화. `dry_run=true` 기본, 덮어쓰기는 `allow_overwrite=true` 필요, 원자적 쓰기와 재파싱 무결성 검증 |
| `svg_check_a11y_contrast` | 접근성 속성 점검 및 WCAG 2.1 대비비 계산 (일반 텍스트 AA 4.5:1, 큰 텍스트·UI 그래픽 3:1, AAA 7:1) |
| `svg_batch_consistency` | 아이콘 폴더의 `viewBox`, `stroke-width`, linecap/linejoin, `currentColor`, 파일 간 ID 충돌 일괄 감사 |

## 응답 형식

모든 툴은 `schema_version`, `ok`, `tool`, `status`(`PASS`/`WARN`/`FAIL`), `summary`, `issues[]`, `data`, `next_action`, `truncated`를 담은 JSON을 반환합니다.

## 보안 기본값

- 경로는 `SVG_GATE_ALLOWED_DIRS`(기본: 현재 작업 폴더) 안으로 제한되며 `..`, 심볼릭 링크, UNC, URL, 예약어 등을 차단합니다.
- 파일 크기 상한 5 MiB, DOCTYPE/ENTITY는 파싱 전에 차단, XML 깊이 64·요소 20,000개 제한.
- 오류 메시지에 절대 경로를 포함하지 않습니다.

## 범위

v0.1.0은 래스터 렌더링 없는 정적 분석입니다. 겹치는 도형, 필터, 마스크, 그라데이션의 실제 픽셀 대비는 시뮬레이션하지 않습니다. 순수 Python이며 `mcp` SDK 외 의존성과 시스템 바이너리가 없습니다.

## 라이선스

MIT
