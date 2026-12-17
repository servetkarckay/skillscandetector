# Architecture

## Architecture summary

- Modules: 23 across 3 language group(s)
- Layer `integrations`: 1 module(s) [TypeScript]
- Layer `src`: 19 module(s) [Rust]
- Layer `tests`: 3 module(s) [Python]
- Import edges: external=40, local=36, std=39, unresolved=85
- External services: requests (http-client)
- HTTP routes: 0 (0 verified, 0 inferred)
- Layers are derived from directory structure and imports; nothing is assumed that the code does not show.

> Status: `inferred` (medium) - id `architecture-summary`
> Sources: `integrations/opencode/plugin/index.ts`, `src/archive.rs`, `src/baseline.rs`, `src/config.rs`, `src/input.rs`, `src/main.rs`, `src/model.rs`, `src/report.rs`, `src/rules/all.rs`, `src/rules/catalog.rs`, `src/rules/code.rs`, `src/rules/decode.rs`, `src/rules/explain.rs`, `src/rules/instructions.rs`, `src/rules/manifest.rs`, `src/rules/mcp.rs`, `src/rules/mod.rs`, `src/rules/unicode.rs`, `src/scan.rs`, `src/score.rs`, `tests/fixtures/borderline-safe/scripts/check.py`, `tests/fixtures/safe-skill/scripts/format.py`, `tests/fixtures/suspicious-skill/scripts/sync.py`

```mermaid
flowchart LR
  integrations["integrations (3 files)"]
  src["src (19 files)"]
  tests["tests (15 files)"]
```
