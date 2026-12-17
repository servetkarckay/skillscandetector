# Configuration

Configuration files (4):

- `.gitignore`
- `Cargo.lock`
- `Cargo.toml`
- `src/config.rs`

Environment variable names (values are never read):

| Name | Detail |
|---|---|
| `CARGO_PKG_VERSION` | used in `src/model.rs` |
| `HOME` | used in `src/config.rs` |
| `NO_COLOR` | used in `src/report.rs` |
| `OPENAI_API_KEY` | used in `tests/fixtures/suspicious-skill/scripts/sync.py` |
| `OPENCODE_CONFIG_DIR` | used in `src/main.rs` |
| `SKILLSCANDETECTOR_BIN` | used in `integrations/opencode/plugin/index.ts` |
| `SKILLSCANDETECTOR_CONFIG` | used in `src/config.rs` |
| `SKILLSCANDETECTOR_GATE` | used in `integrations/opencode/plugin/index.ts` |
