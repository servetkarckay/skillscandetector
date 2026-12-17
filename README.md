# SkillScanDetector

Security scanner for AI agent skills, MCP servers and OpenCode configuration: static rules, decoding tricks, archive-safe input, explainable findings.

## Features

- Scans skill directories, files and archives (safe extraction, no path traversal).
- Rule engine over SKILL.md, scripts and config: prompt-injection patterns (including multilingual), hidden/encoded payloads (decode rules), dangerous shell/file operations.
- `baseline` to accept known findings, `rules` to list them, `explain` for a finding's rationale.
- Text and JSON output; `--fail-on` thresholds for CI.
- `install` for OpenCode integration; config discovery
  (`skillscandetector.toml` in the current directory or
  `~/.config/opencode/`).

## CLI

```bash
skillscandetector scan <target> [--format json|text] [--fail-on never|low|medium|high|critical]
skillscandetector baseline <target>
skillscandetector rules
skillscandetector explain <rule>
skillscandetector install
skillscandetector version
```

## Install

```bash
cd /root/skillscandetector
./install.sh
```

Installs the binary to `~/.config/opencode/bin/skillscandetector` and registers the
OpenCode integration. Configuration comes from `skillscandetector.toml` (project
directory or `~/.config/opencode/`); override with `SKILLSCANDETECTOR_CONFIG`.

`/rubigo-scan`-style workflows call the scan tool with JSON output; helper
scripts are the usual false-positive source, so findings distinguish
generic code patterns in scripts from findings in SKILL.md itself.

## Development

```bash
cargo test --offline
cargo build --release --offline
./tests/smoke.sh
```

## License

MIT. See `LICENSE` and `NOTICE`.
