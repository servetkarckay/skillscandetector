#!/usr/bin/env bash
# Build SkillScanDetector and install the Rust binary, OpenCode plugin,
# command, skill and default configuration into the global OpenCode config.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPENCODE_CONFIG="${OPENCODE_CONFIG_DIR:-$HOME/.config/opencode}"

echo "[1/5] Building skillscandetector (release)..."
cargo build --release --manifest-path "$REPO/Cargo.toml"

echo "[2/5] Installing binary to $OPENCODE_CONFIG/bin"
mkdir -p "$OPENCODE_CONFIG/bin"
install -m 755 "$REPO/target/release/skillscandetector" "$OPENCODE_CONFIG/bin/skillscandetector"

echo "[3/5] Installing OpenCode plugin, command and skill"
mkdir -p "$OPENCODE_CONFIG/skillscandetector/plugin" \
         "$OPENCODE_CONFIG/commands" \
         "$OPENCODE_CONFIG/skills/skillscandetector-audit"
install -m 644 "$REPO/integrations/opencode/plugin/index.ts" \
    "$OPENCODE_CONFIG/skillscandetector/plugin/index.ts"
install -m 644 "$REPO/integrations/opencode/commands/skillscandetector.md" \
    "$OPENCODE_CONFIG/commands/skillscandetector.md"
install -m 644 "$REPO/integrations/opencode/skills/skillscandetector-audit/SKILL.md" \
    "$OPENCODE_CONFIG/skills/skillscandetector-audit/SKILL.md"

echo "[4/5] Installing default configuration (if missing)"
if [ ! -f "$OPENCODE_CONFIG/skillscandetector.toml" ]; then
  cat > "$OPENCODE_CONFIG/skillscandetector.toml" <<'TOML'
[scan]
max_file_bytes = 1048576
max_files = 5000
max_total_bytes = 52428800
max_skills = 32
ignore = []
include_hidden = false

[policy]
fail_on = "high"
gate = true
show_suppressed = false

[rules]
disable = []
TOML
fi

# Older versions shipped a report language setting; the scanner is English-only now.
if [ -f "$OPENCODE_CONFIG/skillscandetector.toml" ]; then
  sed -i '/^[[:space:]]*language[[:space:]]*=/d' "$OPENCODE_CONFIG/skillscandetector.toml"
fi

echo "[5/5] Registering plugin in $OPENCODE_CONFIG/opencode.json"
"$OPENCODE_CONFIG/bin/skillscandetector" install --config-dir "$OPENCODE_CONFIG"

echo "Done. Try: skillscandetector scan .  or  /skillscandetector ."
