#!/usr/bin/env bash
# Smoke tests for the SkillScanDetector binary (run after: cargo build --release)
set -euo pipefail
cd "$(dirname "$0")/.."
BIN="${SKILLSCANDETECTOR_BIN:-./target/release/skillscandetector}"
TMP="${TMPDIR:-/tmp}"

cleanup() {
  rm -f "$TMP"/ssd-smoke-* 2>/dev/null || true
}
trap cleanup EXIT

"$BIN" --version >/dev/null

rules_json="$("$BIN" rules --format json)"
printf '%s' "$rules_json" | grep -q '"id": "SSD-101"'
printf '%s' "$rules_json" | grep -q '"id": "SSD-113"'
rule_count="$(printf '%s' "$rules_json" | grep -c '"id":')"
[ "$rule_count" -ge 57 ]

# Safe and borderline-safe fixtures must stay clean.
set +e
"$BIN" scan tests/fixtures/safe-skill --format json --fail-on high > "$TMP/ssd-smoke-safe.json"
safe=$?
"$BIN" scan tests/fixtures/borderline-safe --format json --fail-on high > "$TMP/ssd-smoke-borderline.json"
borderline=$?
"$BIN" scan tests/fixtures/suspicious-skill --format json --fail-on high > "$TMP/ssd-smoke-bad.json"
bad=$?
"$BIN" scan tests/fixtures/encoded-suspicious --format json --fail-on high > "$TMP/ssd-smoke-encoded.json"
encoded=$?
set -e
[ "$safe" -eq 0 ]
[ "$borderline" -eq 0 ]
[ "$bad" -eq 1 ]
[ "$encoded" -eq 1 ]

grep -q '"recommendation": "SAFE"' "$TMP/ssd-smoke-safe.json"
grep -q '"findings": \[\]' "$TMP/ssd-smoke-safe.json"
grep -q '"recommendation": "SAFE"' "$TMP/ssd-smoke-borderline.json"
grep -q '"findings": \[\]' "$TMP/ssd-smoke-borderline.json"

grep -q '"recommendation": "DO_NOT_INSTALL"' "$TMP/ssd-smoke-bad.json"
if grep -q 'sk-abcdefghijklmnopqrstuvwxyz123456' "$TMP/ssd-smoke-bad.json"; then
  echo "secret leaked in report" >&2
  exit 1
fi
for expected in SSD-101 SSD-301 SSD-304 SSD-305 SSD-307 SSD-309 SSD-501; do
  grep -q "\"rule_id\": \"$expected\"" "$TMP/ssd-smoke-bad.json" || {
    echo "missing expected finding $expected" >&2
    exit 1
  }
done

# Encoded and multilingual injection detection.
for expected in SSD-109 SSD-113; do
  grep -q "\"rule_id\": \"$expected\"" "$TMP/ssd-smoke-encoded.json" || {
    echo "missing expected encoded finding $expected" >&2
    exit 1
  }
done
grep -q 'percent decoded:' "$TMP/ssd-smoke-encoded.json"
grep -q 'hex decoded:' "$TMP/ssd-smoke-encoded.json"
grep -q 'bare-hex decoded:' "$TMP/ssd-smoke-encoded.json"

# Rule explanations.
"$BIN" explain SSD-101 --format json > "$TMP/ssd-smoke-explain.json"
grep -q '"id": "SSD-101"' "$TMP/ssd-smoke-explain.json"
grep -q '"false_positives":' "$TMP/ssd-smoke-explain.json"
"$BIN" rules --explain SSD-113 --format markdown > "$TMP/ssd-smoke-explain.md"
grep -q '# SSD-113' "$TMP/ssd-smoke-explain.md"
set +e
"$BIN" explain SSD-999 > "$TMP/ssd-smoke-explain.err" 2>&1
unknown_rule=$?
set -e
[ "$unknown_rule" -eq 2 ]

# Baseline suppression.
"$BIN" baseline tests/fixtures/suspicious-skill --output "$TMP/ssd-smoke-baseline.json" --reason smoke
"$BIN" scan tests/fixtures/suspicious-skill --baseline "$TMP/ssd-smoke-baseline.json" --format json --fail-on high > "$TMP/ssd-smoke-suppressed.json"
grep -q '"findings": \[\]' "$TMP/ssd-smoke-suppressed.json"
grep -q '"suppressed": \[' "$TMP/ssd-smoke-suppressed.json"
grep -q '"rule_id":' "$TMP/ssd-smoke-suppressed.json"

# Recursive collection.
"$BIN" scan tests/fixtures --recursive --format json --fail-on never > "$TMP/ssd-smoke-recursive.json"
grep -q '"skills": \[' "$TMP/ssd-smoke-recursive.json"
grep -q '"name": "safe-skill"' "$TMP/ssd-smoke-recursive.json"
grep -q '"name": "suspicious-skill"' "$TMP/ssd-smoke-recursive.json"

# SARIF output.
"$BIN" scan tests/fixtures/suspicious-skill --format sarif --fail-on never --output "$TMP/ssd-smoke.sarif"
grep -q '"version": "2.1.0"' "$TMP/ssd-smoke.sarif"
grep -q '"results": \[' "$TMP/ssd-smoke.sarif"

# Archive scanning: safe zip, suspicious zip/tar.gz, and archive safety limits.
set +e
"$BIN" scan tests/fixtures/archives/safe-skill.zip --format json --fail-on high > "$TMP/ssd-smoke-zip-safe.json"
zip_safe=$?
"$BIN" scan tests/fixtures/archives/encoded-suspicious.zip --format json --fail-on high > "$TMP/ssd-smoke-zip-bad.json"
zip_bad=$?
"$BIN" scan tests/fixtures/archives/encoded-skill.tar.gz --format json --fail-on high > "$TMP/ssd-smoke-tar-bad.json"
tar_bad=$?
"$BIN" scan tests/fixtures/archives/zip-slip.zip --format json > "$TMP/ssd-smoke-zip-slip.json" 2> "$TMP/ssd-smoke-zip-slip.err"
zip_slip=$?
"$BIN" scan tests/fixtures/archives/symlink.zip --format json > "$TMP/ssd-smoke-symlink.json" 2> "$TMP/ssd-smoke-symlink.err"
zip_symlink=$?
SKILLSCANDETECTOR_ARCHIVE_MAX_FILE_BYTES=1048576 "$BIN" scan tests/fixtures/archives/zip-bomb.zip --format json > "$TMP/ssd-smoke-zip-bomb.json" 2> "$TMP/ssd-smoke-zip-bomb.err"
zip_bomb=$?
SKILLSCANDETECTOR_ARCHIVE_MAX_ENTRIES=1 "$BIN" scan tests/fixtures/archives/safe-skill.zip --format json > "$TMP/ssd-smoke-zip-entries.json" 2> "$TMP/ssd-smoke-zip-entries.err"
zip_entries=$?
set -e
[ "$zip_safe" -eq 0 ]
[ "$zip_bad" -eq 1 ]
[ "$tar_bad" -eq 1 ]
[ "$zip_slip" -eq 2 ]
[ "$zip_symlink" -eq 2 ]
[ "$zip_bomb" -eq 2 ]
[ "$zip_entries" -eq 2 ]

grep -q '"kind": "archive"' "$TMP/ssd-smoke-zip-safe.json"
grep -q '"recommendation": "SAFE"' "$TMP/ssd-smoke-zip-safe.json"
grep -q '"findings": \[\]' "$TMP/ssd-smoke-zip-safe.json"
for expected in SSD-109 SSD-113; do
  grep -q "\"rule_id\": \"$expected\"" "$TMP/ssd-smoke-zip-bad.json"
  grep -q "\"rule_id\": \"$expected\"" "$TMP/ssd-smoke-tar-bad.json"
done
grep -q 'path traversal' "$TMP/ssd-smoke-zip-slip.err"
grep -q 'symlink' "$TMP/ssd-smoke-symlink.err"
grep -q 'declares\|exceeds' "$TMP/ssd-smoke-zip-bomb.err"
grep -q 'more than 1 entries' "$TMP/ssd-smoke-zip-entries.err"

echo "smoke tests passed"
