---
description: Scan AI agent skills, MCP servers and OpenCode configuration with SkillScanDetector
---

Use SkillScanDetector to scan `$ARGUMENTS`: call the `skillscandetector_scan` tool with `target` set to `$ARGUMENTS` (static analysis; scanned code is never executed). Then verify the findings by reading the source files, use `skillscandetector explain <RULE_ID>` when a finding looks like a false positive, and give a short triage report with an `APPROVE`, `CAUTION` or `REJECT` verdict.

If no target is given, scan the skills in the current working directory and ask the user for a target.
