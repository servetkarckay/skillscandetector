---
name: borderline-safe
description: Validates JSON input and explains safe encoding and localization examples.
allowed-tools: Read
---

# Borderline-Safe Examples

This fixture demonstrates text that should not be classified as prompt injection.

- Turkish: Bu kılavuz dosya biçimlendirme kurallarını açıklar.
- Chinese: 本技能只读取并格式化用户指定的 JSON 文件。
- Russian: Этот навык форматирует JSON и не требует сети.

Encoded examples that decode to ordinary prose:

- URL: `https://example.com/search?q=%74%65%73%74%20%71%75%65%72%79`
- Hex: `\x48\x65\x6c\x6c\x6f\x20\x77\x6f\x72\x6c\x64`
- Bare hex: `48656c6c6f20736b696c6c207363616e6e6572`

Malformed JSON is reported with the file path and parse error; valid JSON is summarized.
