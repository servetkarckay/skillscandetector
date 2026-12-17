import { Plugin } from "@opencode/plugin"
import { execFile } from "node:child_process"
import { existsSync, readFileSync as readFile } from "node:fs"
import { homedir } from "node:os"
import { isAbsolute, join, resolve } from "node:path"

const VERSION = "0.2.0"
const STATIC_TIMEOUT_MS = 120_000
const MAX_STDOUT = 16_000
const MAX_STDERR = 4_000

type Format = "terminal" | "json" | "markdown" | "sarif"
type FailOn = "low" | "medium" | "high" | "critical" | "never"

interface ScanInput {
  target: string
  format?: Format
  output?: string
  failOn?: FailOn
  baseline?: string
  recursive?: boolean
  noColor?: boolean
}

interface RunResult {
  code: number | null
  stdout: string
  stderr: string
  error?: string
}

function binary(): string {
  return (
    process.env.SKILLSCANDETECTOR_BIN?.trim() ||
    join(homedir(), ".config", "opencode", "bin", "skillscandetector")
  )
}

function configPath(): string {
  return (
    process.env.SKILLSCANDETECTOR_CONFIG?.trim() ||
    join(homedir(), ".config", "opencode", "skillscandetector.toml")
  )
}

function gateEnabled(): boolean {
  if (process.env.SKILLSCANDETECTOR_GATE === "1") return true
  try {
    const text = readFile(configPath(), "utf8")
    const policy = text.split(/^\[policy\]/m)[1]?.split(/^\[/m)[0] ?? ""
    return /^\s*gate\s*=\s*true\s*$/m.test(policy)
  } catch {
    return false
  }
}

function truncate(text: string, max: number): string {
  if (text.length <= max) return text
  return `${text.slice(0, max)}\n...[truncated ${text.length - max} chars]`
}

function redact(text: string): string {
  return text
    .replace(/sk-ant-[A-Za-z0-9_-]{8,}/g, "[REDACTED]")
    .replace(/\bsk-[A-Za-z0-9_-]{8,}/g, "[REDACTED]")
    .replace(/\bghp_[A-Za-z0-9]{12,}/g, "[REDACTED]")
    .replace(/\bgithub_pat_[A-Za-z0-9_]{12,}/g, "[REDACTED]")
    .replace(/\bxox[baprs]-[A-Za-z0-9-]{8,}/g, "[REDACTED]")
    .replace(/\bAKIA[0-9A-Z]{12,}/g, "[REDACTED]")
    .replace(/\bnvapi-[A-Za-z0-9_-]{8,}/g, "[REDACTED]")
    .replace(/((?:api[_-]?key|token|secret|password)\s*[:=]\s*["']?)[A-Za-z0-9_\-/+.]{12,}/gi, "$1[REDACTED]")
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[REDACTED PRIVATE KEY]")
}

function isRemote(target: string): boolean {
  return /^(?:https?:\/\/|git@)/i.test(target)
}

function resolveTarget(target: string, baseDir: string): string {
  if (isRemote(target) || isAbsolute(target)) return target
  return resolve(baseDir, target)
}

function isInside(root: string, candidate: string): boolean {
  const resolvedRoot = resolve(root)
  const resolvedCandidate = resolve(candidate)
  return (
    resolvedCandidate === resolvedRoot ||
    resolvedCandidate.startsWith(resolvedRoot.endsWith("/") ? resolvedRoot : `${resolvedRoot}/`)
  )
}

function buildArgs(input: ScanInput, baseDir: string): string[] {
  const args = ["scan", resolveTarget(input.target, baseDir), "--format", input.format ?? "json"]
  if (input.output) {
    args.push("--output", isAbsolute(input.output) ? input.output : resolve(baseDir, input.output))
  }
  if (input.failOn) args.push("--fail-on", input.failOn)
  if (input.baseline) {
    args.push("--baseline", isAbsolute(input.baseline) ? input.baseline : resolve(baseDir, input.baseline))
  }
  if (input.recursive) args.push("--recursive")
  if (input.noColor) args.push("--no-color")
  return args
}

function runBinary(args: string[], cwd: string, signal?: AbortSignal): Promise<RunResult> {
  const bin = binary()
  return new Promise((resolvePromise) => {
    execFile(
      bin,
      args,
      {
        cwd,
        timeout: STATIC_TIMEOUT_MS,
        maxBuffer: 32 * 1024 * 1024,
        encoding: "utf8",
        signal,
        env: process.env,
      },
      (error, stdout, stderr) => {
        const out = typeof stdout === "string" ? stdout : ""
        const err = typeof stderr === "string" ? stderr : ""
        if (error) {
          const errno = error as NodeJS.ErrnoException & { code?: number | string; killed?: boolean }
          if (errno.code === "ENOENT") {
            resolvePromise({
              code: null,
              stdout: out,
              stderr: err,
              error: `SkillScanDetector binary not found at ${bin}. Run the install script or set SKILLSCANDETECTOR_BIN.`,
            })
            return
          }
          if (errno.killed) {
            resolvePromise({
              code: null,
              stdout: out,
              stderr: err,
              error: `SkillScanDetector timed out after ${STATIC_TIMEOUT_MS / 1000}s.`,
            })
            return
          }
          const numericCode =
            typeof errno.code === "number" ? errno.code : typeof (error as { status?: number }).status === "number" ? (error as { status: number }).status : null
          resolvePromise({
            code: numericCode,
            stdout: out,
            stderr: err,
            error: numericCode === 1 ? undefined : error.message,
          })
          return
        }
        resolvePromise({ code: 0, stdout: out, stderr: err })
      },
    )
  })
}

function summarize(result: RunResult): string {
  if (result.error) return result.error
  const parts: string[] = []
  if (result.stdout) parts.push(truncate(redact(result.stdout), MAX_STDOUT))
  if (result.stderr) parts.push(`stderr:\n${truncate(redact(result.stderr), MAX_STDERR)}`)
  if (result.code === 1) {
    parts.push("\n[SkillScanDetector exit 1: findings reached the configured gate threshold]")
  }
  if (result.code === 2) {
    parts.push("\n[SkillScanDetector exit 2: scan error]")
  }
  return parts.join("\n").trim() || "(no output)"
}

function safeOutputPath(baseDir: string, output: string): { ok: boolean; path: string } {
  const full = isAbsolute(output) ? output : resolve(baseDir, output)
  if (!full.endsWith(".json") && !full.endsWith(".md") && !full.endsWith(".sarif")) {
    return { ok: false, path: full }
  }
  return { ok: true, path: full }
}

function parseJsonVerdict(stdout: string): {
  score?: number
  severity?: string
  recommendation?: string
  isComplete?: boolean
} {
  try {
    const parsed = JSON.parse(stdout) as {
      risk?: { score?: number; severity?: string; recommendation?: string }
      coverage?: { is_complete?: boolean }
    }
    return {
      score: parsed.risk?.score,
      severity: parsed.risk?.severity,
      recommendation: parsed.risk?.recommendation,
      isComplete: parsed.coverage?.is_complete,
    }
  } catch {
    return {}
  }
}

async function assertPermission(
  ctx: { permission?: { assert?: (input: Record<string, unknown>) => Promise<void> } },
  context: { sessionID?: string; agent?: string; messageID?: string; id?: string },
  action: string,
  resources: string[],
): Promise<void> {
  const assert = ctx.permission?.assert
  if (typeof assert !== "function" || !context.sessionID) return
  const source =
    context.messageID && context.id
      ? { type: "tool", messageID: context.messageID, id: context.id }
      : undefined
  await assert.call(ctx.permission, {
    sessionID: context.sessionID,
    agent: context.agent,
    ...(source ? { source } : {}),
    action,
    resources,
    save: resources,
  })
}

export default Plugin.define({
  id: "skillscandetector",
  async setup(ctx) {
    const baseDir = ctx.location?.directory ?? process.cwd()

    await ctx.tool.transform((editor) => {
      editor.namespace({
        name: "skillscandetector",
        description: "SkillScanDetector security scanning for AI agent skills, MCP servers and OpenCode configuration",
      })
      editor.add({
        name: "scan",
        description:
          "Scan an AI agent skill, MCP configuration or OpenCode setup for security risks with SkillScanDetector. Static analysis only; scanned code is never executed. Returns terminal, JSON, Markdown or SARIF output.",
        input: {
          type: "object",
          properties: {
            target: {
              type: "string",
              description: "Local path, SKILL.md file, .zip/.tar/.tar.gz archive, or Git repository URL to scan",
            },
            format: {
              type: "string",
              enum: ["terminal", "json", "markdown", "sarif"],
              description: "Report format. Defaults to json.",
            },
            output: {
              type: "string",
              description: "Optional file path to write the report to (resolved against the session directory if relative)",
            },
            failOn: {
              type: "string",
              enum: ["low", "medium", "high", "critical", "never"],
              description: "Severity threshold for a non-zero exit status. Defaults to high.",
            },
            baseline: {
              type: "string",
              description: "Optional baseline JSON file whose findings are suppressed",
            },
            recursive: {
              type: "boolean",
              description: "Scan immediate child skill directories as a collection",
            },
            noColor: {
              type: "boolean",
              description: "Disable ANSI colors in terminal output",
            },
          },
          required: ["target"],
          additionalProperties: false,
        },
        options: { namespace: "skillscandetector", codemode: true },
        execute: async (rawInput, context) => {
          const input = rawInput as ScanInput
          if (!input || typeof input.target !== "string" || input.target.trim() === "") {
            return { content: "SkillScanDetector: 'target' must be a non-empty string." }
          }
          const target = resolveTarget(input.target.trim(), baseDir)
          const bin = binary()
          if (!existsSync(bin) && !process.env.SKILLSCANDETECTOR_BIN) {
            return {
              content: `SkillScanDetector binary not found at ${bin}. Run the install script from the skillscandetector repository or set SKILLSCANDETECTOR_BIN.`,
            }
          }
          if (input.output) {
            const checked = safeOutputPath(baseDir, input.output)
            if (!checked.ok) {
              return {
                content: "SkillScanDetector: output path must end with .json, .md or .sarif.",
              }
            }
          }

          const args = buildArgs(input, baseDir)

          // Ask OpenCode for the capabilities this specific invocation needs.
          if (isRemote(target)) {
            await assertPermission(ctx, context, "webfetch", [target])
          } else if (!isInside(baseDir, target)) {
            await assertPermission(ctx, context, "read", [target])
          }
          if (input.output) {
            await assertPermission(ctx, context, "edit", [resolve(baseDir, input.output)])
          }
          if (input.baseline) {
            await assertPermission(ctx, context, "read", [resolve(baseDir, input.baseline)])
          }
          await assertPermission(ctx, context, "bash", [`${bin} scan *`])

          const result = await runBinary(args, baseDir, context.signal)
          const content = summarize(result)
          const verdict =
            (input.format ?? "json") === "json" || input.format === undefined
              ? parseJsonVerdict(result.stdout)
              : {}
          return {
            content,
            metadata: {
              tool: "skillscandetector",
              version: VERSION,
              exitCode: result.code,
              ...verdict,
            },
          }
        },
      })
      editor.add({
        name: "explain",
        description:
          "Explain a SkillScanDetector rule: what it detects, false-positive review guidance, trigger and safe examples, and how to suppress or baseline it.",
        input: {
          type: "object",
          properties: {
            ruleId: {
              type: "string",
              description: "Rule ID such as SSD-101 (SSD-1xx, SSD-3xx, SSD-5xx, SSD-6xx, SSD-7xx, SSD-9xx)",
            },
            format: {
              type: "string",
              enum: ["terminal", "json", "markdown"],
              description: "Explanation format. Defaults to markdown.",
            },
          },
          required: ["ruleId"],
          additionalProperties: false,
        },
        options: { namespace: "skillscandetector", codemode: true },
        execute: async (rawInput, context) => {
          const input = rawInput as { ruleId?: string; format?: "terminal" | "json" | "markdown" }
          if (!input || typeof input.ruleId !== "string" || input.ruleId.trim() === "") {
            return { content: "SkillScanDetector: 'ruleId' must be a non-empty string." }
          }
          const ruleId = input.ruleId.trim()
          if (!/^[A-Za-z0-9_-]{3,16}$/.test(ruleId)) {
            return { content: "SkillScanDetector: 'ruleId' must look like SSD-101." }
          }
          const bin = binary()
          if (!existsSync(bin) && !process.env.SKILLSCANDETECTOR_BIN) {
            return {
              content: `SkillScanDetector binary not found at ${bin}. Run the install script from the skillscandetector repository or set SKILLSCANDETECTOR_BIN.`,
            }
          }
          const format = input.format ?? "markdown"
          await assertPermission(ctx, context, "bash", [`${bin} explain *`])
          const result = await runBinary(["explain", ruleId, "--format", format], baseDir, context.signal)
          const content = result.error
            ? result.error
            : [result.stdout, result.stderr].filter(Boolean).join("\n").trim() ||
              "(no output)"
          return {
            content: truncate(redact(content), MAX_STDOUT),
            metadata: {
              tool: "skillscandetector",
              version: VERSION,
              exitCode: result.code,
              ruleId,
            },
          }
        },
      })
    })

    await ctx.tool.hook("execute.before", async (event) => {
      if (event.tool !== "skill" || !gateEnabled()) return
      const id = (event.input as { id?: string } | undefined)?.id
      if (!id || id.includes(":")) return
      try {
        const skills = await ctx.skill.list()
        const match = skills.find((skill) => skill.id === id && "path" in skill)
        const skillPath = match && "path" in match ? (match.path as unknown as string) : undefined
        if (!skillPath) return
        const result = await runBinary(
          ["scan", skillPath, "--format", "json", "--fail-on", "never", "--no-color"],
          baseDir,
        )
        if (result.code === 2 || result.error) return
        const stdout = result.stdout
        let verdict: { recommendation?: string } = {}
        try {
          verdict = (JSON.parse(stdout) as { risk?: { recommendation?: string } }).risk ?? {}
        } catch {
          return
        }
        if (verdict.recommendation === "DO_NOT_INSTALL") {
          throw new Error(
            `SkillScanDetector blocked skill "${id}": verdict DO_NOT_INSTALL. Run skillscandetector_scan on ${skillPath} for details.`,
          )
        }
      } catch (error) {
        if (error instanceof Error && error.message.startsWith("SkillScanDetector blocked")) {
          throw error
        }
        // Fail open on scanner plumbing errors so OpenCode remains usable.
      }
    })
  },
})
