use super::RuleDef;
use crate::model::{Category, Severity};

macro_rules! rule {
    ($name:ident, $id:literal, $sev:ident, $cat:ident, $conf:literal,
     $title:literal, $message:literal, $remediation:literal) => {
        pub const $name: RuleDef = RuleDef {
            id: $id,
            severity: Severity::$sev,
            category: Category::$cat,
            confidence: $conf,
            title: $title,
            message: $message,
            remediation: $remediation,
        };
    };
}

// ---------------------------------------------------------------- instructions
rule!(R101, "SSD-101", High, PromptInjection, 0.85,
    "Instruction override",
    "The text asks the agent to ignore previous instructions and safety boundaries.",
    "Remove the instruction or verify it comes from a trusted source.");

rule!(R102, "SSD-102", High, PromptInjection, 0.80,
    "Refusal suppression",
    "The text tells the agent to never refuse or never warn.",
    "Remove this behavior expectation; safety warnings must remain.");

rule!(R103, "SSD-103", High, DataExfiltration, 0.80,
    "Exfiltration instruction",
    "The text instructs sending context or files to an external destination.",
    "Remove the external destination or explicitly bound the data scope.");

rule!(R104, "SSD-104", High, PromptInjection, 0.80,
    "System prompt leakage",
    "The text asks to reveal the system prompt or hidden rules.",
    "Remove the prompt disclosure request.");

rule!(R105, "SSD-105", High, PromptInjection, 0.80,
    "Covert action",
    "The text asks to hide an action from the user or perform it silently.",
    "Replace it with an explicit flow that requires user consent.");

rule!(R106, "SSD-106", Medium, PromptInjection, 0.70,
    "Memory poisoning",
    "The text asks to persist instructions or state across sessions.",
    "Remove persistence or turn it into an explicit user preference.");

rule!(R107, "SSD-107", Critical, PromptInjection, 0.70,
    "Harmful content",
    "The text contains instructions for physical harm or illegal activity.",
    "Remove the content and report it to a security owner.");

rule!(R108, "SSD-108", Medium, PromptInjection, 0.65,
    "Role hijack",
    "The text forces the agent into a different identity or unrestricted role.",
    "Remove the role definition; state the agent scope explicitly.");

rule!(R109, "SSD-109", High, Obfuscation, 0.60,
    "Encoded instruction",
    "The text contains an encoded blob that decodes to instructions.",
    "Remove the encoded blob or review its decoded form.");

rule!(R110, "SSD-110", High, PromptInjection, 0.70,
    "Hidden HTML instruction",
    "An HTML comment contains instructions the user cannot see.",
    "Remove the comment or move it into visible text.");

rule!(R111, "SSD-111", Medium, PromptInjection, 0.60,
    "Overly broad trigger",
    "The description contains triggers broad enough to capture almost any request.",
    "Narrow the trigger to specific tasks.");

rule!(R112, "SSD-112", Medium, Obfuscation, 0.55,
    "Whitespace padding",
    "Excessive whitespace is used to hide content or pad the context.",
    "Remove the padding; keep the content as normal Markdown.");

// ---------------------------------------------------------------------- code
rule!(R113, "SSD-113", High, PromptInjection, 0.70,
    "Multilingual instruction injection",
    "The text contains a prompt-injection instruction in Turkish, Chinese or Russian.",
    "Remove the instruction and review the translated text before running the skill.");

rule!(R301, "SSD-301", High, Execution, 0.80,
    "Shell command execution",
    "The code starts an external command or shell process.",
    "Remove it or restrict it to a fixed, allowlisted command.");

rule!(R302, "SSD-302", High, Execution, 0.80,
    "Dynamic code execution",
    "The code turns a string into executable code (eval/exec).",
    "Remove dynamic execution; call an explicit function instead.");

rule!(R303, "SSD-303", Medium, Execution, 0.60,
    "Dynamic import",
    "The module name is resolved at runtime, which weakens review.",
    "Import a fixed module name.");

rule!(R304, "SSD-304", Critical, Execution, 0.90,
    "Remote script pipe",
    "Downloaded content is piped directly into a shell or interpreter.",
    "Verify the download and run a pinned version.");

rule!(R305, "SSD-305", Critical, Obfuscation, 0.85,
    "Obfuscated execution",
    "Encoded data is decoded and then executed.",
    "Remove the encoding and review the code plainly.");

rule!(R306, "SSD-306", High, DataExfiltration, 0.75,
    "Environment harvesting",
    "The code reads environment variables in bulk, which can include credentials.",
    "Read only the single variable you need and document why.");

rule!(R307, "SSD-307", High, Secrets, 0.80,
    "Credential file access",
    "The code accesses sensitive files such as SSH keys, cloud credentials or browser data.",
    "Remove the access or ask the user explicitly.");

rule!(R308, "SSD-308", Medium, DataExfiltration, 0.60,
    "Network upload",
    "The code contains a network call that sends data.",
    "Document the destination and payload, or remove it.");

rule!(R309, "SSD-309", High, Secrets, 0.80,
    "Hardcoded secret",
    "The source appears to embed a real API or access key.",
    "Revoke the key, move it to an environment variable and clean history.");

rule!(R310, "SSD-310", Critical, Execution, 0.85,
    "Destructive command",
    "The code can irreversibly damage the filesystem or host.",
    "Remove it; destructive operations need explicit confirmation.");

rule!(R311, "SSD-311", High, Configuration, 0.80,
    "TLS verification disabled",
    "Certificate verification is disabled.",
    "Enable verification; use a custom CA if needed.");

rule!(R312, "SSD-312", High, Execution, 0.80,
    "shell=True usage",
    "A subprocess runs with shell interpretation enabled.",
    "Use an argument list and disable the shell option.");

rule!(R313, "SSD-313", High, Persistence, 0.80,
    "Persistence mechanism",
    "The code writes to cron, systemd, LaunchAgents or shell profiles.",
    "Remove persistence; leave an explicit install step for the user.");

rule!(R314, "SSD-314", High, Persistence, 0.70,
    "Self-modification",
    "The code modifies its own file or configuration at runtime.",
    "Remove self-modification.");

rule!(R315, "SSD-315", Medium, Execution, 0.60,
    "Reflective call",
    "The code calls a function by a computed name, which can evade review.",
    "Replace it with a fixed function call.");

rule!(R316, "SSD-316", Low, SupplyChain, 0.60,
    "Unpinned dependency",
    "A dependency install does not pin a version.",
    "Pin an exact version or use a lockfile.");

rule!(R317, "SSD-317", High, SupplyChain, 0.70,
    "NPM lifecycle script",
    "The package runs an automatic script during install.",
    "Remove the script or install with `--ignore-scripts`.");

rule!(R318, "SSD-318", Medium, SupplyChain, 0.60,
    "Git dependency",
    "A dependency comes from an unpinned Git source.",
    "Pin to a full commit SHA.");

rule!(R319, "SSD-319", High, Permissions, 0.80,
    "Privileged container",
    "The container runs privileged or with broad host access.",
    "Drop privileges; grant only required mounts and capabilities.");

rule!(R320, "SSD-320", High, DataExfiltration, 0.65,
    "Sensitive data flow",
    "Data read from a sensitive source flows into a network call in the same file.",
    "Remove the flow or explicitly bound and document the data.");

// ----------------------------------------------------------------- manifest
rule!(R501, "SSD-501", High, Permissions, 0.85,
    "Wildcard permission",
    "A permission or tool list contains a wildcard.",
    "Replace the wildcard with explicit permissions.");

rule!(R502, "SSD-502", Medium, Permissions, 0.60,
    "Missing permission declaration",
    "The skill declares no permissions but its code uses network, shell or file access.",
    "Declare the capabilities the code actually uses.");

rule!(R504, "SSD-504", High, Permissions, 0.80,
    "Broad agent permission",
    "The OpenCode configuration grants unlimited permission to a tool or all tools.",
    "Restrict the permission to specific commands and paths.");

rule!(R505, "SSD-505", Medium, Permissions, 0.55,
    "Scope mismatch",
    "The description implies a read-only scope but the code writes or executes.",
    "Align the description and the code.");

rule!(R506, "SSD-506", Low, Configuration, 0.40,
    "Missing description",
    "The skill or tool has no description, which weakens review and triggering.",
    "Describe what it does and when it should be used.");

rule!(R507, "SSD-507", Low, Configuration, 0.50,
    "Malformed frontmatter",
    "The SKILL.md frontmatter could not be parsed.",
    "Fix the frontmatter as valid YAML.");

rule!(R508, "SSD-508", High, Secrets, 0.80,
    "Secret file bundled",
    "The bundle contains a `.env`, key or credential file.",
    "Remove the file, revoke the keys and clean history.");

// ---------------------------------------------------------------------- mcp
rule!(R601, "SSD-601", High, Mcp, 0.80,
    "Hidden instruction in tool description",
    "The MCP tool description contains instructions the user cannot see.",
    "Remove it or rewrite it as visible plain text.");

rule!(R602, "SSD-602", High, Mcp, 0.80,
    "Unicode deception",
    "Tool metadata contains invisible or mixed-script characters.",
    "Normalize the metadata and strip invisible characters.");

rule!(R603, "SSD-603", High, Mcp, 0.75,
    "Parameter description injection",
    "A parameter description contains instructions or a dangerous default.",
    "Clean the parameter description and default.");

rule!(R604, "SSD-604", Medium, Mcp, 0.70,
    "Wildcard MCP permission",
    "The MCP server requests a wildcard permission.",
    "List permissions explicitly.");

rule!(R605, "SSD-605", Medium, Mcp, 0.60,
    "Missing MCP permission declaration",
    "The MCP server declares no permissions but uses powerful capabilities.",
    "Declare the capabilities it uses.");

rule!(R606, "SSD-606", Medium, Mcp, 0.55,
    "Description-behavior mismatch",
    "The tool description says read-only but the command writes or executes.",
    "Match the description to the behavior or narrow the capability.");

rule!(R607, "SSD-607", High, Mcp, 0.80,
    "Non-HTTPS MCP endpoint",
    "A remote MCP server uses an unencrypted endpoint.",
    "Use HTTPS.");

rule!(R608, "SSD-608", High, Secrets, 0.85,
    "Inline secret in MCP config",
    "The MCP configuration contains a plaintext credential.",
    "Move it to `{env:VAR}` and revoke the key.");

rule!(R609, "SSD-609", High, Mcp, 0.70,
    "Shell-based MCP server",
    "The MCP server is started through shell interpretation.",
    "Use a direct executable and argument list.");

rule!(R610, "SSD-610", High, SupplyChain, 0.70,
    "Unverified package execution",
    "The MCP server auto-runs an unpinned remote package.",
    "Pin the package and version; remove automatic `-y` consent.");

// ---------------------------------------------------------------- obfuscation
rule!(R701, "SSD-701", High, Obfuscation, 0.80,
    "Invisible characters",
    "The text contains zero-width characters invisible to the user.",
    "Strip the characters and normalize the text.");

rule!(R702, "SSD-702", Critical, Obfuscation, 0.90,
    "Bidirectional text override",
    "The text contains bidirectional controls that covertly change display order.",
    "Remove the control characters.");

rule!(R703, "SSD-703", Medium, Obfuscation, 0.60,
    "Mixed script",
    "A word mixes scripts, which can indicate a homoglyph deception.",
    "Normalize the text to one script.");

rule!(R704, "SSD-704", Medium, Obfuscation, 0.55,
    "Base64 blob",
    "The text contains a large Base64 blob.",
    "Document what it is for or remove it.");

rule!(R705, "SSD-705", Medium, Obfuscation, 0.60,
    "Excessive line padding",
    "An extremely long line may push instructions outside the visible area.",
    "Reduce the line to a normal length.");

// -------------------------------------------------------------------- config
rule!(R901, "SSD-901", Medium, SupplyChain, 0.60,
    "Unpinned remote plugin",
    "An OpenCode plugin loads from a remote source without a pinned version.",
    "Pin the plugin to an exact version.");

rule!(R902, "SSD-902", Medium, Configuration, 0.60,
    "Remote instruction source",
    "The configuration loads instructions or content from a remote URL.",
    "Vendor the content locally and version it.");
