mod archive;
mod baseline;
mod config;
mod input;
mod model;
mod report;
mod rules;
mod scan;
mod score;

use anyhow::{bail, Context, Result};
use baseline::Baseline;
use clap::{Parser, Subcommand, ValueEnum};
use config::Config;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Parser, Debug)]
#[command(
    name = "skillscandetector",
    version,
    about = "Security scanner for AI agent skills, MCP servers and OpenCode configuration"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan a skill directory, file or Git repository
    Scan(ScanArgs),
    /// Create a baseline file from current findings
    Baseline(BaselineArgs),
    /// List built-in detection rules
    Rules(RulesArgs),
    /// Explain a rule, its false-positive risk and how to suppress it
    Explain(ExplainArgs),
    /// Register the OpenCode plugin in opencode.json without removing existing entries
    Install(InstallArgs),
    /// Print version information
    Version,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum ReportFormat {
    Terminal,
    Json,
    Markdown,
    Sarif,
}

#[derive(Parser, Debug)]
struct ScanArgs {
    /// Skill directory, SKILL.md file, archive file or Git repository URL
    target: String,
    /// Report format
    #[arg(long, value_enum)]
    format: Option<ReportFormat>,
    /// Write report to a file instead of stdout
    #[arg(long, short)]
    output: Option<String>,
    /// Exit non-zero when findings reach this severity: low, medium, high, critical, never
    #[arg(long)]
    fail_on: Option<String>,
    /// Suppress findings recorded in a baseline file
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// List findings suppressed by the baseline
    #[arg(long)]
    show_suppressed: bool,
    /// Scan immediate child skill directories as a collection
    #[arg(long)]
    recursive: bool,
    /// Maximum number of child skills in recursive mode
    #[arg(long)]
    max_skills: Option<usize>,
    /// Configuration file (skillscandetector.toml)
    #[arg(long)]
    config: Option<PathBuf>,
    /// Disable ANSI colors in terminal output
    #[arg(long)]
    no_color: bool,
}

#[derive(Parser, Debug)]
struct BaselineArgs {
    target: String,
    #[arg(long, short)]
    output: Option<String>,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    recursive: bool,
    /// Optional reason recorded with each baseline entry
    #[arg(long)]
    reason: Option<String>,
}

#[derive(Parser, Debug)]
struct RulesArgs {
    #[arg(long, value_enum, default_value = "terminal")]
    format: ReportFormat,
    #[arg(long, short)]
    output: Option<String>,
    /// Explain a single rule ID (for example SSD-101) instead of listing all rules
    #[arg(long)]
    explain: Option<String>,
}

#[derive(Parser, Debug)]
struct ExplainArgs {
    /// Rule ID, for example SSD-101
    rule_id: String,
    #[arg(long, value_enum, default_value = "terminal")]
    format: ReportFormat,
    #[arg(long, short)]
    output: Option<String>,
}

#[derive(Parser, Debug)]
struct InstallArgs {
    /// OpenCode configuration directory (defaults to $OPENCODE_CONFIG_DIR or ~/.config/opencode)
    #[arg(long)]
    config_dir: Option<PathBuf>,
}

fn write_atomic(path: &str, content: &str) -> Result<()> {
    if path == "-" {
        print!("{content}");
        std::io::stdout().flush().ok();
        return Ok(());
    }
    let target = Path::new(path);
    if target.is_dir() {
        bail!("output path is a directory: {}", target.display());
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        bail!("output directory does not exist: {}", parent.display());
    }
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid output file name"))?;
    let tmp = parent.join(format!(".{file_name}.tmp-{}", std::process::id()));

    #[cfg(unix)]
    let options = {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        options
    };
    #[cfg(not(unix))]
    let mut options = {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        options
    };

    let mut file = options
        .open(&tmp)
        .with_context(|| format!("cannot create temporary output {}", tmp.display()))?;
    if let Err(error) = file.write_all(content.as_bytes()).and_then(|_| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error.into());
    }
    drop(file);
    if let Err(error) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error).with_context(|| format!("cannot replace {}", target.display()));
    }
    Ok(())
}

fn render(format: ReportFormat, report: &model::Report, no_color: bool) -> String {
    match format {
        ReportFormat::Terminal => report::render_terminal(report, !no_color),
        ReportFormat::Json => report::render_json(report),
        ReportFormat::Markdown => report::render_markdown(report),
        ReportFormat::Sarif => report::render_sarif(report),
    }
}

fn run_scan(args: ScanArgs) -> Result<i32> {
    let cfg = Config::load(args.config.as_deref())?;
    let fail_on = args
        .fail_on
        .clone()
        .unwrap_or_else(|| cfg.policy.fail_on.clone());
    let baseline = match &args.baseline {
        Some(path) => Some(Baseline::load(path)?),
        None => None,
    };
    let target = input::resolve(&args.target)?;
    let mut cfg = cfg;
    if let Some(max_skills) = args.max_skills {
        cfg.scan.max_skills = max_skills.max(1);
    }
    let report = scan::scan_target(&cfg, &target, args.recursive, baseline.as_ref())?;
    let format = args.format.unwrap_or(ReportFormat::Terminal);
    let rendered = render(format, &report, args.no_color);

    match &args.output {
        Some(path) => {
            write_atomic(path, &rendered)?;
            eprintln!(
                "SkillScanDetector: report written to {path} (score {}/100, {})",
                report.risk.score, report.risk.recommendation
            );
        }
        None => {
            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }
        }
    }

    if args.show_suppressed && !report.suppressed.is_empty() {
        eprintln!(
            "SkillScanDetector: {} finding(s) suppressed by baseline",
            report.suppressed.len()
        );
    }

    let failed = scan::exceeds_threshold(&report.risk, &report.coverage, &fail_on);
    Ok(if failed { 1 } else { 0 })
}

fn run_baseline(args: BaselineArgs) -> Result<i32> {
    let cfg = Config::load(args.config.as_deref())?;
    let target = input::resolve(&args.target)?;
    let report = scan::scan_target(&cfg, &target, args.recursive, None)?;
    let baseline = Baseline::from_findings(&report.findings, args.reason.clone());
    let json = baseline.to_json()?;
    let destination = args.output.clone().unwrap_or_else(|| "-".into());
    write_atomic(&destination, &json)?;
    if destination == "-" {
        eprintln!();
    }
    eprintln!(
        "SkillScanDetector: baseline contains {} finding(s)",
        baseline.entries.len()
    );
    Ok(0)
}

fn run_rules(args: RulesArgs) -> Result<i32> {
    if let Some(rule_id) = args.explain.clone() {
        return run_explain(ExplainArgs {
            rule_id,
            format: args.format,
            output: args.output.clone(),
        });
    }
    let rules = rules::all_rules();
    let rendered = match args.format {
        ReportFormat::Json | ReportFormat::Sarif => {
            let items: Vec<serde_json::Value> = rules
                .iter()
                .map(|rule| {
                    serde_json::json!({
                        "id": rule.id,
                        "severity": rule.severity.to_string(),
                        "category": rule.category.to_string(),
                        "confidence": rule.confidence,
                        "title": rule.title,
                        "message": rule.message,
                        "remediation": rule.remediation
                    })
                })
                .collect();
            serde_json::to_string_pretty(&items)?
        }
        ReportFormat::Markdown => {
            let mut out = String::from("# SkillScanDetector Rules\n\n| ID | Severity | Category | Title |\n|---|---|---|---|\n");
            for rule in rules {
                out.push_str(&format!(
                    "| `{}` | {} | {} | {} |\n",
                    rule.id,
                    rule.severity,
                    rule.category,
                    rule.title
                ));
            }
            out
        }
        ReportFormat::Terminal => {
            let mut out = String::new();
            for rule in rules {
                out.push_str(&format!(
                    "{:<9} {:<9} {:<18} {}\n",
                    rule.id,
                    rule.severity.to_string(),
                    rule.category.to_string(),
                    rule.title
                ));
            }
            out
        }
    };
    match &args.output {
        Some(path) => write_atomic(path, &rendered)?,
        None => {
            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }
        }
    }
    Ok(0)
}

fn render_explanation(format: ReportFormat, explanation: &rules::explain::Explanation) -> String {
    let rule = explanation.rule;
    match format {
        ReportFormat::Json | ReportFormat::Sarif => {
            serde_json::to_string_pretty(&serde_json::json!({
                "id": rule.id,
                "severity": rule.severity.to_string(),
                "category": rule.category.to_string(),
                "confidence": rule.confidence,
                "title": rule.title,
                "message": rule.message,
                "remediation": rule.remediation,
                "false_positives": explanation.false_positives,
                "examples_that_fire": explanation.examples_that_fire,
                "examples_that_do_not_fire": explanation.examples_that_do_not_fire,
                "suppression": {
                    "baseline": format!("skillscandetector baseline <target> --output baseline.json --reason triaged && skillscandetector scan <target> --baseline baseline.json"),
                    "disable": format!("[rules] disable = [\"{}\"]", rule.id)
                }
            }))
            .unwrap_or_else(|_| "{}".into())
        }
        ReportFormat::Markdown => {
            let mut out = format!(
                "# {} — {}\n\n- **Severity**: {}\n- **Category**: {}\n- **Confidence**: {}\n\n## What it detects\n\n{}\n\n## Remediation\n\n{}\n\n## False-positive review\n\n{}\n",
                rule.id,
                rule.title,
                rule.severity,
                rule.category,
                rule.confidence,
                rule.message,
                rule.remediation,
                explanation.false_positives
            );
            if !explanation.examples_that_fire.is_empty() {
                out.push_str("\n## Examples that trigger this rule\n\n");
                for example in explanation.examples_that_fire {
                    out.push_str(&format!("- `{}`\n", example.replace('`', "\\`")));
                }
            }
            if !explanation.examples_that_do_not_fire.is_empty() {
                out.push_str("\n## Examples that should stay quiet\n\n");
                for example in explanation.examples_that_do_not_fire {
                    out.push_str(&format!("- {}\n", example));
                }
            }
            out.push_str(&format!(
                "\n## Suppression\n\n- Baseline: `skillscandetector baseline <target> --output baseline.json --reason triaged` then `skillscandetector scan <target> --baseline baseline.json`\n- Project-wide disable: add `disable = [\"{}\"]` under `[rules]` in `skillscandetector.toml`.\n",
                rule.id
            ));
            out
        }
        ReportFormat::Terminal => {
            let mut out = format!(
                "{}  {} ({}, {}, confidence {:.2})\n\nWhat it detects:\n  {}\n\nRemediation:\n  {}\n\nFalse-positive review:\n  {}\n",
                rule.id,
                rule.title,
                rule.severity,
                rule.category,
                rule.confidence,
                rule.message,
                rule.remediation,
                explanation.false_positives
            );
            if !explanation.examples_that_fire.is_empty() {
                out.push_str("\nExamples that trigger this rule:\n");
                for example in explanation.examples_that_fire {
                    out.push_str(&format!("  - {}\n", example));
                }
            }
            if !explanation.examples_that_do_not_fire.is_empty() {
                out.push_str("\nExamples that should stay quiet:\n");
                for example in explanation.examples_that_do_not_fire {
                    out.push_str(&format!("  - {}\n", example));
                }
            }
            out.push_str(&format!(
                "\nHandling a false positive:\n  1. Confirm the cited file and line; decode encoded payloads before judging them.\n  2. Suppress known findings: skillscandetector baseline <target> --output baseline.json --reason triaged\n  3. Disable for one project: add disable = [\"{}\"] under [rules] in skillscandetector.toml\n",
                rule.id
            ));
            out
        }
    }
}

fn run_explain(args: ExplainArgs) -> Result<i32> {
    let Some(explanation) = rules::explain::explain(&args.rule_id) else {
        bail!(
            "unknown rule id: {} (run `skillscandetector rules` to list rules)",
            args.rule_id
        );
    };
    let rendered = render_explanation(args.format, &explanation);
    match &args.output {
        Some(path) => write_atomic(path, &rendered)?,
        None => {
            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }
        }
    }
    Ok(0)
}

fn run_install(args: InstallArgs) -> Result<i32> {
    let config_dir = match args.config_dir {
        Some(dir) => dir,
        None => match std::env::var_os("OPENCODE_CONFIG_DIR") {
            Some(dir) => PathBuf::from(dir),
            None => {
                let home = std::env::var_os("HOME")
                    .ok_or_else(|| anyhow::anyhow!("HOME is not set; pass --config-dir"))?;
                PathBuf::from(home).join(".config").join("opencode")
            }
        },
    };
    let config_dir = config_dir
        .canonicalize()
        .with_context(|| format!("OpenCode config directory not found: {}", config_dir.display()))?;
    let entry = config_dir.join("skillscandetector").join("plugin");
    let entry_text = entry
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("plugin path is not valid UTF-8"))?
        .to_string();
    let config_path = config_dir.join("opencode.json");
    let raw = match std::fs::read_to_string(&config_path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => "{}".to_string(),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", config_path.display()))
        }
    };
    let mut config: serde_json::Value = serde_json::from_str(&raw)
        .with_context(|| format!("{} is not valid JSON", config_path.display()))?;
    let object = config
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("{} must contain a JSON object", config_path.display()))?;
    let plugins = object
        .entry("plugins")
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    let list = plugins
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("'plugins' in {} must be an array", config_path.display()))?;
    if list.iter().any(|item| item.as_str() == Some(entry_text.as_str())) {
        println!("SkillScanDetector plugin already registered: {entry_text}");
        return Ok(0);
    }
    list.push(serde_json::Value::String(entry_text.clone()));
    let mut rendered = serde_json::to_string_pretty(&config)?;
    rendered.push('\n');
    write_atomic(
        config_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("config path is not valid UTF-8"))?,
        &rendered,
    )?;
    println!("Registered SkillScanDetector plugin: {entry_text}");
    Ok(0)
}

fn run() -> Result<i32> {

    let cli = Cli::parse();
    match cli.command {
        Commands::Scan(args) => run_scan(args),
        Commands::Baseline(args) => run_baseline(args),
        Commands::Rules(args) => run_rules(args),
        Commands::Explain(args) => run_explain(args),
        Commands::Install(args) => run_install(args),
        Commands::Version => {
            let tool = model::ToolInfo::current();
            println!("{} {} ({})", tool.name, tool.version, tool.engine);
            Ok(0)
        }
    }
}

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("SkillScanDetector error: {error:#}");
            std::process::exit(2);
        }
    }
}
