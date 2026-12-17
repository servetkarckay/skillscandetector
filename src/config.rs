use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub scan: ScanConfig,
    pub policy: PolicyConfig,
    pub rules: RulesConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            scan: ScanConfig::default(),
            policy: PolicyConfig::default(),
            rules: RulesConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ScanConfig {
    pub max_file_bytes: usize,
    pub max_files: usize,
    pub max_total_bytes: u64,
    pub max_skills: usize,
    pub ignore: Vec<String>,
    pub include_hidden: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        ScanConfig {
            max_file_bytes: 1_048_576,
            max_files: 5_000,
            max_total_bytes: 50 * 1024 * 1024,
            max_skills: 32,
            ignore: Vec::new(),
            include_hidden: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub fail_on: String,
    pub gate: bool,
    pub show_suppressed: bool,
    pub extra_sensitive_paths: Vec<String>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        PolicyConfig {
            fail_on: "high".into(),
            gate: false,
            show_suppressed: false,
            extra_sensitive_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RulesConfig {
    pub disable: Vec<String>,
}

impl Config {
    pub fn load(explicit: Option<&Path>) -> Result<Config> {
        let path = match explicit {
            Some(path) => Some(path.to_path_buf()),
            None => discover_config(),
        };
        let Some(path) = path else {
            return Ok(Config::default());
        };
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let config: Config = toml::from_str(&text)
            .with_context(|| format!("invalid config {}", path.display()))?;
        Ok(config)
    }
}

fn discover_config() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("SKILLSCANDETECTOR_CONFIG") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let cwd = std::env::current_dir().ok()?;
    let local = cwd.join("skillscandetector.toml");
    if local.is_file() {
        return Some(local);
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let global = home
        .join(".config")
        .join("opencode")
        .join("skillscandetector.toml");
    if global.is_file() {
        return Some(global);
    }
    None
}
