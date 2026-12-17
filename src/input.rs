use crate::archive;
use crate::model::TargetInfo;
use anyhow::{anyhow, bail, Context, Result};
use std::ffi::OsString;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_GIT_TIMEOUT_SECS: u64 = 60;
const DEFAULT_GIT_MAX_BYTES: u64 = 100 * 1024 * 1024;
const DEFAULT_GIT_MAX_FILES: u64 = 10_000;
const MAX_GIT_LIST_BYTES: usize = 16 * 1024 * 1024;

pub struct ResolvedTarget {
    pub info: TargetInfo,
    pub path: PathBuf,
    cleanup: Option<PathBuf>,
}

impl Drop for ResolvedTarget {
    fn drop(&mut self) {
        if let Some(dir) = &self.cleanup {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn is_remote(raw: &str) -> bool {
    raw.starts_with("https://") || raw.starts_with("http://") || raw.starts_with("git@")
}

fn temp_dir(prefix: &str) -> Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).with_context(|| format!("failed to create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

fn skill_name_from_dir(dir: &Path) -> Option<String> {
    for manifest in ["SKILL.md", "skill.md"] {
        let candidate = dir.join(manifest);
        if let Ok(text) = std::fs::read_to_string(candidate) {
            for line in text.lines().skip(1) {
                let trimmed = line.trim();
                if trimmed == "---" {
                    break;
                }
                if let Some(rest) = trimmed.strip_prefix("name:") {
                    let name = rest.trim().trim_matches(['"', '\'']);
                    if !name.is_empty() {
                        return Some(name.to_string());
                    }
                }
            }
        }
    }
    None
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

/// Remove credentials from a URL before it appears in an error message.
fn display_remote(raw: &str) -> String {
    if let Some(scheme_end) = raw.find("://") {
        let scheme = &raw[..scheme_end + 3];
        let rest = &raw[scheme_end + 3..];
        if let Some(at) = rest.find('@') {
            let host = &rest[at + 1..];
            return format!("{scheme}{host}");
        }
    }
    raw.to_string()
}

fn validate_remote_url(raw: &str) -> Result<()> {
    if raw.len() > 2048 {
        bail!("remote URL is too long");
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("remote URL contains whitespace or control characters");
    }
    if !is_remote(raw) || raw.starts_with('-') {
        bail!("unsupported remote URL");
    }
    Ok(())
}

struct GitOutput {
    success: bool,
    stdout: Vec<u8>,
    stdout_truncated: bool,
    stderr: Vec<u8>,
}

fn read_pipe_bounded<R: Read>(mut pipe: R, limit: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 16 * 1024];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if kept.len() < limit {
                    let take = (limit - kept.len()).min(n);
                    kept.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (kept, truncated)
}

fn run_git_limited(args: Vec<OsString>, timeout: Duration, capture_stdout: bool) -> Result<GitOutput> {
    let mut command = Command::new("git");
    command
        .args(&args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::null())
        .stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command
        .spawn()
        .context("failed to launch git; is git installed?")?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let reader = if capture_stdout {
        stdout_pipe.map(|pipe| {
            std::thread::spawn(move || read_pipe_bounded(pipe, MAX_GIT_LIST_BYTES))
        })
    } else {
        None
    };
    let stderr_reader = stderr_pipe.map(|pipe| {
        std::thread::spawn(move || read_pipe_bounded(pipe, 8 * 1024).0)
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    #[cfg(unix)]
                    {
                        let _ = unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(anyhow!("git command timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => {
                let _ = child.kill();
                return Err(error).context("failed to wait for git");
            }
        }
    };
    let (stdout, stdout_truncated) = match reader {
        Some(handle) => handle.join().unwrap_or_default(),
        None => (Vec::new(), false),
    };
    let stderr = stderr_reader
        .map(|handle| handle.join().unwrap_or_default())
        .unwrap_or_default();
    Ok(GitOutput {
        success: status.success(),
        stdout,
        stdout_truncated,
        stderr,
    })
}

fn git_safe_prefix(dir: &Path) -> Vec<OsString> {
    vec![
        OsString::from("-C"),
        dir.as_os_str().to_os_string(),
        OsString::from("-c"),
        OsString::from("core.hooksPath=/dev/null"),
        OsString::from("-c"),
        OsString::from("core.symlinks=false"),
        OsString::from("-c"),
        OsString::from("submodule.recurse=false"),
    ]
}

fn validate_tree_entry_path(raw: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(raw).map_err(|_| anyhow!("repository contains a non-UTF-8 path"))?;
    if text.is_empty() || text.len() > 4096 {
        bail!("repository contains an invalid path length");
    }
    for component in text.split('/') {
        if component.is_empty()
            || component == "."
            || component == ".."
            || component.eq_ignore_ascii_case(".git")
            || component.chars().any(|c| c.is_control())
            || component.contains('\\')
        {
            bail!("repository contains an unsafe path: {text:?}");
        }
    }
    Ok(())
}

/// Verify the Git tree before checkout: regular files only, no symlinks or
/// submodules, no traversal paths, and bounded file count/size.
fn verify_git_tree(dir: &Path, max_files: u64, max_bytes: u64) -> Result<()> {
    let mut args = git_safe_prefix(dir);
    args.push(OsString::from("ls-tree"));
    args.push(OsString::from("-r"));
    args.push(OsString::from("-z"));
    args.push(OsString::from("--long"));
    args.push(OsString::from("HEAD"));
    let output = run_git_limited(args, Duration::from_secs(30), true)?;
    if !output.success {
        bail!("cannot inspect repository tree");
    }
    if output.stdout_truncated {
        bail!("repository tree listing exceeds safety limit");
    }
    let mut files: u64 = 0;
    let mut total: u64 = 0;
    for entry in output.stdout.split(|b| *b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(tab) = entry.iter().position(|b| *b == b'\t') else {
            bail!("repository tree listing is malformed");
        };
        let meta = std::str::from_utf8(&entry[..tab]).context("invalid git tree metadata")?;
        let path = &entry[tab + 1..];
        validate_tree_entry_path(path)?;
        let fields: Vec<&str> = meta.split_whitespace().collect();
        if fields.len() < 4 {
            bail!("repository tree entry is malformed");
        }
        let mode = fields[0];
        let kind = fields[1];
        let size_text = fields[3];
        if kind != "blob" {
            bail!("repository rejected: unsupported git object type {kind}");
        }
        if mode != "100644" && mode != "100755" {
            bail!("repository rejected: unsupported file mode {mode}");
        }
        let size: u64 = size_text
            .parse()
            .map_err(|_| anyhow!("repository tree entry has invalid size"))?;
        files += 1;
        if files > max_files {
            bail!("repository rejected: more than {max_files} files");
        }
        total = total.saturating_add(size);
        if total > max_bytes {
            bail!("repository rejected: working tree exceeds {max_bytes} bytes");
        }
    }
    Ok(())
}

/// After checkout, assert that the worktree contains only regular files and
/// directories (Git could still create unexpected filesystem objects on some
/// platforms).
fn verify_checkout(dir: &Path, max_files: u64, max_bytes: u64) -> Result<()> {
    let mut files: u64 = 0;
    let mut total: u64 = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in std::fs::read_dir(&current)
            .with_context(|| format!("cannot read checkout directory {}", current.display()))?
        {
            let entry = entry.context("cannot read checkout entry")?;
            let path = entry.path();
            if path.file_name().and_then(|n| n.to_str()) == Some(".git") {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path)
                .with_context(|| format!("cannot inspect {}", path.display()))?;
            if meta.file_type().is_symlink() {
                bail!("repository rejected: checkout produced a symlink");
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                files += 1;
                total = total.saturating_add(meta.len());
                if files > max_files || total > max_bytes {
                    bail!("repository rejected: checkout exceeds safety limits");
                }
            } else {
                bail!("repository rejected: checkout produced a special file");
            }
        }
    }
    Ok(())
}

fn clone_repository(url: &str, dir: &Path) -> Result<Option<String>> {
    validate_remote_url(url)?;
    let timeout_secs = env_u64("SKILLSCANDETECTOR_GIT_TIMEOUT_SECS", DEFAULT_GIT_TIMEOUT_SECS);
    let max_bytes = env_u64("SKILLSCANDETECTOR_GIT_MAX_BYTES", DEFAULT_GIT_MAX_BYTES);
    let max_files = env_u64("SKILLSCANDETECTOR_GIT_MAX_FILES", DEFAULT_GIT_MAX_FILES);
    let timeout = Duration::from_secs(timeout_secs);

    let clone_once = |shallow: bool| -> Result<GitOutput> {
        let mut args: Vec<OsString> = vec![
            OsString::from("-c"),
            OsString::from("core.hooksPath=/dev/null"),
            OsString::from("-c"),
            OsString::from("transfer.fsckObjects=true"),
            OsString::from("-c"),
            OsString::from("protocol.file.allow=never"),
            OsString::from("-c"),
            OsString::from("submodule.recurse=false"),
            OsString::from("-c"),
            OsString::from("init.templateDir="),
            OsString::from("clone"),
        ];
        if shallow {
            args.push(OsString::from("--depth"));
            args.push(OsString::from("1"));
        }
        args.extend([
            OsString::from("--single-branch"),
            OsString::from("--no-recurse-submodules"),
            OsString::from("--no-checkout"),
            OsString::from("--quiet"),
            OsString::from(url),
            dir.as_os_str().to_os_string(),
        ]);
        run_git_limited(args, timeout, false)
            .map_err(|e| anyhow!("git clone failed for {}: {e}", display_remote(url)))
    };
    let mut clone = clone_once(true)?;
    if !clone.success
        && (url.starts_with("http://") || url.starts_with("https://"))
        && String::from_utf8_lossy(&clone.stderr).contains("dumb http transport does not support shallow")
    {
        // Dumb HTTP does not support shallow fetches. Retry without --depth;
        // tree verification, checkout size limits and the timeout still apply.
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir)
            .map_err(|e| anyhow!("git clone failed for {}: {e}", display_remote(url)))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        clone = clone_once(false)?;
    }
    if !clone.success {
        let detail = String::from_utf8_lossy(&clone.stderr);
        let detail = detail.lines().next().unwrap_or("").trim();
        if detail.is_empty() {
            bail!("git clone failed for {}", display_remote(url));
        }
        bail!("git clone failed for {}: {}", display_remote(url), detail);
    }

    let mut rev_args = git_safe_prefix(dir);
    rev_args.push(OsString::from("rev-parse"));
    rev_args.push(OsString::from("HEAD"));
    let rev = run_git_limited(rev_args, Duration::from_secs(30), true)?;
    let commit = if rev.success {
        String::from_utf8(rev.stdout)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    verify_git_tree(dir, max_files, max_bytes)?;

    let mut checkout_args = git_safe_prefix(dir);
    checkout_args.push(OsString::from("checkout"));
    checkout_args.push(OsString::from("--quiet"));
    checkout_args.push(OsString::from("--force"));
    checkout_args.push(OsString::from("HEAD"));
    checkout_args.push(OsString::from("--"));
    checkout_args.push(OsString::from("."));
    let checkout = run_git_limited(checkout_args, timeout, false)?;
    if !checkout.success {
        bail!("git checkout failed for {}", display_remote(url));
    }
    verify_checkout(dir, max_files, max_bytes)?;
    // The working tree is verified; the metadata directory is no longer needed
    // and may contain hooks, credentials or config.
    let _ = std::fs::remove_dir_all(dir.join(".git"));
    Ok(commit)
}

pub fn resolve(raw: &str) -> Result<ResolvedTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("target is empty");
    }

    if is_remote(trimmed) {
        if !trimmed.ends_with(".git") && !trimmed.contains("github.com") && !trimmed.starts_with("git@") {
            bail!(
                "only Git repository URLs are supported for remote targets in this version; download the file and scan it locally"
            );
        }
        let dir = temp_dir("ssd-clone")?;
        let commit = match clone_repository(trimmed, &dir) {
            Ok(commit) => commit,
            Err(error) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(error);
            }
        };
        let name = trimmed
            .trim_end_matches('/')
            .rsplit(['/', ':'])
            .next()
            .unwrap_or("remote-skill")
            .trim_end_matches(".git")
            .to_string();
        let name = skill_name_from_dir(&dir).unwrap_or(name);
        return Ok(ResolvedTarget {
            info: TargetInfo {
                name,
                source: display_remote(trimmed),
                kind: "git".into(),
                resolved_commit: commit,
            },
            path: dir.clone(),
            cleanup: Some(dir),
        });
    }

    if trimmed.starts_with("file://") {
        bail!("file:// URLs are not supported; pass a local path instead");
    }

    let path = PathBuf::from(trimmed);
    let canonical = path
        .canonicalize()
        .with_context(|| format!("target not found: {}", path.display()))?;
    let metadata = std::fs::metadata(&canonical)
        .with_context(|| format!("cannot stat {}", canonical.display()))?;
    if metadata.is_dir() {
        let name = skill_name_from_dir(&canonical).unwrap_or_else(|| {
            canonical
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("skill")
                .to_string()
        });
        Ok(ResolvedTarget {
            info: TargetInfo {
                name,
                source: canonical.display().to_string(),
                kind: "directory".into(),
                resolved_commit: None,
            },
            path: canonical,
            cleanup: None,
        })
    } else if metadata.is_file() {
        if archive::kind(&canonical).is_some() {
            let root = temp_dir("ssd-archive")?;
            if let Err(error) = archive::extract(&canonical, &root) {
                let _ = std::fs::remove_dir_all(&root);
                return Err(error);
            }
            // Archives created by common tools often wrap the skill in one
            // top-level directory. Normalize to that directory when present.
            let mut target_dir = root.clone();
            let mut children: Vec<PathBuf> = std::fs::read_dir(&root)
                .map(|iter| iter.filter_map(|e| e.ok().map(|e| e.path())).collect())
                .unwrap_or_default();
            if children.len() == 1 && children[0].is_dir() {
                let child = children.remove(0);
                if child.join("SKILL.md").is_file() || child.join("skill.md").is_file() {
                    target_dir = child;
                }
            }
            let name = skill_name_from_dir(&target_dir)
                .unwrap_or_else(|| archive::display_name(&canonical));
            return Ok(ResolvedTarget {
                info: TargetInfo {
                    name,
                    source: canonical.display().to_string(),
                    kind: "archive".into(),
                    resolved_commit: None,
                },
                path: target_dir,
                cleanup: Some(root),
            });
        }
        let name = canonical
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_string();
        Ok(ResolvedTarget {
            info: TargetInfo {
                name,
                source: canonical.display().to_string(),
                kind: "file".into(),
                resolved_commit: None,
            },
            path: canonical,
            cleanup: None,
        })
    } else {
        bail!("target is neither a file nor a directory");
    }
}

// Keep Component imported for path normalization helpers used in tests.
#[allow(dead_code)]
fn is_plain_relative(path: &Path) -> bool {
    path.components().all(|c| matches!(c, Component::Normal(_)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_remote_credentials_in_errors() {
        assert_eq!(
            display_remote("https://user:secret@example.com/org/repo.git"),
            "https://example.com/org/repo.git"
        );
    }

    #[test]
    fn rejects_unsafe_git_tree_paths() {
        assert!(validate_tree_entry_path(b"src/main.rs").is_ok());
        assert!(validate_tree_entry_path(b"../evil").is_err());
        assert!(validate_tree_entry_path(b"/etc/passwd").is_err());
        assert!(validate_tree_entry_path(b".git/config").is_err());
        assert!(validate_tree_entry_path(b"a\\b").is_err());
    }
}
