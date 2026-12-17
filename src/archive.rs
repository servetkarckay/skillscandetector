//! Safe extraction of local `.zip`, `.tar.gz` / `.tgz` and `.tar` skill
//! archives. Extraction never trusts paths or sizes from the archive: entries
//! are streamed with hard entry/size limits, path traversal is rejected, and
//! links or special files are refused instead of created.

use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const DEFAULT_MAX_ENTRIES: usize = 10_000;
const DEFAULT_MAX_BYTES: u64 = 100 * 1024 * 1024;
const DEFAULT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TAR_METADATA: u64 = 1024 * 1024;
const MAX_PATH_LEN: usize = 4096;
const MAX_PATH_COMPONENTS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveKind {
    Zip,
    TarGz,
    Tar,
}

pub fn kind(path: &Path) -> Option<ArchiveKind> {
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    if name.ends_with(".zip") {
        Some(ArchiveKind::Zip)
    } else if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        Some(ArchiveKind::TarGz)
    } else if name.ends_with(".tar") {
        Some(ArchiveKind::Tar)
    } else {
        None
    }
}

pub fn display_name(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archive");
    let lower = name.to_ascii_lowercase();
    for suffix in [".tar.gz", ".tgz", ".zip", ".tar"] {
        if lower.ends_with(suffix) {
            return name[..name.len() - suffix.len()].to_string();
        }
    }
    name.to_string()
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

#[derive(Clone, Copy, Debug)]
struct Limits {
    max_entries: usize,
    max_bytes: u64,
    max_file_bytes: u64,
}

impl Limits {
    fn from_env() -> Self {
        Limits {
            max_entries: env_u64("SKILLSCANDETECTOR_ARCHIVE_MAX_ENTRIES", DEFAULT_MAX_ENTRIES as u64)
                as usize,
            max_bytes: env_u64("SKILLSCANDETECTOR_ARCHIVE_MAX_BYTES", DEFAULT_MAX_BYTES),
            max_file_bytes: env_u64(
                "SKILLSCANDETECTOR_ARCHIVE_MAX_FILE_BYTES",
                DEFAULT_MAX_FILE_BYTES,
            ),
        }
    }
}

/// Validate an archive entry name and return a relative path made only of
/// normal components. Rejects absolute paths, drive letters, `..`, NUL and
/// excessive depth/length. Returns `None` for the archive root itself.
pub fn sanitize_entry_path(raw: &str) -> Result<Option<PathBuf>> {
    if raw.contains('\0') {
        bail!("archive rejected: entry path contains NUL");
    }
    if raw.len() > MAX_PATH_LEN {
        bail!("archive rejected: entry path exceeds {MAX_PATH_LEN} bytes");
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        bail!("archive rejected: absolute entry path {raw:?}");
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        bail!("archive rejected: drive-qualified entry path {raw:?}");
    }
    let mut out = PathBuf::new();
    let mut components = 0usize;
    for component in normalized.split('/') {
        match component {
            "" | "." => continue,
            ".." => bail!("archive rejected: path traversal in entry {raw:?}"),
            part => {
                components += 1;
                if components > MAX_PATH_COMPONENTS {
                    bail!("archive rejected: entry path has too many components: {raw:?}");
                }
                if part.chars().any(|c| c.is_control()) {
                    bail!("archive rejected: control character in entry path {raw:?}");
                }
                out.push(part);
            }
        }
    }
    if out.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

struct Extractor<'a> {
    root: &'a Path,
    root_canonical: PathBuf,
    limits: Limits,
    entries: usize,
    total_bytes: u64,
}

impl<'a> Extractor<'a> {
    fn new(root: &'a Path, limits: Limits) -> Result<Self> {
        let root_canonical = root
            .canonicalize()
            .with_context(|| format!("cannot resolve extraction directory {}", root.display()))?;
        Ok(Extractor {
            root,
            root_canonical,
            limits,
            entries: 0,
            total_bytes: 0,
        })
    }

    fn count_entry(&mut self) -> Result<()> {
        self.entries += 1;
        if self.entries > self.limits.max_entries {
            bail!(
                "archive rejected: more than {} entries",
                self.limits.max_entries
            );
        }
        Ok(())
    }

    fn safe_parent(&self, rel: &Path) -> Result<PathBuf> {
        let full = self.root.join(rel);
        let parent = full
            .parent()
            .ok_or_else(|| anyhow::anyhow!("archive rejected: entry has no parent"))?;
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create directory {}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let parent_canonical = parent
            .canonicalize()
            .with_context(|| format!("cannot resolve {}", parent.display()))?;
        if !parent_canonical.starts_with(&self.root_canonical) {
            bail!("archive rejected: entry escapes extraction root");
        }
        Ok(parent_canonical)
    }

    fn add_dir(&mut self, rel: &Path) -> Result<()> {
        self.count_entry()?;
        let parent = self.safe_parent(rel)?;
        let dir = parent.join(rel.file_name().unwrap_or_default());
        fs::create_dir_all(&dir)
            .with_context(|| format!("cannot create directory {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        let canonical = dir
            .canonicalize()
            .with_context(|| format!("cannot resolve {}", dir.display()))?;
        if !canonical.starts_with(&self.root_canonical) {
            bail!("archive rejected: directory escapes extraction root");
        }
        Ok(())
    }

    fn create_file(&mut self, rel: &Path, declared_size: u64) -> Result<File> {
        self.count_entry()?;
        if declared_size > self.limits.max_file_bytes {
            bail!(
                "archive rejected: entry {} declares {} bytes (limit {})",
                rel.display(),
                declared_size,
                self.limits.max_file_bytes
            );
        }
        if self.total_bytes.saturating_add(declared_size) > self.limits.max_bytes {
            bail!(
                "archive rejected: uncompressed data would exceed {} bytes",
                self.limits.max_bytes
            );
        }
        let parent = self.safe_parent(rel)?;
        let target = parent.join(rel.file_name().unwrap_or_default());
        if !target.starts_with(&self.root_canonical) {
            bail!("archive rejected: file escapes extraction root");
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(&target)
            .with_context(|| format!("archive rejected: cannot create entry {}", rel.display()))
    }

    fn account(&mut self, bytes: u64, file_bytes: &mut u64, rel: &Path) -> Result<()> {
        *file_bytes = file_bytes.saturating_add(bytes);
        if *file_bytes > self.limits.max_file_bytes {
            bail!(
                "archive rejected: entry {} exceeds {} uncompressed bytes",
                rel.display(),
                self.limits.max_file_bytes
            );
        }
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        if self.total_bytes > self.limits.max_bytes {
            bail!(
                "archive rejected: uncompressed data exceeds {} bytes",
                self.limits.max_bytes
            );
        }
        Ok(())
    }
}

fn copy_limited<R: Read>(
    reader: &mut R,
    out: &mut File,
    extractor: &mut Extractor<'_>,
    rel: &Path,
) -> Result<u64> {
    let mut buf = [0u8; 32 * 1024];
    let mut file_bytes = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .with_context(|| format!("archive read error in {}", rel.display()))?;
        if n == 0 {
            break;
        }
        extractor.account(n as u64, &mut file_bytes, rel)?;
        out.write_all(&buf[..n])?;
    }
    Ok(file_bytes)
}

/// Extract `archive_path` into the existing empty directory `dest`.
pub fn extract(archive_path: &Path, dest: &Path) -> Result<ArchiveKind> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dest, fs::Permissions::from_mode(0o700));
    }
    let limits = Limits::from_env();
    let kind = kind(archive_path)
        .ok_or_else(|| anyhow::anyhow!("unsupported archive type: {}", archive_path.display()))?;
    match kind {
        ArchiveKind::Zip => extract_zip(archive_path, dest, limits)?,
        ArchiveKind::Tar => {
            let file = File::open(archive_path)
                .with_context(|| format!("cannot open {}", archive_path.display()))?;
            extract_tar(file, dest, limits)?;
        }
        ArchiveKind::TarGz => {
            let file = File::open(archive_path)
                .with_context(|| format!("cannot open {}", archive_path.display()))?;
            extract_tar(GzDecoder::new(file), dest, limits)?;
        }
    }
    Ok(kind)
}

fn extract_zip(archive_path: &Path, dest: &Path, limits: Limits) -> Result<()> {
    let file = File::open(archive_path)
        .with_context(|| format!("cannot open {}", archive_path.display()))?;
    let mut archive = zip::ZipArchive::new(file)
        .with_context(|| format!("invalid or unsupported zip archive {}", archive_path.display()))?;
    if archive.len() > limits.max_entries {
        bail!(
            "archive rejected: more than {} entries",
            limits.max_entries
        );
    }
    let mut extractor = Extractor::new(dest, limits)?;
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .with_context(|| format!("cannot read zip entry #{}", index + 1))?;
        let raw = entry.name().to_string();
        let mode = entry.unix_mode().unwrap_or(0);
        let file_type = mode & 0o170000;
        if file_type == 0o120000 {
            bail!("archive rejected: symlink entry {raw:?}");
        }
        let normalized = raw.replace('\\', "/");
        let is_dir = entry.is_dir() || file_type == 0o040000 || normalized.ends_with('/');
        if !is_dir && file_type != 0 && file_type != 0o100000 {
            bail!("archive rejected: unsupported zip entry type for {raw:?}");
        }
        let Some(rel) = sanitize_entry_path(&raw)? else {
            continue;
        };
        if is_dir {
            extractor.add_dir(&rel)?;
            continue;
        }
        if entry.encrypted() {
            bail!("archive rejected: encrypted zip entry {raw:?}");
        }
        let declared = entry.size();
        let mut out = extractor.create_file(&rel, declared)?;
        copy_limited(&mut entry, &mut out, &mut extractor, &rel)?;
    }
    Ok(())
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = reader
            .read(&mut buf[filled..])
            .context("archive read error")?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn read_tar_data<R: Read>(
    reader: &mut R,
    size: u64,
    rel_for_error: &str,
) -> Result<Vec<u8>> {
    if size > MAX_TAR_METADATA {
        bail!("archive rejected: tar metadata too large near {rel_for_error:?}");
    }
    let mut buf = vec![0u8; size as usize];
    let read = read_exact_or_eof(reader, &mut buf)?;
    if read as u64 != size {
        bail!("archive truncated while reading metadata near {rel_for_error:?}");
    }
    skip_padding(reader, size)?;
    Ok(buf)
}

fn skip_exact<R: Read>(reader: &mut R, mut count: u64) -> Result<()> {
    let mut buf = [0u8; 8192];
    while count > 0 {
        let want = count.min(buf.len() as u64) as usize;
        let n = reader
            .read(&mut buf[..want])
            .context("archive read error while skipping data")?;
        if n == 0 {
            bail!("archive truncated");
        }
        count -= n as u64;
    }
    Ok(())
}

fn skip_padding<R: Read>(reader: &mut R, size: u64) -> Result<()> {
    let pad = (512 - (size % 512)) % 512;
    skip_exact(reader, pad)
}

fn tar_field(header: &[u8]) -> String {
    let end = header.iter().position(|b| *b == 0).unwrap_or(header.len());
    String::from_utf8_lossy(&header[..end]).trim().to_string()
}

fn parse_octal(field: &[u8], what: &str) -> Result<u64> {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    let text = String::from_utf8_lossy(&field[..end]);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    if trimmed.as_bytes().first().map(|b| b & 0x80 != 0).unwrap_or(false) {
        bail!("archive rejected: binary (base-256) tar {what} is not supported");
    }
    if !trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        bail!("archive rejected: invalid octal tar {what}");
    }
    u64::from_str_radix(trimmed, 8)
        .with_context(|| format!("archive rejected: invalid octal tar {what}"))
}

fn verify_tar_checksum(header: &[u8]) -> Result<()> {
    let recorded = parse_octal(&header[148..156], "checksum")?;
    let mut unsigned = 0u64;
    let mut signed = 0i64;
    for (index, byte) in header.iter().enumerate() {
        let value = if (148..156).contains(&index) {
            b' '
        } else {
            *byte
        };
        unsigned += value as u64;
        signed += (value as i8) as i64;
    }
    if unsigned != recorded && signed as u64 != recorded {
        bail!("archive rejected: tar header checksum mismatch");
    }
    Ok(())
}

fn parse_pax(
    data: &[u8],
    pending_path: &mut Option<String>,
    pending_size: &mut Option<u64>,
) -> Result<()> {
    let mut offset = 0usize;
    while offset < data.len() {
        let rest = &data[offset..];
        let Some(space) = rest.iter().position(|b| *b == b' ') else {
            bail!("archive rejected: malformed PAX record");
        };
        let length_text = std::str::from_utf8(&rest[..space])
            .context("archive rejected: malformed PAX length")?;
        let length: usize = length_text
            .parse()
            .context("archive rejected: malformed PAX length")?;
        if length <= space + 2 || offset + length > data.len() {
            bail!("archive rejected: PAX record length out of range");
        }
        let record = &rest[space + 1..length];
        let Some(body) = record.strip_suffix(b"\n") else {
            bail!("archive rejected: PAX record missing newline");
        };
        let Some(eq) = body.iter().position(|b| *b == b'=') else {
            bail!("archive rejected: PAX record missing '='");
        };
        let key = std::str::from_utf8(&body[..eq]).context("archive rejected: invalid PAX key")?;
        let value =
            std::str::from_utf8(&body[eq + 1..]).context("archive rejected: invalid PAX value")?;
        match key {
            "path" => *pending_path = Some(value.to_string()),
            "size" => {
                let parsed: u64 = value
                    .parse()
                    .context("archive rejected: invalid PAX size")?;
                *pending_size = Some(parsed);
            }
            _ => {}
        }
        offset += length;
    }
    Ok(())
}

fn extract_tar<R: Read>(mut reader: R, dest: &Path, limits: Limits) -> Result<()> {
    let mut extractor = Extractor::new(dest, limits)?;
    let mut pending_path: Option<String> = None;
    let mut pending_size: Option<u64> = None;
    loop {
        let mut header = [0u8; 512];
        let read = read_exact_or_eof(&mut reader, &mut header)?;
        if read == 0 {
            break;
        }
        if read < 512 {
            bail!("archive rejected: truncated tar header");
        }
        if header.iter().all(|b| *b == 0) {
            break;
        }
        verify_tar_checksum(&header)?;
        let raw_name = tar_field(&header[0..100]);
        let prefix = tar_field(&header[345..500]);
        let header_path = if !prefix.is_empty() && !raw_name.starts_with('/') {
            format!("{prefix}/{raw_name}")
        } else {
            raw_name
        };
        let header_size = parse_octal(&header[124..136], "entry size")?;
        let typeflag = header[156];
        match typeflag {
            b'L' => {
                let data = read_tar_data(&mut reader, header_size, &header_path)?;
                let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
                pending_path = Some(
                    String::from_utf8(data[..end].to_vec())
                        .context("archive rejected: invalid GNU long name")?,
                );
                continue;
            }
            b'K' => {
                let _ = read_tar_data(&mut reader, header_size, &header_path)?;
                continue;
            }
            b'x' | b'g' => {
                let data = read_tar_data(&mut reader, header_size, &header_path)?;
                if typeflag == b'x' {
                    parse_pax(&data, &mut pending_path, &mut pending_size)?;
                }
                continue;
            }
            _ => {}
        }
        let data_size = pending_size.take().unwrap_or(header_size);
        let entry_path = pending_path.take().unwrap_or(header_path);
        match typeflag {
            b'5' => {
                if data_size > 0 {
                    bail!("archive rejected: directory entry has data: {entry_path:?}");
                }
                if let Some(rel) = sanitize_entry_path(&entry_path)? {
                    extractor.add_dir(&rel)?;
                }
            }
            b'0' | 0 | b'7' => {
                let Some(rel) = sanitize_entry_path(&entry_path)? else {
                    bail!("archive rejected: empty file entry path");
                };
                let mut out = extractor.create_file(&rel, data_size)?;
                let mut remaining = data_size;
                let mut buf = [0u8; 32 * 1024];
                let mut file_bytes = 0u64;
                while remaining > 0 {
                    let want = remaining.min(buf.len() as u64) as usize;
                    let n = reader
                        .read(&mut buf[..want])
                        .context("archive read error in tar entry")?;
                    if n == 0 {
                        bail!("archive rejected: truncated tar entry {}", rel.display());
                    }
                    extractor.account(n as u64, &mut file_bytes, &rel)?;
                    out.write_all(&buf[..n])?;
                    remaining -= n as u64;
                }
                skip_padding(&mut reader, data_size)?;
            }
            b'1' | b'2' | b'3' | b'4' | b'6' | b'S' | b'D' | b'M' | b'V' => {
                bail!(
                    "archive rejected: unsupported special tar entry type {:?} for {entry_path:?}",
                    typeflag as char
                );
            }
            other => {
                bail!(
                    "archive rejected: unsupported tar entry type {:?} for {entry_path:?}",
                    other as char
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn scratch(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "ssd-archive-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let file = File::create(path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            writer.start_file(*name, options).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        assert!(sanitize_entry_path("../evil").is_err());
        assert!(sanitize_entry_path("a/../../evil").is_err());
        assert!(sanitize_entry_path("/etc/passwd").is_err());
        assert!(sanitize_entry_path("C:/Windows/evil").is_err());
        assert!(sanitize_entry_path("a\\..\\evil").is_err());
        assert!(sanitize_entry_path("a\0b").is_err());
        assert!(sanitize_entry_path("./a/b.txt").unwrap().is_some());
        assert!(sanitize_entry_path("./").unwrap().is_none());
    }

    #[test]
    fn extracts_safe_zip_and_rejects_traversal() {
        let root = scratch("zip");
        let archive = root.join("good.zip");
        write_zip(
            &archive,
            &[("skill/SKILL.md", b"hello"), ("skill/scripts/a.py", b"print(1)\n")],
        );
        let dest = root.join("out");
        fs::create_dir_all(&dest).unwrap();
        extract(&archive, &dest).unwrap();
        assert_eq!(fs::read_to_string(dest.join("skill/SKILL.md")).unwrap(), "hello");
        assert!(dest.join("skill/scripts/a.py").is_file());

        let bad = root.join("bad.zip");
        write_zip(&bad, &[("../escape.txt", b"nope")]);
        let dest_bad = root.join("out-bad");
        fs::create_dir_all(&dest_bad).unwrap();
        let error = extract(&bad, &dest_bad).unwrap_err().to_string();
        assert!(error.contains("path traversal"), "unexpected error: {error}");
        assert!(!root.join("escape.txt").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn enforces_zip_entry_and_size_limits() {
        let root = scratch("limits");
        let archive = root.join("bomb.zip");
        write_zip(&archive, &[("a.txt", &[b'A'; 2000]), ("b.txt", &[b'B'; 2000])]);
        let dest = root.join("out");
        fs::create_dir_all(&dest).unwrap();
        let limits = Limits {
            max_entries: 10,
            max_bytes: 100_000,
            max_file_bytes: 1024,
        };
        let error = extract_zip(&archive, &dest, limits).unwrap_err().to_string();
        assert!(error.contains("declares 2000 bytes"), "unexpected error: {error}");

        let dest2 = root.join("out2");
        fs::create_dir_all(&dest2).unwrap();
        let limits = Limits {
            max_entries: 1,
            max_bytes: 100_000,
            max_file_bytes: 4096,
        };
        let error = extract_zip(&archive, &dest2, limits).unwrap_err().to_string();
        assert!(error.contains("more than 1 entries"), "unexpected error: {error}");
        let _ = fs::remove_dir_all(&root);
    }
}
