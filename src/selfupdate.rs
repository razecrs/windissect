//! Release checks and in-place updates from GitHub Releases.
//!
//! Every command shows, on stderr and only to a terminal, whether a newer release than the
//! running one exists. The answer comes from a cache refreshed in the background at most once a
//! day, so a run never waits on the network. `windissect update` installs the latest release
//! (or `--version X`); `windissect rollback` installs an older one. Both download the release
//! archive for this platform and its published `.sha256`, refuse a mismatch, unpack it, and
//! swap every file of the installation directory: a file in use is renamed to `<name>.old`
//! first (Windows allows renaming a running executable), and leftover `.old` files are removed
//! on a later run. Downloads use the system's `curl` and unpacking its `tar` (on Windows,
//! bsdtar, which also reads zip), both present on Windows 10 1803 and later.
//!
//! The check is skipped when `WINDISSECT_NO_UPDATE_CHECK` or `CI` is set.

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const REPO: &str = "razecrs/windissect";
const CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;
/// The first release that has `update` and `rollback`: rolling back below it leaves no way
/// back except downloading a release by hand.
const FIRST_SELF_UPDATING: [u32; 3] = [1, 5, 0];

#[cfg(windows)]
const ARCHIVE_SUFFIX: &str = "windows-x64.zip";
#[cfg(not(windows))]
const ARCHIVE_SUFFIX: &str = "linux-x64.tar.gz";
#[cfg(windows)]
const CLI_NAME: &str = "windissect.exe";
#[cfg(not(windows))]
const CLI_NAME: &str = "windissect";

type Version = [u32; 3];

/// "v1.2.3" or "1.2.3" -> [1, 2, 3]. Pre-releases ("1.2.3-rc1") and anything else are None.
fn parse_version(text: &str) -> Option<Version> {
    let text = text.strip_prefix('v').unwrap_or(text);
    let mut parts = text.split('.');
    let mut version = [0u32; 3];
    for slot in &mut version {
        let part = parts.next()?;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = part.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(version)
}

fn current_version() -> Version {
    parse_version(env!("CARGO_PKG_VERSION")).unwrap_or([0, 0, 0])
}

fn tag_of(version: Version) -> String {
    format!("v{}.{}.{}", version[0], version[1], version[2])
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Serialize, Deserialize)]
struct CheckCache {
    checked_at: u64,
    latest: String,
}

fn cache_path() -> Option<PathBuf> {
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from)?;
    #[cfg(not(windows))]
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))?;
    Some(base.join("Windissect").join("update-check.json"))
}

fn read_cache() -> Option<CheckCache> {
    let text = std::fs::read_to_string(cache_path()?).ok()?;
    serde_json::from_str(&text).ok()
}

/// Written to a temporary file and renamed, so a run that exits mid-write never leaves a
/// truncated cache.
fn write_cache(cache: &CheckCache) {
    let Some(path) = cache_path() else { return };
    let Some(dir) = path.parent() else { return };
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let Ok(text) = serde_json::to_string(cache) else {
        return;
    };
    let tmp = path.with_extension(format!("json.{}", std::process::id()));
    if std::fs::write(&tmp, text).is_ok() && std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn checks_disabled() -> bool {
    std::env::var_os("WINDISSECT_NO_UPDATE_CHECK").is_some()
        || std::env::var_os("CI").is_some()
        || !crate::settings::Settings::load_or_default().bool("update_check")
}

/// Before a command runs: remove `.old` files a previous update left, print the cached answer
/// when it names a newer release, and refresh the cache in the background when it is stale.
pub fn startup_notice() {
    if let Some(dir) = install_dir() {
        remove_old_files(&dir, 0);
    }
    if checks_disabled() || !std::io::stderr().is_terminal() {
        return;
    }
    let cache = read_cache();
    if let Some(cache) = &cache
        && let Some(latest) = parse_version(&cache.latest)
        && latest > current_version()
    {
        eprintln!(
            "Windissect {} is available (installed: {}). Run `windissect update` to install it.",
            cache.latest,
            tag_of(current_version())
        );
    }
    let stale =
        cache.is_none_or(|c| now_secs().saturating_sub(c.checked_at) >= CHECK_INTERVAL_SECS);
    if stale {
        // Detached: if the command finishes first, the next run tries again.
        std::thread::spawn(|| {
            if let Ok(latest) = latest_release(3) {
                write_cache(&CheckCache {
                    checked_at: now_secs(),
                    latest,
                });
            }
        });
    }
}

/// `curl` with redirects, HTTPS only, failing on HTTP errors.
fn curl(url: &str, timeout_secs: u32, out: Option<&Path>) -> Result<Vec<u8>> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
    ])
    .arg(timeout_secs.to_string())
    .args([
        "-H",
        "Accept: application/vnd.github+json",
        "-A",
        "windissect-updater",
    ]);
    if let Some(path) = out {
        cmd.arg("-o").arg(path);
    }
    let output = cmd
        .arg(url)
        .output()
        .context("running curl (it ships with Windows 10 1803 and later)")?;
    if !output.status.success() {
        bail!(
            "downloading {url} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output.stdout)
}

fn latest_release(timeout_secs: u32) -> Result<String> {
    let body = curl(
        &format!("https://api.github.com/repos/{REPO}/releases/latest"),
        timeout_secs,
        None,
    )?;
    let json: serde_json::Value =
        serde_json::from_slice(&body).context("reading the release JSON")?;
    let tag = json
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("the latest release has no tag_name"))?;
    Ok(tag.to_string())
}

/// Published (not draft, not pre-release) release tags with a parseable version, newest first.
fn releases() -> Result<Vec<(Version, String)>> {
    let body = curl(
        &format!("https://api.github.com/repos/{REPO}/releases?per_page=100"),
        20,
        None,
    )?;
    let json: serde_json::Value =
        serde_json::from_slice(&body).context("reading the release list")?;
    let list = json
        .as_array()
        .ok_or_else(|| anyhow!("the release list is not an array"))?;
    let mut tags = Vec::new();
    for release in list {
        let flag =
            |name: &str| release.get(name).and_then(serde_json::Value::as_bool) == Some(true);
        if flag("draft") || flag("prerelease") {
            continue;
        }
        let Some(tag) = release.get("tag_name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if let Some(version) = parse_version(tag) {
            tags.push((version, tag.to_string()));
        }
    }
    tags.sort_by_key(|t| std::cmp::Reverse(t.0));
    Ok(tags)
}

/// The directory the running executable lives in, symlinks resolved. On Windows without the
/// `\\?\` prefix canonicalize adds, so messages show the path people know.
fn install_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let exe = exe.canonicalize().unwrap_or(exe);
    let dir = exe.parent()?;
    let text = dir.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(plain) if !plain.starts_with("UNC\\") => Some(PathBuf::from(plain)),
        _ => Some(dir.to_path_buf()),
    }
}

/// A cargo build directory: updating it would overwrite build output, not an installation.
fn is_dev_build(dir: &Path) -> bool {
    let parts: Vec<String> = dir
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    parts
        .windows(2)
        .any(|w| w[0] == "target" && (w[1] == "release" || w[1] == "debug"))
}

fn remove_old_files(dir: &Path, depth: u32) {
    if depth > 3 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            remove_old_files(&path, depth + 1);
        } else if path.extension().is_some_and(|e| e == "old") {
            // Still in use (a window from before the update is open): a later run removes it.
            let _ = std::fs::remove_file(&path);
        }
    }
}

fn sha256_file(path: &Path) -> Result<String> {
    use std::fmt::Write as _;
    let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let digest = Sha256::digest(&data);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

/// Every file under `root`, as paths relative to it.
fn files_under(root: &Path, rel: &Path, out: &mut Vec<PathBuf>, depth: u32) -> Result<()> {
    if depth > 8 {
        bail!(
            "{} nests too deeply for a release archive",
            root.join(rel).display()
        );
    }
    for entry in std::fs::read_dir(root.join(rel))? {
        let entry = entry?;
        let name = rel.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            files_under(root, &name, out, depth + 1)?;
        } else if kind.is_file() {
            out.push(name);
        }
    }
    Ok(())
}

/// Replace `target` with `source`, moving an existing `target` aside to `<target>.old`.
fn swap_in(source: &Path, target: &Path) -> Result<()> {
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut aside = target.as_os_str().to_owned();
    aside.push(".old");
    let aside = PathBuf::from(aside);
    if target.exists() {
        let _ = std::fs::remove_file(&aside);
        std::fs::rename(target, &aside).with_context(|| {
            format!(
                "moving {} aside (is the installation directory writable? an installation under \
                 Program Files needs an administrator prompt: rerun with --elevate)",
                target.display()
            )
        })?;
    }
    if let Err(e) = std::fs::copy(source, target) {
        if aside.exists() {
            let _ = std::fs::rename(&aside, target);
        }
        return Err(e).with_context(|| format!("writing {}", target.display()));
    }
    Ok(())
}

/// Before installing a release older than the updater itself: it has no `update` or
/// `rollback`, so the only way back is a manual download. Asks on a terminal; elsewhere
/// (scripts) it needs `--yes`.
fn confirm_without_updater(tag: &str, yes: bool) -> Result<()> {
    if parse_version(tag).is_none_or(|v| v >= FIRST_SELF_UPDATING) || yes {
        return Ok(());
    }
    let warning = format!(
        "{tag} predates `windissect update` and `windissect rollback`: once it is installed, \
         returning to a newer release means downloading it from https://github.com/{REPO}/releases"
    );
    if !std::io::stdin().is_terminal() {
        bail!("{warning}. Pass --yes to install it anyway.");
    }
    eprint!("{warning}.\nInstall {tag} anyway? [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if matches!(answer.trim(), "y" | "Y" | "yes" | "YES" | "Yes") {
        return Ok(());
    }
    bail!("cancelled; nothing was changed")
}

/// Download, verify, unpack and install release `tag` over the running installation.
fn install(tag: &str) -> Result<()> {
    let dir = install_dir().ok_or_else(|| anyhow!("cannot tell where Windissect is installed"))?;
    if is_dev_build(&dir) {
        bail!(
            "{} is a cargo build directory, not an installation; update it with git",
            dir.display()
        );
    }
    let asset = format!("Windissect-{tag}-{ARCHIVE_SUFFIX}");
    let base = format!("https://github.com/{REPO}/releases/download/{tag}");
    let work = std::env::temp_dir().join(format!("windissect-update-{}", std::process::id()));
    std::fs::create_dir_all(&work)?;
    let result = (|| -> Result<usize> {
        let archive = work.join(&asset);
        eprintln!("Downloading {asset}...");
        curl(&format!("{base}/{asset}"), 600, Some(&archive))?;
        let published = String::from_utf8(curl(&format!("{base}/{asset}.sha256"), 60, None)?)
            .context("the .sha256 file is not text")?;
        let expected = published
            .split_whitespace()
            .next()
            .ok_or_else(|| anyhow!("the .sha256 file is empty"))?
            .to_ascii_lowercase();
        let actual = sha256_file(&archive)?;
        if expected.len() != 64 || expected != actual {
            bail!(
                "{asset} does not match its published SHA-256 ({expected}, downloaded {actual}); nothing was changed"
            );
        }
        let stage = work.join("stage");
        std::fs::create_dir_all(&stage)?;
        let status = Command::new("tar")
            .arg("-xf")
            .arg(&archive)
            .arg("-C")
            .arg(&stage)
            .status()
            .context("running tar")?;
        if !status.success() {
            bail!("unpacking {asset} failed; nothing was changed");
        }
        // An archive whose files sit in one top-level folder: install that folder's contents.
        let mut root = stage.clone();
        let top: Vec<_> = std::fs::read_dir(&stage)?.flatten().collect();
        if top.len() == 1 && top[0].file_type()?.is_dir() {
            root = top[0].path();
        }
        if !root.join(CLI_NAME).is_file() {
            bail!("{asset} has no {CLI_NAME} at its top; nothing was changed");
        }
        let mut files = Vec::new();
        files_under(&root, Path::new(""), &mut files, 0)?;
        for rel in &files {
            swap_in(&root.join(rel), &dir.join(rel))?;
        }
        Ok(files.len())
    })();
    let _ = std::fs::remove_dir_all(&work);
    let count = result?;
    write_cache(&CheckCache {
        checked_at: now_secs(),
        latest: latest_release(10).unwrap_or_else(|_| tag.to_string()),
    });
    eprintln!(
        "Installed Windissect {tag} ({count} files) in {}. Close and reopen any Windissect window that was running.",
        dir.display()
    );
    if parse_version(tag).is_some_and(|v| v < FIRST_SELF_UPDATING) {
        eprintln!(
            "{tag} predates `windissect update`: to return to a newer release, download it from \
             https://github.com/{REPO}/releases"
        );
    }
    Ok(())
}

/// `windissect update [--version X] [--check]`.
pub fn update_command(version: Option<&str>, check: bool, yes: bool) -> Result<()> {
    let current = current_version();
    let target = match version {
        Some(v) => {
            let parsed =
                parse_version(v).ok_or_else(|| anyhow!("{v} is not a version like 1.2.3"))?;
            tag_of(parsed)
        }
        None => latest_release(20)?,
    };
    let target_version =
        parse_version(&target).ok_or_else(|| anyhow!("release tag {target} is not a version"))?;
    if check {
        if target_version > current {
            println!(
                "Windissect {target} is available (installed: {}).",
                tag_of(current)
            );
        } else {
            println!(
                "Windissect {} is up to date (latest: {target}).",
                tag_of(current)
            );
        }
        return Ok(());
    }
    if target_version == current {
        println!("Windissect {target} is already installed.");
        return Ok(());
    }
    if version.is_none() && target_version < current {
        println!(
            "The installed {} is newer than the latest release {target}; nothing to do.",
            tag_of(current)
        );
        return Ok(());
    }
    confirm_without_updater(&target, yes)?;
    install(&target)
}

/// `windissect rollback [<version>] [--list]`: without a version, the newest release older than
/// the running one.
pub fn rollback_command(version: Option<&str>, list: bool, yes: bool) -> Result<()> {
    let current = current_version();
    let all = releases()?;
    if list {
        for (v, tag) in &all {
            let mark = if *v == current { "  (installed)" } else { "" };
            println!("{tag}{mark}");
        }
        return Ok(());
    }
    let target = match version {
        Some(v) => {
            let parsed =
                parse_version(v).ok_or_else(|| anyhow!("{v} is not a version like 1.2.3"))?;
            all.iter()
                .find(|(rv, _)| *rv == parsed)
                .map(|(_, tag)| tag.clone())
                .ok_or_else(|| anyhow!("there is no published release {}", tag_of(parsed)))?
        }
        None => all
            .iter()
            .find(|(rv, _)| *rv < current)
            .map(|(_, tag)| tag.clone())
            .ok_or_else(|| anyhow!("no published release is older than {}", tag_of(current)))?,
    };
    if parse_version(&target) == Some(current) {
        println!("Windissect {target} is already installed.");
        return Ok(());
    }
    confirm_without_updater(&target, yes)?;
    install(&target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_parse_only_plain_releases() {
        assert_eq!(parse_version("v1.0.1"), Some([1, 0, 1]));
        assert_eq!(parse_version("1.5.0"), Some([1, 5, 0]));
        assert_eq!(parse_version("v10.20.30"), Some([10, 20, 30]));
        assert_eq!(parse_version("v1.0"), None);
        assert_eq!(parse_version("v1.0.1.2"), None);
        assert_eq!(parse_version("v1.0.1-rc1"), None);
        assert_eq!(parse_version("v1.x.1"), None);
        assert_eq!(parse_version(""), None);
        assert!(parse_version("v1.0.10") > parse_version("v1.0.9"));
    }

    #[test]
    fn cargo_build_directories_are_not_installations() {
        assert!(is_dev_build(Path::new("C:/src/windissect/target/release")));
        assert!(is_dev_build(Path::new("/home/u/windissect/target/debug")));
        assert!(!is_dev_build(Path::new(
            "C:/Users/u/AppData/Local/Programs/Windissect"
        )));
        assert!(!is_dev_build(Path::new("/opt/target")));
    }
}
