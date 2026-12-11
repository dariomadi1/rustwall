//! Crash-safe configuration writes.
//!
//! A firewall's configuration should never be truncated by a crash mid-write,
//! and a file that failed to parse should never be silently replaced by an
//! empty one. Writes go to a sibling temporary file, are flushed and synced,
//! and only then renamed over the destination. The previous file is kept as
//! `<name>.bak`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Write `contents` to `path` atomically, keeping one backup.
///
/// The temporary file is created exclusively (never through an existing file
/// or symlink), inherits the destination's permissions when it exists and is
/// otherwise `0644`, and the directory entry is synced after the rename so the
/// new version survives a power loss.
pub fn write_atomic(path: impl AsRef<Path>, contents: &[u8]) -> std::io::Result<()> {
    write_atomic_inner(path.as_ref(), contents, true, true)
}

/// Write `contents` to `path` atomically without creating a `.bak` copy or
/// calling `fsync`. Suitable for frequently updated ephemeral files such as
/// daemon health reports (`status.json`).
pub fn write_atomic_ephemeral(path: impl AsRef<Path>, contents: &[u8]) -> std::io::Result<()> {
    write_atomic_inner(path.as_ref(), contents, false, false)
}

fn write_atomic_inner(
    path: &Path,
    contents: &[u8],
    keep_backup: bool,
    sync: bool,
) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }

    let existing_mode = mode_of(path);
    if keep_backup && path.is_file() {
        // Best effort: write backup via a fresh exclusive temp file + rename so
        // we never follow a pre-existing symlink at `<name>.bak`.
        let backup = backup_path(path);
        if let Ok(original) = std::fs::read(path) {
            let backup_tmp = temporary_path(&backup);
            let mode = existing_mode.unwrap_or(0o644);
            let backup_res = (|| {
                let mut file = create_exclusive(&backup_tmp, mode)?;
                file.write_all(&original)?;
                file.flush()?;
                drop(file);
                std::fs::rename(&backup_tmp, &backup)
            })();
            if backup_res.is_err() {
                let _ = std::fs::remove_file(&backup_tmp);
            }
        }
    }

    let temporary = temporary_path(path);
    let result = (|| {
        let mut file = create_exclusive(&temporary, existing_mode.unwrap_or(0o644))?;
        file.write_all(contents)?;
        file.flush()?;
        if sync {
            file.sync_all()?;
        }
        drop(file);
        std::fs::rename(&temporary, path)
    })();
    if let Err(error) = result {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    if sync {
        sync_parent(path);
    }
    Ok(())
}

#[cfg(unix)]
fn create_exclusive(path: &Path, mode: u32) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
}

#[cfg(not(unix))]
fn create_exclusive(path: &Path, _mode: u32) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(unix)]
fn mode_of(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .ok()
        .map(|meta| meta.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn mode_of(_path: &Path) -> Option<u32> {
    None
}

fn sync_parent(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Move an unreadable file aside instead of overwriting it. Returns the new
/// path when the move succeeded.
pub fn quarantine(path: impl AsRef<Path>) -> Option<PathBuf> {
    let path = path.as_ref();
    if !path.is_file() {
        return None;
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let target = path.with_file_name(format!(
        "{}.corrupt-{stamp}",
        path.file_name()?.to_string_lossy()
    ));
    std::fs::rename(path, &target).ok().map(|_| target)
}

fn backup_path(path: &Path) -> PathBuf {
    match path.file_name() {
        Some(name) => path.with_file_name(format!("{}.bak", name.to_string_lossy())),
        None => path.to_path_buf(),
    }
}

fn temporary_path(path: &Path) -> PathBuf {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    match path.file_name() {
        Some(name) => path.with_file_name(format!(
            "{}.tmp-{}-{seq}",
            name.to_string_lossy(),
            std::process::id()
        )),
        None => path.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("rw-atomic-{}-{name}", std::process::id()))
    }

    #[test]
    fn writes_and_then_keeps_a_backup() {
        let path = scratch("rules.json");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(backup_path(&path));

        write_atomic(&path, b"{\"v\":1}").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"v\":1}");

        write_atomic(&path, b"{\"v\":2}").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"v\":2}");
        assert_eq!(
            std::fs::read_to_string(backup_path(&path)).unwrap(),
            "{\"v\":1}",
            "previous version is preserved"
        );

        // No temporary files are left behind.
        let prefix = format!("rw-atomic-{}-rules.json", std::process::id());
        let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| name.starts_with(&prefix))
            .collect();
        assert!(
            leftovers.iter().all(|name| !name.contains(".tmp-")),
            "found leftover temp files: {leftovers:?}"
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(backup_path(&path));
    }

    #[test]
    fn quarantine_moves_the_original_aside() {
        let path = scratch("state.json");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, b"not json").unwrap();

        let moved = quarantine(&path).expect("quarantined");
        assert!(!path.exists(), "original moved away");
        assert_eq!(std::fs::read_to_string(&moved).unwrap(), "not json");

        let _ = std::fs::remove_file(&moved);
    }

    #[cfg(unix)]
    #[test]
    fn keeps_existing_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let path = scratch("mode.json");
        let _ = std::fs::remove_file(&path);
        write_atomic(&path, b"1").unwrap();
        assert_eq!(mode_of(&path), Some(0o644), "new files default to 0644");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_atomic(&path, b"2").unwrap();
        assert_eq!(mode_of(&path), Some(0o600), "rewrites keep the mode");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(backup_path(&path));
    }

    #[test]
    fn quarantine_ignores_missing_files() {
        let path = scratch("absent.json");
        let _ = std::fs::remove_file(&path);
        assert!(quarantine(&path).is_none());
    }
}
