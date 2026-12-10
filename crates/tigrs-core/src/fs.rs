// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Shared bounded-read and atomic private-write filesystem helpers for `tigrs-core`.

use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

/// Resolves up to 40 levels of symbolic links on `path` so atomic file replacement
/// writes next to and replaces the symlink's target rather than replacing the symlink itself.
#[must_use]
pub(crate) fn resolve_symlink_target(path: &Path) -> PathBuf {
    let mut current = path.to_path_buf();
    for _ in 0..40 {
        match fs::read_link(&current) {
            Ok(target) => {
                if target.is_absolute() {
                    current = target;
                } else if let Some(parent) = current.parent() {
                    current = parent.join(target);
                } else {
                    current = target;
                }
            }
            Err(_) => break,
        }
    }
    current
}

fn format_byte_limit(max_bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    if max_bytes.is_multiple_of(MIB) && max_bytes >= MIB {
        format!("{} MiB", max_bytes / MIB)
    } else {
        format!("{max_bytes} bytes")
    }
}

/// Opens `path`, verifies it is a regular file within `max_bytes`, and reads its bytes
/// with a strict upper bound so FIFOs, directories, or growing files cannot hang or OOM.
pub(crate) fn read_bounded_file(
    path: &Path,
    max_bytes: u64,
    kind_label: &str,
) -> io::Result<Vec<u8>> {
    let file = File::open(path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("Failed to open {kind_label} file '{}': {e}", path.display()),
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("Failed to stat {kind_label} file '{}': {e}", path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Failed to open {kind_label} file '{}': not a regular file",
                path.display()
            ),
        ));
    }
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Failed to read {kind_label} file '{}': file size ({} bytes) exceeds {} limit",
                path.display(),
                meta.len(),
                format_byte_limit(max_bytes),
            ),
        ));
    }

    let mut content = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    let mut bounded = file.take(max_bytes.saturating_add(1));
    bounded.read_to_end(&mut content).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("Failed to read {kind_label} file '{}': {e}", path.display()),
        )
    })?;
    if content.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Failed to read {kind_label} file '{}': file exceeds {} limit",
                path.display(),
                format_byte_limit(max_bytes),
            ),
        ));
    }
    Ok(content)
}

/// Atomically writes `data` to `path` via a sibling tempfile + fsync + rename.
///
/// - Follows symbolic links (up to 40 hops) so dotfile-managed symlinks stay intact.
/// - Creates missing parent directories with mode `0o700` on Unix.
/// - Preserves existing target permissions on Unix, or defaults to `0o600` for new files.
pub(crate) fn atomic_write_private(
    path: &Path,
    data: &[u8],
    default_name: &str,
    kind_label: &str,
) -> io::Result<()> {
    let target_path = resolve_symlink_target(path);
    let existing_meta = fs::metadata(&target_path).ok();

    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "Failed to create {kind_label} directory '{}': {e}",
                            parent.display()
                        ),
                    )
                })?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "Failed to create {kind_label} directory '{}': {e}",
                        parent.display()
                    ),
                )
            })?;
        }
    }

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(default_name);
    let prefix = format!(".{file_name}.tmp.");
    let mut builder = tempfile::Builder::new();
    builder.prefix(&prefix);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms =
            existing_meta.map_or_else(|| fs::Permissions::from_mode(0o600), |m| m.permissions());
        builder.permissions(perms);
    }

    let mut tmp = builder.tempfile_in(parent).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "Failed to create temporary {kind_label} in '{}': {e}",
                parent.display()
            ),
        )
    })?;
    tmp.write_all(data).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "Failed to write temporary {kind_label} in '{}': {e}",
                parent.display()
            ),
        )
    })?;
    tmp.as_file().sync_all().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "Failed to sync temporary {kind_label} in '{}': {e}",
                parent.display()
            ),
        )
    })?;
    tmp.persist(&target_path).map_err(|e| {
        io::Error::new(
            e.error.kind(),
            format!(
                "Failed to atomically replace {kind_label} '{}': {}",
                target_path.display(),
                e.error
            ),
        )
    })?;
    if let Ok(dir_file) = File::open(parent) {
        let _ = dir_file.sync_all();
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_bounded_file_rejects_directory_and_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let dir_err = read_bounded_file(dir.path(), 1024, "test").unwrap_err();
        assert_eq!(dir_err.kind(), io::ErrorKind::InvalidInput);
        assert!(dir_err.to_string().contains("not a regular file"));

        let small = dir.path().join("small.txt");
        fs::write(&small, b"hello").unwrap();
        assert_eq!(read_bounded_file(&small, 1024, "test").unwrap(), b"hello");

        let oversized = dir.path().join("big.txt");
        fs::write(&oversized, b"0123456789").unwrap();
        let size_err = read_bounded_file(&oversized, 5, "test").unwrap_err();
        assert_eq!(size_err.kind(), io::ErrorKind::InvalidData);
        assert!(size_err.to_string().contains("exceeds 5 bytes limit"));
    }

    #[test]
    fn test_atomic_write_private_creates_private_dir_and_preserves_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let nested_dir = dir.path().join("private_dir");
        let target = nested_dir.join("data.txt");

        atomic_write_private(&target, b"v1\n", "data.txt", "test").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v1\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);

            // Custom mode preserved through relative symlink chain.
            fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
            let link = dir.path().join("link.txt");
            std::os::unix::fs::symlink("private_dir/data.txt", &link).unwrap();

            atomic_write_private(&link, b"v2\n", "data.txt", "test").unwrap();
            assert!(
                fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(fs::read(&target).unwrap(), b"v2\n");
            let updated_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(updated_mode, 0o640);
        }
    }
}
