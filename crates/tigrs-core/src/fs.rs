// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Shared bounded-read and atomic private-write filesystem helpers for `tigrs-core`.

use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

/// Maximum symlink indirection depth allowed when resolving a target path.
const MAX_SYMLINK_HOPS: usize = 40;

/// Resolves up to 40 levels of symbolic links on `path` so atomic file replacement
/// writes next to and replaces the symlink's target rather than replacing the symlink itself.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] if `path` traverses a symlink loop or exceeds
/// 40 levels of indirection, or propagates unexpected filesystem errors.
pub(crate) fn resolve_symlink_target(path: &Path) -> io::Result<PathBuf> {
    let mut current = path.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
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
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::NotFound
                ) =>
            {
                return Ok(current);
            }
            Err(err) => return Err(err),
        }
    }

    // After 40 hops, accept only if the final path is not itself another symlink.
    match fs::read_link(&current) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Too many levels of symbolic links while resolving '{}'",
                path.display()
            ),
        )),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::NotFound
            ) =>
        {
            Ok(current)
        }
        Err(err) => Err(err),
    }
}

fn format_byte_limit(max_bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    if max_bytes.is_multiple_of(MIB) && max_bytes >= MIB {
        format!("{} MiB", max_bytes / MIB)
    } else {
        format!("{max_bytes} bytes")
    }
}

fn open_nonblocking_readonly(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        let fd = rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(io::Error::from)?;
        Ok(File::from(fd))
    }
    #[cfg(not(unix))]
    {
        File::open(path)
    }
}

/// Opens `path` non-blockingly, verifies it is a regular file within `max_bytes`, and reads
/// its bytes with a strict upper bound so FIFOs, directories, or growing files cannot hang or OOM.
pub(crate) fn read_bounded_file(
    path: &Path,
    max_bytes: u64,
    kind_label: &str,
) -> io::Result<Vec<u8>> {
    let file = open_nonblocking_readonly(path).map_err(|e| {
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
/// - Follows symbolic links (up to 40 hops, failing on cycles) so dotfile-managed symlinks stay intact.
/// - Rejects filename-less paths (`"/"`, `""`, `".."`) and existing non-regular targets (FIFOs, devices, dirs).
/// - Creates missing parent directories with mode `0o700` on Unix.
/// - Creates temporary files `0o600` and preserves existing read/write permission bits via `fchmod`
///   (immune to process `umask` and stripping special/execute bits).
pub(crate) fn atomic_write_private(
    path: &Path,
    data: &[u8],
    default_name: &str,
    kind_label: &str,
) -> io::Result<()> {
    let target_path = resolve_symlink_target(path)?;
    atomic_write_private_resolved(&target_path, data, default_name, kind_label)
}

/// Atomically writes `data` to an already symlink-resolved `target_path`.
pub(crate) fn atomic_write_private_resolved(
    target_path: &Path,
    data: &[u8],
    default_name: &str,
    kind_label: &str,
) -> io::Result<()> {
    let Some(raw_file_name) = target_path.file_name() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Failed to write {kind_label} file '{}': invalid file path",
                target_path.display()
            ),
        ));
    };

    let existing_meta = match fs::symlink_metadata(target_path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Failed to write {kind_label} file '{}': target is not a regular file",
                        target_path.display()
                    ),
                ));
            }
            Some(meta)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "Failed to stat {kind_label} file '{}': {e}",
                    target_path.display()
                ),
            ));
        }
    };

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

    let file_name = raw_file_name.to_str().unwrap_or(default_name);
    let prefix = format!(".{file_name}.tmp.");
    let mut builder = tempfile::Builder::new();
    builder.prefix(&prefix);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Always create the temp file strictly private (0600); any preserved target
        // mode is applied afterward via fchmod so process umask cannot alter it.
        builder.permissions(fs::Permissions::from_mode(0o600));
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

    #[cfg(unix)]
    if let Some(meta) = existing_meta {
        use std::os::unix::fs::PermissionsExt;
        // Preserve rw bits via fchmod (immune to umask) while stripping execute and special bits.
        let preserved_mode = meta.permissions().mode() & 0o666;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(preserved_mode))
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "Failed to set permissions on temporary {kind_label} in '{}': {e}",
                        parent.display()
                    ),
                )
            })?;
    }

    tmp.persist(target_path).map_err(|e| {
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
    fn test_read_bounded_file_rejects_directory_oversized_and_exact_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let dir_err = read_bounded_file(dir.path(), 1024, "test").unwrap_err();
        assert_eq!(dir_err.kind(), io::ErrorKind::InvalidInput);
        assert!(dir_err.to_string().contains("not a regular file"));

        let exact = dir.path().join("exact.txt");
        fs::write(&exact, b"12345").unwrap();
        assert_eq!(read_bounded_file(&exact, 5, "test").unwrap(), b"12345");

        let oversized = dir.path().join("big.txt");
        fs::write(&oversized, b"123456").unwrap();
        let size_err = read_bounded_file(&oversized, 5, "test").unwrap_err();
        assert_eq!(size_err.kind(), io::ErrorKind::InvalidData);
        assert!(size_err.to_string().contains("exceeds 5 bytes limit"));
    }

    #[cfg(unix)]
    #[test]
    fn test_read_and_write_reject_fifo_without_hanging() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("named.pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo must execute");
        assert!(status.success(), "mkfifo failed");

        // Must return immediately (no hang) and report InvalidInput.
        let read_err = read_bounded_file(&fifo, 1024, "test").unwrap_err();
        assert_eq!(read_err.kind(), io::ErrorKind::InvalidInput);
        assert!(read_err.to_string().contains("not a regular file"));

        // Must refuse to overwrite the FIFO with a regular file.
        let write_err = atomic_write_private(&fifo, b"nope", "pipe", "test").unwrap_err();
        assert_eq!(write_err.kind(), io::ErrorKind::InvalidInput);
        assert!(write_err.to_string().contains("not a regular file"));
        assert!(!fs::symlink_metadata(&fifo).unwrap().is_file());
    }

    #[cfg(unix)]
    #[test]
    fn test_resolve_symlink_loop_and_non_regular_targets_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::os::unix::fs::symlink(&b, &a).unwrap();
        std::os::unix::fs::symlink(&a, &b).unwrap();

        let loop_err = resolve_symlink_target(&a).unwrap_err();
        assert_eq!(loop_err.kind(), io::ErrorKind::InvalidInput);
        assert!(loop_err.to_string().contains("Too many levels"));

        let write_err = atomic_write_private(&a, b"x", "a", "test").unwrap_err();
        assert_eq!(write_err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            fs::symlink_metadata(&a).unwrap().file_type().is_symlink(),
            "symlink loop must remain untouched on error"
        );

        // Symlink pointing to /dev/null must be rejected as non-regular.
        let dev_null_link = dir.path().join("null_link");
        std::os::unix::fs::symlink("/dev/null", &dev_null_link).unwrap();
        let null_err = atomic_write_private(&dev_null_link, b"x", "null", "test").unwrap_err();
        assert_eq!(null_err.kind(), io::ErrorKind::InvalidInput);
        assert!(null_err.to_string().contains("not a regular file"));
    }

    #[test]
    fn test_atomic_write_private_rejects_filenameless_paths() {
        for bad in [Path::new(""), Path::new("/"), Path::new("..")] {
            let err = atomic_write_private(bad, b"x", "data", "test").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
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

            // Custom mode preserved (and execute bits stripped) through relative symlink chain.
            fs::set_permissions(&target, fs::Permissions::from_mode(0o750)).unwrap();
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
