// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Shared non-blocking file I/O, OS-byte/Latin-1 helpers, metadata fingerprinting, and process guards.

use super::git_discovery::is_forbidden_magic_include_path;
use std::path::{Path, PathBuf};

pub(super) const SHA1_EMPTY_TREE_HEX: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
pub(super) const SHA256_EMPTY_TREE_HEX: &str =
    "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321";

/// Resolves the active `.git` metadata directories (including linked worktree `commondir`)
/// for `work_dir`, together with every `.git` gitfile and `commondir` file inspected so
/// callers can include them in `PLAN_CACHE` invalidation fingerprints.
///
/// Propagates any FIFO/device/oversized file or forbidden procfs/fd magic-path error into
pub(super) fn record_metadata_pre_read(
    path: PathBuf,
    watched: &mut Vec<PathBuf>,
    pre_reads: &mut Vec<(PathBuf, u64)>,
) {
    let fp = compute_single_file_fingerprint(&path, racy_clean_cutoff());
    pre_reads.push((path.clone(), fp));
    watched.push(path);
}

/// Checks whether `bytes` from a regular `HEAD` file is syntactically valid per Git's
/// `setup.c:validate_headref` (at most 255 bytes truncated at NUL; `ref:` followed by Git
/// `sane_ctype` whitespace `[ \t\r\n]*` and `refs/`, or a leading 40-char hex object ID
/// matching `get_oid_hex_any`).
pub(super) fn is_valid_git_head_bytes(bytes: &[u8]) -> bool {
    let prefix = &bytes[..bytes.len().min(255)];
    let c_str = prefix.split(|&b| b == 0).next().unwrap_or(prefix);
    if let Some(mut rest) = c_str.strip_prefix(b"ref:") {
        while let Some((&first, tail)) = rest.split_first() {
            if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
                rest = tail;
            } else {
                break;
            }
        }
        return rest.starts_with(b"refs/");
    }
    c_str.len() >= 40 && c_str[..40].iter().all(u8::is_ascii_hexdigit)
}

/// Returns `true` if `path` is a directory AND searchable (`X_OK`) by the current user,
/// matching Git's `setup.c:is_git_directory` (`access(..., X_OK)` + directory check) without
/// `unsafe` code (`chmod 000` dirs and regular files both fail `metadata(path.join("."))`).
pub(super) fn is_searchable_dir(path: &Path) -> bool {
    std::fs::metadata(path.join(".")).is_ok_and(|m| m.is_dir())
}

/// ASCII case-insensitive equality for `OsStr` filenames (ensuring macOS APFS / Windows
/// case-insensitive filesystem parity without allocating).
pub(super) fn os_eq_ignore_ascii_case(name: &std::ffi::OsStr, target: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        name.as_bytes().eq_ignore_ascii_case(target.as_bytes())
    }
    #[cfg(not(unix))]
    {
        name.to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(target))
    }
}

/// ASCII case-insensitive prefix check for `OsStr` filenames.
pub(super) fn os_starts_with_ignore_ascii_case(name: &std::ffi::OsStr, prefix: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let b = name.as_bytes();
        let p = prefix.as_bytes();
        b.len() >= p.len() && b[..p.len()].eq_ignore_ascii_case(p)
    }
    #[cfg(not(unix))]
    {
        name.to_str().is_some_and(|s| {
            s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)
        })
    }
}

/// Returns `true` when `a` and `b` refer to the same existing filesystem entry (same
/// `(dev, ino)` on Unix, or identical canonical path elsewhere), distinguishing case-insensitive
/// aliases (e.g. `.GIT` == `.git` on APFS) from distinct directories on case-sensitive Linux.
pub(super) fn is_same_existing_path(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let (Ok(ma), Ok(mb)) = (std::fs::symlink_metadata(a), std::fs::symlink_metadata(b)) {
            return ma.dev() == mb.dev() && ma.ino() == mb.ino();
        }
        false
    }
    #[cfg(not(unix))]
    {
        if let (Ok(ca), Ok(cb)) = (a.canonicalize(), b.canonicalize()) {
            return ca == cb;
        }
        false
    }
}

/// Joins raw Git index path bytes onto `work_dir` using `Path::components()` semantics (matching
/// `gix_fs::Stack`'s `ToNormalPathComponents for &Path`, which collapses repeated slashes
/// `a//run.sh`, interior `.` `a/./run.sh`, and trailing slashes `run.sh/`), while rejecting
/// empty, NUL, absolute, `..` traversal, and symlinked parent directory components — without
/// rejecting valid Linux filenames such as `:!run.sh` or `.GIT/run.sh`.
pub(super) fn join_raw_index_path_in_worktree(work_dir: &Path, raw: &[u8]) -> Option<PathBuf> {
    use std::path::Component;
    if raw.is_empty() || raw.contains(&0) {
        return None;
    }
    #[cfg(windows)]
    if raw.contains(&b'\\') {
        return None;
    }
    let rel_path = raw_bytes_to_path_buf(raw);
    let mut normal_segs: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => normal_segs.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if normal_segs.is_empty() {
        return None;
    }
    let mut cur = work_dir.to_path_buf();
    let last_idx = normal_segs.len() - 1;
    for (idx, seg) in normal_segs.into_iter().enumerate() {
        cur.push(seg);
        if idx < last_idx {
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {}
                _ => return None,
            }
        }
    }
    Some(cur)
}

pub(super) fn expand_with_precomposed_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        if !out.contains(p) {
            out.push(p.clone());
        }
        let pre = gix::utils::str::precompose_path(std::borrow::Cow::Borrowed(p.as_path()));
        if pre.as_ref() != p.as_path() {
            let owned = pre.into_owned();
            if !out.contains(&owned) {
                out.push(owned);
            }
        }
    }
    out
}

/// Maximum size in bytes of any repository config or attributes file read by the scanner.
pub(super) const MAX_CONFIG_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Outcome of reading a config or attributes file with FIFO/device and size guards.
pub(super) enum ConfigReadOutcome {
    Bytes(Vec<u8>),
    MissingOrSkipped,
    SecurityViolation(String),
}

pub(super) fn bytes_to_latin1(bytes: &[u8]) -> String {
    let stripped = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    stripped.iter().copied().map(char::from).collect()
}

pub(super) fn bytes_to_latin1_raw(bytes: &[u8]) -> String {
    bytes.iter().copied().map(char::from).collect()
}

pub(super) fn raw_bytes_to_path_buf(bytes: &[u8]) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec()))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

pub(crate) fn open_readonly_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        let fd = rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        Ok(std::fs::File::from(fd))
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(path)
    }
}

/// Opens `path` read-only without blocking and without following a final symlink (`O_NOFOLLOW`),
/// preventing regular-file -> external-symlink TOCTOU swaps between `symlink_metadata` and `open`.
pub(crate) fn open_readonly_nonblocking_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        let fd = rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC
                | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        Ok(std::fs::File::from(fd))
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(path)
    }
}

/// Opens `path` non-blockingly, verifies the opened file descriptor is a regular file
/// within `max_bytes`, and reads at most `max_bytes` bytes (rejecting FIFOs, devices,
/// directories, and oversized/growing files without blocking).
pub(crate) fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;

    let file = open_readonly_nonblocking(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds maximum bounded read size",
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(65_536));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds maximum bounded read size",
        ));
    }
    Ok(buf)
}

/// Returns `true` when `name` matches Git's built-in `fsmonitor--daemon` UNIX domain socket
/// (`fsmonitor--daemon.ipc`, ASCII case-insensitive) and `ft` is a direct, non-symlink socket.
///
/// This function checks only the entry name and file type; callers must invoke it solely for
/// entries directly inside a Git metadata directory root (`$GIT_DIR`, `.git/worktrees/<name>`,
/// or `.git/modules/<name>`). Neither in-process `gix` (whose `fsmonitor` feature is disabled)
/// nor sandboxed `git` (`core.fsmonitor=false`) opens or connects to this socket, so skipping it
/// avoids false-positive rejections when `core.fsmonitor = true` is set globally while still
/// rejecting symlinks, FIFOs, devices, and sockets under any other name.
pub(super) fn is_git_fsmonitor_ipc_socket(name: &std::ffi::OsStr, ft: std::fs::FileType) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        os_eq_ignore_ascii_case(name, "fsmonitor--daemon.ipc") && !ft.is_symlink() && ft.is_socket()
    }
    #[cfg(not(unix))]
    {
        let _ = (name, ft);
        false
    }
}

/// Validates that `path` (if it exists) is a regular file (not a FIFO, socket, or device),
/// does not traverse forbidden procfs/fd magic paths, and does not exceed `max_bytes`.
pub(super) fn verify_regular_git_metadata_file(
    path: &Path,
    max_bytes: Option<u64>,
) -> std::result::Result<(), String> {
    if path.symlink_metadata().is_err() {
        return Ok(());
    }
    if is_forbidden_magic_include_path("", path) {
        return Err(format!(
            "Untrusted repository metadata path '{}' resolves through forbidden procfs/fd path",
            path.display()
        ));
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        let ft = meta.file_type();
        if ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
            return Err(format!(
                "Untrusted repository metadata path '{}' is a special device or FIFO",
                path.display()
            ));
        }
    }
    if !meta.is_file() {
        return Ok(());
    }
    if let Some(limit) = max_bytes
        && meta.len() > limit
    {
        return Err(format!(
            "Repository metadata file '{}' exceeds maximum safe size ({limit} bytes)",
            path.display()
        ));
    }
    let Ok(file) = open_readonly_nonblocking(path) else {
        return Ok(());
    };
    let Ok(fd_meta) = file.metadata() else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        let ft = fd_meta.file_type();
        if ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
            return Err(format!(
                "Untrusted repository metadata path '{}' is a special device or FIFO",
                path.display()
            ));
        }
    }
    if let Some(limit) = max_bytes
        && fd_meta.is_file()
        && fd_meta.len() > limit
    {
        return Err(format!(
            "Repository metadata file '{}' exceeds maximum safe size ({limit} bytes)",
            path.display()
        ));
    }
    Ok(())
}

pub(super) fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(super) fn kill_pid_and_pgrp(pid: u32) {
    #[cfg(unix)]
    {
        let raw = pid as i32;
        if let Some(p) = rustix::process::Pid::from_raw(raw) {
            let _ = rustix::process::kill_process_group(p, rustix::process::Signal::KILL);
            let _ = rustix::process::kill_process(p, rustix::process::Signal::KILL);
        }
    }
    #[cfg(not(unix))]
    let _ = pid;
}

pub(super) struct ProbeChildGuard(pub(super) std::process::Child);
impl Drop for ProbeChildGuard {
    fn drop(&mut self) {
        kill_pid_and_pgrp(self.0.id());
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) struct ProbeWatchdogGuard {
    pub(super) state: std::sync::Arc<(parking_lot::Mutex<bool>, parking_lot::Condvar)>,
    pub(super) handle: Option<std::thread::JoinHandle<()>>,
}
impl Drop for ProbeWatchdogGuard {
    fn drop(&mut self) {
        {
            let (lock, cvar) = &*self.state;
            let mut finished = lock.lock();
            *finished = true;
            cvar.notify_all();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub(super) fn read_raw_bytes_checked(path: &Path) -> ConfigReadOutcome {
    use std::io::Read as _;

    if is_forbidden_magic_include_path("", path) {
        return ConfigReadOutcome::SecurityViolation(format!(
            "Untrusted repository config or attributes path '{}' resolves through forbidden procfs/fd path",
            path.display()
        ));
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return ConfigReadOutcome::MissingOrSkipped;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        let ft = meta.file_type();
        if ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
            return ConfigReadOutcome::SecurityViolation(format!(
                "Untrusted repository config or attributes path '{}' is a special device or FIFO",
                path.display()
            ));
        }
    }
    if !meta.is_file() {
        return ConfigReadOutcome::MissingOrSkipped;
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return ConfigReadOutcome::SecurityViolation(format!(
            "Repository config or attributes file '{}' exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)",
            path.display()
        ));
    }
    let Ok(file) = open_readonly_nonblocking(path) else {
        return ConfigReadOutcome::MissingOrSkipped;
    };
    let Ok(fd_meta) = file.metadata() else {
        return ConfigReadOutcome::MissingOrSkipped;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        let ft = fd_meta.file_type();
        if ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
            return ConfigReadOutcome::SecurityViolation(format!(
                "Untrusted repository config or attributes path '{}' is a special device or FIFO",
                path.display()
            ));
        }
    }
    if !fd_meta.is_file() {
        return ConfigReadOutcome::MissingOrSkipped;
    }
    let mut bytes = Vec::with_capacity(fd_meta.len().min(65_536) as usize);
    if file
        .take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return ConfigReadOutcome::MissingOrSkipped;
    }
    if bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return ConfigReadOutcome::SecurityViolation(format!(
            "Repository config or attributes file '{}' exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)",
            path.display()
        ));
    }
    ConfigReadOutcome::Bytes(bytes)
}

pub(super) fn read_raw_latin1_checked(path: &Path) -> std::result::Result<Option<String>, String> {
    match read_raw_bytes_checked(path) {
        ConfigReadOutcome::Bytes(b) => Ok(Some(bytes_to_latin1(&b))),
        ConfigReadOutcome::MissingOrSkipped => Ok(None),
        ConfigReadOutcome::SecurityViolation(msg) => Err(msg),
    }
}

pub(super) fn latin1_to_bytes(s: &str) -> Vec<u8> {
    s.chars().map(|c| c as u8).collect()
}

pub(super) fn latin1_to_os_string(s: &str) -> std::ffi::OsString {
    let bytes = latin1_to_bytes(s);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(bytes)
    }
    #[cfg(not(unix))]
    {
        std::ffi::OsString::from(String::from_utf8_lossy(&bytes).into_owned())
    }
}

pub(super) fn latin1_to_path_buf(s: &str) -> PathBuf {
    PathBuf::from(latin1_to_os_string(s))
}

pub(super) fn hash_metadata(meta: &std::fs::Metadata, hasher: &mut impl std::hash::Hasher) {
    use std::hash::Hash;
    meta.len().hash(hasher);
    meta.file_type().is_symlink().hash(hasher);
    meta.file_type().is_file().hash(hasher);
    if let Ok(mtime) = meta.modified()
        && let Ok(dur) = mtime.duration_since(std::time::UNIX_EPOCH)
    {
        true.hash(hasher);
        dur.as_secs().hash(hasher);
        dur.subsec_nanos().hash(hasher);
    } else {
        false.hash(hasher);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.dev().hash(hasher);
        meta.ino().hash(hasher);
        meta.ctime().hash(hasher);
        meta.ctime_nsec().hash(hasher);
        meta.mode().hash(hasher);
    }
}

/// Maximum size of a recently modified watched file eligible for racy-clean content hashing
/// (aligned with [`MAX_CONFIG_FILE_BYTES`] and only triggered within the 2-second racy window).
pub(super) const RACY_CLEAN_MAX_BYTES: u64 = MAX_CONFIG_FILE_BYTES;

/// Returns the racy-clean cutoff timestamp (`now - 2s`). Files modified at or after this
/// cutoff may have experienced a same-tick/same-second in-place rewrite, so small files
/// within this window include a content hash alongside metadata.
pub(super) fn racy_clean_cutoff() -> std::time::SystemTime {
    std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(2))
        .unwrap_or(std::time::UNIX_EPOCH)
}

pub(super) fn is_metadata_racy(meta: &std::fs::Metadata, cutoff: std::time::SystemTime) -> bool {
    if let Ok(mtime) = meta.modified() {
        if mtime >= cutoff {
            return true;
        }
    } else {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let Ok(cutoff_dur) = cutoff.duration_since(std::time::UNIX_EPOCH) {
            let ctime_secs = u64::try_from(meta.ctime()).unwrap_or(0);
            if ctime_secs >= cutoff_dur.as_secs() {
                return true;
            }
        }
    }
    false
}

pub(super) fn hash_file_entry(
    path: &Path,
    cutoff: std::time::SystemTime,
    hasher: &mut impl std::hash::Hasher,
) {
    use std::hash::Hash;
    use std::io::Read as _;

    path.hash(hasher);
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            1u8.hash(hasher);
            hash_metadata(&meta, hasher);
            let effective_meta = if meta.file_type().is_symlink() {
                if let Ok(link_target) = std::fs::read_link(path) {
                    4u8.hash(hasher);
                    link_target.hash(hasher);
                }
                if let Ok(target_meta) = std::fs::metadata(path) {
                    2u8.hash(hasher);
                    hash_metadata(&target_meta, hasher);
                    Some(target_meta)
                } else {
                    0u8.hash(hasher);
                    None
                }
            } else {
                Some(meta)
            };
            if let Some(m) = effective_meta
                && m.is_file()
                && m.len() <= RACY_CLEAN_MAX_BYTES
                && is_metadata_racy(&m, cutoff)
                && let Ok(file) = open_readonly_nonblocking(path)
                && let Ok(fd_meta) = file.metadata()
                && fd_meta.is_file()
            {
                let mut buf = Vec::with_capacity(fd_meta.len().min(65_536) as usize);
                if file
                    .take(RACY_CLEAN_MAX_BYTES + 1)
                    .read_to_end(&mut buf)
                    .is_ok()
                {
                    3u8.hash(hasher);
                    buf.hash(hasher);
                }
            }
        }
        Err(_) => {
            0u8.hash(hasher);
        }
    }
}

pub(super) fn compute_single_file_fingerprint(path: &Path, cutoff: std::time::SystemTime) -> u64 {
    use std::hash::Hasher;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    hash_file_entry(path, cutoff, &mut hasher);
    hasher.finish()
}

/// Computes a deterministic 64-bit metadata fingerprint over the watched config and
/// attribute files, avoiding file reads on steady-state files while applying Git's
/// 2-second racy-clean safeguard for recently modified small files.
pub(super) fn compute_files_metadata_fingerprint(files: &[PathBuf]) -> u64 {
    use std::hash::Hasher;
    let cutoff = racy_clean_cutoff();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for path in files {
        hash_file_entry(path, cutoff, &mut hasher);
    }
    hasher.finish()
}
