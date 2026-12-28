// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Worktree `.gitattributes`, `.gitignore`, status-file, `.git/modules/`, and nested submodule validation.

use super::MAX_GIT_CONFIG_OVERRIDES;
use super::command::{ensure_git_config_count_supported, resolve_safe_git_binary};
use super::config_scanner::ConfigSanitizationScanner;
use super::git_discovery::{
    discover_git_metadata_dirs_with_watched, is_forbidden_magic_include_path, resolve_commondir,
    resolve_gitfile, verify_config_includes_nonblocking, verify_git_dir_metadata_nonblocking,
};
use super::io_helpers::{
    ConfigReadOutcome, MAX_CONFIG_FILE_BYTES, expand_with_precomposed_paths,
    is_git_fsmonitor_ipc_socket, is_same_existing_path, is_searchable_dir,
    join_raw_index_path_in_worktree, os_eq_ignore_ascii_case, os_starts_with_ignore_ascii_case,
    raw_bytes_to_path_buf, read_raw_bytes_checked, verify_regular_git_metadata_file,
};
use super::paths::{
    RepoRelPath, WorktreeSafePath, normalize_lexical_path, verify_worktree_os_path_safety,
};
use super::refs_and_objects::{
    DirVisitKey, dir_visit_key, is_git_root_ref_name, resolve_head_commit_oid_nonblocking,
    verify_loose_object_nonblocking, verify_objects_and_alternates_nonblocking,
};
use super::tree_dag::{resolve_commit_header_first, verify_tree_dag_bounded_in_repo};
use std::path::{Path, PathBuf};
use tigrs_core::error::{Result, TigError};

/// Outcome of non-blockingly validating `<worktree>/.gitattributes` and every parent directory's
/// `.gitattributes` along a repository-relative path before querying a `WorktreeThenIdMapping`
/// attribute stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorktreeAttrSafety {
    /// Safe to query `WorktreeThenIdMapping` for this path.
    SafeForWorktree,
    /// A parent component along the path is a symlink, `.git`, or non-normal relative path in the
    /// worktree; fall back to `IdMapping`-only attributes so symlinks and `.git/` are never read.
    UseIdMappingOnly,
}

/// Non-blockingly validates `<work_dir>/.gitattributes` and every existing non-symlink parent
/// directory's `.gitattributes` along `rela_path` (across both raw and NFC-precomposed paths),
/// memoizing validated directories in `checked_dirs`.
///
/// Fails closed with [`TigError::Security`] on any FIFO, device, socket, procfs symlink, or
/// oversized `.gitattributes` file, and returns [`WorktreeAttrSafety::UseIdMappingOnly`] if any
/// parent component along `rela_path` is currently a symlink, `.git`, or non-normal path segment.
pub(crate) fn verify_worktree_gitattributes_for_path_cached(
    work_dir: &Path,
    rela_path: &[u8],
    checked_dirs: &mut std::collections::HashSet<PathBuf>,
) -> Result<WorktreeAttrSafety> {
    use std::path::Component;

    let wd_candidates =
        expand_with_precomposed_paths(std::slice::from_ref(&work_dir.to_path_buf()));
    let mut check_dir_gitattrs = |dir: &Path| -> Result<()> {
        if checked_dirs.contains(dir) {
            return Ok(());
        }
        verify_regular_git_metadata_file(&dir.join(".gitattributes"), Some(MAX_CONFIG_FILE_BYTES))
            .map_err(TigError::Security)?;
        checked_dirs.insert(dir.to_path_buf());
        Ok(())
    };

    for root in &wd_candidates {
        check_dir_gitattrs(root)?;
    }

    if rela_path.is_empty() {
        return Ok(WorktreeAttrSafety::SafeForWorktree);
    }
    if rela_path.contains(&0) {
        return Ok(WorktreeAttrSafety::UseIdMappingOnly);
    }
    #[cfg(windows)]
    if rela_path.contains(&b'\\') {
        return Ok(WorktreeAttrSafety::UseIdMappingOnly);
    }

    let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(gix::bstr::BStr::new(
        rela_path,
    )));
    let mut rel_variants: Vec<&[u8]> = Vec::with_capacity(2);
    rel_variants.push(rela_path);
    if pre.as_ref() != rela_path {
        rel_variants.push(pre.as_ref());
    }

    let mut safety = WorktreeAttrSafety::SafeForWorktree;
    for raw in rel_variants {
        // Match `gix_fs::Stack`'s `ToNormalPathComponents for &BStr` before `Path::components()`,
        // which strips trailing `/.` and interior `/./` segments (e.g. `sub/.` would otherwise
        // look like a single segment `["sub"]`, skipping `<wd>/sub` before `gix_fs::Stack` pushes
        // directory `sub` and opens `<wd>/sub/.gitattributes`).
        if raw.starts_with(b"/")
            || raw
                .split(|&b| b == b'/')
                .any(|seg| seg == b"." || seg == b"..")
        {
            return Ok(WorktreeAttrSafety::UseIdMappingOnly);
        }
        let rel_pb = raw_bytes_to_path_buf(raw);
        let mut normal_segs: Vec<&std::ffi::OsStr> = Vec::new();
        for comp in rel_pb.components() {
            match comp {
                Component::Normal(seg) => normal_segs.push(seg),
                Component::CurDir
                | Component::ParentDir
                | Component::RootDir
                | Component::Prefix(_) => {
                    return Ok(WorktreeAttrSafety::UseIdMappingOnly);
                }
            }
        }
        if normal_segs.len() <= 1 {
            continue;
        }
        let parent_segs = &normal_segs[..normal_segs.len() - 1];
        for root in &wd_candidates {
            let mut cur = root.clone();
            for &seg in parent_segs {
                if seg == ".git"
                    || (os_eq_ignore_ascii_case(seg, ".git")
                        && is_same_existing_path(&cur.join(seg), &cur.join(".git")))
                {
                    safety = WorktreeAttrSafety::UseIdMappingOnly;
                    break;
                }
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        safety = WorktreeAttrSafety::UseIdMappingOnly;
                        break;
                    }
                    Ok(meta) if meta.file_type().is_dir() => {
                        check_dir_gitattrs(&cur)?;
                    }
                    _ => break,
                }
            }
        }
    }
    Ok(safety)
}

/// Fast zero-allocation pre-filter checking whether raw index path bytes contain any `/`
/// (or `\` on Windows) delimited segment equal to `.git` ASCII case-insensitively.
#[inline]
pub(super) fn raw_path_has_dot_git_segment_ignore_case(raw: &[u8]) -> bool {
    raw.split(|&b| {
        #[cfg(windows)]
        {
            b == b'/' || b == b'\\'
        }
        #[cfg(not(windows))]
        {
            b == b'/'
        }
    })
    .any(|seg| seg.eq_ignore_ascii_case(b".git"))
}

/// Validates worktree `.gitignore`, `.gitattributes`, `.gitmodules`, and untracked nested
/// `<subdir>/.git` entries (root and nested subdirectories via zero-lstat `d_type` traversal,
/// ASCII case-insensitive for macOS APFS parity, plus NFC-precomposed worktree paths) AND
/// checks every index entry for canonical Git modes, forbidden `.git` path components, and
/// tracked `Mode::FILE_EXECUTABLE` (`100755`) FIFOs/devices/sockets so crafted static indexes
/// cannot hang `gix::Repository::status` or `git status`.
/// Validates that a raw `.git/index` entry path is strictly canonical and worktree-relative:
/// rejects empty paths, NUL bytes, backslashes, leading/trailing slashes (allowing a single
/// trailing `/` only on sparse-index `Mode::DIR` entries), empty segments (`//`), `.`, `..`,
/// root/prefix components, and `.git` / APFS case-folded `.git` components.
pub(super) fn verify_raw_index_entry_safety(
    wt_roots: &[PathBuf],
    raw_path: &[u8],
    is_dir_entry: bool,
) -> std::result::Result<(), String> {
    if raw_path.is_empty() || raw_path.contains(&0) || (cfg!(windows) && raw_path.contains(&b'\\'))
    {
        return Err(format!(
            "Untrusted repository index entry '{}' contains forbidden path characters",
            String::from_utf8_lossy(raw_path)
        ));
    }
    let trimmed = if is_dir_entry {
        raw_path.strip_suffix(b"/").unwrap_or(raw_path)
    } else {
        raw_path
    };
    if trimmed.is_empty()
        || trimmed
            .split(|&b| b == b'/')
            .any(|seg| seg.is_empty() || seg == b"." || seg == b"..")
    {
        return Err(format!(
            "Untrusted repository index entry '{}' contains forbidden traversal or absolute path component",
            String::from_utf8_lossy(raw_path)
        ));
    }
    #[cfg(windows)]
    {
        let pb = raw_bytes_to_path_buf(raw_path);
        if pb.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
                    | std::path::Component::CurDir
            )
        }) {
            return Err(format!(
                "Untrusted repository index entry '{}' contains forbidden traversal or drive-prefix path component",
                String::from_utf8_lossy(raw_path)
            ));
        }
    }
    if raw_path_has_dot_git_segment_ignore_case(raw_path) {
        let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(
            gix::bstr::BStr::new(raw_path),
        ));
        let mut variants: Vec<&[u8]> = Vec::with_capacity(2);
        variants.push(raw_path);
        if pre.as_ref() != raw_path {
            variants.push(pre.as_ref());
        }
        for v in variants {
            let pb = raw_bytes_to_path_buf(v);
            for root in wt_roots {
                let mut cur = root.clone();
                for comp in pb.components() {
                    match comp {
                        std::path::Component::Normal(seg) => {
                            if seg == ".git"
                                || (os_eq_ignore_ascii_case(seg, ".git")
                                    && is_same_existing_path(&cur.join(seg), &cur.join(".git")))
                            {
                                return Err(format!(
                                    "Untrusted repository index entry '{}' traverses forbidden .git path component",
                                    String::from_utf8_lossy(raw_path)
                                ));
                            }
                            cur.push(seg);
                        }
                        std::path::Component::ParentDir
                        | std::path::Component::RootDir
                        | std::path::Component::Prefix(_)
                        | std::path::Component::CurDir => {
                            return Err(format!(
                                "Untrusted repository index entry '{}' contains forbidden traversal or absolute path component",
                                String::from_utf8_lossy(raw_path)
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Verifies that every unique raw OS-byte matched path returned by `git grep --full-name -z`
/// resolves safely within the repository's worktree root BEFORE UTF-8 lossy decoding or control
/// character stripping (blocking worktree-boundary leaks even when a symlinked directory name
/// contains ANSI escape sequences, control characters, or invalid UTF-8 bytes).
pub(crate) fn verify_grep_raw_paths_in_worktree(dir: &Path, raw_paths: &[&[u8]]) -> Result<()> {
    if raw_paths.is_empty() {
        return Ok(());
    }
    let mut sec_err = None;
    let meta = discover_git_metadata_dirs_with_watched(dir, &mut sec_err);
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    let root = meta.repo_worktree_root.unwrap_or_else(|| dir.to_path_buf());
    for &raw_path in raw_paths {
        let rel_pb = raw_bytes_to_path_buf(raw_path);
        verify_worktree_os_path_safety(&root, rel_pb.as_os_str())?;
    }
    Ok(())
}

/// Verifies that a worktree-relative path stays inside the repository worktree (resolving
/// relative to `cwd`, including when `cwd` is a subdirectory of the worktree) and does not
/// resolve to a FIFO, socket, or device node before worktree-reading CLI commands (`git blame`
/// with `commit_oid == None`).
pub(crate) fn verify_worktree_file_nonblocking(
    cwd: &Path,
    rel_path: &RepoRelPath,
) -> Result<WorktreeSafePath> {
    let mut sec_err = None;
    let meta = discover_git_metadata_dirs_with_watched(cwd, &mut sec_err);
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    if let Some(ref wt_root) = meta.repo_worktree_root {
        for root in expand_with_precomposed_paths(std::slice::from_ref(wt_root)) {
            verify_regular_git_metadata_file(&root.join(".mailmap"), Some(MAX_CONFIG_FILE_BYTES))
                .map_err(TigError::Security)?;
        }
    }
    for root in expand_with_precomposed_paths(&[cwd.to_path_buf()]) {
        verify_regular_git_metadata_file(&root.join(".mailmap"), Some(MAX_CONFIG_FILE_BYTES))
            .map_err(TigError::Security)?;
    }
    let safe_path = if let Some(ref wt_root) = meta.repo_worktree_root
        && let (Ok(wt_canon), Ok(cwd_canon)) = (wt_root.canonicalize(), cwd.canonicalize())
        && let Ok(prefix) = cwd_canon.strip_prefix(&wt_canon)
    {
        if prefix.as_os_str().is_empty() {
            rel_path.verify_in_worktree(wt_root)?
        } else {
            let effective_rel = prefix.join(rel_path.as_str());
            verify_worktree_os_path_safety(wt_root, effective_rel.as_os_str())
                .map(WorktreeSafePath)?
        }
    } else {
        rel_path.verify_in_worktree(cwd)?
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        for meta in [
            std::fs::symlink_metadata(safe_path.as_path()).ok(),
            std::fs::metadata(safe_path.as_path()).ok(),
        ]
        .into_iter()
        .flatten()
        {
            let ft = meta.file_type();
            if ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
                return Err(TigError::Security(format!(
                    "Worktree path '{}' resolves to a special device or FIFO",
                    rel_path.as_str()
                )));
            }
        }
    }
    Ok(safe_path)
}

/// Validates root, ancestor, and (if `rel_path` is a directory) descendant `.gitignore` files
/// for `rel_path` inside `work_dir`, failing closed on FIFOs, devices, oversized files, or
/// searchable-but-unreadable (`chmod 0111`) directories before `git add`/`git clean` runs.
pub(crate) fn verify_worktree_gitignores_for_rel_path_nonblocking(
    work_dir: &Path,
    rel_path: &Path,
) -> Result<()> {
    const MAX_SCAN_DIRS: usize = 4_096;
    const MAX_SCAN_DEPTH: usize = 32;

    let check_dir_gitignores = |dir: &Path| -> Result<()> {
        verify_regular_git_metadata_file(&dir.join(".gitignore"), Some(MAX_CONFIG_FILE_BYTES))
            .map_err(TigError::Security)?;
        match std::fs::read_dir(dir) {
            Ok(entries) => {
                for entry_res in entries {
                    let Ok(entry) = entry_res else {
                        continue;
                    };
                    if os_eq_ignore_ascii_case(&entry.file_name(), ".gitignore") {
                        verify_regular_git_metadata_file(
                            &entry.path(),
                            Some(MAX_CONFIG_FILE_BYTES),
                        )
                        .map_err(TigError::Security)?;
                    }
                }
            }
            Err(e) if is_searchable_dir(dir) => {
                return Err(TigError::Security(format!(
                    "Untrusted repository worktree directory '{}' is searchable but unreadable (possible chmod 0111 evasion): {e}",
                    dir.display()
                )));
            }
            Err(_) => {}
        }
        Ok(())
    };

    for root in expand_with_precomposed_paths(&[work_dir.to_path_buf()]) {
        let mut cur = root.clone();
        check_dir_gitignores(&cur)?;
        let comps: Vec<_> = rel_path.components().collect();
        for comp in comps.iter().take(comps.len().saturating_sub(1)) {
            if let std::path::Component::Normal(seg) = comp {
                cur.push(seg);
                if cur
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_dir() && !m.is_symlink())
                {
                    check_dir_gitignores(&cur)?;
                }
            }
        }
        let target = root.join(rel_path);
        if target
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !m.is_symlink())
        {
            let mut queue = std::collections::VecDeque::new();
            queue.push_back((target, 0usize));
            let mut visited = 0usize;
            while let Some((dir, depth)) = queue.pop_front() {
                if depth > MAX_SCAN_DEPTH || visited >= MAX_SCAN_DIRS {
                    return Err(TigError::Security(format!(
                        "Directory '{}' exceeds safe nesting/size limit while validating .gitignore files",
                        rel_path.display()
                    )));
                }
                visited += 1;
                check_dir_gitignores(&dir)?;
                let entries = match std::fs::read_dir(&dir) {
                    Ok(e) => e,
                    Err(e) if is_searchable_dir(&dir) => {
                        return Err(TigError::Security(format!(
                            "Untrusted repository worktree directory '{}' is searchable but unreadable (possible chmod 0111 evasion): {e}",
                            dir.display()
                        )));
                    }
                    Err(_) => continue,
                };
                for entry_res in entries {
                    let Ok(entry) = entry_res else {
                        continue;
                    };
                    if entry.file_name() == ".git" {
                        continue;
                    }
                    if let Ok(ft) = entry.file_type()
                        && ft.is_dir()
                        && !ft.is_symlink()
                    {
                        queue.push_back((entry.path(), depth + 1));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Validates every entry in `idx` (canonical mode + strictly relative, non-`.git` path)
/// without walking the worktree, used before Tier-2 `git diff` section operations.
pub(crate) fn verify_index_file_entries_nonblocking(
    wd: &Path,
    idx: &gix::index::File,
) -> Result<()> {
    use gix::index::entry::Mode;
    let wd_candidates = expand_with_precomposed_paths(&[wd.to_path_buf()]);
    for entry in idx.entries() {
        let mode = entry.mode;
        if mode != Mode::FILE
            && mode != Mode::FILE_EXECUTABLE
            && mode != Mode::SYMLINK
            && mode != Mode::COMMIT
            && mode != Mode::DIR
        {
            return Err(TigError::Security(format!(
                "Untrusted repository index entry '{}' has non-canonical mode 0o{:06o}",
                entry.path(idx),
                mode.bits()
            )));
        }
        verify_raw_index_entry_safety(&wd_candidates, entry.path(idx).as_ref(), mode == Mode::DIR)
            .map_err(TigError::Security)?;
    }
    Ok(())
}

/// Validates worktree `.gitignore`/`.gitattributes`/`.gitmodules` files, index entry modes and
/// paths, and every regular/special file under `wd` before `gix` or `git` status scanning runs.
pub(crate) fn verify_worktree_status_files_nonblocking(
    wd: &Path,
    index: Option<&gix::index::File>,
) -> Result<()> {
    const MAX_WT_DIR_SCAN: usize = 131_072;
    const MAX_WT_DIR_DEPTH: usize = 64;
    let wd_candidates = expand_with_precomposed_paths(&[wd.to_path_buf()]);
    for root in &wd_candidates {
        for special in [".gitignore", ".gitattributes", ".gitmodules", ".mailmap"] {
            verify_regular_git_metadata_file(&root.join(special), Some(MAX_CONFIG_FILE_BYTES))
                .map_err(TigError::Security)?;
        }
        if let Some(idx) = index {
            use gix::index::entry::Mode;
            let root_slice = std::slice::from_ref(root);
            for entry in idx.entries() {
                let mode = entry.mode;
                if mode != Mode::FILE
                    && mode != Mode::FILE_EXECUTABLE
                    && mode != Mode::SYMLINK
                    && mode != Mode::COMMIT
                    && mode != Mode::DIR
                {
                    return Err(TigError::Security(format!(
                        "Untrusted repository index entry '{}' has non-canonical mode 0o{:06o}",
                        entry.path(idx),
                        mode.bits()
                    )));
                }
                let raw_path: &[u8] = entry.path(idx).as_ref();
                verify_raw_index_entry_safety(root_slice, raw_path, mode == Mode::DIR)
                    .map_err(TigError::Security)?;
                if mode != Mode::FILE_EXECUTABLE {
                    continue;
                }
                let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(
                    gix::bstr::BStr::new(raw_path),
                ));
                let mut candidates = Vec::with_capacity(2);
                if let Some(p) = join_raw_index_path_in_worktree(root, raw_path) {
                    candidates.push(p);
                }
                if pre.as_ref() != raw_path
                    && let Some(p) = join_raw_index_path_in_worktree(root, pre.as_ref())
                    && !candidates.contains(&p)
                {
                    candidates.push(p);
                }
                for full in candidates {
                    if let Ok(meta) = std::fs::symlink_metadata(&full) {
                        let ft = meta.file_type();
                        if !ft.is_file() && !ft.is_dir() && !ft.is_symlink() {
                            return Err(TigError::Security(format!(
                                "Untrusted repository tracked executable '{}' is not a regular file (FIFO/device/socket rejected)",
                                full.display()
                            )));
                        }
                    }
                }
            }
        }
        if !root.is_dir() {
            continue;
        }
        let root_entries = match std::fs::read_dir(root) {
            Ok(e) => e,
            Err(e) if is_searchable_dir(root) => {
                return Err(TigError::Security(format!(
                    "Untrusted repository worktree directory '{}' is searchable but unreadable (possible chmod 0111 evasion): {e}",
                    root.display()
                )));
            }
            Err(_) => continue,
        };
        let root_dot_git = root.join(".git");
        let mut top_dirs: Vec<PathBuf> = Vec::new();
        for entry_res in root_entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let fname = entry.file_name();
            let ep = entry.path();
            if fname == ".git" {
                continue;
            }
            if os_eq_ignore_ascii_case(&fname, ".git") {
                if is_same_existing_path(&ep, &root_dot_git) {
                    continue;
                }
                // On case-sensitive filesystems (Linux), `.GIT` is a distinct worktree entry that
                // `gix-dir` recurses into; validate it as a nested git dir AND continue to push
                // non-symlink directories onto `top_dirs`.
                verify_nested_git_path_nonblocking(root, &ep)?;
            } else if os_eq_ignore_ascii_case(&fname, ".gitignore")
                || os_eq_ignore_ascii_case(&fname, ".gitattributes")
                || os_eq_ignore_ascii_case(&fname, ".gitmodules")
            {
                verify_regular_git_metadata_file(&ep, Some(MAX_CONFIG_FILE_BYTES))
                    .map_err(TigError::Security)?;
            }
            if let Ok(ft) = entry.file_type()
                && ft.is_dir()
                && !ft.is_symlink()
            {
                top_dirs.push(ep);
            }
        }

        let dirs_visited = std::sync::atomic::AtomicUsize::new(1);
        let scan_subtree = |start: PathBuf| -> Result<()> {
            use std::sync::atomic::Ordering;
            let mut queue: std::collections::VecDeque<(PathBuf, usize)> =
                std::collections::VecDeque::new();
            queue.push_back((start, 1));
            while let Some((dir, depth)) = queue.pop_front() {
                if depth > MAX_WT_DIR_DEPTH {
                    return Err(TigError::Security(format!(
                        "Untrusted repository worktree directory depth exceeds maximum safe limit ({MAX_WT_DIR_DEPTH})"
                    )));
                }
                if dirs_visited.fetch_add(1, Ordering::Relaxed) >= MAX_WT_DIR_SCAN {
                    return Err(TigError::Security(format!(
                        "Untrusted repository worktree directory count exceeds maximum safe limit ({MAX_WT_DIR_SCAN})"
                    )));
                }
                let entries = match std::fs::read_dir(&dir) {
                    Ok(e) => e,
                    Err(e) if is_searchable_dir(&dir) => {
                        return Err(TigError::Security(format!(
                            "Untrusted repository worktree directory '{}' is searchable but unreadable (possible chmod 0111 evasion): {e}",
                            dir.display()
                        )));
                    }
                    Err(_) => continue,
                };
                for entry_res in entries {
                    let Ok(entry) = entry_res else {
                        continue;
                    };
                    let fname = entry.file_name();
                    let ep = entry.path();
                    if os_eq_ignore_ascii_case(&fname, ".git") {
                        verify_nested_git_path_nonblocking(&dir, &ep)?;
                        // Only exact lowercase `.git` is unconditionally pruned by `gix-dir`;
                        // mixed-case `.GIT` on Linux is walked as an ordinary directory!
                        if fname == ".git" {
                            continue;
                        }
                    } else if os_eq_ignore_ascii_case(&fname, ".gitignore")
                        || os_eq_ignore_ascii_case(&fname, ".gitattributes")
                        || os_eq_ignore_ascii_case(&fname, ".gitmodules")
                    {
                        verify_regular_git_metadata_file(&ep, Some(MAX_CONFIG_FILE_BYTES))
                            .map_err(TigError::Security)?;
                    }
                    if let Ok(ft) = entry.file_type()
                        && ft.is_dir()
                        && !ft.is_symlink()
                    {
                        queue.push_back((ep, depth + 1));
                    }
                }
            }
            Ok(())
        };

        if top_dirs.len() >= 4 {
            use rayon::prelude::*;
            top_dirs.into_par_iter().try_for_each(scan_subtree)?;
        } else {
            for dir in top_dirs {
                scan_subtree(dir)?;
            }
        }
    }
    Ok(())
}

/// Validates `<base>/modules/**` directories non-blockingly so `gix`'s `Submodule::status`
/// fallback into `.git/modules/<name>` (when `<sub_wt>/.git` is absent) cannot hang on planted
/// FIFOs at `.git/modules/<name>/HEAD`, `commondir`, `gitdir`, or `config` BEFORE
/// `configure_related_repository` runs — including sibling/nested submodule names like
/// `.git/modules/a/b` underneath an existing `.git/modules/a` gitdir.
pub(super) fn verify_modules_dir_nonblocking(git_dir: &Path, common_dir: &Path) -> Result<()> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ModuleDirRole {
        Normal,
        ValidatedGitDir,
        ValidatedObjects,
        ValidatedPack,
        ValidatedObjectsInfo,
        ValidatedReftable,
    }
    const MAX_MODULES_DIRS: usize = 8_192;
    const MAX_MODULES_ENTRIES: usize = 131_072;
    const MAX_REFS_PROBE_DIRS: usize = 4_096;
    const MAX_LFS_PROBE_DIRS: usize = 70_000;
    const MAX_LFS_PROBE_ENTRIES: usize = 262_144;
    const MAX_INDEX_OR_TABLE_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_PACKED_REFS_BYTES: u64 = 64 * 1024 * 1024;
    let has_git_markers = |p: &Path| -> bool {
        [
            "HEAD",
            "config",
            "config.worktree",
            "commondir",
            "gitdir",
            "objects",
        ]
        .iter()
        .any(|m| p.join(m).symlink_metadata().is_ok())
    };
    // Non-`HEAD` markers used inside a validated module gitdir's `refs/` and `logs/`
    // hierarchies, where `logs/HEAD` and `refs/remotes/<remote>/HEAD` are ordinary Git files
    // rather than nested Git repositories.
    let has_non_head_git_markers = |p: &Path| -> bool {
        [
            "config",
            "config.worktree",
            "commondir",
            "gitdir",
            "objects",
        ]
        .iter()
        .any(|m| p.join(m).symlink_metadata().is_ok())
            || p.join("info").join("attributes").symlink_metadata().is_ok()
    };
    // Git LFS stores blobs under `lfs/objects/<xx>/<yy>/<oid>`, so a plain `objects/` directory
    // (without Git ODB `pack/` or `info/` entries) must not disqualify `lfs/` from the dedicated
    // `MAX_LFS_PROBE_DIRS` probe; a symlinked/non-dir `objects` or any other Git repository marker
    // still routes `lfs/` through full nested git-directory validation.
    let is_lfs_git_dir_candidate = |p: &Path| -> bool {
        [
            "HEAD",
            "config",
            "config.worktree",
            "commondir",
            "gitdir",
            "refs",
            "reftable",
            "packed-refs",
            "index",
        ]
        .iter()
        .any(|m| p.join(m).symlink_metadata().is_ok())
            || p.join("info").join("attributes").symlink_metadata().is_ok()
            || p.join("objects").symlink_metadata().is_ok_and(|meta| {
                let obj = p.join("objects");
                meta.file_type().is_symlink()
                    || !meta.file_type().is_dir()
                    || obj.join("pack").symlink_metadata().is_ok()
                    || obj.join("info").symlink_metadata().is_ok()
            })
    };
    let dir_has_subdir_or_symlink = |p: &Path| -> bool {
        let Ok(entries) = std::fs::read_dir(p) else {
            return true;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                return true;
            };
            let child = entry.path();
            if child
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink() || m.file_type().is_dir())
            {
                return true;
            }
        }
        false
    };
    let dir_has_unexpected_subdir_or_symlink =
        |p: &Path, allowed_flat_subdir: Option<&str>| -> bool {
            let Ok(entries) = std::fs::read_dir(p) else {
                return true;
            };
            for entry_res in entries {
                let Ok(entry) = entry_res else {
                    return true;
                };
                let child = entry.path();
                let Ok(meta) = child.symlink_metadata() else {
                    return true;
                };
                if meta.file_type().is_symlink() {
                    return true;
                }
                if meta.file_type().is_dir() {
                    let allowed = allowed_flat_subdir.is_some_and(|exp| {
                        os_eq_ignore_ascii_case(&entry.file_name(), exp)
                            && !has_git_markers(&child)
                            && !dir_has_subdir_or_symlink(&child)
                    });
                    if !allowed {
                        return true;
                    }
                }
            }
            false
        };

    let mut queue: std::collections::VecDeque<(PathBuf, usize, ModuleDirRole)> =
        std::collections::VecDeque::new();
    let mut visited: std::collections::HashSet<DirVisitKey> = std::collections::HashSet::new();
    let mut dirs_visited = 0usize;
    let mut outer_entries_seen = 0usize;
    for base in expand_with_precomposed_paths(&[git_dir.to_path_buf(), common_dir.to_path_buf()]) {
        let mods = base.join("modules");
        if mods.symlink_metadata().is_ok() {
            if is_forbidden_magic_include_path("", &mods) {
                return Err(TigError::Security(format!(
                    "Untrusted repository modules directory '{}' resolves through forbidden procfs/fd path",
                    mods.display()
                )));
            }
            if mods.is_dir() {
                if let Some(k) = dir_visit_key(&mods)
                    && visited.insert(k)
                {
                    queue.push_back((mods, 0, ModuleDirRole::Normal));
                }
            } else {
                verify_regular_git_metadata_file(&mods, Some(MAX_CONFIG_FILE_BYTES))
                    .map_err(TigError::Security)?;
            }
        }
    }
    while let Some((dir, depth, role)) = queue.pop_front() {
        if depth > 16 || dirs_visited >= MAX_MODULES_DIRS {
            return Err(TigError::Security(
                "Untrusted repository .git/modules directory exceeds maximum safe depth/count"
                    .to_string(),
            ));
        }
        dirs_visited += 1;
        let entries = std::fs::read_dir(&dir).map_err(|e| {
            TigError::Security(format!(
                "Failed to inspect modules directory '{}': {e}",
                dir.display()
            ))
        })?;
        let mut objects_loose_fanouts = 0usize;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                TigError::Security(format!(
                    "Failed to read modules entry under '{}': {e}",
                    dir.display()
                ))
            })?;
            let name = entry.file_name();
            let ep = entry.path();
            if is_forbidden_magic_include_path("", &ep) {
                return Err(TigError::Security(format!(
                    "Untrusted repository modules entry '{}' resolves through forbidden procfs/fd path",
                    ep.display()
                )));
            }
            let ft = entry.file_type().map_err(|e| {
                TigError::Security(format!(
                    "Failed to inspect modules entry type '{}': {e}",
                    ep.display()
                ))
            })?;
            // Standard flat loose-object `00..ff` fanout dirs inside a validated module's
            // `objects/` directory are capped at 256 per `objects/` dir and do not consume
            // `outer_entries_seen`, preventing repos with 32+ submodules from exceeding 8,192.
            if role == ModuleDirRole::ValidatedObjects
                && ft.is_dir()
                && !ft.is_symlink()
                && objects_loose_fanouts < 256
                && name
                    .to_str()
                    .is_some_and(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                && !has_git_markers(&ep)
                && !dir_has_subdir_or_symlink(&ep)
            {
                objects_loose_fanouts += 1;
                continue;
            }
            outer_entries_seen += 1;
            if outer_entries_seen > MAX_MODULES_ENTRIES {
                return Err(TigError::Security(format!(
                    "Untrusted repository .git/modules exceeds maximum safe entry count ({MAX_MODULES_ENTRIES})"
                )));
            }
            if ft.is_dir() || (ft.is_symlink() && ep.is_dir()) {
                // Check validated module `refs/` and `logs/` BEFORE `has_git_markers`: every real
                // submodule has `logs/HEAD` and `refs/remotes/<remote>/HEAD`, which are ordinary
                // files already verified by the owning module's `verify_related_git_dir_nonblocking`.
                if role == ModuleDirRole::ValidatedGitDir
                    && (os_eq_ignore_ascii_case(&name, "refs")
                        || os_eq_ignore_ascii_case(&name, "logs"))
                    && !has_non_head_git_markers(&ep)
                {
                    const MAX_MODULE_PROBE_ENTRIES: usize = 8_192;
                    let mut probe_visited: std::collections::HashSet<DirVisitKey> =
                        std::collections::HashSet::new();
                    if let Some(k) = dir_visit_key(&ep) {
                        probe_visited.insert(k);
                    }
                    let mut probe_q = std::collections::VecDeque::new();
                    probe_q.push_back((ep, 0usize));
                    let mut probed = 0usize;
                    let mut probe_entries_seen = 0usize;
                    while let Some((pdir, pdepth)) = probe_q.pop_front() {
                        if pdepth > 16 || probed >= MAX_REFS_PROBE_DIRS {
                            return Err(TigError::Security(
                                "Untrusted repository .git/modules refs/logs exceeds maximum safe directory/depth limit"
                                    .to_string(),
                            ));
                        }
                        probed += 1;
                        let pentries = std::fs::read_dir(&pdir).map_err(|e| {
                            TigError::Security(format!(
                                "Failed to inspect modules refs/logs directory '{}': {e}",
                                pdir.display()
                            ))
                        })?;
                        for pe_res in pentries {
                            probe_entries_seen += 1;
                            if probe_entries_seen > MAX_MODULE_PROBE_ENTRIES {
                                return Err(TigError::Security(format!(
                                    "Untrusted repository .git/modules refs/logs exceeds maximum safe entry count ({MAX_MODULE_PROBE_ENTRIES})"
                                )));
                            }
                            let pe = pe_res.map_err(|e| {
                                TigError::Security(format!(
                                    "Failed to read modules refs/logs entry under '{}': {e}",
                                    pdir.display()
                                ))
                            })?;
                            let pp = pe.path();
                            if is_forbidden_magic_include_path("", &pp) {
                                return Err(TigError::Security(format!(
                                    "Untrusted repository modules refs/logs entry '{}' resolves through forbidden procfs/fd path",
                                    pp.display()
                                )));
                            }
                            let pft = pe.file_type().map_err(|e| {
                                TigError::Security(format!(
                                    "Failed to inspect modules refs/logs entry type '{}': {e}",
                                    pp.display()
                                ))
                            })?;
                            if pft.is_dir() || (pft.is_symlink() && pp.is_dir()) {
                                if has_non_head_git_markers(&pp) {
                                    let Some(k) = dir_visit_key(&pp) else {
                                        return Err(TigError::Security(format!(
                                            "Failed to determine canonical identity of modules directory '{}'",
                                            pp.display()
                                        )));
                                    };
                                    if visited.insert(k) {
                                        verify_related_git_dir_nonblocking(&pp, None)?;
                                        queue.push_back((
                                            pp,
                                            depth + 1,
                                            ModuleDirRole::ValidatedGitDir,
                                        ));
                                    }
                                } else if let Some(k) = dir_visit_key(&pp)
                                    && probe_visited.insert(k)
                                {
                                    probe_q.push_back((pp, pdepth + 1));
                                }
                            }
                        }
                    }
                    continue;
                }
                if role == ModuleDirRole::ValidatedGitDir
                    && os_eq_ignore_ascii_case(&name, "lfs")
                    && !is_lfs_git_dir_candidate(&ep)
                {
                    let mut lfs_visited: std::collections::HashSet<DirVisitKey> =
                        std::collections::HashSet::new();
                    if let Some(k) = dir_visit_key(&ep) {
                        lfs_visited.insert(k);
                    }
                    let mut lfs_q = std::collections::VecDeque::new();
                    lfs_q.push_back((ep, 0usize));
                    let mut lfs_probed = 0usize;
                    let mut lfs_entries_seen = 0usize;
                    while let Some((ldir, ldepth)) = lfs_q.pop_front() {
                        if ldepth > 8 || lfs_probed >= MAX_LFS_PROBE_DIRS {
                            return Err(TigError::Security(
                                "Untrusted repository .git/modules lfs directory exceeds maximum safe depth/count"
                                    .to_string(),
                            ));
                        }
                        lfs_probed += 1;
                        let lentries = std::fs::read_dir(&ldir).map_err(|e| {
                            TigError::Security(format!(
                                "Failed to inspect modules lfs directory '{}': {e}",
                                ldir.display()
                            ))
                        })?;
                        for le_res in lentries {
                            lfs_entries_seen += 1;
                            if lfs_entries_seen > MAX_LFS_PROBE_ENTRIES {
                                return Err(TigError::Security(format!(
                                    "Untrusted repository .git/modules lfs exceeds maximum safe entry count ({MAX_LFS_PROBE_ENTRIES})"
                                )));
                            }
                            let le = le_res.map_err(|e| {
                                TigError::Security(format!(
                                    "Failed to read modules lfs entry under '{}': {e}",
                                    ldir.display()
                                ))
                            })?;
                            let lp = le.path();
                            if is_forbidden_magic_include_path("", &lp) {
                                return Err(TigError::Security(format!(
                                    "Untrusted repository modules lfs entry '{}' resolves through forbidden procfs/fd path",
                                    lp.display()
                                )));
                            }
                            let lft = le.file_type().map_err(|e| {
                                TigError::Security(format!(
                                    "Failed to inspect modules lfs entry type '{}': {e}",
                                    lp.display()
                                ))
                            })?;
                            if lft.is_dir() || (lft.is_symlink() && lp.is_dir()) {
                                if has_non_head_git_markers(&lp) {
                                    let Some(k) = dir_visit_key(&lp) else {
                                        return Err(TigError::Security(format!(
                                            "Failed to determine canonical identity of modules directory '{}'",
                                            lp.display()
                                        )));
                                    };
                                    if visited.insert(k) {
                                        verify_related_git_dir_nonblocking(&lp, None)?;
                                        queue.push_back((
                                            lp,
                                            depth + 1,
                                            ModuleDirRole::ValidatedGitDir,
                                        ));
                                    }
                                } else if let Some(k) = dir_visit_key(&lp)
                                    && lfs_visited.insert(k)
                                {
                                    lfs_q.push_back((lp, ldepth + 1));
                                }
                            } else {
                                verify_regular_git_metadata_file(&lp, None)
                                    .map_err(TigError::Security)?;
                            }
                        }
                    }
                    continue;
                }
                let is_git_dir_candidate = has_git_markers(&ep);
                if is_git_dir_candidate {
                    let Some(k) = dir_visit_key(&ep) else {
                        return Err(TigError::Security(format!(
                            "Failed to determine canonical identity of modules directory '{}'",
                            ep.display()
                        )));
                    };
                    if visited.insert(k) {
                        verify_related_git_dir_nonblocking(&ep, None)?;
                        // Keep recursing inside `ep` so nested/sibling submodule dirs like
                        // `.git/modules/a/b` or `.git/modules/a/modules/c` cannot hide beneath `a`.
                        queue.push_back((ep, depth + 1, ModuleDirRole::ValidatedGitDir));
                    }
                    continue;
                }
                if role == ModuleDirRole::ValidatedObjects {
                    if os_eq_ignore_ascii_case(&name, "pack")
                        && !dir_has_unexpected_subdir_or_symlink(&ep, Some("multi-pack-index.d"))
                    {
                        continue;
                    }
                    if os_eq_ignore_ascii_case(&name, "info")
                        && !dir_has_unexpected_subdir_or_symlink(&ep, Some("commit-graphs"))
                    {
                        continue;
                    }
                    if name
                        .to_str()
                        .is_some_and(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                        && !dir_has_subdir_or_symlink(&ep)
                    {
                        continue;
                    }
                }
                if role == ModuleDirRole::ValidatedGitDir
                    && (os_eq_ignore_ascii_case(&name, "hooks")
                        || os_eq_ignore_ascii_case(&name, "reftable")
                        || os_eq_ignore_ascii_case(&name, "info")
                        || os_eq_ignore_ascii_case(&name, "branches"))
                    && !dir_has_subdir_or_symlink(&ep)
                {
                    continue;
                }
                let child_role = match role {
                    ModuleDirRole::ValidatedGitDir if os_eq_ignore_ascii_case(&name, "objects") => {
                        ModuleDirRole::ValidatedObjects
                    }
                    ModuleDirRole::ValidatedGitDir
                        if os_eq_ignore_ascii_case(&name, "reftable") =>
                    {
                        ModuleDirRole::ValidatedReftable
                    }
                    ModuleDirRole::ValidatedObjects if os_eq_ignore_ascii_case(&name, "pack") => {
                        ModuleDirRole::ValidatedPack
                    }
                    ModuleDirRole::ValidatedObjects if os_eq_ignore_ascii_case(&name, "info") => {
                        ModuleDirRole::ValidatedObjectsInfo
                    }
                    ModuleDirRole::ValidatedPack
                        if os_eq_ignore_ascii_case(&name, "multi-pack-index.d") =>
                    {
                        ModuleDirRole::ValidatedPack
                    }
                    ModuleDirRole::ValidatedObjectsInfo
                        if os_eq_ignore_ascii_case(&name, "commit-graphs") =>
                    {
                        ModuleDirRole::ValidatedObjectsInfo
                    }
                    _ => ModuleDirRole::Normal,
                };
                if let Some(k) = dir_visit_key(&ep)
                    && visited.insert(k)
                {
                    queue.push_back((ep, depth + 1, child_role));
                }
            } else {
                if role == ModuleDirRole::ValidatedGitDir && is_git_fsmonitor_ipc_socket(&name, ft)
                {
                    continue;
                }
                let max_bytes = match role {
                    ModuleDirRole::ValidatedGitDir => {
                        if os_eq_ignore_ascii_case(&name, "index")
                            || os_starts_with_ignore_ascii_case(&name, "sharedindex.")
                        {
                            Some(MAX_INDEX_OR_TABLE_BYTES)
                        } else if os_eq_ignore_ascii_case(&name, "packed-refs")
                            || os_eq_ignore_ascii_case(&name, "shallow")
                            || is_git_root_ref_name(&name)
                        {
                            Some(MAX_PACKED_REFS_BYTES)
                        } else if os_eq_ignore_ascii_case(&name, "config")
                            || os_eq_ignore_ascii_case(&name, "config.worktree")
                        {
                            Some(MAX_CONFIG_FILE_BYTES)
                        } else {
                            None
                        }
                    }
                    ModuleDirRole::ValidatedPack => {
                        if ep
                            .extension()
                            .is_some_and(|ext| os_eq_ignore_ascii_case(ext, "pack"))
                        {
                            None
                        } else {
                            Some(2 * 1024 * 1024 * 1024)
                        }
                    }
                    ModuleDirRole::ValidatedObjectsInfo | ModuleDirRole::ValidatedReftable => {
                        Some(MAX_INDEX_OR_TABLE_BYTES)
                    }
                    ModuleDirRole::ValidatedObjects => Some(64 * 1024 * 1024),
                    ModuleDirRole::Normal => Some(MAX_CONFIG_FILE_BYTES),
                };
                verify_regular_git_metadata_file(&ep, max_bytes).map_err(TigError::Security)?;
            }
        }
    }
    Ok(())
}

/// Validates `HEAD` loose commit/tree, `<worktree>/{.gitignore,.gitattributes,.gitmodules}`,
/// tracked `100755` executable entries, `:0:.gitmodules` / `HEAD:.gitmodules` loose blobs,
/// `<git_dir>/modules/**`, and every `160000` gitlink entry in `index` (recursively up to depth 8)
/// Guards `gix-dir`'s case-insensitive status classifier (`classify.rs:429`, which executes
/// `path.rfind_byte(b'/').expect("dir")`) against panicking when `core.ignoreCase = true` and
/// `.git/index` contains both a top-level (slash-free) gitlink/sparse-dir (`160000`/`040000`)
/// and a case-colliding (or stage-colliding) non-directory entry.
pub(super) fn verify_index_icase_dir_collision_safe(
    repo: &gix::Repository,
    index: &gix::index::State,
) -> Result<()> {
    if !repo
        .config_snapshot()
        .boolean("core.ignoreCase")
        .unwrap_or(false)
    {
        return Ok(());
    }
    let mut top_level_dirs: std::collections::HashMap<Vec<u8>, bool> =
        std::collections::HashMap::new();
    for entry in index.entries() {
        if entry.mode.is_submodule() || entry.mode.is_sparse() {
            let p: &[u8] = entry.path(index).as_ref();
            if !p.contains(&b'/') {
                let is_stage0 = entry.stage() == gix::index::entry::Stage::Unconflicted;
                top_level_dirs
                    .entry(p.to_ascii_lowercase())
                    .and_modify(|has_stage0| *has_stage0 |= is_stage0)
                    .or_insert(is_stage0);
            }
        }
    }
    if top_level_dirs.is_empty() {
        return Ok(());
    }
    for entry in index.entries() {
        if !entry.mode.is_submodule() && !entry.mode.is_sparse() {
            let p: &[u8] = entry.path(index).as_ref();
            if !p.contains(&b'/')
                && let Some(&has_stage0_dir) = top_level_dirs.get(&p.to_ascii_lowercase())
            {
                if has_stage0_dir && entry.stage() == gix::index::entry::Stage::Unconflicted {
                    return Err(TigError::Security(format!(
                        "Untrusted repository index has case-colliding top-level directory/gitlink and file entry '{}' under core.ignoreCase=true",
                        String::from_utf8_lossy(p)
                    )));
                }
                // Legitimate unmerged conflict between a top-level gitlink/sparse-dir and a file
                // under `core.ignoreCase = true`: avoid `gix-dir`'s `.expect("dir")` panic by
                // delegating cleanly to the Tier-2 CLI status fallback.
                return Err(TigError::Git(format!(
                    "Unmerged top-level directory/file conflict '{}' requires CLI status fallback under core.ignoreCase=true",
                    String::from_utf8_lossy(p)
                )));
            }
        }
    }
    Ok(())
}

/// non-blockingly BEFORE `gix::Repository::status` runs.
pub(crate) fn verify_status_prerequisites_nonblocking(
    repo: &gix::Repository,
    index: &gix::index::File,
    obj_dirs: &[PathBuf],
) -> Result<()> {
    const MAX_TREE_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_SUBMODULE_STATUS_DEPTH: usize = 8;
    const MAX_SUBMODULE_STATUS_CHECKS: usize = 256;

    verify_modules_dir_nonblocking(repo.git_dir(), repo.common_dir())?;
    verify_index_icase_dir_collision_safe(repo, index)?;

    let head_commit = match resolve_head_commit_oid_nonblocking(repo, obj_dirs) {
        Ok(oid) => oid,
        Err(e @ TigError::Security(_)) => return Err(e),
        Err(_) => None,
    };
    if let Some(commit_oid) = head_commit
        && let Ok(commit) = repo.find_commit(commit_oid)
        && let Ok(tree_id) = commit.tree_id()
    {
        let tree_oid = tree_id.detach();
        verify_loose_object_nonblocking(obj_dirs, tree_oid).map_err(TigError::Security)?;
        if let Ok(hdr) = repo.find_header(tree_oid)
            && hdr.size() > MAX_TREE_OBJECT_BYTES
        {
            return Err(TigError::Security(format!(
                "Repository HEAD tree object exceeds maximum safe size ({MAX_TREE_OBJECT_BYTES} bytes)"
            )));
        }
        if let Ok(tree) = repo.find_tree(tree_oid)
            && let Ok(Some(entry)) = tree.lookup_entry_by_path(".gitmodules")
            && entry.mode().is_blob()
        {
            let oid = entry.object_id();
            verify_loose_object_nonblocking(obj_dirs, oid).map_err(TigError::Security)?;
            if let Ok(hdr) = repo.find_header(oid)
                && hdr.size() > MAX_CONFIG_FILE_BYTES
            {
                return Err(TigError::Security(format!(
                    "Repository HEAD:.gitmodules blob exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)"
                )));
            }
        }
    }

    if let Some(entry) = index.entry_by_path(gix::bstr::BStr::new(b".gitmodules")) {
        verify_loose_object_nonblocking(obj_dirs, entry.id).map_err(TigError::Security)?;
        if let Ok(hdr) = repo.find_header(entry.id)
            && hdr.size() > MAX_CONFIG_FILE_BYTES
        {
            return Err(TigError::Security(format!(
                "Repository index .gitmodules blob exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)"
            )));
        }
    }

    if let Some(wd) = repo.workdir() {
        verify_worktree_status_files_nonblocking(wd, Some(index))?;
        let mut queue: std::collections::VecDeque<(PathBuf, usize)> =
            std::collections::VecDeque::new();
        let mut visited: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
        for entry in index.entries() {
            if entry.mode != gix::index::entry::Mode::COMMIT {
                continue;
            }
            let raw_path: &[u8] = entry.path(index).as_ref();
            if let Some(sub_wt) = join_raw_index_path_in_worktree(wd, raw_path) {
                queue.push_back((sub_wt, 0));
            }
            let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(
                gix::bstr::BStr::new(raw_path),
            ));
            if pre.as_ref() != raw_path
                && let Some(sub_wt) = join_raw_index_path_in_worktree(wd, pre.as_ref())
            {
                queue.push_back((sub_wt, 0));
            }
        }
        while let Some((sub_wt, depth)) = queue.pop_front() {
            if depth > MAX_SUBMODULE_STATUS_DEPTH || visited.len() >= MAX_SUBMODULE_STATUS_CHECKS {
                return Err(TigError::Security(
                    "Untrusted repository nested submodule status tree exceeds maximum safe depth/count"
                        .to_string(),
                ));
            }
            let canon = sub_wt
                .canonicalize()
                .unwrap_or_else(|_| normalize_lexical_path(&sub_wt));
            if !visited.insert(canon) {
                continue;
            }
            let sub_dot_git = sub_wt.join(".git");
            if sub_dot_git.symlink_metadata().is_err() {
                continue;
            }
            let sub_obj_dirs = verify_nested_git_nonblocking(&sub_wt)?;
            verify_worktree_status_files_nonblocking(&sub_wt, None)?;
            if let Ok(sub_repo) = gix::open_opts(
                &sub_dot_git,
                crate::discovery::isolated_hardened_open_options().open_path_as_is(true),
            ) {
                verify_modules_dir_nonblocking(sub_repo.git_dir(), sub_repo.common_dir())?;
                match resolve_head_commit_oid_nonblocking(&sub_repo, &sub_obj_dirs) {
                    Ok(Some(cid)) => {
                        let sub_commit = sub_repo.find_commit(cid).map_err(|e| {
                            TigError::Security(format!(
                                "Untrusted submodule HEAD commit {cid} could not be read safely: {e}"
                            ))
                        })?;
                        let tid = sub_commit.tree_id().map_err(|e| {
                            TigError::Security(format!(
                                "Untrusted submodule HEAD commit {cid} is malformed: {e}"
                            ))
                        })?;
                        verify_loose_object_nonblocking(&sub_obj_dirs, tid.detach())
                            .map_err(TigError::Security)?;
                        verify_tree_dag_bounded_in_repo(
                            &sub_repo,
                            tid.detach(),
                            Some(&sub_obj_dirs),
                            &tigrs_core::cancel::CancellationToken::none(),
                        )?;
                    }
                    Err(e @ TigError::Security(_)) => return Err(e),
                    Ok(None) | Err(_) => {}
                }
                if let Ok(sub_index) = sub_repo.open_index() {
                    verify_index_icase_dir_collision_safe(&sub_repo, &sub_index)?;
                    verify_worktree_status_files_nonblocking(&sub_wt, Some(&sub_index))?;
                    if let Some(gm) = sub_index.entry_by_path(gix::bstr::BStr::new(b".gitmodules"))
                    {
                        verify_loose_object_nonblocking(&sub_obj_dirs, gm.id)
                            .map_err(TigError::Security)?;
                    }
                    for se in sub_index.entries() {
                        if se.mode != gix::index::entry::Mode::COMMIT {
                            continue;
                        }
                        let raw_path: &[u8] = se.path(&sub_index).as_ref();
                        if let Some(nested_wt) = join_raw_index_path_in_worktree(&sub_wt, raw_path)
                        {
                            queue.push_back((nested_wt, depth + 1));
                        }
                        let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(
                            gix::bstr::BStr::new(raw_path),
                        ));
                        if pre.as_ref() != raw_path
                            && let Some(nested_wt) =
                                join_raw_index_path_in_worktree(&sub_wt, pre.as_ref())
                        {
                            queue.push_back((nested_wt, depth + 1));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Non-blocking guard invoked by `gix`'s `configure_related_repository` hook before opening any
/// related submodule or linked worktree repository in-process.
pub(crate) fn verify_related_git_dir_nonblocking(
    git_dir: &Path,
    inferred_worktree: Option<&Path>,
) -> Result<()> {
    let gd_candidates = expand_with_precomposed_paths(&[git_dir.to_path_buf()]);
    let mut visited_cfgs = std::collections::BTreeSet::new();
    let mut cfg_edges = std::collections::BTreeMap::new();
    let mut cfg_node_bytes = std::collections::BTreeMap::new();
    let mut total_resolutions = 0usize;

    for gd in &gd_candidates {
        if is_forbidden_magic_include_path("", gd) {
            return Err(TigError::Security(format!(
                "Untrusted related git directory '{}' resolves through forbidden procfs/fd path",
                gd.display()
            )));
        }
        let mut sec_err = None;
        let mut watched = Vec::new();
        let mut pre_reads = Vec::new();
        let common = resolve_commondir(gd, &mut sec_err, &mut watched, &mut pre_reads);
        if let Some(msg) = sec_err {
            return Err(TigError::Security(msg));
        }
        let mut raw_commons = common.scan_dirs;
        if let Some(auth) = common.authoritative
            && !raw_commons.contains(&auth)
        {
            raw_commons.push(auth);
        }
        if raw_commons.is_empty() {
            raw_commons.push(gd.clone());
        }
        let commons_to_check = expand_with_precomposed_paths(&raw_commons);
        for common_dir in &commons_to_check {
            verify_git_dir_metadata_nonblocking(gd, common_dir, None)
                .map_err(TigError::Security)?;
        }
        let mut cfg_dirs = vec![gd.clone()];
        for cd in &commons_to_check {
            if !cfg_dirs.contains(cd) {
                cfg_dirs.push(cd.clone());
            }
        }
        for cfg_dir in &cfg_dirs {
            for cfg_name in ["config", "config.worktree"] {
                verify_config_includes_nonblocking(
                    cfg_dir,
                    &cfg_dir.join(cfg_name),
                    &mut visited_cfgs,
                    &mut cfg_edges,
                    &mut cfg_node_bytes,
                    &mut total_resolutions,
                    0,
                )
                .map_err(TigError::Security)?;
            }
        }
    }
    if let Some(wt) = inferred_worktree {
        verify_worktree_status_files_nonblocking(wt, None)?;
    }
    Ok(())
}

/// Validates a nested submodule / embedded-gitlink `.git` entry (plus its resolved
/// gitdir/commondir `HEAD` symref chain, `gitdir`, `config` `[include]` chains, `packed-refs`,
/// `reftable`, `objects/pack/*`, `alternates`, `modules/**`, and `index`) using non-blocking
/// checks and returns all reachable validated `objects/` dirs for per-OID loose-object validation.
pub(crate) fn verify_nested_git_nonblocking(sub_wt: &Path) -> Result<Vec<PathBuf>> {
    verify_nested_git_path_nonblocking(sub_wt, &sub_wt.join(".git"))
}

/// Validates a specific nested `.git` entry path `dot_git` (supporting ASCII case-insensitive
/// `.GIT` on macOS APFS) under `sub_wt`.
pub(super) fn verify_nested_git_path_nonblocking(
    sub_wt: &Path,
    dot_git: &Path,
) -> Result<Vec<PathBuf>> {
    if is_forbidden_magic_include_path("", dot_git) {
        return Err(TigError::Security(format!(
            "Untrusted nested repository '{}' resolves through forbidden procfs/fd path",
            dot_git.display()
        )));
    }
    verify_regular_git_metadata_file(dot_git, Some(MAX_CONFIG_FILE_BYTES))
        .map_err(TigError::Security)?;
    let mut sec_err = None;
    let mut watched = Vec::new();
    let mut pre_reads = Vec::new();
    let mut dir_pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
    if dot_git.is_dir() {
        let common = resolve_commondir(dot_git, &mut sec_err, &mut watched, &mut pre_reads);
        for c in &common.scan_dirs {
            dir_pairs.push((c.clone(), c.clone()));
            dir_pairs.push((dot_git.to_path_buf(), c.clone()));
        }
        let auth_common = common
            .authoritative
            .clone()
            .unwrap_or_else(|| dot_git.to_path_buf());
        if !dir_pairs.contains(&(dot_git.to_path_buf(), auth_common.clone())) {
            dir_pairs.push((dot_git.to_path_buf(), auth_common));
        }
    } else {
        let gf = resolve_gitfile(dot_git, sub_wt, &mut sec_err, &mut watched, &mut pre_reads);
        for td in gf.scan_dirs {
            let common = resolve_commondir(&td, &mut sec_err, &mut watched, &mut pre_reads);
            for c in &common.scan_dirs {
                dir_pairs.push((c.clone(), c.clone()));
                dir_pairs.push((td.clone(), c.clone()));
            }
            let auth_common = common.authoritative.clone().unwrap_or_else(|| td.clone());
            if !dir_pairs.contains(&(td.clone(), auth_common.clone())) {
                dir_pairs.push((td, auth_common));
            }
        }
    }
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    let mut expanded_pairs: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(dir_pairs.len());
    for (dir, common_dir) in dir_pairs {
        for gd in expand_with_precomposed_paths(&[dir]) {
            for cd in expand_with_precomposed_paths(std::slice::from_ref(&common_dir)) {
                if !expanded_pairs.contains(&(gd.clone(), cd.clone())) {
                    expanded_pairs.push((gd.clone(), cd));
                }
            }
        }
    }
    let mut cfg_scanner = ConfigSanitizationScanner::default();
    let mut all_obj_dirs = Vec::new();
    for (dir, common_dir) in expanded_pairs {
        for name in ["HEAD", "config", "config.worktree"] {
            let p = dir.join(name);
            if p.symlink_metadata().is_ok()
                && !p
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_type().is_symlink() && name == "HEAD")
                && let ConfigReadOutcome::SecurityViolation(msg) = read_raw_bytes_checked(&p)
            {
                return Err(TigError::Security(msg));
            }
        }
        let obj_dirs = verify_git_dir_metadata_nonblocking(&dir, &common_dir, None)
            .map_err(TigError::Security)?;
        for od in obj_dirs {
            if !all_obj_dirs.contains(&od) {
                all_obj_dirs.push(od);
            }
        }
        verify_modules_dir_nonblocking(&dir, &common_dir)?;
        cfg_scanner.scan_git_dir(&dir, sub_wt, false, true);
        if let Some(msg) = cfg_scanner.security_error {
            return Err(TigError::Security(msg));
        }
        if cfg_scanner.override_budget_exceeded {
            return Err(TigError::Security(format!(
                "Repository configuration exceeds maximum safe Git config override cap ({MAX_GIT_CONFIG_OVERRIDES})"
            )));
        }
    }
    Ok(all_obj_dirs)
}

/// Resolves the `HEAD` commit OID of a nested repository (including reftable, SHA-256, or
/// bare-`\r`-config submodules where `gix::open_opts` fails) header-first via locked, read-only,
/// timeout-bounded `git cat-file --batch-check` (enforcing `<= 16 MiB` on tags and commits before
/// inflating any object).
pub(crate) fn resolve_nested_head_oid_locked(sub_wt: &Path) -> Result<String> {
    let mut obj_dirs = verify_nested_git_nonblocking(sub_wt)?;
    let dot_git = sub_wt.join(".git");
    let mut sec_err = None;
    let mut watched = Vec::new();
    let mut pre_reads = Vec::new();
    let (git_dir, common_dir) = if dot_git.is_dir() {
        let common = resolve_commondir(&dot_git, &mut sec_err, &mut watched, &mut pre_reads);
        let auth_common = common.authoritative.unwrap_or_else(|| dot_git.clone());
        (dot_git, auth_common)
    } else {
        let gf = resolve_gitfile(&dot_git, sub_wt, &mut sec_err, &mut watched, &mut pre_reads);
        let Some(auth_gd) = gf.authoritative else {
            return Err(TigError::Git(format!(
                "Cannot resolve gitdir for nested repository '{}'",
                sub_wt.display()
            )));
        };
        let common = resolve_commondir(&auth_gd, &mut sec_err, &mut watched, &mut pre_reads);
        let auth_common = common.authoritative.unwrap_or_else(|| auth_gd.clone());
        (auth_gd, auth_common)
    };
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    for od in verify_objects_and_alternates_nonblocking(&git_dir, &common_dir)
        .map_err(TigError::Security)?
    {
        if !obj_dirs.contains(&od) {
            obj_dirs.push(od);
        }
    }
    let git_bin = resolve_safe_git_binary()?;
    ensure_git_config_count_supported(&git_bin)?;
    let mut scanner = ConfigSanitizationScanner::default();
    scanner.scan_global_and_system_drivers(sub_wt);
    if common_dir != git_dir {
        scanner.scan_git_dir(&common_dir, sub_wt, false, true);
    }
    scanner.scan_git_dir(&git_dir, sub_wt, false, true);
    if let Some(msg) = scanner.security_error {
        return Err(TigError::Security(msg));
    }
    if scanner.override_budget_exceeded {
        return Err(TigError::Security(format!(
            "Repository configuration exceeds maximum safe Git config override cap ({MAX_GIT_CONFIG_OVERRIDES})"
        )));
    }
    let deadline = scanner.ensure_probe_deadline();
    let Some(oid) =
        resolve_commit_header_first(&obj_dirs, "HEAD", |args, stdin_bytes, max_bytes| {
            let mut cmd = scanner.build_locked_probe_git_command(
                &git_bin,
                &git_dir,
                &common_dir,
                Some(sub_wt),
            )?;
            cmd.args(args);
            ConfigSanitizationScanner::run_locked_probe_command(
                cmd,
                stdin_bytes,
                max_bytes,
                deadline,
            )
            .map_err(TigError::Git)
        })?
    else {
        return Err(TigError::Git(format!(
            "Nested repository '{}' HEAD does not resolve to a commit",
            sub_wt.display()
        )));
    };
    Ok(oid)
}

/// Collects `.gitattributes`, `.gitignore`, and any nested `<subdir>/.git` entries (for untracked
/// embedded repositories, matching ASCII case-insensitively for macOS APFS parity) across
/// `work_dir` and its non-symlink subdirectories using zero-lstat `d_type` traversal (parallelized
/// via Rayon on large worktrees) and failing closed if directory depth (>64) or count (>131,072)
/// exceeds safe limits.
pub(super) fn collect_worktree_gitattributes_and_nested_gits(
    work_dir: &Path,
    attr_out: &mut Vec<PathBuf>,
    gitignore_out: &mut Vec<PathBuf>,
    nested_gits_out: &mut Vec<(PathBuf, PathBuf)>,
) -> std::result::Result<(), String> {
    const MAX_WT_DIR_SCAN: usize = 131_072;
    const MAX_WT_DIR_DEPTH: usize = 64;
    type SubtreeWalkResult = (Vec<PathBuf>, Vec<PathBuf>, Vec<(PathBuf, PathBuf)>);

    attr_out.push(work_dir.join(".gitattributes"));
    gitignore_out.push(work_dir.join(".gitignore"));
    let root_entries = match std::fs::read_dir(work_dir) {
        Ok(e) => e,
        Err(e) if is_searchable_dir(work_dir) => {
            return Err(format!(
                "Untrusted repository worktree directory '{}' is searchable but unreadable (possible chmod 0111 evasion): {e}",
                work_dir.display()
            ));
        }
        Err(_) => return Ok(()),
    };
    let root_dot_git = work_dir.join(".git");
    let mut top_dirs: Vec<PathBuf> = Vec::new();
    for entry_res in root_entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let fname = entry.file_name();
        let ep = entry.path();
        if fname == ".git" {
            continue;
        }
        if os_eq_ignore_ascii_case(&fname, ".git") {
            if is_same_existing_path(&ep, &root_dot_git) {
                continue;
            }
            nested_gits_out.push((work_dir.to_path_buf(), ep.clone()));
        } else if os_eq_ignore_ascii_case(&fname, ".gitattributes") && !attr_out.contains(&ep) {
            attr_out.push(ep.clone());
        } else if os_eq_ignore_ascii_case(&fname, ".gitignore") && !gitignore_out.contains(&ep) {
            gitignore_out.push(ep.clone());
        }
        if let Ok(ft) = entry.file_type()
            && ft.is_dir()
            && !ft.is_symlink()
        {
            top_dirs.push(ep);
        }
    }

    let dirs_visited = std::sync::atomic::AtomicUsize::new(1);
    let scan_subtree = |start: PathBuf| -> std::result::Result<SubtreeWalkResult, String> {
        use std::sync::atomic::Ordering;
        let mut local_attrs = Vec::new();
        let mut local_ignores = Vec::new();
        let mut local_nested = Vec::new();
        let mut queue: std::collections::VecDeque<(PathBuf, usize)> =
            std::collections::VecDeque::new();
        queue.push_back((start, 1));
        while let Some((dir, depth)) = queue.pop_front() {
            if depth > MAX_WT_DIR_DEPTH {
                return Err(format!(
                    "Untrusted repository worktree directory depth exceeds maximum safe limit ({MAX_WT_DIR_DEPTH})"
                ));
            }
            if dirs_visited.fetch_add(1, Ordering::Relaxed) >= MAX_WT_DIR_SCAN {
                return Err(format!(
                    "Untrusted repository worktree directory count exceeds maximum safe limit ({MAX_WT_DIR_SCAN})"
                ));
            }
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) if is_searchable_dir(&dir) => {
                    return Err(format!(
                        "Untrusted repository worktree directory '{}' is searchable but unreadable (possible chmod 0111 evasion): {e}",
                        dir.display()
                    ));
                }
                Err(_) => continue,
            };
            for entry_res in entries {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let fname = entry.file_name();
                let ep = entry.path();
                if os_eq_ignore_ascii_case(&fname, ".git") {
                    local_nested.push((dir.clone(), ep.clone()));
                    if fname == ".git" {
                        continue;
                    }
                } else if os_eq_ignore_ascii_case(&fname, ".gitattributes") {
                    local_attrs.push(ep.clone());
                } else if os_eq_ignore_ascii_case(&fname, ".gitignore") {
                    local_ignores.push(ep.clone());
                }
                if let Ok(ft) = entry.file_type()
                    && ft.is_dir()
                    && !ft.is_symlink()
                {
                    queue.push_back((ep, depth + 1));
                }
            }
        }
        Ok((local_attrs, local_ignores, local_nested))
    };

    let mut found_attrs = Vec::new();
    let mut found_ignores = Vec::new();
    let mut found_nested = Vec::new();
    if top_dirs.len() >= 4 {
        use rayon::prelude::*;
        let results: std::result::Result<Vec<_>, String> =
            top_dirs.into_par_iter().map(scan_subtree).collect();
        for (a, gi, n) in results? {
            found_attrs.extend(a);
            found_ignores.extend(gi);
            found_nested.extend(n);
        }
    } else {
        for dir in top_dirs {
            let (a, gi, n) = scan_subtree(dir)?;
            found_attrs.extend(a);
            found_ignores.extend(gi);
            found_nested.extend(n);
        }
    }
    found_attrs.sort();
    found_ignores.sort();
    found_nested.sort();
    attr_out.extend(found_attrs);
    gitignore_out.extend(found_ignores);
    nested_gits_out.extend(found_nested);
    Ok(())
}
