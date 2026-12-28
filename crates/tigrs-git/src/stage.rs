// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Interactive staging and worktree operations via canonical Git plumbing.
//!
//! `tigrs` never writes
//! `.git/index` directly. All index mutations pass through Git's canonical
//! plumbing (`git update-index`, `git add`, `git restore --staged`,
//! `git apply --cached --unidiff-zero -`). This guarantees round-trip preservation
//! of index extensions (tree cache, untracked cache, split index), v4 prefix
//! compression, conflict stages, and the trailing SHA checksum.

use crate::diff::{DiffHunk, DiffLineKind, FileChangeStatus, FileDiff};
use crate::patch::range;
use std::io::Write as _;
use std::path::Path;
#[cfg(test)]
use std::process::Command;
use std::process::Stdio;
use tigrs_core::error::{Result, TigError};

/// Rejects passing a directory (or any descendant directory) containing a nested `.git` entry
/// to `git add -A`, which would otherwise spawn child `git status` inside the nested repository.
fn reject_directory_containing_nested_git(root: &Path, display_rel: &Path) -> Result<()> {
    const MAX_SCAN_DIRS: usize = 4_096;
    const MAX_SCAN_DEPTH: usize = 32;
    if !root
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_dir())
    {
        return Ok(());
    }
    let mut queue = std::collections::VecDeque::new();
    queue.push_back((root.to_path_buf(), 0usize));
    let mut visited = 0usize;
    while let Some((dir, depth)) = queue.pop_front() {
        if depth > MAX_SCAN_DEPTH || visited >= MAX_SCAN_DIRS {
            return Err(TigError::Security(format!(
                "Directory '{}' exceeds safe nesting/size limit while checking for nested repositories before staging",
                display_rel.display()
            )));
        }
        visited += 1;
        if dir.join(".git").symlink_metadata().is_ok() {
            return Err(TigError::Security(format!(
                "Refusing to pass directory '{}' containing a nested repository to git add",
                display_rel.display()
            )));
        }
        let entries = std::fs::read_dir(&dir).map_err(|err| {
            TigError::Security(format!(
                "Failed to inspect directory '{}' for nested repositories before staging: {err}",
                display_rel.display()
            ))
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|err| {
                TigError::Security(format!(
                    "Failed to read directory entry under '{}' before staging: {err}",
                    display_rel.display()
                ))
            })?;
            let ft = entry.file_type().map_err(|err| {
                TigError::Security(format!(
                    "Failed to inspect directory entry type under '{}' before staging: {err}",
                    display_rel.display()
                ))
            })?;
            if ft.is_dir() && !ft.is_symlink() {
                queue.push_back((entry.path(), depth + 1));
            }
        }
    }
    Ok(())
}

const MODE_SYMLINK: u32 = 0o120_000;
const MODE_SUBMODULE: u32 = 0o160_000;

fn file_has_mode(file: &FileDiff, mode: u32) -> bool {
    file.old_mode == Some(mode) || file.new_mode == Some(mode)
}

fn is_checked_out_submodule_dir(target_full: &Path) -> bool {
    target_full
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_dir())
        && target_full.join(".git").symlink_metadata().is_ok()
}

/// Returns `true` when `path` is a safe repo-relative directory inside `work_dir` containing a
/// `.git` entry (i.e. a checked-out submodule or nested Git repository).
#[must_use]
pub fn is_checked_out_submodule_os(work_dir: &Path, path: &std::ffi::OsStr) -> bool {
    let Ok(clean_path) = crate::path_security::RepoRelOsPath::parse(path) else {
        return false;
    };
    if clean_path.verify_in_worktree(work_dir).is_err() {
        return false;
    }
    is_checked_out_submodule_dir(&work_dir.join(clean_path.as_path()))
}

fn reject_line_staging_for_atomic_entry(file: &FileDiff) -> Result<()> {
    if file_has_mode(file, MODE_SYMLINK) {
        return Err(TigError::Git(
            "Cannot stage or unstage individual lines of a symlink; stage or unstage the whole entry instead"
                .to_string(),
        ));
    }
    if file_has_mode(file, MODE_SUBMODULE) {
        return Err(TigError::Git(
            "Cannot stage or unstage individual lines of a submodule; stage or unstage the whole entry instead"
                .to_string(),
        ));
    }
    Ok(())
}

/// Stages an entire file (unstaged or untracked) using raw OS path bytes.
pub fn stage_file_os(
    work_dir: &Path,
    path: &std::ffi::OsStr,
    old_path: Option<&std::ffi::OsStr>,
) -> Result<()> {
    let clean_path = crate::path_security::RepoRelOsPath::parse(path)?;
    clean_path.verify_in_worktree(work_dir)?;
    let clean_old = if let Some(old) = old_path {
        let clean = crate::path_security::RepoRelOsPath::parse(old)?;
        clean.verify_in_worktree(work_dir)?;
        Some(clean)
    } else {
        None
    };

    // Build the hardened command FIRST so `ConfigSanitizationScanner` runs all non-blocking
    // FIFO/device/procfs guards before any in-process `gix` open or subprocess spawn.
    crate::path_security::verify_worktree_gitignores_for_rel_path_nonblocking(
        work_dir,
        clean_path.as_path(),
    )?;
    if let Some(ref old) = clean_old {
        crate::path_security::verify_worktree_gitignores_for_rel_path_nonblocking(
            work_dir,
            old.as_path(),
        )?;
    }
    let mut cmd = crate::path_security::safe_git_command(work_dir)?;

    // Never pass a submodule / embedded-gitlink directory to `git add`, because Git's
    // `ce_match_stat_basic` -> `is_submodule_modified()` unconditionally spawns child
    // `git status` inside the submodule even when `diff.ignoreSubmodules=all` is set.
    // Stage valid gitlink HEAD updates directly via `git update-index --cacheinfo`.
    let target_full = work_dir.join(clean_path.as_path());
    if is_checked_out_submodule_dir(&target_full) {
        let obj_dirs = crate::path_security::verify_nested_git_nonblocking(&target_full)?;
        // Open `sub/.git` with `open_path_as_is(true)` so an invalid decoy `sub/.git` can never
        // cause `gix` to fall back to treating `sub/` itself as a bare repository (where an
        // unvalidated `sub/HEAD` FIFO would block in-process).
        let head_oid_hex = match gix::open_opts(
            target_full.join(".git"),
            crate::discovery::isolated_hardened_open_options().open_path_as_is(true),
        ) {
            Ok(sub_repo) => {
                match crate::path_security::resolve_head_commit_oid_nonblocking(
                    &sub_repo, &obj_dirs,
                ) {
                    Ok(Some(oid)) => oid.to_string(),
                    Ok(None) => {
                        return Err(TigError::Git(format!(
                            "Cannot stage nested repository '{}' with unborn HEAD",
                            clean_path.as_path().display()
                        )));
                    }
                    Err(e @ TigError::Security(_)) => return Err(e),
                    Err(_) => crate::path_security::resolve_nested_head_oid_locked(&target_full)?,
                }
            }
            Err(_) => crate::path_security::resolve_nested_head_oid_locked(&target_full)?,
        };
        cmd.args([
            "update-index",
            "--add",
            "--cacheinfo",
            "160000",
            &head_oid_hex,
        ])
        .arg(clean_path.as_os_str());
        let output = cmd
            .output()
            .map_err(|err| TigError::Git(format!("Failed to execute git update-index: {err}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(TigError::Git(format!("git update-index failed: {stderr}")));
        }
        if let Some(ref old) = clean_old
            && work_dir.join(old.as_path()).symlink_metadata().is_err()
        {
            let mut rm_cmd = crate::path_security::safe_git_command(work_dir)?;
            rm_cmd
                .args(["update-index", "--force-remove", "--"])
                .arg(old.as_os_str());
            let rm_out = rm_cmd.output().map_err(|err| {
                TigError::Git(format!(
                    "Failed to execute git update-index --force-remove: {err}"
                ))
            })?;
            if !rm_out.status.success() {
                let stderr = String::from_utf8_lossy(&rm_out.stderr);
                return Err(TigError::Git(format!(
                    "git update-index --force-remove failed: {stderr}"
                )));
            }
        }
        return Ok(());
    }

    // Refuse passing any directory containing a nested `.git` (either as `path` or `old_path`)
    // to `git add -A`, which would otherwise invoke child `git status` inside the nested repo.
    reject_directory_containing_nested_git(&target_full, clean_path.as_path())?;
    if let Some(ref old) = clean_old {
        let old_full = work_dir.join(old.as_path());
        reject_directory_containing_nested_git(&old_full, old.as_path())?;
    }

    cmd.args(["add", "-A", "--"]).arg(clean_path.as_os_str());
    if let Some(ref old) = clean_old {
        cmd.arg(old.as_os_str());
    }

    let output = cmd
        .output()
        .map_err(|err| TigError::Git(format!("Failed to execute git add: {err}")))?;

    if !output.status.success() {
        if clean_old.is_some() {
            let mut retry_cmd = crate::path_security::safe_git_command(work_dir)?;
            retry_cmd
                .args(["add", "-A", "--"])
                .arg(clean_path.as_os_str());
            if let Ok(retry_out) = retry_cmd.output()
                && retry_out.status.success()
            {
                return Ok(());
            }
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TigError::Git(format!("git add failed: {stderr}")));
    }

    Ok(())
}

/// Stages an entire file (unstaged or untracked).
pub fn stage_file(work_dir: &Path, path: &str, old_path: Option<&str>) -> Result<()> {
    stage_file_os(
        work_dir,
        std::ffi::OsStr::new(path),
        old_path.map(std::ffi::OsStr::new),
    )
}

/// Unstages an entire staged file from the index using raw OS path bytes.
pub fn unstage_file_os(
    work_dir: &Path,
    path: &std::ffi::OsStr,
    old_path: Option<&std::ffi::OsStr>,
) -> Result<()> {
    let clean_path = crate::path_security::RepoRelOsPath::parse(path)?;
    clean_path.verify_in_worktree(work_dir)?;
    let clean_old = if let Some(old) = old_path {
        let clean = crate::path_security::RepoRelOsPath::parse(old)?;
        clean.verify_in_worktree(work_dir)?;
        Some(clean)
    } else {
        None
    };

    // Validate `HEAD^{tree}` DAG and `.git/index` non-blockingly before `git restore --staged`
    // or `git reset -q HEAD` can traverse an unvalidated exponential tree-DAG bomb.
    crate::path_security::verify_head_tree_dag_for_dir_nonblocking(
        work_dir,
        &tigrs_core::cancel::CancellationToken::none(),
    )?;

    // 1. Try git restore --staged
    let mut cmd = crate::path_security::safe_git_command(work_dir)?;
    cmd.args(["restore", "--staged", "--"])
        .arg(clean_path.as_os_str());
    if let Some(ref old) = clean_old {
        cmd.arg(old.as_os_str());
    }

    if let Ok(output) = cmd.output()
        && output.status.success()
    {
        return Ok(());
    }

    // 2. Fallback for older Git versions with a valid HEAD: git reset -q HEAD -- <path>
    let mut reset_cmd = crate::path_security::safe_git_command(work_dir)?;
    reset_cmd
        .args(["reset", "-q", "HEAD", "--"])
        .arg(clean_path.as_os_str());
    if let Some(ref old) = clean_old {
        reset_cmd.arg(old.as_os_str());
    }

    if let Ok(output) = reset_cmd.output()
        && output.status.success()
    {
        return Ok(());
    }

    // 3. Fallback for unborn branches (no HEAD commit yet): git rm --cached -r --quiet
    let mut rm_cmd = crate::path_security::safe_git_command(work_dir)?;
    rm_cmd
        .args(["rm", "--cached", "-r", "--quiet", "--"])
        .arg(clean_path.as_os_str());
    if let Some(ref old) = clean_old {
        rm_cmd.arg(old.as_os_str());
    }

    let output = rm_cmd
        .output()
        .map_err(|err| TigError::Git(format!("Failed to execute git rm --cached: {err}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TigError::Git(format!("git unstage failed: {stderr}")));
    }

    Ok(())
}

/// Unstages an entire staged file from the index.
pub fn unstage_file(work_dir: &Path, path: &str, old_path: Option<&str>) -> Result<()> {
    unstage_file_os(
        work_dir,
        std::ffi::OsStr::new(path),
        old_path.map(std::ffi::OsStr::new),
    )
}

/// Discards unstaged modifications in the working tree for a tracked file using raw OS path bytes.
pub fn discard_file_changes_os(
    work_dir: &Path,
    path: &std::ffi::OsStr,
    old_path: Option<&std::ffi::OsStr>,
) -> Result<()> {
    let clean_path = crate::path_security::RepoRelOsPath::parse(path)?;
    clean_path.verify_in_worktree(work_dir)?;
    let clean_old = if let Some(old) = old_path {
        let clean = crate::path_security::RepoRelOsPath::parse(old)?;
        clean.verify_in_worktree(work_dir)?;
        Some(clean)
    } else {
        None
    };

    let target_full = work_dir.join(clean_path.as_path());
    let submodule_discard_err = || {
        let display = clean_path.as_path().display();
        TigError::Git(format!(
            "Cannot discard submodule '{display}' via git restore; revert inside the submodule or run `git submodule update -- {display}`"
        ))
    };

    // 1. Try git restore --worktree
    let mut cmd = crate::path_security::safe_git_command(work_dir)?;
    cmd.args(["restore", "--worktree", "--"])
        .arg(clean_path.as_os_str());
    if let Some(ref old) = clean_old {
        cmd.arg(old.as_os_str());
    }

    if let Ok(output) = cmd.output()
        && output.status.success()
    {
        if clean_old.is_none() && is_checked_out_submodule_dir(&target_full) {
            return Err(submodule_discard_err());
        }
        return Ok(());
    }

    // 2. Fallback: git checkout -- <path>
    let mut co_cmd = crate::path_security::safe_git_command(work_dir)?;
    co_cmd.args(["checkout", "--"]).arg(clean_path.as_os_str());
    if let Some(ref old) = clean_old {
        co_cmd.arg(old.as_os_str());
    }

    let output = co_cmd
        .output()
        .map_err(|err| TigError::Git(format!("Failed to execute git checkout: {err}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TigError::Git(format!("git discard failed: {stderr}")));
    }

    if clean_old.is_none() && is_checked_out_submodule_dir(&target_full) {
        return Err(submodule_discard_err());
    }

    Ok(())
}

/// Discards unstaged modifications in the working tree for a tracked file.
pub fn discard_file_changes(work_dir: &Path, path: &str, old_path: Option<&str>) -> Result<()> {
    discard_file_changes_os(
        work_dir,
        std::ffi::OsStr::new(path),
        old_path.map(std::ffi::OsStr::new),
    )
}

/// Discards an untracked file or directory using raw OS path bytes.
pub fn discard_untracked_file_os(work_dir: &Path, path: &std::ffi::OsStr) -> Result<()> {
    let clean_path = crate::path_security::RepoRelOsPath::parse(path)?;
    let _ = clean_path.verify_in_worktree(work_dir)?;
    crate::path_security::verify_worktree_gitignores_for_rel_path_nonblocking(
        work_dir,
        clean_path.as_path(),
    )?;

    let mut cmd = crate::path_security::safe_git_command(work_dir)?;
    cmd.args(["clean", "-f", "-d", "--"])
        .arg(clean_path.as_os_str());

    let output = cmd
        .output()
        .map_err(|err| TigError::Git(format!("Failed to execute git clean: {err}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TigError::Git(format!(
            "git clean failed: {}",
            stderr.trim()
        )));
    }

    Ok(())
}

/// Discards an untracked file or directory.
pub fn discard_untracked_file(work_dir: &Path, path: &str) -> Result<()> {
    discard_untracked_file_os(work_dir, std::ffi::OsStr::new(path))
}

/// Infers a file change status from optional old/new modes when callers do not supply
/// an explicit [`FileChangeStatus`].
fn infer_status_from_modes(
    hunk: &DiffHunk,
    old_mode: Option<u32>,
    new_mode: Option<u32>,
) -> FileChangeStatus {
    match (old_mode, new_mode) {
        (None, Some(_)) => FileChangeStatus::Added,
        (Some(_), None) => FileChangeStatus::Deleted,
        (Some(_), Some(_)) => FileChangeStatus::Modified,
        (None, None) => {
            if hunk.old_start == 0 && hunk.old_len == 0 {
                FileChangeStatus::Added
            } else if hunk.new_start == 0 && hunk.new_len == 0 {
                FileChangeStatus::Deleted
            } else {
                FileChangeStatus::Modified
            }
        }
    }
}

fn synthesize_hunk_patch_bytes_inner(
    raw_path: &[u8],
    hunk: &DiffHunk,
    status: &FileChangeStatus,
    old_mode: Option<u32>,
    new_mode: Option<u32>,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut a_path = Vec::with_capacity(2 + raw_path.len());
    a_path.extend_from_slice(b"a/");
    a_path.extend_from_slice(raw_path);
    let mut b_path = Vec::with_capacity(2 + raw_path.len());
    b_path.extend_from_slice(b"b/");
    b_path.extend_from_slice(raw_path);

    let q_a = crate::patch::quote_path_bytes(&a_path);
    let q_b = crate::patch::quote_path_bytes(&b_path);
    let _ = writeln!(out, "diff --git {q_a} {q_b}");

    // Only emit `new file mode` / `deleted file mode` and `/dev/null` when the file itself
    // was added or deleted; an existing 0-byte tracked file (`0 -> N`) or truncated tracked
    // file (`N -> 0`) has `FileChangeStatus::Modified` and must keep both `a/` and `b/`.
    let is_add =
        matches!(status, FileChangeStatus::Added) && hunk.old_start == 0 && hunk.old_len == 0;
    let is_del =
        matches!(status, FileChangeStatus::Deleted) && hunk.new_start == 0 && hunk.new_len == 0;
    if is_add {
        let mode = new_mode.or(old_mode).unwrap_or(0o100_644);
        let _ = writeln!(out, "new file mode {mode:06o}");
    } else if is_del {
        let mode = old_mode.or(new_mode).unwrap_or(0o100_644);
        let _ = writeln!(out, "deleted file mode {mode:06o}");
    }
    let _ = writeln!(
        out,
        "--- {}",
        crate::patch::side_bytes(b'a', raw_path, !is_add, true)
    );
    let _ = writeln!(
        out,
        "+++ {}",
        crate::patch::side_bytes(b'b', raw_path, !is_del, true)
    );

    match &hunk.func_context {
        Some(ctx) if !ctx.is_empty() => {
            let _ = writeln!(
                out,
                "@@ -{} +{} @@ {ctx}",
                range(hunk.old_start, hunk.old_len),
                range(hunk.new_start, hunk.new_len)
            );
        }
        _ => {
            let _ = writeln!(
                out,
                "@@ -{} +{} @@",
                range(hunk.old_start, hunk.old_len),
                range(hunk.new_start, hunk.new_len)
            );
        }
    }

    for (line_idx, line) in hunk.lines.iter().enumerate() {
        let prefix = match line.kind {
            DiffLineKind::Context => b' ',
            DiffLineKind::Add => b'+',
            DiffLineKind::Remove => b'-',
        };
        out.push(prefix);
        out.extend_from_slice(hunk.raw_line_bytes(line_idx));
        out.push(b'\n');
        if line.no_newline_at_eof {
            out.extend_from_slice(b"\\ No newline at end of file\n");
        }
    }

    out
}

/// Synthesizes a raw-byte unified diff patch covering a single diff hunk with explicit file modes.
#[must_use]
pub fn synthesize_hunk_patch_bytes_with_mode(
    raw_path: &[u8],
    hunk: &DiffHunk,
    old_mode: Option<u32>,
    new_mode: Option<u32>,
) -> Vec<u8> {
    let status = infer_status_from_modes(hunk, old_mode, new_mode);
    synthesize_hunk_patch_bytes_inner(raw_path, hunk, &status, old_mode, new_mode)
}

/// Synthesizes a raw-byte unified diff patch covering a single diff hunk.
#[must_use]
pub fn synthesize_hunk_patch_bytes(file: &FileDiff, hunk: &DiffHunk) -> Vec<u8> {
    synthesize_hunk_patch_bytes_inner(
        file.raw_path_bytes(),
        hunk,
        &file.status,
        file.old_mode,
        file.new_mode,
    )
}

/// Synthesizes a unified diff patch covering a single diff hunk.
#[must_use]
pub fn synthesize_hunk_patch(file: &FileDiff, hunk: &DiffHunk) -> String {
    String::from_utf8_lossy(&synthesize_hunk_patch_bytes(file, hunk)).into_owned()
}

fn synthesize_lines_patch_directed_bytes_inner(
    raw_path: &[u8],
    hunk: &DiffHunk,
    line_indices: &[usize],
    reverse: bool,
    status: &FileChangeStatus,
    old_mode: Option<u32>,
    new_mode: Option<u32>,
) -> Option<Vec<u8>> {
    let valid_targets: Vec<usize> = line_indices
        .iter()
        .copied()
        .filter(|&idx| idx < hunk.lines.len() && hunk.lines[idx].kind != DiffLineKind::Context)
        .collect();

    if valid_targets.is_empty() {
        return None;
    }

    let mut raw_patch_lines: Vec<(u8, Vec<u8>, bool)> = Vec::new();
    let mut old_len: u32 = 0;
    let mut new_len: u32 = 0;

    let mut idx = 0;
    while idx < hunk.lines.len() {
        let line = &hunk.lines[idx];
        if line.kind == DiffLineKind::Context {
            raw_patch_lines.push((
                b' ',
                hunk.raw_line_bytes(idx).to_vec(),
                line.no_newline_at_eof,
            ));
            old_len += 1;
            new_len += 1;
            idx += 1;
            continue;
        }

        // Partition a contiguous change block into removals and additions, then
        // interleave positional pairs `(removes[k], adds[k])` so unselected lines
        // converted into context `' '` appear at their true positional slot
        // relative to selected modifications in the same change block.
        let mut removes = Vec::new();
        let mut adds = Vec::new();
        while idx < hunk.lines.len() && hunk.lines[idx].kind != DiffLineKind::Context {
            match hunk.lines[idx].kind {
                DiffLineKind::Remove => removes.push(idx),
                DiffLineKind::Add => adds.push(idx),
                DiffLineKind::Context => unreachable!(),
            }
            idx += 1;
        }

        let sel_removes: Vec<usize> = removes
            .iter()
            .copied()
            .filter(|i| valid_targets.contains(i))
            .collect();
        let sel_adds: Vec<usize> = adds
            .iter()
            .copied()
            .filter(|i| valid_targets.contains(i))
            .collect();

        if !sel_removes.is_empty() && sel_removes.len() == sel_adds.len() {
            // Paired 1-to-1 line replacements (e.g. Side-by-Side Similarity alignment where
            // `old_idx != new_idx`): emit each `(-remove, +add)` pair at the surviving anchor's
            // slot so unselected context lines are never interleaved between a removed line and
            // its replacement.
            let mut pair_cursor = 0usize;
            if reverse {
                for &add_idx in &adds {
                    let add_line = &hunk.lines[add_idx];
                    if valid_targets.contains(&add_idx) {
                        let rm_idx = sel_removes[pair_cursor];
                        pair_cursor += 1;
                        let rm_line = &hunk.lines[rm_idx];
                        raw_patch_lines.push((
                            b'-',
                            hunk.raw_line_bytes(rm_idx).to_vec(),
                            rm_line.no_newline_at_eof,
                        ));
                        old_len += 1;
                        raw_patch_lines.push((
                            b'+',
                            hunk.raw_line_bytes(add_idx).to_vec(),
                            add_line.no_newline_at_eof,
                        ));
                        new_len += 1;
                    } else {
                        raw_patch_lines.push((
                            b' ',
                            hunk.raw_line_bytes(add_idx).to_vec(),
                            add_line.no_newline_at_eof,
                        ));
                        old_len += 1;
                        new_len += 1;
                    }
                }
            } else {
                for &rm_idx in &removes {
                    let rm_line = &hunk.lines[rm_idx];
                    if valid_targets.contains(&rm_idx) {
                        raw_patch_lines.push((
                            b'-',
                            hunk.raw_line_bytes(rm_idx).to_vec(),
                            rm_line.no_newline_at_eof,
                        ));
                        old_len += 1;
                        let add_idx = sel_adds[pair_cursor];
                        pair_cursor += 1;
                        let add_line = &hunk.lines[add_idx];
                        raw_patch_lines.push((
                            b'+',
                            hunk.raw_line_bytes(add_idx).to_vec(),
                            add_line.no_newline_at_eof,
                        ));
                        new_len += 1;
                    } else {
                        raw_patch_lines.push((
                            b' ',
                            hunk.raw_line_bytes(rm_idx).to_vec(),
                            rm_line.no_newline_at_eof,
                        ));
                        old_len += 1;
                        new_len += 1;
                    }
                }
            }
        } else {
            let max_len = removes.len().max(adds.len());
            for k in 0..max_len {
                if let Some(&rm_idx) = removes.get(k) {
                    let rm_line = &hunk.lines[rm_idx];
                    if valid_targets.contains(&rm_idx) {
                        raw_patch_lines.push((
                            b'-',
                            hunk.raw_line_bytes(rm_idx).to_vec(),
                            rm_line.no_newline_at_eof,
                        ));
                        old_len += 1;
                    } else if !reverse {
                        raw_patch_lines.push((
                            b' ',
                            hunk.raw_line_bytes(rm_idx).to_vec(),
                            rm_line.no_newline_at_eof,
                        ));
                        old_len += 1;
                        new_len += 1;
                    }
                }
                if let Some(&add_idx) = adds.get(k) {
                    let add_line = &hunk.lines[add_idx];
                    if valid_targets.contains(&add_idx) {
                        raw_patch_lines.push((
                            b'+',
                            hunk.raw_line_bytes(add_idx).to_vec(),
                            add_line.no_newline_at_eof,
                        ));
                        new_len += 1;
                    } else if reverse {
                        raw_patch_lines.push((
                            b' ',
                            hunk.raw_line_bytes(add_idx).to_vec(),
                            add_line.no_newline_at_eof,
                        ));
                        old_len += 1;
                        new_len += 1;
                    }
                }
            }
        }
    }

    let last_old_idx = raw_patch_lines
        .iter()
        .rposition(|&(p, _, _)| p == b' ' || p == b'-');
    let last_new_idx = raw_patch_lines
        .iter()
        .rposition(|&(p, _, _)| p == b' ' || p == b'+');

    let mut patch_lines: Vec<(u8, Vec<u8>, bool)> = Vec::with_capacity(raw_patch_lines.len() + 2);
    for (idx, (prefix, content, no_nl)) in raw_patch_lines.into_iter().enumerate() {
        if no_nl && prefix == b' ' {
            let is_last_old = last_old_idx == Some(idx);
            let is_last_new = last_new_idx == Some(idx);
            if is_last_old && !is_last_new {
                patch_lines.push((b'-', content.clone(), true));
                patch_lines.push((b'+', content, false));
                continue;
            } else if is_last_new && !is_last_old {
                patch_lines.push((b'-', content.clone(), false));
                patch_lines.push((b'+', content, true));
                continue;
            } else if !is_last_old && !is_last_new {
                patch_lines.push((b' ', content, false));
                continue;
            }
        }
        let valid_no_nl = no_nl
            && ((prefix == b'-' && last_old_idx == Some(idx))
                || (prefix == b'+' && last_new_idx == Some(idx))
                || (prefix == b' ' && last_old_idx == Some(idx) && last_new_idx == Some(idx)));
        patch_lines.push((prefix, content, valid_no_nl));
    }

    let mut out = Vec::new();
    let mut a_path = Vec::with_capacity(2 + raw_path.len());
    a_path.extend_from_slice(b"a/");
    a_path.extend_from_slice(raw_path);
    let mut b_path = Vec::with_capacity(2 + raw_path.len());
    b_path.extend_from_slice(b"b/");
    b_path.extend_from_slice(raw_path);

    let q_a = crate::patch::quote_path_bytes(&a_path);
    let q_b = crate::patch::quote_path_bytes(&b_path);
    let _ = writeln!(out, "diff --git {q_a} {q_b}");

    let is_add = matches!(status, FileChangeStatus::Added) && hunk.old_start == 0 && old_len == 0;
    let is_del = matches!(status, FileChangeStatus::Deleted) && hunk.new_start == 0 && new_len == 0;
    if is_add {
        let mode = new_mode.or(old_mode).unwrap_or(0o100_644);
        let _ = writeln!(out, "new file mode {mode:06o}");
    } else if is_del {
        let mode = old_mode.or(new_mode).unwrap_or(0o100_644);
        let _ = writeln!(out, "deleted file mode {mode:06o}");
    }
    let _ = writeln!(
        out,
        "--- {}",
        crate::patch::side_bytes(b'a', raw_path, !is_add, true)
    );
    let _ = writeln!(
        out,
        "+++ {}",
        crate::patch::side_bytes(b'b', raw_path, !is_del, true)
    );

    let old_start = if old_len == 0 && hunk.old_start == 0 {
        0
    } else {
        hunk.old_start.max(1)
    };
    let new_start = if new_len == 0 && hunk.new_start == 0 {
        0
    } else {
        hunk.new_start.max(1)
    };
    let _ = writeln!(
        out,
        "@@ -{} +{} @@",
        range(old_start, old_len),
        range(new_start, new_len)
    );

    for (prefix, content, no_nl) in patch_lines {
        out.push(prefix);
        out.extend_from_slice(&content);
        out.push(b'\n');
        if no_nl {
            out.extend_from_slice(b"\\ No newline at end of file\n");
        }
    }

    Some(out)
}

/// Synthesizes a raw-byte unified diff patch covering one or more specific lines within a diff hunk,
/// accounting for direction (`reverse = false` for staging, `reverse = true` for unstaging) and explicit file modes.
///
/// Returns `None` if no valid non-context lines are selected.
#[must_use]
pub fn synthesize_lines_patch_directed_bytes_with_mode(
    raw_path: &[u8],
    hunk: &DiffHunk,
    line_indices: &[usize],
    reverse: bool,
    old_mode: Option<u32>,
    new_mode: Option<u32>,
) -> Option<Vec<u8>> {
    let status = infer_status_from_modes(hunk, old_mode, new_mode);
    synthesize_lines_patch_directed_bytes_inner(
        raw_path,
        hunk,
        line_indices,
        reverse,
        &status,
        old_mode,
        new_mode,
    )
}

/// Synthesizes a raw-byte unified diff patch covering one or more specific lines within a diff hunk,
/// accounting for direction (`reverse = false` for staging, `reverse = true` for unstaging).
///
/// Returns `None` if no valid non-context lines are selected.
#[must_use]
pub fn synthesize_lines_patch_directed_bytes(
    file: &FileDiff,
    hunk: &DiffHunk,
    line_indices: &[usize],
    reverse: bool,
) -> Option<Vec<u8>> {
    synthesize_lines_patch_directed_bytes_inner(
        file.raw_path_bytes(),
        hunk,
        line_indices,
        reverse,
        &file.status,
        file.old_mode,
        file.new_mode,
    )
}

/// Synthesizes a unified diff patch covering one or more specific lines within a diff hunk,
/// accounting for direction (`reverse = false` for staging, `reverse = true` for unstaging).
///
/// Returns `None` if no valid non-context lines are selected.
#[must_use]
pub fn synthesize_lines_patch_directed(
    file: &FileDiff,
    hunk: &DiffHunk,
    line_indices: &[usize],
    reverse: bool,
) -> Option<String> {
    let bytes = synthesize_lines_patch_directed_bytes(file, hunk, line_indices, reverse)?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Synthesizes a unified diff patch covering one or more specific lines within a diff hunk for forward staging.
pub fn synthesize_lines_patch(
    file: &FileDiff,
    hunk: &DiffHunk,
    line_indices: &[usize],
) -> Option<String> {
    synthesize_lines_patch_directed(file, hunk, line_indices, false)
}

/// Synthesizes a unified diff patch covering a single line within a diff hunk.
pub fn synthesize_line_patch(file: &FileDiff, hunk: &DiffHunk, line_idx: usize) -> Option<String> {
    synthesize_lines_patch_directed(file, hunk, &[line_idx], false)
}

fn verify_hunk_target_path(
    work_dir: &Path,
    raw_path: &[u8],
) -> Result<crate::path_security::RepoRelOsPath> {
    let clean_path = crate::path_security::RepoRelOsPath::from_bytes(raw_path)?;
    clean_path.verify_parent_in_worktree(work_dir)?;
    let _ = clean_path.verify_in_worktree(work_dir)?;
    Ok(clean_path)
}

/// Applies a raw-byte patch directly to the index or working tree using `git apply`.
pub fn apply_patch_bytes(
    work_dir: &Path,
    patch_bytes: &[u8],
    reverse: bool,
    cached: bool,
) -> Result<()> {
    let mut cmd = crate::path_security::safe_git_command(work_dir)?;
    cmd.arg("apply");
    if cached {
        cmd.arg("--cached");
    } else {
        // In upstream C `git` (`builtin/apply.c` + `attr.c:read_attr`), running `git apply`
        // without `--cached` or `--index` leaves `istate == NULL` and passes `NULL` into
        // `convert_to_working_tree` -> `git_check_attr`. When `GIT_ATTR_SOURCE` is set,
        // `read_attr` calls `read_attr_from_tree(istate->repo, ...)` and dereferences
        // `NULL->repo` (`SIGSEGV`). Worktree `.gitattributes` and `.git/info/attributes`
        // drivers are already neutralized via `GIT_CONFIG_COUNT` in `safe_git_command`.
        cmd.env_remove("GIT_ATTR_SOURCE");
    }
    cmd.args(["--unidiff-zero", "--whitespace=nowarn"]);
    if reverse {
        cmd.arg("--reverse");
    }
    cmd.arg("-");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|err| TigError::Git(format!("Failed to spawn git apply: {err}")))?;

    let mut stdin = child.stdin.take();
    if let Some(ref pipe) = stdin {
        crate::status::try_set_pipe_size_1mb(pipe);
    }

    let (write_res, output_res) = std::thread::scope(|s| {
        let writer = s.spawn(move || -> std::io::Result<()> {
            if let Some(mut pipe) = stdin.take()
                && let Err(err) = pipe.write_all(patch_bytes)
                && err.kind() != std::io::ErrorKind::BrokenPipe
            {
                return Err(err);
            }
            Ok(())
        });

        let output = child.wait_with_output();
        let write_res = writer.join().unwrap_or_else(|_| {
            Err(std::io::Error::other(
                "git apply stdin writer thread panicked",
            ))
        });
        (write_res, output)
    });

    let output =
        output_res.map_err(|err| TigError::Git(format!("Failed to wait for git apply: {err}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TigError::Git(format!(
            "git apply failed: {}",
            stderr.trim()
        )));
    }

    write_res.map_err(|err| TigError::Git(format!("Failed to write patch to git apply: {err}")))?;

    Ok(())
}

/// Applies a patch directly to the index or working tree using `git apply`.
pub fn apply_patch(work_dir: &Path, patch: &str, reverse: bool, cached: bool) -> Result<()> {
    apply_patch_bytes(work_dir, patch.as_bytes(), reverse, cached)
}

/// Stages a single hunk into the index.
pub fn stage_hunk(work_dir: &Path, file: &FileDiff, hunk: &DiffHunk) -> Result<()> {
    let clean_path = verify_hunk_target_path(work_dir, file.raw_path_bytes())?;
    let hunk_patch = synthesize_hunk_patch_bytes_inner(
        &clean_path.to_raw_bytes(),
        hunk,
        &file.status,
        file.old_mode,
        file.new_mode,
    );
    apply_patch_bytes(work_dir, &hunk_patch, false, true)
}

/// Unstages a single hunk from the index.
pub fn unstage_hunk(work_dir: &Path, file: &FileDiff, hunk: &DiffHunk) -> Result<()> {
    let clean_path = verify_hunk_target_path(work_dir, file.raw_path_bytes())?;
    let hunk_patch = synthesize_hunk_patch_bytes_inner(
        &clean_path.to_raw_bytes(),
        hunk,
        &file.status,
        file.old_mode,
        file.new_mode,
    );
    apply_patch_bytes(work_dir, &hunk_patch, true, true)
}

/// Discards a single unstaged hunk in the working tree.
pub fn discard_hunk(work_dir: &Path, file: &FileDiff, hunk: &DiffHunk) -> Result<()> {
    let clean_path = verify_hunk_target_path(work_dir, file.raw_path_bytes())?;
    if file_has_mode(file, MODE_SUBMODULE) {
        let display = clean_path.as_path().display();
        return Err(TigError::Git(format!(
            "Cannot discard submodule '{display}' via hunk patch; revert inside the submodule or run `git submodule update -- {display}`"
        )));
    }
    let hunk_patch = synthesize_hunk_patch_bytes_inner(
        &clean_path.to_raw_bytes(),
        hunk,
        &file.status,
        file.old_mode,
        file.new_mode,
    );
    apply_patch_bytes(work_dir, &hunk_patch, true, false)
}

/// Stages one or more lines within a hunk into the index.
pub fn stage_lines(
    work_dir: &Path,
    file: &FileDiff,
    hunk: &DiffHunk,
    line_indices: &[usize],
) -> Result<()> {
    let clean_path = verify_hunk_target_path(work_dir, file.raw_path_bytes())?;
    reject_line_staging_for_atomic_entry(file)?;
    if let Some(line_patch) = synthesize_lines_patch_directed_bytes_inner(
        &clean_path.to_raw_bytes(),
        hunk,
        line_indices,
        false,
        &file.status,
        file.old_mode,
        file.new_mode,
    ) {
        apply_patch_bytes(work_dir, &line_patch, false, true)
    } else {
        Ok(())
    }
}

/// Unstages one or more lines within a hunk from the index.
pub fn unstage_lines(
    work_dir: &Path,
    file: &FileDiff,
    hunk: &DiffHunk,
    line_indices: &[usize],
) -> Result<()> {
    let clean_path = verify_hunk_target_path(work_dir, file.raw_path_bytes())?;
    reject_line_staging_for_atomic_entry(file)?;
    if let Some(line_patch) = synthesize_lines_patch_directed_bytes_inner(
        &clean_path.to_raw_bytes(),
        hunk,
        line_indices,
        true,
        &file.status,
        file.old_mode,
        file.new_mode,
    ) {
        apply_patch_bytes(work_dir, &line_patch, true, true)
    } else {
        Ok(())
    }
}

/// Stages a single line within a hunk into the index.
pub fn stage_line(
    work_dir: &Path,
    file: &FileDiff,
    hunk: &DiffHunk,
    line_idx: usize,
) -> Result<()> {
    stage_lines(work_dir, file, hunk, &[line_idx])
}

/// Unstages a single line within a hunk from the index.
pub fn unstage_line(
    work_dir: &Path,
    file: &FileDiff,
    hunk: &DiffHunk,
    line_idx: usize,
) -> Result<()> {
    unstage_lines(work_dir, file, hunk, &[line_idx])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::HunkLine;
    use std::fs;

    fn create_test_repo() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().to_path_buf();

        let run = |args: &[&str]| {
            let status = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(&path)
                .status()
                .expect("git cmd");
            assert!(status.success());
        };

        run(&["init"]);
        run(&["config", "user.name", "Tester"]);
        run(&["config", "user.email", "tester@example.com"]);
        run(&["config", "core.autocrlf", "false"]);
        run(&["config", "commit.gpgsign", "false"]);

        (dir, path)
    }

    #[test]
    fn test_stage_and_unstage_file() {
        let (_dir, path) = create_test_repo();
        let file_path = path.join("file.txt");
        fs::write(&file_path, "hello world\n").expect("write");

        // 1. Stage file
        stage_file(&path, "file.txt", None).expect("stage_file");

        let output = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["status", "--porcelain=v2"])
            .current_dir(&path)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.starts_with("1 A."));

        // 2. Unstage file
        unstage_file(&path, "file.txt", None).expect("unstage_file");

        let output = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["status", "--porcelain=v2"])
            .current_dir(&path)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.starts_with("? file.txt"));
    }

    #[test]
    fn test_discard_file_changes() {
        let (_dir, path) = create_test_repo();
        let file_path = path.join("file.txt");
        fs::write(&file_path, "initial content\n").expect("write");
        stage_file(&path, "file.txt", None).expect("stage");

        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "initial"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(status.success());

        // Modify file
        fs::write(&file_path, "modified content\n").expect("write");

        discard_file_changes(&path, "file.txt", None).expect("discard");
        let content = fs::read_to_string(&file_path).expect("read");
        assert_eq!(content, "initial content\n");
    }

    #[test]
    fn test_stage_and_unstage_hunk() {
        let (_dir, path) = create_test_repo();
        let file_path = path.join("multihunk.txt");
        fs::write(&file_path, "line1\nline2\nline3\nline4\nline5\n").expect("write");
        stage_file(&path, "multihunk.txt", None).expect("stage");
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "initial"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(status.success());

        // Modify lines
        fs::write(&file_path, "line1_mod\nline2\nline3\nline4\nline5_mod\n").expect("write");

        // Construct hunk for line1
        let hunk1 = DiffHunk {
            old_start: 1,
            old_len: 3,
            new_start: 1,
            new_len: 3,
            func_context: None,
            lines: vec![
                HunkLine {
                    kind: DiffLineKind::Remove,
                    content: "line1".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "line1_mod".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "line2".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "line3".to_string(),
                    no_newline_at_eof: false,
                },
            ],
            raw_lines: Vec::new(),
        };
        let file = FileDiff {
            path: "multihunk.txt".to_string(),
            ..Default::default()
        };

        stage_hunk(&path, &file, &hunk1).expect("stage_hunk");

        let diff = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["diff", "--cached"])
            .current_dir(&path)
            .output()
            .unwrap();
        let diff_str = String::from_utf8_lossy(&diff.stdout);
        assert!(diff_str.contains("+line1_mod"));
        assert!(!diff_str.contains("+line5_mod"));

        // Unstage hunk1
        unstage_hunk(&path, &file, &hunk1).expect("unstage_hunk");
        let diff_after = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["diff", "--cached"])
            .current_dir(&path)
            .output()
            .unwrap();
        let diff_after_str = String::from_utf8_lossy(&diff_after.stdout);
        assert!(!diff_after_str.contains("+line1_mod"));
    }

    #[test]
    fn test_stage_single_line() {
        let (_dir, path) = create_test_repo();
        let file_path = path.join("singleline.txt");
        fs::write(&file_path, "alpha\nbeta\ngamma\n").expect("write");
        stage_file(&path, "singleline.txt", None).expect("stage");
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "initial"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(status.success());

        // Modify alpha and add delta
        fs::write(&file_path, "alpha_mod\nbeta\ngamma\ndelta\n").expect("write");

        let hunk = DiffHunk {
            old_start: 1,
            old_len: 3,
            new_start: 1,
            new_len: 4,
            func_context: None,
            lines: vec![
                HunkLine {
                    kind: DiffLineKind::Remove,
                    content: "alpha".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "alpha_mod".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "beta".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "gamma".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "delta".to_string(),
                    no_newline_at_eof: false,
                },
            ],
            raw_lines: Vec::new(),
        };
        let file = FileDiff {
            path: "singleline.txt".to_string(),
            ..Default::default()
        };

        // Stage line_idx 4 ("delta")
        stage_line(&path, &file, &hunk, 4).expect("stage_line");

        let diff = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["diff", "--cached"])
            .current_dir(&path)
            .output()
            .unwrap();
        let diff_str = String::from_utf8_lossy(&diff.stdout);
        assert!(diff_str.contains("+delta"));
        assert!(!diff_str.contains("+alpha_mod"));

        // Unstage delta from the staged diff (HEAD vs index)
        let staged_item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Staged,
            "singleline.txt",
            None,
        );
        let staged_diff =
            crate::status::compute_status_item_diff(&path, &staged_item).expect("staged diff");
        let staged_hunk = &staged_diff.files[0].hunks[0];
        let delta_idx = staged_hunk
            .lines
            .iter()
            .position(|l| l.kind == DiffLineKind::Add && l.content == "delta")
            .expect("delta in staged hunk");
        unstage_line(&path, &staged_diff.files[0], staged_hunk, delta_idx).expect("unstage_line");
        let diff_after = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["diff", "--cached"])
            .current_dir(&path)
            .output()
            .unwrap();
        let diff_after_str = String::from_utf8_lossy(&diff_after.stdout);
        assert!(!diff_after_str.contains("+delta"));
    }

    #[test]
    fn test_stage_hunk_crlf_preservation() {
        let (_dir, path) = create_test_repo();
        let file_path = path.join("crlf.txt");

        // Write file with explicit CRLF endings
        fs::write(&file_path, b"line1\r\nline2\r\nline3\r\n").expect("write");
        stage_file(&path, "crlf.txt", None).expect("stage");
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "add crlf.txt"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(status.success());

        // Modify line2
        fs::write(&file_path, b"line1\r\nline2_modified\r\nline3\r\n").expect("write modified");

        let hunk = DiffHunk {
            old_start: 1,
            old_len: 3,
            new_start: 1,
            new_len: 3,
            func_context: None,
            lines: vec![
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "line1\r".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Remove,
                    content: "line2\r".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "line2_modified\r".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "line3\r".to_string(),
                    no_newline_at_eof: false,
                },
            ],
            raw_lines: Vec::new(),
        };
        let file = FileDiff {
            path: "crlf.txt".to_string(),
            ..Default::default()
        };

        stage_hunk(&path, &file, &hunk).expect("stage_hunk with crlf");

        // Verify staged index blob maintains CRLF
        let show = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["show", ":crlf.txt"])
            .current_dir(&path)
            .output()
            .unwrap();
        assert!(show.status.success());
        assert_eq!(show.stdout, b"line1\r\nline2_modified\r\nline3\r\n");
    }

    #[test]
    fn test_stage_and_unstage_untracked_directory_tree() {
        let (_dir, path) = create_test_repo();
        let nested_dir = path.join("sub").join("nested").join("deep");
        fs::create_dir_all(&nested_dir).expect("create nested dirs");
        fs::write(nested_dir.join("a.txt"), "hello a\n").expect("write a");
        fs::write(nested_dir.join("b.txt"), "hello b\n").expect("write b");

        // Stage entire untracked directory
        stage_file(&path, "sub", None).expect("stage untracked dir");

        let cached_diff = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["diff", "--cached", "--name-only"])
            .current_dir(&path)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&cached_diff.stdout);
        assert!(stdout.contains("sub/nested/deep/a.txt"));
        assert!(stdout.contains("sub/nested/deep/b.txt"));

        // Unstage entire directory tree
        unstage_file(&path, "sub", None).expect("unstage directory");

        let cached_after = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["diff", "--cached", "--name-only"])
            .current_dir(&path)
            .output()
            .unwrap();
        let stdout_after = String::from_utf8_lossy(&cached_after.stdout);
        assert!(!stdout_after.contains("sub/nested/deep/a.txt"));
        assert!(!stdout_after.contains("sub/nested/deep/b.txt"));
    }

    #[test]
    fn test_discard_untracked_directory_tree() {
        let (_dir, path) = create_test_repo();
        let dir_to_discard = path.join("untracked_dir").join("child");
        fs::create_dir_all(&dir_to_discard).expect("create dir");
        fs::write(dir_to_discard.join("junk.txt"), "garbage").expect("write junk");

        assert!(path.join("untracked_dir").exists());
        discard_untracked_file(&path, "untracked_dir").expect("discard untracked dir");
        assert!(!path.join("untracked_dir").exists());
    }

    #[test]
    fn test_discard_file_changes_tracked() {
        let (_dir, path) = create_test_repo();
        let tracked_file = path.join("tracked.txt");
        fs::write(&tracked_file, "original\n").expect("write");
        stage_file(&path, "tracked.txt", None).expect("stage");
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "initial tracked"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(status.success());

        // Modify working copy
        fs::write(&tracked_file, "dirtied content\n").expect("write dirty");

        // Discard changes
        discard_file_changes(&path, "tracked.txt", None).expect("discard changes");
        let content = fs::read_to_string(&tracked_file).expect("read");
        assert_eq!(content, "original\n");
    }

    #[test]
    fn test_unstage_and_discard_file_with_old_path() {
        let (_dir, path) = create_test_repo();
        let old_file = path.join("old.txt");
        fs::write(&old_file, "orig content\n").expect("write");
        stage_file(&path, "old.txt", None).expect("stage");
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "commit old"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(status.success());

        // Rename via git mv
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["mv", "old.txt", "new.txt"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(status.success());

        // Unstage rename with old_path
        unstage_file(&path, "new.txt", Some("old.txt")).expect("unstage rename");

        // Now old.txt is missing in working tree, restore it via discard_file_changes
        discard_file_changes(&path, "old.txt", None).expect("discard old.txt deletion");
        assert!(path.join("old.txt").exists());

        // Discard untracked new.txt
        discard_untracked_file(&path, "new.txt").expect("discard untracked new");
        assert!(!path.join("new.txt").exists());

        // Security check: passing path escaping repo fails
        assert!(stage_file(&path, "../escape.txt", None).is_err());
        assert!(unstage_file(&path, "../escape.txt", None).is_err());
        assert!(discard_file_changes(&path, "../escape.txt", None).is_err());
        assert!(discard_untracked_file(&path, "../escape.txt").is_err());
    }

    #[test]
    fn test_discard_untracked_single_file_and_symlink() {
        let (_dir, path) = create_test_repo();
        let target_file = path.join("single_junk.txt");
        fs::write(&target_file, "trash").expect("write");
        assert!(target_file.exists());
        discard_untracked_file(&path, "single_junk.txt").expect("discard file");
        assert!(!target_file.exists());

        // Symlink
        let real_file = path.join("real.txt");
        fs::write(&real_file, "real").expect("write");
        let link_file = path.join("symlink_junk.txt");
        std::os::unix::fs::symlink(&real_file, &link_file).expect("symlink");
        assert!(link_file.exists());
        discard_untracked_file(&path, "symlink_junk.txt").expect("discard symlink");
        assert!(!link_file.exists());
    }

    #[test]
    fn test_unstage_hunk_func_context_and_remove_line() {
        let (_dir, path) = create_test_repo();
        let file_path = path.join("func_ctx.rs");
        fs::write(&file_path, "fn hello() {\n    line1\n    line2\n}\n").expect("write");
        stage_file(&path, "func_ctx.rs", None).expect("stage");
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "add func_ctx.rs"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(status.success());

        // Delete line2
        fs::write(&file_path, "fn hello() {\n    line1\n}\n").expect("write mod");

        let hunk = DiffHunk {
            old_start: 1,
            old_len: 4,
            new_start: 1,
            new_len: 3,
            func_context: Some("fn hello()".to_string()),
            lines: vec![
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "fn hello() {".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "    line1".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Remove,
                    content: "    line2".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "}".to_string(),
                    no_newline_at_eof: false,
                },
            ],
            raw_lines: Vec::new(),
        };
        let file = FileDiff {
            path: "func_ctx.rs".to_string(),
            ..Default::default()
        };

        // Stage removal of line2
        stage_hunk(&path, &file, &hunk).expect("stage hunk");

        // Unstage line 2 (which is DiffLineKind::Remove)
        unstage_line(&path, &file, &hunk, 2).expect("unstage remove line");

        // Re-stage and unstage hunk with func_context
        stage_hunk(&path, &file, &hunk).expect("stage hunk again");
        unstage_hunk(&path, &file, &hunk).expect("unstage hunk with func_context");
    }

    #[test]
    fn test_apply_patch_large_payload_early_error_preserves_stderr_without_deadlock() {
        let (_dir, path) = create_test_repo();
        // Create a malformed >256 KiB patch so git apply rejects line 1 immediately
        // while the writer attempts to push well beyond OS pipe buffer limits.
        let mut huge_patch = String::with_capacity(300_000);
        huge_patch.push_str("diff --git a/nonexistent.txt b/nonexistent.txt\n");
        huge_patch.push_str("--- a/nonexistent.txt\n+++ b/nonexistent.txt\n");
        huge_patch.push_str("@@ -1,1 +1,1 @@\n-corrupt\n+corrupt\n");
        for _ in 0..5000 {
            huge_patch.push_str("+padding line to exceed OS pipe buffer 0123456789abcdef\n");
        }

        let err = apply_patch(&path, &huge_patch, false, true)
            .expect_err("expected malformed patch to fail");
        let msg = err.to_string();
        assert!(
            msg.contains("git apply failed:"),
            "expected stderr diagnostic in error message, got: {msg}"
        );
    }

    #[test]
    fn test_parse_unified_diff_crlf_staging_roundtrip() {
        let (_dir, path) = create_test_repo();
        let file_path = path.join("crlf.txt");
        fs::write(&file_path, b"line1\r\nline2\r\nline3\r\n").unwrap();

        std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["add", "crlf.txt"])
            .current_dir(&path)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "Add crlf.txt"])
            .current_dir(&path)
            .output()
            .unwrap();

        // Modify CRLF file in working tree
        fs::write(&file_path, b"line1\r\nline2_mod\r\nline3\r\n").unwrap();

        // Compute status item diff via status::compute_status_item_diff (which calls parse_unified_diff)
        let item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Unstaged,
            "crlf.txt",
            None,
        );
        let diff = crate::status::compute_status_item_diff(&path, &item).expect("compute diff");
        assert_eq!(diff.files.len(), 1);
        let hunk = &diff.files[0].hunks[0];

        // Stage hunk into index: must succeed because parse_unified_diff preserved \r on CRLF hunk lines
        stage_hunk(&path, &diff.files[0], hunk).expect("stage CRLF hunk");

        // Unstage hunk from index
        unstage_hunk(&path, &diff.files[0], hunk).expect("unstage CRLF hunk");
    }

    #[test]
    fn test_unstage_lines_reverse_preserves_unselected_additions() {
        let (_dir, path) = create_test_repo();
        let file_path = path.join("multi.txt");
        fs::write(&file_path, "base\n").unwrap();

        std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["add", "multi.txt"])
            .current_dir(&path)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "Base commit"])
            .current_dir(&path)
            .output()
            .unwrap();

        // Add two lines and stage both
        fs::write(&file_path, "base\nadd_one\nadd_two\n").unwrap();
        std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["add", "multi.txt"])
            .current_dir(&path)
            .output()
            .unwrap();

        // Get staged diff hunk
        let item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Staged,
            "multi.txt",
            None,
        );
        let staged_diff =
            crate::status::compute_status_item_diff(&path, &item).expect("staged diff");
        let hunk = &staged_diff.files[0].hunks[0];

        // Unstage only the second added line (`add_two` at index 2); `add_one` (index 1) must remain staged
        unstage_line(&path, &staged_diff.files[0], hunk, 2).expect("unstage single line");

        let after_diff =
            crate::status::compute_status_item_diff(&path, &item).expect("staged diff after");
        let remaining_hunk = &after_diff.files[0].hunks[0];
        assert!(
            remaining_hunk
                .lines
                .iter()
                .any(|l| l.kind == DiffLineKind::Add && l.content == "add_one"),
            "unselected addition add_one must remain staged in index"
        );
        assert!(
            !remaining_hunk
                .lines
                .iter()
                .any(|l| l.kind == DiffLineKind::Add && l.content == "add_two"),
            "unstaged addition add_two must be removed from index"
        );
    }

    #[test]
    fn test_stage_and_unstage_hunk_crlf_with_autocrlf_input() {
        let (_dir, path) = create_test_repo();
        let file_path = path.join("crlf_input.txt");

        // Commit initial file with CRLF in the index while core.autocrlf=false
        fs::write(&file_path, b"line1\r\nline2\r\nline3\r\n").expect("write");
        stage_file(&path, "crlf_input.txt", None).expect("stage");
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "add crlf_input.txt"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(status.success());

        // Enable core.autocrlf=input and modify the CRLF file
        let cfg_status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["config", "core.autocrlf", "input"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(cfg_status.success());

        fs::write(&file_path, b"line1\r\nline2_modified\r\nline3\r\n").expect("write modified");

        let unstaged_item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Unstaged,
            "crlf_input.txt",
            None,
        );
        let unstaged_diff =
            crate::status::compute_status_item_diff(&path, &unstaged_item).expect("unstaged diff");
        let hunk = &unstaged_diff.files[0].hunks[0];

        stage_hunk(&path, &unstaged_diff.files[0], hunk).expect("stage_hunk under autocrlf=input");

        let staged_item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Staged,
            "crlf_input.txt",
            None,
        );
        let staged_diff =
            crate::status::compute_status_item_diff(&path, &staged_item).expect("staged diff");
        let staged_hunk = &staged_diff.files[0].hunks[0];
        unstage_hunk(&path, &staged_diff.files[0], staged_hunk)
            .expect("unstage_hunk under autocrlf=input");
    }

    #[test]
    fn test_partial_line_staging_no_newline_at_eof() {
        let (_dir, path) = create_test_repo();
        let file_path = path.join("no_eof_nl.txt");

        // Commit file without trailing newline: "line1\nold_eof" (no \n at end)
        fs::write(&file_path, b"line1\nold_eof").expect("write initial");
        stage_file(&path, "no_eof_nl.txt", None).expect("stage initial");
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "commit no_eof_nl.txt"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(status.success());

        // Replace old_eof (no newline) with added_1\nadded_2 (no newline)
        fs::write(&file_path, b"line1\nadded_1\nadded_2").expect("write modified");

        let unstaged_item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Unstaged,
            "no_eof_nl.txt",
            None,
        );
        let diff =
            crate::status::compute_status_item_diff(&path, &unstaged_item).expect("unstaged diff");
        let hunk = &diff.files[0].hunks[0];

        // Find the first Add line (`added_1`) while leaving the Remove line (`old_eof`, which has no_newline_at_eof=true) unselected!
        // This exercises `is_last_old && !is_last_new` in `synthesize_lines_patch_directed_bytes`.
        let first_add_idx = hunk
            .lines
            .iter()
            .position(|l| l.kind == DiffLineKind::Add && l.content == "added_1")
            .expect("find added_1");
        stage_lines(&path, &diff.files[0], hunk, &[first_add_idx])
            .expect("stage single added line after no-newline-at-eof deletion");

        // Also test unstaging when an unselected Add line has no_newline_at_eof (`is_last_new && !is_last_old`):
        // Stage the entire file first, then unstage only `old_eof` (the Remove line).
        stage_file(&path, "no_eof_nl.txt", None).expect("stage full file");
        let staged_item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Staged,
            "no_eof_nl.txt",
            None,
        );
        let staged_diff =
            crate::status::compute_status_item_diff(&path, &staged_item).expect("staged diff");
        let shunk = &staged_diff.files[0].hunks[0];
        let del_idx = shunk
            .lines
            .iter()
            .position(|l| l.kind == DiffLineKind::Remove)
            .expect("find remove line");
        unstage_lines(&path, &staged_diff.files[0], shunk, &[del_idx])
            .expect("unstage remove line when unselected add has no-newline-at-eof");
    }

    #[test]
    fn test_stage_and_unstage_lines_with_raw_control_bytes() {
        let (_dir, path) = create_test_repo();
        let file_path = path.join("formfeed.txt");

        // Commit a file containing ASCII form-feed (\x0c) control characters, which
        // `strip_control_chars` strips from UI `HunkLine.content` while `record_raw_hunk_line`
        // preserves the raw bytes for patch synthesis.
        fs::write(&file_path, b"header\x0cpage1\nold\x0cline\nfooter\n").expect("write");
        stage_file(&path, "formfeed.txt", None).expect("stage");
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "add formfeed.txt"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(status.success());

        fs::write(
            &file_path,
            b"header\x0cpage1\nnew\x0cline_a\nnew\x0cline_b\nfooter\n",
        )
        .expect("write modified");

        let unstaged_item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Unstaged,
            "formfeed.txt",
            None,
        );
        let diff =
            crate::status::compute_status_item_diff(&path, &unstaged_item).expect("unstaged diff");
        let hunk = &diff.files[0].hunks[0];
        // Verify UI content stripped \x0c while raw bytes were recorded
        assert!(!hunk.lines[0].content.contains('\x0c'));

        // Stage a single line (`new\x0cline_a`)
        let add_idx = hunk
            .lines
            .iter()
            .position(|l| l.kind == DiffLineKind::Add)
            .expect("add line");
        stage_line(&path, &diff.files[0], hunk, add_idx)
            .expect("stage_line on file with form-feed control bytes");

        // Now stage the remaining hunk and unstage it
        let diff2 =
            crate::status::compute_status_item_diff(&path, &unstaged_item).expect("unstaged diff2");
        stage_hunk(&path, &diff2.files[0], &diff2.files[0].hunks[0])
            .expect("stage_hunk on file with form-feed control bytes");

        let staged_item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Staged,
            "formfeed.txt",
            None,
        );
        let staged_diff =
            crate::status::compute_status_item_diff(&path, &staged_item).expect("staged diff");
        unstage_hunk(&path, &staged_diff.files[0], &staged_diff.files[0].hunks[0])
            .expect("unstage_hunk on file with form-feed control bytes");
    }

    #[test]
    fn test_partial_line_staging_and_unstaging_multiline_replacement_order() {
        let (_dir, path) = create_test_repo();
        let file_path = path.join("replace.txt");
        fs::write(&file_path, "line1\nline2\n").expect("write initial");
        stage_file(&path, "replace.txt", None).expect("stage initial");
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "initial"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(status.success());

        let show_index = |p: &Path| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(["show", ":replace.txt"])
                .current_dir(p)
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8_lossy(&out.stdout).into_owned()
        };

        // Modify both lines: hunk has [-line1, -line2, +line1_mod, +line2_mod] at indices [0, 1, 2, 3].
        fs::write(&file_path, "line1_mod\nline2_mod\n").expect("write mod");
        let unstaged_item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Unstaged,
            "replace.txt",
            None,
        );
        let diff =
            crate::status::compute_status_item_diff(&path, &unstaged_item).expect("unstaged diff");
        let hunk = &diff.files[0].hunks[0];
        assert_eq!(hunk.lines.len(), 4);

        // 1. Stage line 1 replacement (&[0, 2]): index must be "line1_mod\nline2\n".
        stage_lines(&path, &diff.files[0], hunk, &[0, 2]).expect("stage line 1 replacement");
        assert_eq!(show_index(&path), "line1_mod\nline2\n");

        // Reset index and stage line 2 replacement (&[1, 3]): index must be "line1\nline2_mod\n".
        unstage_file(&path, "replace.txt", None).expect("reset index");
        stage_lines(&path, &diff.files[0], hunk, &[1, 3]).expect("stage line 2 replacement");
        assert_eq!(show_index(&path), "line1\nline2_mod\n");

        // Reset index and stage only the first added line (index 2, `+line1_mod`):
        // it must be inserted at line 1 ("line1\nline1_mod\nline2\n"), NOT at the end of the block!
        unstage_file(&path, "replace.txt", None).expect("reset index");
        stage_line(&path, &diff.files[0], hunk, 2).expect("stage single added line");
        assert_eq!(show_index(&path), "line1\nline1_mod\nline2\n");

        // 2. Stage full replacement ("line1_mod\nline2_mod\n"), then test partial unstaging!
        stage_file(&path, "replace.txt", None).expect("stage full file");
        let staged_item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Staged,
            "replace.txt",
            None,
        );
        let sdiff =
            crate::status::compute_status_item_diff(&path, &staged_item).expect("staged diff");
        let shunk = &sdiff.files[0].hunks[0];

        // Unstage line 1 replacement (&[0, 2]): index must become "line1\nline2_mod\n".
        unstage_lines(&path, &sdiff.files[0], shunk, &[0, 2])
            .expect("unstage line 1 replacement from multi-line change block");
        assert_eq!(show_index(&path), "line1\nline2_mod\n");

        // Re-stage full file, then unstage line 2 replacement (&[1, 3]): index must become "line1_mod\nline2\n".
        stage_file(&path, "replace.txt", None).expect("re-stage full file");
        let sdiff2 =
            crate::status::compute_status_item_diff(&path, &staged_item).expect("staged diff 2");
        unstage_lines(&path, &sdiff2.files[0], &sdiff2.files[0].hunks[0], &[1, 3])
            .expect("unstage line 2 replacement from multi-line change block");
        assert_eq!(show_index(&path), "line1_mod\nline2\n");
    }

    #[test]
    fn test_staged_rename_diff_and_unstage_hunk_and_lines() {
        let (_dir, path) = create_test_repo();
        let old_path = path.join("old_name.txt");
        fs::write(&old_path, "line1\nline2\nline3\nline4\n").expect("write old");
        stage_file(&path, "old_name.txt", None).expect("stage old");
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "initial old_name"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(status.success());

        // Rename old_name.txt -> new_name.txt and modify line2
        let mv_status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["mv", "old_name.txt", "new_name.txt"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(mv_status.success());
        fs::write(
            path.join("new_name.txt"),
            "line1\nline2_mod\nline3\nline4\n",
        )
        .expect("modify renamed");
        stage_file(&path, "new_name.txt", Some("old_name.txt")).expect("stage rename + mod");

        let renamed_item = crate::status::StatusItem::new(
            'R',
            crate::status::StatusSection::Staged,
            "new_name.txt",
            Some("old_name.txt".to_string()),
        );
        let diff =
            crate::status::compute_status_item_diff(&path, &renamed_item).expect("renamed diff");
        assert_eq!(diff.files.len(), 1);
        assert!(
            matches!(
                diff.files[0].status,
                crate::diff::FileChangeStatus::Renamed {
                    ref source_path,
                    ..
                } if source_path == "old_name.txt"
            ),
            "expected FileChangeStatus::Renamed with source_path old_name.txt, got: {:?}",
            diff.files[0].status
        );
        assert!(diff.files[0].old_id.is_some());
        assert!(diff.files[0].new_id.is_some());
        assert_eq!(diff.files[0].hunks.len(), 1);
        let hunk = &diff.files[0].hunks[0];
        assert_eq!(hunk.old_start, 1);
        assert_eq!(hunk.new_start, 1);

        // Unstage the modification hunk on new_name.txt while keeping the rename staged!
        unstage_hunk(&path, &diff.files[0], hunk).expect("unstage hunk on renamed file");
        let show_out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["show", ":new_name.txt"])
            .current_dir(&path)
            .output()
            .unwrap();
        assert!(show_out.status.success());
        assert_eq!(show_out.stdout, b"line1\nline2\nline3\nline4\n");
    }

    #[cfg(unix)]
    #[test]
    fn test_hunk_operations_preserve_executable_and_symlink_modes_and_reject_traversal() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, path) = create_test_repo();
        let script_path = path.join("run.sh");
        fs::write(&script_path, "#!/bin/sh\necho hi\n").expect("write script");
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).expect("chmod +x");
        let target_path = path.join("target.txt");
        fs::write(&target_path, "target\n").expect("write target");
        let link_path = path.join("link.txt");
        std::os::unix::fs::symlink("target.txt", &link_path).expect("create symlink");

        stage_file(&path, "run.sh", None).expect("stage script");
        stage_file(&path, "target.txt", None).expect("stage target");
        stage_file(&path, "link.txt", None).expect("stage symlink");
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "add executable and symlink"])
            .current_dir(&path)
            .status()
            .unwrap();
        assert!(status.success());

        // Delete both run.sh (100755) and link.txt (120000) in worktree, then discard_hunk to restore them.
        fs::remove_file(&script_path).expect("rm script");
        fs::remove_file(&link_path).expect("rm symlink");

        let script_item = crate::status::StatusItem::new(
            'D',
            crate::status::StatusSection::Unstaged,
            "run.sh",
            None,
        );
        let script_diff =
            crate::status::compute_status_item_diff(&path, &script_item).expect("script diff");
        assert_eq!(script_diff.files[0].old_mode, Some(0o100_755));
        discard_hunk(&path, &script_diff.files[0], &script_diff.files[0].hunks[0])
            .expect("discard_hunk on deleted 100755 file");
        let restored_mode = fs::symlink_metadata(&script_path)
            .expect("restored script meta")
            .permissions()
            .mode();
        assert_ne!(
            restored_mode & 0o111,
            0,
            "discard_hunk must preserve executable bit (100755), got {restored_mode:o}"
        );

        let link_item = crate::status::StatusItem::new(
            'D',
            crate::status::StatusSection::Unstaged,
            "link.txt",
            None,
        );
        let link_diff =
            crate::status::compute_status_item_diff(&path, &link_item).expect("link diff");
        assert_eq!(link_diff.files[0].old_mode, Some(0o120_000));
        discard_hunk(&path, &link_diff.files[0], &link_diff.files[0].hunks[0])
            .expect("discard_hunk on deleted 120000 symlink");
        assert!(
            fs::symlink_metadata(&link_path)
                .expect("restored link meta")
                .file_type()
                .is_symlink(),
            "discard_hunk must restore 120000 symlink"
        );

        // Verify symlink traversal outside worktree is rejected by stage_hunk / discard_hunk.
        let outside_dir = tempfile::tempdir().expect("outside tempdir");
        let escape_link = path.join("escape_dir");
        std::os::unix::fs::symlink(outside_dir.path(), &escape_link).expect("escape symlink");
        let evil_file = FileDiff {
            path: "escape_dir/evil.txt".to_string(),
            ..Default::default()
        };
        assert!(
            stage_hunk(&path, &evil_file, &script_diff.files[0].hunks[0]).is_err(),
            "stage_hunk must reject intermediate symlink escaping worktree"
        );
        assert!(
            discard_hunk(&path, &evil_file, &script_diff.files[0].hunks[0]).is_err(),
            "discard_hunk must reject intermediate symlink escaping worktree"
        );
    }

    #[test]
    fn test_zero_byte_and_truncated_tracked_files_hunk_and_line_staging() {
        let (_dir, path) = create_test_repo();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(&path)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };

        // 1. Tracked 0-byte file (`__init__.py`) and tracked non-empty file (`keep.txt`).
        fs::write(path.join("__init__.py"), "").unwrap();
        fs::write(path.join("keep.txt"), "alpha\nbeta\n").unwrap();
        git(&["add", "__init__.py", "keep.txt"]);
        git(&["commit", "-m", "add empty and keep"]);

        // Write lines into tracked 0-byte file: stage_line, unstage_line, stage_hunk, unstage_hunk.
        fs::write(path.join("__init__.py"), "first\nsecond\n").unwrap();
        let init_unstaged = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Unstaged,
            "__init__.py",
            None,
        );
        let diff = crate::status::compute_status_item_diff(&path, &init_unstaged).unwrap();
        assert_eq!(
            diff.files[0].status,
            crate::diff::FileChangeStatus::Modified
        );
        stage_line(&path, &diff.files[0], &diff.files[0].hunks[0], 0)
            .expect("stage_line into tracked 0-byte file must succeed");
        assert_eq!(git(&["show", ":__init__.py"]), "first\n");

        // Reset index back to 0-byte and test stage_hunk + unstage_hunk.
        git(&["checkout", "HEAD", "--", "__init__.py"]);
        fs::write(path.join("__init__.py"), "first\nsecond\n").unwrap();
        let diff = crate::status::compute_status_item_diff(&path, &init_unstaged).unwrap();
        stage_hunk(&path, &diff.files[0], &diff.files[0].hunks[0])
            .expect("stage_hunk into tracked 0-byte file must succeed");
        assert_eq!(git(&["show", ":__init__.py"]), "first\nsecond\n");

        let init_staged = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Staged,
            "__init__.py",
            None,
        );
        let staged_diff = crate::status::compute_status_item_diff(&path, &init_staged).unwrap();
        unstage_hunk(&path, &staged_diff.files[0], &staged_diff.files[0].hunks[0])
            .expect("unstage_hunk back to 0-byte tracked file must succeed");
        // Must still exist in index as 0-byte file (not deleted!).
        let ls_init = git(&["ls-files", "--stage", "__init__.py"]);
        assert!(
            ls_init.contains("__init__.py"),
            "__init__.py must remain tracked in index: {ls_init}"
        );
        assert_eq!(git(&["show", ":__init__.py"]), "");

        // 2. Truncate tracked non-empty file (`keep.txt`) to 0 bytes:
        //    stage_hunk must empty the index blob WITHOUT deleting `keep.txt` from index!
        fs::write(path.join("keep.txt"), "").unwrap();
        let keep_unstaged = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Unstaged,
            "keep.txt",
            None,
        );
        let trunc_diff = crate::status::compute_status_item_diff(&path, &keep_unstaged).unwrap();
        assert_eq!(
            trunc_diff.files[0].status,
            crate::diff::FileChangeStatus::Modified
        );
        stage_hunk(&path, &trunc_diff.files[0], &trunc_diff.files[0].hunks[0])
            .expect("stage_hunk on truncated tracked file must succeed");
        let ls_keep = git(&["ls-files", "--stage", "keep.txt"]);
        assert!(
            ls_keep.contains("keep.txt"),
            "stage_hunk on truncated tracked file must NOT delete it from index: {ls_keep}"
        );
        assert_eq!(git(&["show", ":keep.txt"]), "");

        // Unstage the staged truncation back to original content in index.
        let keep_staged = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Staged,
            "keep.txt",
            None,
        );
        let staged_trunc = crate::status::compute_status_item_diff(&path, &keep_staged).unwrap();
        unstage_hunk(
            &path,
            &staged_trunc.files[0],
            &staged_trunc.files[0].hunks[0],
        )
        .expect("unstage_hunk on staged truncation must succeed");
        assert_eq!(git(&["show", ":keep.txt"]), "alpha\nbeta\n");

        // Discard unstaged truncation in working tree back to original content.
        let trunc_again = crate::status::compute_status_item_diff(&path, &keep_unstaged).unwrap();
        discard_hunk(&path, &trunc_again.files[0], &trunc_again.files[0].hunks[0])
            .expect("discard_hunk on truncated tracked file must succeed");
        assert_eq!(
            fs::read_to_string(path.join("keep.txt")).unwrap(),
            "alpha\nbeta\n"
        );
    }

    #[test]
    fn test_non_ascii_with_space_filename_hunk_and_line_staging() {
        let (_dir, path) = create_test_repo();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(&path)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };

        let fname = "caf\u{00e9} file.txt";
        fs::write(path.join(fname), "one\ntwo\n").unwrap();
        git(&["add", fname]);
        git(&["commit", "-m", "add non-ascii with space"]);

        fs::write(path.join(fname), "one\ntwo\nthree\nfour\n").unwrap();
        let item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Unstaged,
            fname,
            None,
        );
        let diff = crate::status::compute_status_item_diff(&path, &item).unwrap();
        assert_eq!(diff.files.len(), 1);
        assert_eq!(
            diff.files[0].path, fname,
            "path must be cleanly unquoted despite trailing tab disambiguator"
        );
        assert_eq!(diff.files[0].raw_path_bytes(), fname.as_bytes());

        stage_line(&path, &diff.files[0], &diff.files[0].hunks[0], 2)
            .expect("stage_line on non-ASCII space filename");
        assert_eq!(git(&["show", &format!(":{fname}")]), "one\ntwo\nthree\n");

        let staged_item =
            crate::status::StatusItem::new('M', crate::status::StatusSection::Staged, fname, None);
        let sdiff = crate::status::compute_status_item_diff(&path, &staged_item).unwrap();
        assert_eq!(sdiff.files[0].path, fname);
        unstage_hunk(&path, &sdiff.files[0], &sdiff.files[0].hunks[0])
            .expect("unstage_hunk on non-ASCII space filename");
        assert_eq!(git(&["show", &format!(":{fname}")]), "one\ntwo\n");

        let udiff = crate::status::compute_status_item_diff(&path, &item).unwrap();
        discard_hunk(&path, &udiff.files[0], &udiff.files[0].hunks[0])
            .expect("discard_hunk on non-ASCII space filename");
        assert_eq!(fs::read_to_string(path.join(fname)).unwrap(), "one\ntwo\n");
    }

    #[test]
    fn test_round19_p0_1_sbs_similarity_paired_line_staging_and_unstaging_no_reordering() {
        let (_dir, path) = create_test_repo();
        let file_path = path.join("repro.rs");
        fs::write(
            &file_path,
            "let alpha_value = 100;\nlet beta_value = 200;\nlet gamma_value = 300;\n",
        )
        .unwrap();
        stage_file(&path, "repro.rs", None).unwrap();
        let git = |args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(&path)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        git(&["commit", "-m", "initial"]);

        // Insert a header line above the 3 modified lines:
        // removes = [0: alpha=100, 1: beta=200, 2: gamma=300]
        // adds    = [3: header=0,  4: alpha=101, 5: beta=201, 6: gamma=301]
        fs::write(
            &file_path,
            "let header_comment = 0;\nlet alpha_value = 101;\nlet beta_value = 201;\nlet gamma_value = 301;\n",
        )
        .unwrap();
        let unstaged_item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Unstaged,
            "repro.rs",
            None,
        );
        let diff = crate::status::compute_status_item_diff(&path, &unstaged_item).unwrap();
        let hunk = &diff.files[0].hunks[0];
        assert_eq!(hunk.lines.len(), 7);

        // Stage similarity-paired replacement (alpha=100 [0] -> alpha=101 [4]):
        // MUST replace alpha in-place before beta_value = 200 (never reorder below beta!).
        stage_lines(&path, &diff.files[0], hunk, &[0, 4]).unwrap();
        assert_eq!(
            git(&["show", ":repro.rs"]),
            "let alpha_value = 101;\nlet beta_value = 200;\nlet gamma_value = 300;\n"
        );

        // Stage full file, then unstage similarity-paired replacement (alpha=100 [0] <- alpha=101 [4]):
        // MUST restore alpha=100 in-place after header_comment=0 (never reorder above header!).
        stage_file(&path, "repro.rs", None).unwrap();
        let staged_item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Staged,
            "repro.rs",
            None,
        );
        let sdiff = crate::status::compute_status_item_diff(&path, &staged_item).unwrap();
        let shunk = &sdiff.files[0].hunks[0];
        unstage_lines(&path, &sdiff.files[0], shunk, &[0, 4]).unwrap();
        assert_eq!(
            git(&["show", ":repro.rs"]),
            "let header_comment = 0;\nlet alpha_value = 100;\nlet beta_value = 201;\nlet gamma_value = 301;\n"
        );

        // Opposite shift (removes longer than adds: old header deleted while gamma modified).
        unstage_file(&path, "repro.rs", None).unwrap();
        fs::write(
            &file_path,
            "let beta_value = 201;\nlet gamma_value = 301;\n",
        )
        .unwrap();
        let diff2 = crate::status::compute_status_item_diff(&path, &unstaged_item).unwrap();
        let hunk2 = &diff2.files[0].hunks[0];
        // removes=[0: alpha=100, 1: beta=200, 2: gamma=300], adds=[3: beta=201, 4: gamma=301]
        stage_lines(&path, &diff2.files[0], hunk2, &[2, 4]).unwrap();
        assert_eq!(
            git(&["show", ":repro.rs"]),
            "let alpha_value = 100;\nlet beta_value = 200;\nlet gamma_value = 301;\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_stage_rejects_partial_line_ops_on_symlink_and_submodule_and_submodule_discard() {
        let (_dir, path) = create_test_repo();
        let git_in = |dir: &Path, args: &[&str]| -> Vec<u8> {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(dir)
                .output()
                .expect("git cmd");
            assert!(
                out.status.success(),
                "git {:?} in {} failed: {}",
                args,
                dir.display(),
                String::from_utf8_lossy(&out.stderr)
            );
            out.stdout
        };

        // 1. Retargeted symlink (`120000`): line staging/unstaging must fail instead of writing
        //    an empty 0-byte or multi-line symlink target into `.git/index`.
        std::os::unix::fs::symlink("target_a", path.join("link")).unwrap();
        git_in(&path, &["add", "link"]);
        git_in(&path, &["commit", "-m", "add symlink"]);
        fs::remove_file(path.join("link")).unwrap();
        std::os::unix::fs::symlink("target_b", path.join("link")).unwrap();

        let unstaged_link = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Unstaged,
            "link".to_string(),
            None,
        );
        let udiff = crate::status::compute_status_item_diff(&path, &unstaged_link).unwrap();
        let ufile = &udiff.files[0];
        let uhunk = &ufile.hunks[0];
        assert_eq!(ufile.old_mode, Some(0o120_000));
        assert_eq!(ufile.new_mode, Some(0o120_000));

        for indices in [&[0][..], &[1][..], &[0, 1][..]] {
            assert!(
                stage_lines(&path, ufile, uhunk, indices).is_err(),
                "stage_lines({indices:?}) must reject 120000 symlink"
            );
            assert_eq!(
                git_in(&path, &["show", ":link"]),
                b"target_a",
                "index symlink must remain unmodified after rejected stage_lines({indices:?})"
            );
        }

        stage_file(&path, "link", None).expect("whole-entry stage_file on symlink");
        assert_eq!(git_in(&path, &["show", ":link"]), b"target_b");

        let staged_link = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Staged,
            "link".to_string(),
            None,
        );
        let sdiff = crate::status::compute_status_item_diff(&path, &staged_link).unwrap();
        let sfile = &sdiff.files[0];
        let shunk = &sfile.hunks[0];
        for indices in [&[0][..], &[1][..]] {
            assert!(
                unstage_lines(&path, sfile, shunk, indices).is_err(),
                "unstage_lines({indices:?}) must reject 120000 symlink"
            );
            assert_eq!(
                git_in(&path, &["show", ":link"]),
                b"target_b",
                "staged symlink must remain unmodified after rejected unstage_lines({indices:?})"
            );
        }

        unstage_file(&path, "link", None).expect("whole-entry unstage_file on symlink");
        assert_eq!(git_in(&path, &["show", ":link"]), b"target_a");
        discard_file_changes(&path, "link", None).expect("discard_file_changes on symlink");
        assert_eq!(
            fs::read_link(path.join("link")).unwrap(),
            std::path::Path::new("target_a")
        );

        // 2. Modified submodule (`160000`): line ops and silent-no-op discards must return Err,
        //    while whole-entry stage_file/unstage_file still succeed atomically.
        let (_sub_dir, sub_origin) = create_test_repo();
        fs::write(sub_origin.join("f.txt"), "v1\n").unwrap();
        git_in(&sub_origin, &["add", "f.txt"]);
        git_in(&sub_origin, &["commit", "-m", "sub v1"]);
        git_in(
            &path,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                sub_origin.to_str().unwrap(),
                "sub",
            ],
        );
        git_in(&path, &["commit", "-m", "add submodule"]);

        let sub_path = path.join("sub");
        let old_oid = String::from_utf8(git_in(&sub_path, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_string();
        fs::write(sub_path.join("f.txt"), "v2\n").unwrap();
        git_in(&sub_path, &["config", "user.name", "Tester"]);
        git_in(&sub_path, &["config", "user.email", "tester@example.com"]);
        git_in(&sub_path, &["config", "commit.gpgsign", "false"]);
        git_in(&sub_path, &["add", "f.txt"]);
        git_in(&sub_path, &["commit", "-m", "sub v2"]);
        let new_oid = String::from_utf8(git_in(&sub_path, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_string();
        assert_ne!(old_oid, new_oid);

        assert!(is_checked_out_submodule_os(
            &path,
            std::ffi::OsStr::new("sub")
        ));
        assert!(!is_checked_out_submodule_os(
            &path,
            std::ffi::OsStr::new("link")
        ));
        assert!(!is_checked_out_submodule_os(
            &path,
            std::ffi::OsStr::new("../sub")
        ));

        let unstaged_sub = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Unstaged,
            "sub".to_string(),
            None,
        );
        let sub_udiff = crate::status::compute_status_item_diff(&path, &unstaged_sub).unwrap();
        let sub_ufile = &sub_udiff.files[0];
        let sub_uhunk = &sub_ufile.hunks[0];
        assert_eq!(sub_ufile.old_mode, Some(0o160_000));
        assert_eq!(sub_ufile.new_mode, Some(0o160_000));

        for indices in [&[0][..], &[1][..]] {
            assert!(
                stage_lines(&path, sub_ufile, sub_uhunk, indices).is_err(),
                "stage_lines({indices:?}) must reject 160000 submodule"
            );
        }
        assert!(
            discard_hunk(&path, sub_ufile, sub_uhunk).is_err(),
            "discard_hunk must reject 160000 submodule instead of silently no-oping"
        );
        assert!(
            discard_file_changes(&path, "sub", None).is_err(),
            "discard_file_changes must reject 160000 submodule instead of silently no-oping"
        );
        let ls_before = String::from_utf8(git_in(&path, &["ls-files", "-s", "sub"])).unwrap();
        assert!(ls_before.contains(&old_oid), "got: {ls_before}");
        let head_after_discard = String::from_utf8(git_in(&sub_path, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_string();
        assert_eq!(head_after_discard, new_oid);

        stage_file(&path, "sub", None).expect("whole-entry stage_file on submodule");
        let ls_staged = String::from_utf8(git_in(&path, &["ls-files", "-s", "sub"])).unwrap();
        assert!(ls_staged.contains(&new_oid), "got: {ls_staged}");

        let staged_sub = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Staged,
            "sub".to_string(),
            None,
        );
        let sub_staged_diff = crate::status::compute_status_item_diff(&path, &staged_sub).unwrap();
        let sub_staged_file = &sub_staged_diff.files[0];
        let sub_staged_hunk = &sub_staged_file.hunks[0];
        for indices in [&[0][..], &[1][..]] {
            assert!(
                unstage_lines(&path, sub_staged_file, sub_staged_hunk, indices).is_err(),
                "unstage_lines({indices:?}) must reject 160000 submodule"
            );
        }
        let ls_still_staged = String::from_utf8(git_in(&path, &["ls-files", "-s", "sub"])).unwrap();
        assert!(ls_still_staged.contains(&new_oid), "got: {ls_still_staged}");

        unstage_file(&path, "sub", None).expect("whole-entry unstage_file on submodule");
        let ls_unstaged = String::from_utf8(git_in(&path, &["ls-files", "-s", "sub"])).unwrap();
        assert!(ls_unstaged.contains(&old_oid), "got: {ls_unstaged}");
    }

    #[test]
    fn test_infer_status_from_modes_and_with_mode_patch_synthesizers() {
        use crate::diff::HunkLine;

        let add_hunk = DiffHunk {
            old_start: 0,
            old_len: 0,
            new_start: 1,
            new_len: 2,
            func_context: None,
            lines: vec![
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "first".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "second".to_string(),
                    no_newline_at_eof: true,
                },
            ],
            raw_lines: Vec::new(),
        };
        assert_eq!(
            infer_status_from_modes(&add_hunk, None, Some(0o100_755)),
            FileChangeStatus::Added
        );
        assert_eq!(
            infer_status_from_modes(&add_hunk, None, None),
            FileChangeStatus::Added
        );

        let del_hunk = DiffHunk {
            old_start: 1,
            old_len: 1,
            new_start: 0,
            new_len: 0,
            func_context: None,
            lines: vec![HunkLine {
                kind: DiffLineKind::Remove,
                content: "gone".to_string(),
                no_newline_at_eof: false,
            }],
            raw_lines: Vec::new(),
        };
        assert_eq!(
            infer_status_from_modes(&del_hunk, Some(0o100_644), None),
            FileChangeStatus::Deleted
        );
        assert_eq!(
            infer_status_from_modes(&del_hunk, None, None),
            FileChangeStatus::Deleted
        );

        let mod_hunk = DiffHunk {
            old_start: 1,
            old_len: 2,
            new_start: 1,
            new_len: 2,
            func_context: None,
            lines: vec![
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "ctx".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Remove,
                    content: "old".to_string(),
                    no_newline_at_eof: true,
                },
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "new".to_string(),
                    no_newline_at_eof: true,
                },
            ],
            raw_lines: Vec::new(),
        };
        assert_eq!(
            infer_status_from_modes(&mod_hunk, Some(0o100_644), Some(0o100_644)),
            FileChangeStatus::Modified
        );
        assert_eq!(
            infer_status_from_modes(&mod_hunk, None, None),
            FileChangeStatus::Modified
        );

        // `synthesize_hunk_patch_bytes_with_mode` emits new file mode / deleted file mode.
        let add_patch = String::from_utf8(synthesize_hunk_patch_bytes_with_mode(
            b"run.sh",
            &add_hunk,
            None,
            Some(0o100_755),
        ))
        .unwrap();
        assert!(add_patch.contains("new file mode 100755\n"), "{add_patch}");
        assert!(
            add_patch.contains("--- /dev/null\n+++ b/run.sh\n"),
            "{add_patch}"
        );

        let del_patch = String::from_utf8(synthesize_hunk_patch_bytes_with_mode(
            b"old.txt",
            &del_hunk,
            Some(0o100_644),
            None,
        ))
        .unwrap();
        assert!(
            del_patch.contains("deleted file mode 100644\n"),
            "{del_patch}"
        );
        assert!(
            del_patch.contains("--- a/old.txt\n+++ /dev/null\n"),
            "{del_patch}"
        );

        // `synthesize_lines_patch_directed_bytes_with_mode`: context-only / OOB returns None.
        assert!(
            synthesize_lines_patch_directed_bytes_with_mode(
                b"f.txt",
                &mod_hunk,
                &[0, 99],
                false,
                Some(0o100_644),
                Some(0o100_644),
            )
            .is_none()
        );

        // Selecting only the addition on a no-newline-at-EOF change splits the surviving
        // unselected removal cleanly so `\ No newline at end of file` stays syntactically valid.
        let fwd_add_only = String::from_utf8(
            synthesize_lines_patch_directed_bytes_with_mode(
                b"f.txt",
                &mod_hunk,
                &[2],
                false,
                Some(0o100_644),
                Some(0o100_644),
            )
            .expect("valid forward line patch"),
        )
        .unwrap();
        assert!(
            fwd_add_only.contains(
                "-old\n\\ No newline at end of file\n+old\n+new\n\\ No newline at end of file\n"
            ),
            "{fwd_add_only}"
        );

        // Reverse unstaging only the removal while unselected addition survives as context:
        // `-old` is followed by ` new` (the true final line of both sides), so the EOF marker
        // attaches only to ` new`.
        let rev_rm_only = String::from_utf8(
            synthesize_lines_patch_directed_bytes_with_mode(
                b"f.txt",
                &mod_hunk,
                &[1],
                true,
                Some(0o100_644),
                Some(0o100_644),
            )
            .expect("valid reverse line patch"),
        )
        .unwrap();
        assert!(
            rev_rm_only.contains(" ctx\n-old\n new\n\\ No newline at end of file\n"),
            "{rev_rm_only}"
        );

        // Selecting only the last removal in a 2-remove / 1-add hunk in reverse mode makes the
        // unselected addition (` new`, no_nl=true) last on the new side (`is_last_new && !is_last_old`),
        // splitting it into `-new` / `+new\n\ No newline at end of file`.
        let two_rm_one_add = DiffHunk {
            old_start: 1,
            old_len: 2,
            new_start: 1,
            new_len: 1,
            func_context: None,
            lines: vec![
                HunkLine {
                    kind: DiffLineKind::Remove,
                    content: "old1".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Remove,
                    content: "old2".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "kept_add".to_string(),
                    no_newline_at_eof: true,
                },
            ],
            raw_lines: Vec::new(),
        };
        let split_new_eof = String::from_utf8(
            synthesize_lines_patch_directed_bytes_with_mode(
                b"f.txt",
                &two_rm_one_add,
                &[1],
                true,
                Some(0o100_644),
                Some(0o100_644),
            )
            .expect("split new eof patch"),
        )
        .unwrap();
        assert!(
            split_new_eof.contains("-kept_add\n+kept_add\n\\ No newline at end of file\n-old2\n"),
            "{split_new_eof}"
        );

        // Selecting only line 1 of an added file emits `new file mode` and `--- /dev/null`.
        let partial_add = String::from_utf8(
            synthesize_lines_patch_directed_bytes_with_mode(
                b"new.sh",
                &add_hunk,
                &[0],
                false,
                None,
                Some(0o100_755),
            )
            .expect("valid partial add patch"),
        )
        .unwrap();
        assert!(
            partial_add.contains("new file mode 100755\n"),
            "{partial_add}"
        );
        assert!(
            partial_add.contains("@@ -0,0 +1 @@\n+first\n"),
            "{partial_add}"
        );
    }

    #[test]
    fn test_reject_nested_git_dir_unborn_unstage_submodule_unborn_and_discard_errors() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let run = |cwd: &Path, args: &[&str]| {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(cwd)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        // 1. Unborn branch: stage then unstage via `git rm --cached` fallback #3.
        run(root, &["init", "-b", "main"]);
        run(root, &["config", "user.name", "Stage Tester"]);
        run(root, &["config", "user.email", "stage@example.com"]);
        std::fs::write(root.join("first.txt"), "hello\n").unwrap();
        stage_file(root, "first.txt", None).expect("stage on unborn");
        unstage_file(root, "first.txt", None).expect("unstage on unborn via rm --cached");
        let staged_out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["ls-files", "--cached"])
            .current_dir(root)
            .output()
            .unwrap();
        assert!(
            staged_out.stdout.is_empty(),
            "index must be empty after unborn unstage"
        );

        // 2. Commit initial file, then test `discard_file_changes` error on missing path.
        stage_file(root, "first.txt", None).unwrap();
        run(root, &["commit", "-m", "initial"]);
        let discard_err = discard_file_changes(root, "never_tracked.txt", None)
            .expect_err("discarding untracked/missing path must fail");
        assert!(
            matches!(discard_err, TigError::Git(_)),
            "got: {discard_err:?}"
        );

        // 3. `stage_file` on a directory containing a nested `.git` repo fails closed.
        let nested_parent = root.join("container");
        let nested_repo = nested_parent.join("inner_repo");
        std::fs::create_dir_all(&nested_repo).unwrap();
        run(&nested_repo, &["init", "-b", "main"]);
        assert!(is_checked_out_submodule_os(
            root,
            std::ffi::OsStr::new("container/inner_repo")
        ));
        assert!(!is_checked_out_submodule_os(
            root,
            std::ffi::OsStr::new("first.txt")
        ));
        assert!(!is_checked_out_submodule_os(
            root,
            std::ffi::OsStr::new("../escape")
        ));

        let nested_err = stage_file(root, "container", None)
            .expect_err("staging dir containing nested .git must be rejected");
        assert!(
            matches!(nested_err, TigError::Security(_)),
            "got: {nested_err:?}"
        );

        // 4. Staging a checked-out nested repo with unborn HEAD returns a clear error.
        let unborn_sub_err = stage_file(root, "container/inner_repo", None)
            .expect_err("staging unborn submodule must fail");
        assert!(
            unborn_sub_err.to_string().contains("unborn HEAD"),
            "got: {unborn_sub_err:?}"
        );

        // 5. `reject_directory_containing_nested_git` rejects directories deeper than 32 levels.
        let mut deep = root.join("deep_tree");
        for i in 0..34 {
            deep = deep.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        let deep_err =
            reject_directory_containing_nested_git(&root.join("deep_tree"), Path::new("deep_tree"))
                .expect_err("directory deeper than MAX_SCAN_DEPTH must fail closed");
        assert!(
            matches!(deep_err, TigError::Security(_)),
            "got: {deep_err:?}"
        );

        // 6. `apply_patch` string wrapper applies cleanly and rejects invalid patch text.
        assert!(apply_patch(root, "not a valid patch\n", false, true).is_err());

        // 7. `stage_file` with missing `old_path` succeeds via single-path retry fallback.
        std::fs::write(root.join("first.txt"), "updated\n").unwrap();
        stage_file(root, "first.txt", Some("nonexistent_old_path.txt"))
            .expect("stage_file retries with just path when old_path fails");
    }

    #[test]
    fn test_stage_submodule_rename_unborn_unstage_line_patch_and_error_paths() {
        let (_dir, root) = create_test_repo();
        let run_in = |cwd: &Path, args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(cwd)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        // 1. Submodule rename removes missing `old_path` via `update-index --force-remove`.
        let new_sub = root.join("new_sub");
        fs::create_dir_all(&new_sub).unwrap();
        run_in(&new_sub, &["init", "-b", "main"]);
        run_in(&new_sub, &["config", "user.name", "Alice Developer"]);
        run_in(&new_sub, &["config", "user.email", "alice@example.com"]);
        fs::write(new_sub.join("s.txt"), "sub\n").unwrap();
        run_in(&new_sub, &["add", "s.txt"]);
        run_in(&new_sub, &["commit", "-m", "sub init"]);
        let sub_oid = run_in(&new_sub, &["rev-parse", "HEAD"]);
        run_in(
            &root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{sub_oid},old_sub"),
            ],
        );
        stage_file(&root, "new_sub", Some("old_sub")).expect("stage renamed submodule");
        let staged_list = run_in(&root, &["ls-files", "--stage"]);
        assert!(staged_list.contains("new_sub"), "{staged_list}");
        assert!(!staged_list.contains("old_sub"), "{staged_list}");

        // 2. Missing `path` and `old_path` fail after single-path retry / discard fallback.
        assert!(matches!(
            stage_file(&root, "missing_a.txt", Some("missing_b.txt")),
            Err(TigError::Git(_))
        ));
        assert!(matches!(
            discard_file_changes(&root, "missing_a.txt", Some("missing_b.txt")),
            Err(TigError::Git(_))
        ));

        // 3. Bare repo without an index passes `safe_git_command` and traverses all three unstage
        //    commands (`restore --staged`, `reset -q HEAD`, `rm --cached`) with `old_path` before
        //    returning `TigError::Git`; a corrupt `.git/index` fails closed with `TigError::Security`
        //    inside `safe_git_command`'s locked index probe.
        let bare_unstage = tempfile::tempdir().unwrap();
        run_in(bare_unstage.path(), &["init", "--bare", "-b", "main"]);
        let bare_err = unstage_file(bare_unstage.path(), "nope.txt", Some("nope_old.txt"));
        assert!(
            matches!(bare_err, Err(TigError::Git(ref msg)) if msg.contains("git unstage failed:")),
            "{bare_err:?}"
        );

        let unborn_dir = tempfile::tempdir().unwrap();
        run_in(unborn_dir.path(), &["init", "-b", "main"]);
        fs::write(unborn_dir.path().join(".git/index"), b"NOT_DIRC").unwrap();
        let unborn_err = unstage_file(unborn_dir.path(), "nope.txt", Some("nope_old.txt"));
        assert!(
            matches!(unborn_err, Err(TigError::Security(_))),
            "{unborn_err:?}"
        );

        // 4. Unix-only symlink escape and unreadable-dir guards.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            struct RestoreMode(std::path::PathBuf);
            impl Drop for RestoreMode {
                fn drop(&mut self) {
                    let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
                }
            }

            let outside = tempfile::tempdir().unwrap();
            let esc_link = root.join("esc_sub");
            std::os::unix::fs::symlink(outside.path(), &esc_link).unwrap();
            assert!(!is_checked_out_submodule_os(
                &root,
                std::ffi::OsStr::new("esc_sub")
            ));

            let blocked = root.join("blocked_dir");
            fs::create_dir(&blocked).unwrap();
            fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
            let _restore = RestoreMode(blocked.clone());
            if fs::read_dir(&blocked).is_err() {
                assert!(matches!(
                    reject_directory_containing_nested_git(&blocked, Path::new("blocked_dir")),
                    Err(TigError::Security(_))
                ));
            }
        }

        // 5. Mid-hunk unselected `no_newline_at_eof` line strips trailing no-newline marker,
        //    full-file deletion emits `deleted file mode` with `+0,0`, `synthesize_line_patch`
        //    delegates properly, and empty/context-only `stage_lines`/`unstage_lines` are no-ops.
        let mod_file = FileDiff {
            path: "a.txt".to_string(),
            raw_path: None,
            raw_old_path: None,
            status: FileChangeStatus::Modified,
            old_id: None,
            new_id: None,
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_644),
            is_binary: false,
            is_generated: false,
            additions: 1,
            deletions: 1,
            hunks: Vec::new(),
        };
        let mid_no_nl_hunk = DiffHunk {
            old_start: 1,
            old_len: 2,
            new_start: 1,
            new_len: 2,
            func_context: None,
            lines: vec![
                HunkLine {
                    kind: DiffLineKind::Remove,
                    content: "old".to_string(),
                    no_newline_at_eof: true,
                },
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "added".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "tail".to_string(),
                    no_newline_at_eof: false,
                },
            ],
            raw_lines: Vec::new(),
        };
        let patch_str = synthesize_line_patch(&mod_file, &mid_no_nl_hunk, 1).expect("patch");
        assert!(
            !patch_str.contains("\\ No newline at end of file"),
            "{patch_str}"
        );

        let del_file = FileDiff {
            status: FileChangeStatus::Deleted,
            new_mode: None,
            additions: 0,
            deletions: 1,
            ..mod_file.clone()
        };
        let del_hunk = DiffHunk {
            old_start: 1,
            old_len: 1,
            new_start: 0,
            new_len: 0,
            func_context: None,
            lines: vec![HunkLine {
                kind: DiffLineKind::Remove,
                content: "gone".to_string(),
                no_newline_at_eof: false,
            }],
            raw_lines: Vec::new(),
        };
        let del_patch = synthesize_line_patch(&del_file, &del_hunk, 0).expect("del patch");
        assert!(
            del_patch.contains("deleted file mode 100644"),
            "{del_patch}"
        );
        assert!(del_patch.contains("@@ -1 +0,0 @@"), "{del_patch}");

        assert!(stage_lines(&root, &mod_file, &mid_no_nl_hunk, &[2]).is_ok());
        assert!(unstage_lines(&root, &mod_file, &mid_no_nl_hunk, &[]).is_ok());
    }
}
