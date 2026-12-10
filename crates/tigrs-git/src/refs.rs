// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Repository reference, stash, and reflog queries.
//!
//! Isolates Tier-2 Git CLI parsing (`git for-each-ref`, `git stash list`, `git log -g`)
//! and Tier-1 `gix` reflog reading from [`crate::GitEngine`].

use crate::types::{RefEntry, RefKind, ReflogEntry, StashEntry};
use gix::ObjectId;
use gix::bstr::ByteSlice as _;
use std::path::Path;
use tigrs_core::error::{Result, TigError};

/// Lists all branches (local and remote), tags, and stash ref in the repository.
///
/// # Errors
///
/// Returns [`TigError::Git`] if `git for-each-ref` fails or cannot be executed.
pub fn list_refs(work_dir: &Path) -> Result<Vec<RefEntry>> {
    crate::path_security::verify_work_dir_refs_and_logs_nonblocking(work_dir)?;
    let mut cmd = crate::path_security::safe_git_command(work_dir)?;
    cmd.args([
        "for-each-ref",
        "--sort=-creatordate",
        "--format=%(refname)%00%(if)%(*objectname)%(then)%(*objectname)%(else)%(objectname)%(end)%00%(if)%(creatordate:raw)%(then)%(creatordate:raw)%(else)%(*committerdate:raw)%(end)%00%(if)%(taggername)%(then)%(taggername)%(else)%(if)%(authorname)%(then)%(authorname)%(else)%(*authorname)%(end)%(end)%00%(subject)",
    ]);
    let output = crate::status::run_command_cancellable(
        &mut cmd,
        &tigrs_core::cancel::CancellationToken::none(),
    )
    .map_err(|e| match e {
        TigError::Security(_) => e,
        other => TigError::Git(format!("Failed to run 'git for-each-ref': {other}")),
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TigError::Git(format!("git for-each-ref failed: {stderr}")));
    }

    Ok(parse_for_each_ref_output(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

/// Parses NUL-delimited `git for-each-ref` output into sanitized [`RefEntry`] items.
#[must_use]
pub fn parse_for_each_ref_output(stdout: &str) -> Vec<RefEntry> {
    let mut entries = Vec::new();

    for line in stdout.lines() {
        let parts: Vec<&str> = line.splitn(5, '\0').collect();
        if parts.len() >= 5 {
            let full_name = tigrs_core::ansi::strip_control_chars(parts[0]).into_owned();
            let (kind, short_name) = if let Some(sub) = full_name.strip_prefix("refs/heads/") {
                (RefKind::LocalBranch, sub.to_string())
            } else if let Some(sub) = full_name.strip_prefix("refs/remotes/") {
                (RefKind::RemoteBranch, sub.to_string())
            } else if let Some(sub) = full_name.strip_prefix("refs/tags/") {
                (RefKind::Tag, sub.to_string())
            } else if full_name == "refs/stash" {
                (RefKind::Stash, "stash".to_string())
            } else {
                continue;
            };

            let Ok(commit_id) = ObjectId::from_hex(parts[1].as_bytes()) else {
                continue;
            };

            let time_secs = parts[2]
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);

            let author_name = tigrs_core::ansi::strip_control_chars(parts[3]).into_owned();
            let summary = tigrs_core::ansi::strip_control_chars(parts[4]).into_owned();

            entries.push(RefEntry {
                full_name,
                name: short_name,
                kind,
                commit_id,
                summary,
                author_name,
                author_time_secs: time_secs,
            });
        }
    }

    entries
}

/// Lists stashes from `refs/stash` in descending order (`stash@{0}`, etc.).
///
/// # Errors
///
/// Returns [`TigError::Git`] if `git stash list` cannot be executed.
pub fn list_stashes(work_dir: &Path) -> Result<Vec<StashEntry>> {
    crate::path_security::verify_work_dir_refs_and_logs_nonblocking(work_dir)?;
    let mut cmd = crate::path_security::safe_git_command(work_dir)?;
    cmd.args([
        "stash",
        "list",
        "--no-show-signature",
        "--pretty=format:%H%x00%ct%x00%gs",
    ]);
    let output = crate::status::run_command_cancellable(
        &mut cmd,
        &tigrs_core::cancel::CancellationToken::none(),
    )
    .map_err(|e| match e {
        TigError::Security(_) => e,
        other => TigError::Git(format!("Failed to run 'git stash list': {other}")),
    })?;

    if !output.status.success() {
        return Ok(Vec::new());
    }

    Ok(parse_stash_list_output(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

/// Parses NUL-delimited `git stash list` output into sanitized [`StashEntry`] items.
#[must_use]
pub fn parse_stash_list_output(stdout: &str) -> Vec<StashEntry> {
    let mut stashes = Vec::new();

    for (idx, line) in stdout.lines().enumerate() {
        let parts: Vec<&str> = line.splitn(3, '\0').collect();
        if parts.len() >= 3
            && let Ok(commit_id) = ObjectId::from_hex(parts[0].as_bytes())
        {
            let time_secs = parts[1].parse::<i64>().unwrap_or(0);
            let summary = tigrs_core::ansi::strip_control_chars(parts[2]).into_owned();
            stashes.push(StashEntry {
                index: idx,
                commit_id,
                summary,
                time_secs,
            });
        }
    }

    stashes
}

/// Reads reflog entries for `ref_name` (e.g. `"HEAD"` or a branch name), preferring
/// Tier-1 in-process `gix` reflog reading on `files`-backend repositories and falling
/// back to `git log -g` for `reftable` repositories.
///
/// # Errors
///
/// Returns [`TigError::Security`] if `ref_name` begins with `-`, or [`TigError::Git`]
/// if the fallback `git log -g` invocation cannot be executed.
pub fn read_reflog(
    repo: &gix::Repository,
    work_dir: &Path,
    is_reftable: bool,
    ref_name: &str,
) -> Result<Vec<ReflogEntry>> {
    if ref_name.starts_with('-') {
        return Err(TigError::Security(format!(
            "Ref name cannot start with dash: '{ref_name}'"
        )));
    }

    crate::path_security::verify_git_refs_and_logs_nonblocking(repo.git_dir(), repo.common_dir())?;
    crate::path_security::verify_single_ref_spec_nonblocking(
        repo.git_dir(),
        repo.common_dir(),
        ref_name,
    )?;

    // Tier 1: read reflog records directly via `gix` on `files`-backend repos,
    // preserving exact recorded `old_id`, committer identity, and reflog timestamp.
    if !is_reftable {
        let collect_from_platform =
            |mut platform: gix::refs::file::log::iter::Platform<'_, '_>| -> Option<Vec<ReflogEntry>> {
                let rev_iter = match platform.rev() {
                    Ok(Some(iter)) => iter,
                    Ok(None) => return Some(Vec::new()),
                    Err(_) => return None,
                };
                let mut entries = Vec::new();
                for (idx, line_res) in rev_iter.take(200).enumerate() {
                    let Ok(line) = line_res else {
                        continue;
                    };
                    let committer_name =
                        tigrs_core::ansi::strip_control_chars(&line.signature.name.to_str_lossy())
                            .into_owned();
                    let time_secs = line.signature.time.seconds;
                    let message =
                        tigrs_core::ansi::strip_control_chars(&line.message.to_str_lossy())
                            .into_owned();
                    entries.push(ReflogEntry {
                        index: idx,
                        old_id: line.previous_oid,
                        new_id: line.new_oid,
                        committer_name,
                        time_secs,
                        message,
                    });
                }
                Some(entries)
            };

        let tier1_entries = if ref_name == "HEAD" {
            repo.head()
                .ok()
                .and_then(|head| collect_from_platform(head.log_iter()))
        } else {
            repo.find_reference(ref_name)
                .ok()
                .and_then(|reference| collect_from_platform(reference.log_iter()))
        };
        if let Some(entries) = tier1_entries {
            return Ok(entries);
        }
    }

    // Tier 2: reftable repos or fallback via `git log -g`. Fetch up to 201 contiguous
    // entries to derive `old_id` from entry `idx + 1` (with null OID at the base).
    let mut cmd = crate::path_security::safe_git_command(work_dir)?;
    cmd.args([
        "log",
        "-g",
        "-n",
        "201",
        "--no-show-signature",
        "--no-ext-diff",
        "--no-textconv",
        "--pretty=format:%H%x00%ct%x00%gn%x00%an%x00%gs",
        "--end-of-options",
        ref_name,
    ]);
    let output = crate::status::run_command_cancellable(
        &mut cmd,
        &tigrs_core::cancel::CancellationToken::none(),
    )
    .map_err(|e| match e {
        TigError::Security(_) => e,
        other => TigError::Git(format!("Failed to run 'git log -g': {other}")),
    })?;

    if !output.status.success() {
        return Ok(Vec::new());
    }

    Ok(parse_reflog_cli_output(
        &String::from_utf8_lossy(&output.stdout),
        repo.object_hash(),
    ))
}

/// Parses NUL-delimited `git log -g` output into sanitized [`ReflogEntry`] items.
#[must_use]
pub fn parse_reflog_cli_output(stdout: &str, hash_kind: gix::hash::Kind) -> Vec<ReflogEntry> {
    let mut raw_entries = Vec::new();

    for line in stdout.lines() {
        let parts: Vec<&str> = line.splitn(5, '\0').collect();
        if parts.len() >= 5
            && let Ok(new_id) = ObjectId::from_hex(parts[0].as_bytes())
        {
            let time_secs = parts[1].parse::<i64>().unwrap_or(0);
            let raw_name = if parts[2].is_empty() {
                parts[3]
            } else {
                parts[2]
            };
            let committer_name = tigrs_core::ansi::strip_control_chars(raw_name).into_owned();
            let message = tigrs_core::ansi::strip_control_chars(parts[4]).into_owned();
            raw_entries.push((new_id, time_secs, committer_name, message));
        }
    }

    let null_oid = ObjectId::null(hash_kind);
    let count = raw_entries.len().min(200);
    let mut entries = Vec::with_capacity(count);
    for idx in 0..count {
        let old_id = raw_entries
            .get(idx + 1)
            .map_or(null_oid, |(prev_new_id, ..)| *prev_new_id);
        let (new_id, time_secs, ref committer_name, ref message) = raw_entries[idx];
        entries.push(ReflogEntry {
            index: idx,
            old_id,
            new_id,
            committer_name: committer_name.clone(),
            time_secs,
            message: message.clone(),
        });
    }

    entries
}
