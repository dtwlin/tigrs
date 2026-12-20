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
    let mut cmd = crate::path_security::safe_git_command_metadata_only(work_dir)?;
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
    let mut cmd = crate::path_security::safe_git_command_metadata_only(work_dir)?;
    cmd.args([
        "stash",
        "list",
        "--no-show-signature",
        "--no-patch",
        "--no-ext-diff",
        "--no-textconv",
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
    let mut cmd = crate::path_security::safe_git_command_metadata_only(work_dir)?;
    cmd.args([
        "log",
        "-g",
        "-n",
        "201",
        "--no-show-signature",
        "--no-patch",
        "--no-ext-diff",
        "--no-textconv",
        "--date=unix",
        "--pretty=format:%H%x00%gd%x00%ct%x00%gn%x00%an%x00%gs",
        "--end-of-options",
        ref_name,
        "--",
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

/// Extracts the Unix timestamp from a `%gd` reflog selector formatted with `--date=unix`,
/// such as `HEAD@{1700000000}` or `refs/heads/main@{1700000000}`.
fn parse_reflog_selector_unix_time(selector: &str) -> Option<i64> {
    let (_, rest) = selector.rsplit_once("@{")?;
    let ts_str = rest.strip_suffix('}')?;
    ts_str.parse::<i64>().ok()
}

/// Parses NUL-delimited `git log -g` output into sanitized [`ReflogEntry`] items.
#[must_use]
pub fn parse_reflog_cli_output(stdout: &str, hash_kind: gix::hash::Kind) -> Vec<ReflogEntry> {
    let mut raw_entries = Vec::new();

    for line in stdout.lines() {
        let parts: Vec<&str> = line.splitn(6, '\0').collect();
        if parts.len() == 6
            && let Ok(new_id) = ObjectId::from_hex(parts[0].as_bytes())
        {
            let time_secs = parse_reflog_selector_unix_time(parts[1])
                .or_else(|| parts[2].parse::<i64>().ok())
                .unwrap_or(0);
            let raw_name = if parts[3].is_empty() {
                parts[4]
            } else {
                parts[3]
            };
            let committer_name = tigrs_core::ansi::strip_control_chars(raw_name).into_owned();
            let message = tigrs_core::ansi::strip_control_chars(parts[5]).into_owned();
            raw_entries.push((new_id, time_secs, committer_name, message));
        } else if parts.len() == 5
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tier2_reflog_handles_branch_worktree_collision_and_uses_reflog_timestamp() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path();
        let run = |args: &[&str], envs: &[(&str, &str)]| {
            let mut cmd = std::process::Command::new("git");
            cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path);
            for &(k, v) in envs {
                cmd.env(k, v);
            }
            let out = cmd.output().expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run(&["init", "-b", "main"], &[]);
        run(&["config", "user.name", "Alice Developer"], &[]);
        run(&["config", "user.email", "alice@example.com"], &[]);
        // Create a worktree file with the exact same name as the branch `main`!
        std::fs::write(path.join("main"), "colliding file content\n").unwrap();
        run(&["add", "main"], &[]);
        // Commit 1 at `1600000000`, Commit 2 at `1600000100`, then `git reset --hard HEAD~1`
        // at wall-clock time so `main@{0}` points to Commit 1 (`ct == 1600000000`) while the
        // reflog entry itself has wall-clock timestamp (`!= 1600000000`).
        run(
            &["commit", "-m", "old commit date"],
            &[
                ("GIT_AUTHOR_DATE", "1600000000 +0000"),
                ("GIT_COMMITTER_DATE", "1600000000 +0000"),
            ],
        );
        std::fs::write(path.join("main"), "second content\n").unwrap();
        run(&["add", "main"], &[]);
        run(
            &["commit", "-m", "second old commit"],
            &[
                ("GIT_AUTHOR_DATE", "1600000100 +0000"),
                ("GIT_COMMITTER_DATE", "1600000100 +0000"),
            ],
        );
        run(&["reset", "--hard", "HEAD~1"], &[]);

        let repo = gix::open(path).unwrap();
        // Tier-1 (files backend) and Tier-2 (CLI forced via `is_reftable = true`) must agree!
        let tier1 = read_reflog(&repo, path, false, "main").expect("tier-1 reflog");
        let tier2 = read_reflog(&repo, path, true, "main").expect("tier-2 reflog");

        assert_eq!(tier1.len(), 3);
        assert_eq!(
            tier2.len(),
            3,
            "Tier-2 read_reflog must not fail on worktree file/branch name collision"
        );
        assert_eq!(tier2[0].new_id, tier1[0].new_id);
        assert_eq!(
            tier2[0].time_secs, tier1[0].time_secs,
            "Tier-2 read_reflog must return reflog timestamp (not commit timestamp 1600000000)"
        );
        assert_ne!(
            tier2[0].time_secs, 1_600_000_000,
            "latest reflog timestamp must differ from backdated commit timestamp"
        );
    }

    #[test]
    fn test_parse_reflog_cli_output_parses_selector_unix_time_and_legacy_format() {
        let oid1 = "1111111111111111111111111111111111111111";
        let out_new = format!(
            "{oid1}\0refs/heads/feat@{{x}}@{{1710000123}}\01600000000\0Alice\0Bob\0commit: msg\n"
        );
        let entries = parse_reflog_cli_output(&out_new, gix::hash::Kind::Sha1);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].time_secs, 1_710_000_123);
        assert_eq!(entries[0].committer_name, "Alice");
        assert_eq!(entries[0].message, "commit: msg");

        let out_legacy = format!("{oid1}\01600000000\0\0Bob\0commit: old\n");
        let legacy = parse_reflog_cli_output(&out_legacy, gix::hash::Kind::Sha1);
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].time_secs, 1_600_000_000);
        assert_eq!(legacy[0].committer_name, "Bob");
    }

    #[test]
    fn test_parse_for_each_ref_output_kinds_sanitization_and_malformed_lines() {
        let oid_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let oid_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let oid_c = "cccccccccccccccccccccccccccccccccccccccc";
        let oid_d = "dddddddddddddddddddddddddddddddddddddddd";
        let stdout = format!(
            concat!(
                "refs/heads/main\0{oid_a}\01700000010 +0200\0Alice \x1b[31mDev\x1b[0m\0feat: init\x1b[2J\n",
                "refs/remotes/origin/main\0{oid_b}\01700000020 -0500\0Bob\0remote tip\n",
                "refs/tags/v1.0\0{oid_c}\0not_a_timestamp\0Carol\0release v1.0\n",
                "refs/stash\0{oid_d}\01700000040 +0000\0Dave\0WIP on main\n",
                "refs/notes/commits\0{oid_a}\01700000050 +0000\0Note\0ignored namespace\n",
                "refs/heads/bad_oid\0not-a-hex-oid\01700000060 +0000\0Eve\0skip\n",
                "malformed_too_few_fields\0{oid_a}\01700000070\n"
            ),
            oid_a = oid_a,
            oid_b = oid_b,
            oid_c = oid_c,
            oid_d = oid_d,
        );

        let refs = parse_for_each_ref_output(&stdout);
        assert_eq!(refs.len(), 4);

        assert_eq!(refs[0].kind, RefKind::LocalBranch);
        assert_eq!(refs[0].name, "main");
        assert_eq!(refs[0].full_name, "refs/heads/main");
        assert_eq!(refs[0].author_name, "Alice Dev");
        assert_eq!(refs[0].summary, "feat: init");
        assert_eq!(refs[0].author_time_secs, 1_700_000_010);

        assert_eq!(refs[1].kind, RefKind::RemoteBranch);
        assert_eq!(refs[1].name, "origin/main");
        assert_eq!(refs[1].author_time_secs, 1_700_000_020);

        assert_eq!(refs[2].kind, RefKind::Tag);
        assert_eq!(refs[2].name, "v1.0");
        assert_eq!(refs[2].author_time_secs, 0);

        assert_eq!(refs[3].kind, RefKind::Stash);
        assert_eq!(refs[3].name, "stash");
        assert_eq!(refs[3].author_time_secs, 1_700_000_040);
    }

    #[test]
    fn test_parse_stash_list_output_ordering_sanitization_and_malformed() {
        let oid1 = "1111111111111111111111111111111111111111";
        let oid2 = "2222222222222222222222222222222222222222";
        let stdout = format!(
            "{oid1}\01700000100\0WIP on main: \x1b[33mfirst\x1b[0m\n\
             invalid_oid\01700000050\0ignored\n\
             {oid2}\0bad_ts\0On main: second\n\
             missing_fields\0only_two\n"
        );
        let stashes = parse_stash_list_output(&stdout);
        assert_eq!(stashes.len(), 2);
        assert_eq!(stashes[0].index, 0);
        assert_eq!(stashes[0].commit_id.to_hex().to_string(), oid1);
        assert_eq!(stashes[0].time_secs, 1_700_000_100);
        assert_eq!(stashes[0].summary, "WIP on main: first");
        assert_eq!(stashes[1].commit_id.to_hex().to_string(), oid2);
        assert_eq!(stashes[1].time_secs, 0);
        assert_eq!(stashes[1].summary, "On main: second");
    }

    #[test]
    fn test_parse_reflog_cli_output_chaining_200_cap_fallbacks_and_sha256() {
        // 201 entries: output must cap at 200 and use entry 200 as `entries[199].old_id`.
        let mut out = String::new();
        for i in 0..201u32 {
            use std::fmt::Write as _;
            let hex = format!("{:040x}", i + 1);
            // Non-numeric selector falls back to %ct; empty %gn falls back to %an.
            let _ = writeln!(
                out,
                "{hex}\0HEAD@{{invalid-{i}}}\0{}\0\0Author\x1b[31m{i}\x1b[0m\0msg {i}",
                1_700_000_000 + i64::from(i)
            );
        }
        let entries = parse_reflog_cli_output(&out, gix::hash::Kind::Sha1);
        assert_eq!(entries.len(), 200);
        assert_eq!(entries[0].index, 0);
        assert_eq!(entries[0].old_id, entries[1].new_id);
        assert_eq!(entries[0].committer_name, "Author0");
        assert_eq!(entries[0].time_secs, 1_700_000_000);
        // 200th entry must chain its old_id from the 201st raw line (not null OID).
        assert_eq!(
            entries[199].old_id,
            ObjectId::from_hex(format!("{:040x}", 201u32).as_bytes()).unwrap()
        );

        // SHA-256 single entry gets a 64-hex-char SHA-256 null old_id.
        let sha256_oid = "a".repeat(64);
        let out_sha256 =
            format!("{sha256_oid}\0HEAD@{{1700000999}}\01600000000\0Alice\0Bob\0commit: s256\n");
        let sha256_entries = parse_reflog_cli_output(&out_sha256, gix::hash::Kind::Sha256);
        assert_eq!(sha256_entries.len(), 1);
        assert_eq!(
            sha256_entries[0].old_id,
            ObjectId::null(gix::hash::Kind::Sha256)
        );
        assert_eq!(sha256_entries[0].time_secs, 1_700_000_999);
    }

    #[test]
    fn test_read_reflog_rejects_dash_prefix_and_handles_missing_ref() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path();
        let run = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .expect("run git")
                .success();
            assert!(ok, "git {args:?} failed");
        };
        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Reflog Tester"]);
        run(&["config", "user.email", "reflog@example.com"]);
        run(&["commit", "--allow-empty", "-m", "init"]);

        let repo = gix::open(path).unwrap();
        let err = read_reflog(&repo, path, false, "--all")
            .expect_err("leading dash ref_name must fail closed");
        assert!(matches!(err, TigError::Security(_)), "got: {err:?}");

        // Nonexistent ref returns Ok(empty) cleanly on both Tier-1 and Tier-2 paths.
        assert!(
            read_reflog(&repo, path, false, "refs/heads/does_not_exist")
                .expect("tier1 missing ref")
                .is_empty()
        );
        assert!(
            read_reflog(&repo, path, true, "refs/heads/does_not_exist")
                .expect("tier2 missing ref")
                .is_empty()
        );

        // HEAD reflog works and agrees across Tier-1 and Tier-2.
        let head_t1 = read_reflog(&repo, path, false, "HEAD").expect("HEAD tier1");
        let head_t2 = read_reflog(&repo, path, true, "HEAD").expect("HEAD tier2");
        assert_eq!(head_t1.len(), 1);
        assert_eq!(head_t2.len(), 1);
        assert_eq!(head_t1[0].new_id, head_t2[0].new_id);
        assert_eq!(head_t1[0].old_id, ObjectId::null(gix::hash::Kind::Sha1));
        assert_eq!(head_t2[0].old_id, ObjectId::null(gix::hash::Kind::Sha1));
    }
}
