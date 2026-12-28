// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Tier-2 Git CLI fallback for reftable backend repositories.
//!
//! Git >= 2.45 supports `--ref-format=reftable`, where refs are stored in binary block
//! tables inside `.git/reftable/` and `.git/HEAD` is a placeholder symref `refs/heads/.invalid`.
//! Since pure-Rust `gix 0.83.0` does not yet parse reftable files, this module shells out to
//! canonical Git CLI plumbing exclusively for ref/HEAD resolution. Revwalks and object
//! accesses remain 100% in-process via `gix`.
//!
//! Process spawns are the single most expensive operation on the startup path
//! (~6.6 ms each on a warm cache), so HEAD and the branch name are resolved with
//! one combined invocation rather than one per value.

use gix::ObjectId;
use std::path::Path;
use tigrs_core::error::{Result, TigError};

/// HEAD state resolved from the Git CLI.
#[derive(Debug, Clone)]
pub struct HeadState {
    /// Commit the current `HEAD` resolves to, or `None` when the branch is
    /// unborn (a fresh repository with no commits yet).
    pub commit: Option<ObjectId>,
    /// Branch name, or the abbreviated hash when `HEAD` is detached.
    pub branch: String,
    /// `true` when `HEAD` is detached rather than pointing at a symbolic branch ref.
    pub is_detached: bool,
}

/// Resolves both the `HEAD` commit (header-first via `cat-file --batch-check`, enforcing
/// `<= 16 MiB` on peeled annotated tags and the commit before any object inflation) and its
/// symbolic branch name (via `git symbolic-ref -q HEAD`).
///
/// An unborn `HEAD` is reported as `Ok` with `commit: None` rather than as an
/// error, so a freshly initialized repository opens and renders an empty log
/// exactly like one using the files ref backend.
pub fn resolve_head_state_via_cli(repo_dir: &Path) -> Result<HeadState> {
    let cancel = tigrs_core::cancel::CancellationToken::none();
    let Some(hex) =
        crate::path_security::resolve_commit_header_first_for_dir(repo_dir, "HEAD", &cancel)?
    else {
        if let Some(branch) = symbolic_head_via_cli(repo_dir) {
            return Ok(HeadState {
                commit: None,
                branch,
                is_detached: false,
            });
        }
        return Err(TigError::Git(
            "HEAD does not resolve to a commit or symbolic branch".to_string(),
        ));
    };

    let commit = ObjectId::from_hex(hex.as_bytes())
        .map_err(|err| TigError::Git(format!("Failed to parse commit hash '{hex}': {err}")))?;

    let (branch, is_detached) = match symbolic_head_via_cli(repo_dir) {
        Some(branch) => (branch, false),
        None => (hex.chars().take(7).collect(), true),
    };

    Ok(HeadState {
        commit: Some(commit),
        branch,
        is_detached,
    })
}

/// Returns the branch `HEAD` symbolically points at, if it is a valid symref.
///
/// Succeeds for an unborn branch (the ref does not exist yet) and fails for a
/// detached `HEAD` or outside a repository.
fn symbolic_head_via_cli(repo_dir: &Path) -> Option<String> {
    let mut cmd = crate::path_security::safe_git_command_metadata_only(repo_dir).ok()?;
    cmd.args(["symbolic-ref", "-q", "HEAD"]);
    let output = crate::status::run_command_cancellable(
        &mut cmd,
        &tigrs_core::cancel::CancellationToken::none(),
    )
    .ok()?;

    if !output.status.success() {
        return None;
    }

    let raw = String::from_utf8_lossy(&output.stdout);
    let full_ref = raw.trim();
    if full_ref.is_empty() {
        return None;
    }
    let short = full_ref.strip_prefix("refs/heads/").unwrap_or(full_ref);
    (!short.is_empty()).then(|| tigrs_core::ansi::strip_control_chars(short).into_owned())
}

/// Resolves an arbitrary Git revision specification to an `ObjectId` via git CLI.
pub fn resolve_rev_via_cli(repo_dir: &Path, rev: &str) -> Result<ObjectId> {
    if rev.starts_with('-') {
        return Err(TigError::Security(format!(
            "Revision cannot start with dash: '{rev}'"
        )));
    }
    // Validate arbitrary direct-path / reflog / upstream revspecs non-blockingly even when
    // `resolve_rev_via_cli` is invoked directly outside `GitEngine::resolve_revision`.
    crate::path_security::verify_work_dir_single_ref_spec_nonblocking(repo_dir, rev)?;

    let cancel = tigrs_core::cancel::CancellationToken::none();
    // Direct header-first fast path for `<base>^{commit}` without invoking unbounded `rev-parse`.
    if let Some(base) = rev.strip_suffix("^{commit}")
        && !base.is_empty()
        && !base.contains(['~', '^', ':'])
    {
        let Some(hex) =
            crate::path_security::resolve_commit_header_first_for_dir(repo_dir, base, &cancel)?
        else {
            return Err(TigError::Git(format!(
                "git rev-parse failed for '{rev}': revision does not resolve to a commit"
            )));
        };
        return ObjectId::from_hex(hex.as_bytes())
            .map_err(|err| TigError::Git(format!("Failed to parse commit hash '{hex}': {err}")));
    }

    // For peel or ancestry revisions (`~`, `^`, `:`), verify base-object and tag-chain header
    // sizes (`<= 16 MiB` for tags/commits, `<= 64 MiB` for trees) before `git rev-parse` inflates
    // the target object.
    if let Some(op_idx) = rev.find(['~', '^', ':']) {
        let base_ref = &rev[..op_idx];
        if !base_ref.is_empty() {
            crate::path_security::verify_rev_base_header_bounded_for_dir(
                repo_dir, base_ref, &cancel,
            )?;
        }
    }

    // Revspecs that peel to or look up inside trees (`^{tree}`, `^{blob}`, `<rev>:<path>`)
    // cause C Git's `rev-parse` to inflate tree objects; validate `HEAD^{tree}` bounds via
    // full-scope sanitization before running `rev-parse`, while pure commit/ref specs stay
    // on the lightweight metadata-only path.
    let mut cmd = if rev.contains(':')
        || rev.contains("^{tree}")
        || rev.contains("^{blob}")
        || rev.contains("^{}")
        || rev.contains("^{object}")
    {
        crate::path_security::verify_head_tree_dag_for_dir_nonblocking(repo_dir, &cancel)?;
        crate::path_security::safe_git_command(repo_dir)?
    } else {
        crate::path_security::safe_git_command_metadata_only(repo_dir)?
    };
    cmd.args(["rev-parse", "--verify", "--end-of-options", rev]);
    let output =
        crate::status::run_command_cancellable(&mut cmd, &cancel).map_err(|err| match err {
            TigError::Security(_) => err,
            other => TigError::Git(format!("Failed to execute 'git rev-parse': {other}")),
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TigError::Git(format!(
            "git rev-parse failed for '{rev}': {}",
            stderr.trim()
        )));
    }

    let stdout = std::str::from_utf8(&output.stdout)
        .map_err(|err| TigError::Git(format!("Invalid UTF-8 from git rev-parse: {err}")))?;

    let hex = stdout.trim();
    ObjectId::from_hex(hex.as_bytes())
        .map_err(|err| TigError::Git(format!("Failed to parse commit hash '{hex}': {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn init_repo(dir: &Path, extra_init_args: &[&str]) {
        let run = |args: &[&str]| {
            let ok = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(dir)
                .status()
                .expect("git invocation failed")
                .success();
            assert!(ok, "git {args:?} failed");
        };
        let mut init = vec!["init"];
        init.extend_from_slice(extra_init_args);
        run(&init);
        run(&["config", "user.name", "Tigrs Tester"]);
        run(&["config", "user.email", "tester@example.com"]);
        run(&["commit", "--allow-empty", "-m", "Initial commit"]);
    }

    #[test]
    fn test_resolve_head_state_on_branch() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path(), &[]);

        let state = resolve_head_state_via_cli(tmp.path()).expect("resolution failed");
        assert!(!state.branch.is_empty());
        assert_ne!(state.branch, "HEAD");
        let commit = state.commit.expect("HEAD must resolve to a commit");
        assert_eq!(commit.to_hex().to_string().len(), 40);
    }

    #[test]
    fn test_resolve_head_state_detached_falls_back_to_short_hash() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path(), &[]);

        let ok = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["checkout", "--detach"])
            .current_dir(tmp.path())
            .status()
            .expect("git checkout failed")
            .success();
        assert!(ok);

        let state = resolve_head_state_via_cli(tmp.path()).expect("resolution failed");
        // Detached HEAD must not surface the literal string "HEAD".
        assert_eq!(state.branch.len(), 7);
        let commit = state.commit.expect("HEAD must resolve to a commit");
        assert!(commit.to_hex().to_string().starts_with(&state.branch));
    }

    #[test]
    fn test_resolve_head_state_errors_outside_repo() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(resolve_head_state_via_cli(tmp.path()).is_err());
    }

    #[test]
    fn test_resolve_head_state_reports_unborn_branch() {
        let tmp = tempfile::tempdir().unwrap();
        let ok = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "-b", "main"])
            .current_dir(tmp.path())
            .status()
            .expect("git init failed")
            .success();
        assert!(ok);

        // A repository without commits is not an error: the branch exists only
        // as a symref, so the commit is absent but the name is still known.
        let state = resolve_head_state_via_cli(tmp.path()).expect("unborn HEAD must resolve");
        assert_eq!(state.commit, None);
        assert_eq!(state.branch, "main");
        assert!(!state.is_detached);
    }

    #[test]
    fn test_resolve_rev_via_cli_dash_rejection_tree_blob_peels_and_missing() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path(), &["-b", "main"]);
        std::fs::write(tmp.path().join("hello.txt"), "hello world\n").unwrap();
        for args in [vec!["add", "hello.txt"], vec!["commit", "-m", "add hello"]] {
            let ok = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(&args)
                .current_dir(tmp.path())
                .status()
                .expect("git")
                .success();
            assert!(ok, "git {args:?} failed");
        }

        // Dash-prefixed revspec fails closed with Security error.
        let dash_err = resolve_rev_via_cli(tmp.path(), "--all")
            .expect_err("leading dash revspec must be rejected");
        assert!(
            matches!(dash_err, TigError::Security(_)),
            "got: {dash_err:?}"
        );

        // Direct commit, tree peel (`HEAD^{tree}`), and blob lookup (`HEAD:hello.txt`) all resolve.
        let head_oid = resolve_rev_via_cli(tmp.path(), "HEAD").expect("HEAD");
        let tree_oid = resolve_rev_via_cli(tmp.path(), "HEAD^{tree}").expect("HEAD^{tree}");
        let blob_oid = resolve_rev_via_cli(tmp.path(), "HEAD:hello.txt").expect("HEAD:hello.txt");
        assert_ne!(head_oid, tree_oid);
        assert_ne!(tree_oid, blob_oid);

        // Nonexistent revision returns TigError::Git.
        let missing = resolve_rev_via_cli(tmp.path(), "no_such_ref_12345")
            .expect_err("missing rev must fail");
        assert!(matches!(missing, TigError::Git(_)), "got: {missing:?}");
    }

    #[test]
    fn test_resolve_rev_and_head_state_peel_fast_path_and_non_commit_head() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let run = |args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(root)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        init_repo(root, &[]);
        let c1_hex = run(&["rev-parse", "HEAD"]);
        let c1 = ObjectId::from_hex(c1_hex.as_bytes()).unwrap();
        std::fs::write(root.join("second.txt"), "hello\n").unwrap();
        run(&["add", "second.txt"]);
        run(&["commit", "-m", "second commit"]);
        let c2_hex = run(&["rev-parse", "HEAD"]);
        let c2 = ObjectId::from_hex(c2_hex.as_bytes()).unwrap();
        let blob_hex = run(&["rev-parse", "HEAD:second.txt"]);
        run(&["tag", "-a", "v1", "-m", "annotated tag", &c2_hex]);

        // `<base>^{commit}` header-first fast path for HEAD, annotated tag, and non-commit blob.
        assert_eq!(resolve_rev_via_cli(root, "HEAD^{commit}").unwrap(), c2);
        assert_eq!(resolve_rev_via_cli(root, "v1^{commit}").unwrap(), c2);
        let blob_err = resolve_rev_via_cli(root, &format!("{blob_hex}^{{commit}}"))
            .expect_err("blob^{commit} must fail");
        assert!(matches!(blob_err, TigError::Git(_)), "{blob_err:?}");

        // Compound peel bypasses the `<base>^{commit}` fast path and validates base header.
        assert_eq!(resolve_rev_via_cli(root, "HEAD~1^{commit}").unwrap(), c1);
        assert_eq!(resolve_rev_via_cli(root, ":/second commit").unwrap(), c2);

        // Non-`refs/heads/` symbolic ref keeps full ref name after sanitization.
        run(&["update-ref", "refs/custom/live", &c2_hex]);
        run(&["symbolic-ref", "HEAD", "refs/custom/live"]);
        let custom_state = resolve_head_state_via_cli(root).unwrap();
        assert_eq!(custom_state.commit, Some(c2));
        assert_eq!(custom_state.branch, "refs/custom/live");
        assert!(!custom_state.is_detached);

        // Detached HEAD pointing to a blob returns a descriptive Git error.
        std::fs::write(root.join(".git/HEAD"), format!("{blob_hex}\n")).unwrap();
        let bad_head = resolve_head_state_via_cli(root).expect_err("blob HEAD must fail");
        assert!(matches!(bad_head, TigError::Git(_)), "{bad_head:?}");
    }
}
