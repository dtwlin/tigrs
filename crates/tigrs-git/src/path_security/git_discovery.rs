// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Git directory, gitfile, `commondir`, and config-include discovery and non-blocking validation.

use super::command::resolve_safe_git_binary;
use super::index_guard::{
    for_each_c_config_entry, verify_git_index_and_shared_indexes_nonblocking,
};
use super::io_helpers::{
    ConfigReadOutcome, MAX_CONFIG_FILE_BYTES, bytes_to_latin1_raw, expand_with_precomposed_paths,
    is_searchable_dir, is_valid_git_head_bytes, latin1_to_path_buf, os_eq_ignore_ascii_case,
    raw_bytes_to_path_buf, read_raw_bytes_checked, record_metadata_pre_read,
    verify_regular_git_metadata_file,
};
use super::paths::normalize_lexical_path;
use super::refs_and_objects::{
    WatchedPreReads, verify_head_symref_chain_nonblocking,
    verify_objects_and_alternates_nonblocking, verify_refs_and_reftable_files_nonblocking,
};
use std::path::{Path, PathBuf};
use tigrs_core::error::{Result, TigError};

/// Result of resolving `$GIT_DIR/commondir` matching Git's `setup.c:get_common_dir_noenv`.
pub(super) struct ResolvedCommonDir {
    /// Exact authoritative common directory used by Git for `is_git_directory` validation
    /// (`None` if `commondir` does not exist or is invalid/0-byte).
    pub(super) authoritative: Option<PathBuf>,
    /// Directories to scan for repository configuration/attributes (excludes `git_dir` itself
    /// when `commondir` resolves back to `git_dir`).
    pub(super) scan_dirs: Vec<PathBuf>,
}

/// Validates whether `dir` is a real Git directory matching Git's `setup.c:is_git_directory`
/// (`validate_headref` on `HEAD` using `lstat`/`readlink` for symlinks, authoritative
/// `commondir` resolution when `commondir` exists, and searchable `objects/` + `refs/`
/// directories), while recording pre-read fingerprints for all inspected paths and
/// propagating magic-path/FIFO/oversized errors.
pub(super) fn is_valid_git_dir(
    dir: &Path,
    common: &ResolvedCommonDir,
    security_error: &mut Option<String>,
    watched: &mut Vec<PathBuf>,
    pre_reads: &mut Vec<(PathBuf, u64)>,
) -> bool {
    let head_path = dir.join("HEAD");
    record_metadata_pre_read(head_path.clone(), watched, pre_reads);
    let Ok(head_lmeta) = std::fs::symlink_metadata(&head_path) else {
        return false;
    };
    if is_forbidden_magic_include_path("", &head_path) {
        if security_error.is_none() {
            *security_error = Some(format!(
                "Untrusted repository metadata '{}' resolves through forbidden procfs/fd path",
                head_path.display()
            ));
        }
        return false;
    }
    let head_valid = if head_lmeta.file_type().is_symlink() {
        // Match Git's `setup.c:validate_headref` (`S_ISLNK` branch): inspect the raw symlink
        // target itself rather than following it to an arbitrary file.
        match std::fs::read_link(&head_path) {
            Ok(target) => {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    target.as_os_str().as_bytes().starts_with(b"refs/")
                }
                #[cfg(not(unix))]
                {
                    target.to_string_lossy().starts_with("refs/")
                }
            }
            Err(_) => false,
        }
    } else {
        match read_raw_bytes_checked(&head_path) {
            ConfigReadOutcome::Bytes(b) => is_valid_git_head_bytes(&b),
            ConfigReadOutcome::SecurityViolation(msg) => {
                if security_error.is_none() {
                    *security_error = Some(msg);
                }
                return false;
            }
            ConfigReadOutcome::MissingOrSkipped => false,
        }
    };
    if !head_valid {
        return false;
    }

    // When `commondir` exists, Git resolves `objects/` and `refs/` strictly inside the
    // exact authoritative common dir computed by `get_common_dir_noenv`.
    let base: &Path = if dir.join("commondir").symlink_metadata().is_ok() {
        let Some(auth) = common.authoritative.as_deref() else {
            return false;
        };
        auth
    } else {
        dir
    };

    for sub in ["objects", "refs"] {
        let sub_path = base.join(sub);
        record_metadata_pre_read(sub_path.clone(), watched, pre_reads);
        if sub_path.symlink_metadata().is_ok() && is_forbidden_magic_include_path("", &sub_path) {
            if security_error.is_none() {
                *security_error = Some(format!(
                    "Untrusted repository metadata '{}' resolves through forbidden procfs/fd path",
                    sub_path.display()
                ));
            }
            return false;
        }
        if !is_searchable_dir(&sub_path) {
            return false;
        }
    }
    true
}

pub(super) struct DiscoveredGitMetadata {
    pub(super) dirs: Vec<PathBuf>,
    pub(super) watched: Vec<PathBuf>,
    pub(super) pre_reads: Vec<(PathBuf, u64)>,
    pub(super) primary_repo_dir: Option<PathBuf>,
    pub(super) repo_worktree_root: Option<PathBuf>,
    pub(super) work_dir_has_valid_dot_git: bool,
    pub(super) work_dir_is_valid_bare: bool,
}

/// Resolves active `.git` metadata directories (including linked worktree `commondir`)
/// for `work_dir` while recording every inspected gitfile / `commondir` path and its
/// pre-read fingerprint (strictly before reading) and propagating any security violation
/// into `security_error`.
pub(super) fn discover_git_metadata_dirs_with_watched(
    work_dir: &Path,
    security_error: &mut Option<String>,
) -> DiscoveredGitMetadata {
    discover_git_metadata_dirs_with_watched_inner(work_dir, true, security_error)
}

pub(super) fn discover_git_metadata_dirs_with_watched_inner(
    work_dir: &Path,
    honor_env_git_dir: bool,
    security_error: &mut Option<String>,
) -> DiscoveredGitMetadata {
    let mut dirs = Vec::new();
    let mut watched = Vec::new();
    let mut pre_reads = Vec::new();
    let mut primary_repo_dir: Option<PathBuf> = None;
    let mut repo_worktree_root: Option<PathBuf> = None;
    let mut work_dir_has_valid_dot_git = false;
    let mut work_dir_is_valid_bare = false;

    // Scan `GIT_COMMON_DIR` before `GIT_DIR` so `$GIT_COMMON_DIR/config` claims
    // `primary_repo_dir` (`extensions.objectFormat`) and precedes `$GIT_DIR/config.worktree`.
    let mut explicit_git_dir = false;
    if honor_env_git_dir {
        for env_var in ["GIT_COMMON_DIR", "GIT_DIR"] {
            if let Some(val) = std::env::var_os(env_var).filter(|v| !v.is_empty()) {
                if env_var == "GIT_DIR" {
                    explicit_git_dir = true;
                }
                let p = PathBuf::from(val);
                let resolved = if p.is_absolute() { p } else { work_dir.join(p) };
                if is_forbidden_magic_include_path("", &resolved) {
                    if security_error.is_none() {
                        *security_error = Some(format!(
                            "Untrusted repository {env_var} '{}' resolves through forbidden procfs/fd path",
                            resolved.display()
                        ));
                    }
                    return DiscoveredGitMetadata {
                        dirs,
                        watched,
                        pre_reads,
                        primary_repo_dir,
                        repo_worktree_root,
                        work_dir_has_valid_dot_git,
                        work_dir_is_valid_bare,
                    };
                }
                if env_var == "GIT_DIR" && !resolved.is_dir() && resolved.symlink_metadata().is_ok()
                {
                    let gf = resolve_gitfile(
                        &resolved,
                        resolved.parent().unwrap_or(work_dir),
                        security_error,
                        &mut watched,
                        &mut pre_reads,
                    );
                    for target_dir in &gf.scan_dirs {
                        let common = resolve_commondir(
                            target_dir,
                            security_error,
                            &mut watched,
                            &mut pre_reads,
                        );
                        for c in &common.scan_dirs {
                            dirs.push(c.clone());
                        }
                        if primary_repo_dir.is_none()
                            && gf.authoritative.as_deref() == Some(target_dir.as_path())
                        {
                            primary_repo_dir = common
                                .authoritative
                                .clone()
                                .or_else(|| Some(target_dir.clone()));
                        }
                        dirs.push(target_dir.clone());
                    }
                } else {
                    let common =
                        resolve_commondir(&resolved, security_error, &mut watched, &mut pre_reads);
                    for c in &common.scan_dirs {
                        dirs.push(c.clone());
                    }
                    if primary_repo_dir.is_none() {
                        primary_repo_dir = common
                            .authoritative
                            .clone()
                            .or_else(|| Some(resolved.clone()));
                    }
                    dirs.push(resolved);
                }
            }
        }
    }

    // Matching Git's `setup.c`: when `GIT_DIR` is explicitly set in the environment,
    // Git does not perform upward `.git` discovery from `work_dir`, so an unrelated
    // ancestor `.git` must not enter `dirs` or overwrite `worktree_base`.
    if explicit_git_dir {
        return DiscoveredGitMetadata {
            dirs,
            watched,
            pre_reads,
            primary_repo_dir,
            repo_worktree_root,
            work_dir_has_valid_dot_git,
            work_dir_is_valid_bare,
        };
    }

    let canonical_start = work_dir
        .canonicalize()
        .unwrap_or_else(|_| work_dir.to_path_buf());
    let mut cursor = Some(canonical_start.as_path());

    while let Some(dir) = cursor {
        let is_start_dir = dir == canonical_start.as_path();
        // Match `gix-discover/src/upwards/mod.rs` (`started_as_dot_git`): when `dir` itself (or
        // uncanonicalized `work_dir` at height 0) is named `.git`, `gix-discover` probes `dir`
        // directly instead of `dir/.git`. Never skip validating `dir/.git` (on case-sensitive
        // Linux or symlinked start paths `gix-discover` may still probe `dir/.git`); instead,
        // suppress early `break` so BOTH `dir/.git` AND `dir` itself are validated!
        let suppress_dot_git_early_break = !honor_env_git_dir
            && (dir
                .file_name()
                .is_some_and(|n| os_eq_ignore_ascii_case(n, ".git"))
                || (is_start_dir
                    && work_dir
                        .file_name()
                        .is_some_and(|n| os_eq_ignore_ascii_case(n, ".git"))));
        let mut found_valid_dot_git = false;
        let mut gix_valid_dot_git = false;

        let dot_git = dir.join(".git");
        let dot_git_exists_or_symlink = dot_git.symlink_metadata().is_ok();
        record_metadata_pre_read(dot_git.clone(), &mut watched, &mut pre_reads);
        if dot_git_exists_or_symlink && is_forbidden_magic_include_path("", &dot_git) {
            if security_error.is_none() {
                *security_error = Some(format!(
                    "Untrusted repository .git entry '{}' resolves through forbidden procfs/fd path",
                    dot_git.display()
                ));
            }
            break;
        }

        if dot_git.is_dir() {
            let common = resolve_commondir(&dot_git, security_error, &mut watched, &mut pre_reads);
            let valid = is_valid_git_dir(
                &dot_git,
                &common,
                security_error,
                &mut watched,
                &mut pre_reads,
            );
            for c in &common.scan_dirs {
                dirs.push(c.clone());
            }
            dirs.push(dot_git.clone());
            if valid {
                found_valid_dot_git = true;
                if !honor_env_git_dir
                    && security_error.is_none()
                    && dot_git_satisfies_gix_discover(
                        &dot_git,
                        std::slice::from_ref(&dot_git),
                        security_error,
                    )
                {
                    gix_valid_dot_git = true;
                }
                if is_start_dir {
                    work_dir_has_valid_dot_git = true;
                }
                if primary_repo_dir.is_none() {
                    primary_repo_dir = common.authoritative.or(Some(dot_git));
                }
            }
        } else if dot_git_exists_or_symlink {
            let gf = resolve_gitfile(&dot_git, dir, security_error, &mut watched, &mut pre_reads);
            for resolved_gitdir in &gf.scan_dirs {
                let common = resolve_commondir(
                    resolved_gitdir,
                    security_error,
                    &mut watched,
                    &mut pre_reads,
                );
                let is_auth = gf.authoritative.as_deref() == Some(resolved_gitdir.as_path());
                let valid = if is_auth {
                    is_valid_git_dir(
                        resolved_gitdir,
                        &common,
                        security_error,
                        &mut watched,
                        &mut pre_reads,
                    )
                } else {
                    false
                };
                for c in &common.scan_dirs {
                    dirs.push(c.clone());
                }
                dirs.push(resolved_gitdir.clone());
                if valid {
                    found_valid_dot_git = true;
                    if is_start_dir {
                        work_dir_has_valid_dot_git = true;
                    }
                    if primary_repo_dir.is_none() {
                        primary_repo_dir = common
                            .authoritative
                            .or_else(|| Some(resolved_gitdir.clone()));
                    }
                }
            }
            if found_valid_dot_git
                && !honor_env_git_dir
                && security_error.is_none()
                && dot_git_satisfies_gix_discover(&dot_git, &gf.scan_dirs, security_error)
            {
                gix_valid_dot_git = true;
            }
        }

        if security_error.is_some() {
            break;
        }
        if found_valid_dot_git {
            if repo_worktree_root.is_none() {
                repo_worktree_root = Some(dir.to_path_buf());
            }
            // If `gix-discover` would reject `dir/.git` (e.g. >64 KiB gitfile/commondir,
            // directory `.git` with `commondir` without `gitdir`, NUL/whitespace divergence, or
            // symlink `HEAD` to a dir/unreadable target), or if `dir`/`work_dir` is named `.git`
            // (so `gix-discover` may probe `dir` directly), do NOT break early during discovery
            // pre-flight: fall through to checking `dir` and parent directories.
            if honor_env_git_dir || (gix_valid_dot_git && !suppress_dot_git_early_break) {
                if !honor_env_git_dir
                    && dir.join("HEAD").symlink_metadata().is_ok()
                    && let Err(msg) = verify_head_symref_chain_nonblocking(dir, dir, None)
                    && security_error.is_none()
                {
                    *security_error = Some(msg);
                }
                break;
            }
        }

        // Watch `dir/HEAD` unconditionally (and `config`/`commondir`/`objects` whenever `HEAD`
        // exists) so creating a bare repo in-place invalidates `PLAN_CACHE`. Probe bare-repo
        // metadata independently of any invalid/dangling decoy `.git` entry at `dir`.
        let bare_head = dir.join("HEAD");
        record_metadata_pre_read(bare_head.clone(), &mut watched, &mut pre_reads);
        if bare_head.symlink_metadata().is_ok() {
            // Always validate a bare `HEAD` entry non-blockingly BEFORE checking whether sibling
            // `config`/`commondir`/`objects` exist, because `gix_discover::upwards_opts` opens
            // `dir/HEAD` before checking for `objects/` or `refs/`.
            if let Err(msg) = verify_head_symref_chain_nonblocking(dir, dir, None) {
                if security_error.is_none() {
                    *security_error = Some(msg);
                }
                break;
            }
            let bare_config = dir.join("config");
            let bare_commondir = dir.join("commondir");
            let bare_objects = dir.join("objects");
            record_metadata_pre_read(bare_config.clone(), &mut watched, &mut pre_reads);
            record_metadata_pre_read(bare_commondir.clone(), &mut watched, &mut pre_reads);
            record_metadata_pre_read(bare_objects.clone(), &mut watched, &mut pre_reads);
            if bare_config.symlink_metadata().is_ok()
                || bare_commondir.symlink_metadata().is_ok()
                || bare_objects.symlink_metadata().is_ok()
            {
                for probe in [bare_head, bare_objects, dir.join("refs")] {
                    if probe.symlink_metadata().is_ok()
                        && is_forbidden_magic_include_path("", &probe)
                    {
                        if security_error.is_none() {
                            *security_error = Some(format!(
                                "Untrusted bare repository metadata '{}' resolves through forbidden procfs/fd path",
                                probe.display()
                            ));
                        }
                        break;
                    }
                }
                if security_error.is_none() {
                    let common =
                        resolve_commondir(dir, security_error, &mut watched, &mut pre_reads);
                    let valid = is_valid_git_dir(
                        dir,
                        &common,
                        security_error,
                        &mut watched,
                        &mut pre_reads,
                    );
                    for c in &common.scan_dirs {
                        dirs.push(c.clone());
                    }
                    dirs.push(dir.to_path_buf());
                    if valid {
                        if is_start_dir {
                            work_dir_is_valid_bare = true;
                        }
                        if primary_repo_dir.is_none() {
                            primary_repo_dir =
                                common.authoritative.or_else(|| Some(dir.to_path_buf()));
                        }
                        if honor_env_git_dir
                            || (security_error.is_none()
                                && dot_git_satisfies_gix_discover(
                                    dir,
                                    &[dir.to_path_buf()],
                                    security_error,
                                ))
                        {
                            break;
                        }
                    }
                }
                if security_error.is_some() {
                    break;
                }
            }
        }
        cursor = dir.parent();
    }

    DiscoveredGitMetadata {
        dirs,
        watched,
        pre_reads,
        primary_repo_dir,
        repo_worktree_root,
        work_dir_has_valid_dot_git,
        work_dir_is_valid_bare,
    }
}

/// Returns `true` if `candidate` (a `.git` directory/gitfile or bare directory) is accepted by
/// `gix::discover::is_git`, after first validating every file `is_git` (and `gix-ref`'s
/// `find_loose("HEAD")` fallback when `HEAD` is a symlink to a directory) can open non-blockingly
/// so calling `gix::discover::is_git` can never block on a FIFO or device.
pub(super) fn dot_git_satisfies_gix_discover(
    candidate: &Path,
    resolved_dirs: &[PathBuf],
    security_error: &mut Option<String>,
) -> bool {
    if is_forbidden_magic_include_path("", candidate) {
        if security_error.is_none() {
            *security_error = Some(format!(
                "Untrusted repository candidate '{}' resolves through forbidden procfs/fd path",
                candidate.display()
            ));
        }
        return false;
    }
    if !candidate.is_dir()
        && let Err(msg) = verify_regular_git_metadata_file(candidate, Some(MAX_CONFIG_FILE_BYTES))
    {
        if security_error.is_none() {
            *security_error = Some(msg);
        }
        return false;
    }
    for gd in expand_with_precomposed_paths(resolved_dirs) {
        for meta_name in [
            "HEAD",
            "commondir",
            "gitdir",
            "refs/HEAD",
            "refs/tags/HEAD",
            "refs/heads/HEAD",
            "refs/remotes/HEAD",
        ] {
            if let Err(msg) =
                verify_regular_git_metadata_file(&gd.join(meta_name), Some(MAX_CONFIG_FILE_BYTES))
            {
                if security_error.is_none() {
                    *security_error = Some(msg);
                }
                return false;
            }
        }
        if let Err(msg) = verify_head_symref_chain_nonblocking(&gd, &gd, None) {
            if security_error.is_none() {
                *security_error = Some(msg);
            }
            return false;
        }
    }
    gix::discover::is_git(candidate).is_ok()
}

/// Resolves the active `.git` metadata directories (including linked worktree `commondir`)
/// for `work_dir`.
#[must_use]
pub fn discover_git_metadata_dirs(work_dir: &Path) -> Vec<PathBuf> {
    let mut ignored = None;
    discover_git_metadata_dirs_with_watched(work_dir, &mut ignored).dirs
}

/// Non-blockingly verifies Git metadata files (`gitdir`, `index`, `sharedindex.*`, `packed-refs`,
/// `shallow`, `info/{exclude,attributes,sparse-checkout}`, chained `HEAD` symrefs + DWIM probes,
/// `refs/**`, `logs/**`, root pseudorefs, `reftable/tables.list` + raw byte table names,
/// `objects/pack/*` + `multi-pack-index` PNAM, `objects/info/*`, and recursive
/// `objects/info/alternates`) and returns reachable `objects/` dirs for per-OID loose-object
/// validation.
pub(super) fn verify_git_dir_metadata_nonblocking(
    git_dir: &Path,
    common_dir: &Path,
    mut watched_out: Option<WatchedPreReads<'_>>,
) -> std::result::Result<Vec<PathBuf>, String> {
    let gitdir_file = git_dir.join("gitdir");
    if let Some((ref mut w, ref mut pr)) = watched_out {
        record_metadata_pre_read(gitdir_file.clone(), w, pr);
    }
    verify_regular_git_metadata_file(&gitdir_file, Some(MAX_CONFIG_FILE_BYTES))?;
    let bases: Vec<&Path> = if common_dir == git_dir {
        vec![common_dir]
    } else {
        vec![common_dir, git_dir]
    };
    for base in bases {
        verify_refs_and_reftable_files_nonblocking(base, common_dir, &mut watched_out)?;
    }

    verify_head_symref_chain_nonblocking(git_dir, common_dir, watched_out)?;
    let obj_dirs = verify_objects_and_alternates_nonblocking(git_dir, common_dir)?;
    // Run index + sparse-index validation AFTER refs/reftable/HEAD/objects have all been
    // validated non-blockingly so SHA-256 sparse-index validation (`git cat-file`) can never
    // block on a FIFO planted at `packed-refs`, `refs/**`, or `reftable/**`.
    verify_git_index_and_shared_indexes_nonblocking(git_dir).map_err(|e| e.to_string())?;
    Ok(obj_dirs)
}

/// Canonical `(config_dir, config_file)` identity used to key include DAG nodes without letting
/// symlinks in two different directories shadow relative include resolution.
pub(super) type ConfigVisitKey = (PathBuf, PathBuf);

pub(super) fn canonical_config_visit_key(git_dir: &Path, cfg_path: &Path) -> ConfigVisitKey {
    let config_dir = cfg_path.parent().unwrap_or(git_dir);
    let canon_dir = config_dir
        .canonicalize()
        .unwrap_or_else(|_| normalize_lexical_path(config_dir));
    let canon_file = cfg_path
        .canonicalize()
        .unwrap_or_else(|_| normalize_lexical_path(cfg_path));
    (canon_dir, canon_file)
}

/// Maximum cumulative expanded byte budget across a config `[include]` / `[includeIf]` DAG
/// up to depth 10 so a single <=8 MiB file included repeatedly cannot amplify into a multi-GiB
/// heap allocation inside `gix-config`.
pub(super) const MAX_EXPANDED_CONFIG_BYTES: u64 = 16 * 1024 * 1024;

/// Computes the exact expanded include count AND cumulative expanded byte size up to `max_depth`
/// (Git & `gix-config` both use `MAX_INCLUDE_DEPTH = 10`) via depth-indexed memoization, rejecting
/// exponential include DAGs, branching include cycles, and byte-amplification bombs while still
/// allowing benign small 1-edge cycles (`self -> self`) that expand at most `max_depth` times.
pub(super) fn check_include_expansion_budget(
    root: &ConfigVisitKey,
    edges: &std::collections::BTreeMap<ConfigVisitKey, Vec<ConfigVisitKey>>,
    node_bytes: &std::collections::BTreeMap<ConfigVisitKey, u64>,
    max_depth: usize,
    max_expansions: usize,
    max_bytes: u64,
) -> std::result::Result<(), String> {
    fn eval(
        node: &ConfigVisitKey,
        remaining_depth: usize,
        edges: &std::collections::BTreeMap<ConfigVisitKey, Vec<ConfigVisitKey>>,
        node_bytes: &std::collections::BTreeMap<ConfigVisitKey, u64>,
        memo: &mut std::collections::BTreeMap<(ConfigVisitKey, usize), (usize, u64)>,
        max_expansions: usize,
        max_bytes: u64,
    ) -> (usize, u64) {
        let self_bytes = node_bytes.get(node).copied().unwrap_or(0);
        if remaining_depth == 0 {
            return (1, self_bytes);
        }
        let memo_key = (node.clone(), remaining_depth);
        if let Some(&cached) = memo.get(&memo_key) {
            return cached;
        }
        let mut total_nodes = 1usize;
        let mut total_bytes = self_bytes;
        if let Some(children) = edges.get(node) {
            for child in children {
                let (sub_nodes, sub_bytes) = eval(
                    child,
                    remaining_depth - 1,
                    edges,
                    node_bytes,
                    memo,
                    max_expansions,
                    max_bytes,
                );
                total_nodes = total_nodes.saturating_add(sub_nodes);
                total_bytes = total_bytes.saturating_add(sub_bytes);
                if total_nodes > max_expansions {
                    total_nodes = max_expansions + 1;
                }
                if total_bytes > max_bytes {
                    total_bytes = max_bytes.saturating_add(1);
                }
                if total_nodes > max_expansions || total_bytes > max_bytes {
                    break;
                }
            }
        }
        let result = (total_nodes, total_bytes);
        memo.insert(memo_key, result);
        result
    }

    let mut memo = std::collections::BTreeMap::new();
    let (expanded_nodes, expanded_bytes) = eval(
        root,
        max_depth,
        edges,
        node_bytes,
        &mut memo,
        max_expansions,
        max_bytes,
    );
    if expanded_nodes > max_expansions {
        return Err(format!(
            "Untrusted repository config include DAG expands beyond maximum safe count ({max_expansions})"
        ));
    }
    if expanded_bytes > max_bytes {
        return Err(format!(
            "Untrusted repository config include DAG expands beyond maximum safe byte size ({max_bytes})"
        ));
    }
    Ok(())
}

/// Recursively validates `cfg_path` and all `[include]` / `[includeIf]` targets non-blockingly
/// (rejecting FIFOs, devices, oversized files, procfs/fd magic paths, symlink-shadowing relative
/// includes, and exponential count/byte include DAG bombs without imposing CLI-only config
/// restrictions like `[hookcmd]` on read-only `gix` startup discovery).
pub(super) fn verify_config_includes_nonblocking(
    git_dir: &Path,
    cfg_path: &Path,
    visited: &mut std::collections::BTreeSet<ConfigVisitKey>,
    edges: &mut std::collections::BTreeMap<ConfigVisitKey, Vec<ConfigVisitKey>>,
    node_bytes: &mut std::collections::BTreeMap<ConfigVisitKey, u64>,
    total_resolutions: &mut usize,
    depth: usize,
) -> std::result::Result<(), String> {
    const MAX_DISCOVERY_INCLUDES: usize = 1_024;
    *total_resolutions += 1;
    if depth > 16
        || visited.len() >= MAX_DISCOVERY_INCLUDES
        || *total_resolutions > MAX_DISCOVERY_INCLUDES
    {
        return Err(
            "Untrusted repository config include chain exceeds maximum safe depth/count"
                .to_string(),
        );
    }
    if cfg_path.symlink_metadata().is_err() {
        return Ok(());
    }
    if is_forbidden_magic_include_path("", cfg_path) {
        return Err(format!(
            "Untrusted repository config '{}' resolves through forbidden procfs/fd path",
            cfg_path.display()
        ));
    }
    let visit_key = canonical_config_visit_key(git_dir, cfg_path);
    if !visited.insert(visit_key.clone()) {
        // Even if `cfg_path` was previously visited at a deeper depth (e.g. `config` reaching
        // `config.worktree` at depth 11 via an unmatched `[includeIf]`), a fresh depth-0 root
        // must still enforce its own full depth-10 count and byte expansion budget.
        if depth == 0 {
            check_include_expansion_budget(
                &visit_key,
                edges,
                node_bytes,
                10,
                MAX_DISCOVERY_INCLUDES,
                MAX_EXPANDED_CONFIG_BYTES,
            )?;
        }
        return Ok(());
    }
    let raw_bytes = match read_raw_bytes_checked(cfg_path) {
        ConfigReadOutcome::Bytes(b) => b,
        ConfigReadOutcome::SecurityViolation(msg) => return Err(msg),
        ConfigReadOutcome::MissingOrSkipped => return Ok(()),
    };
    node_bytes.insert(visit_key.clone(), raw_bytes.len() as u64);
    let config_dir = cfg_path.parent().unwrap_or(git_dir);
    let mut unique_includes: std::collections::BTreeSet<PathBuf> =
        std::collections::BTreeSet::new();
    let mut includes_order: Vec<PathBuf> = Vec::new();
    let mut child_edge_keys: Vec<ConfigVisitKey> = Vec::new();
    let mut sec_err = None;
    let mut gix_parsed = false;
    if let Ok(file) = gix::config::File::try_from(gix::bstr::BStr::new(&raw_bytes)) {
        gix_parsed = true;
        for section in file.sections() {
            let name = section.header().name();
            if name.eq_ignore_ascii_case(b"include") || name.eq_ignore_ascii_case(b"includeif") {
                for key_name in section.value_names() {
                    let key_str: &str = key_name.as_ref();
                    if trim_git_config_ws(key_str).eq_ignore_ascii_case("path") {
                        for val in section.values(key_str) {
                            let raw_path = bytes_to_latin1_raw(val.as_ref());
                            let mut per_val = Vec::new();
                            push_resolved_include_paths(
                                git_dir,
                                config_dir,
                                &raw_path,
                                &mut per_val,
                                true,
                                &mut sec_err,
                            );
                            if sec_err.is_some() {
                                break;
                            }
                            for p in per_val {
                                if child_edge_keys.len() >= MAX_DISCOVERY_INCLUDES {
                                    return Err(
                                        "Untrusted repository config include chain exceeds maximum safe depth/count"
                                            .to_string(),
                                    );
                                }
                                child_edge_keys.push(canonical_config_visit_key(git_dir, &p));
                                if unique_includes.insert(p.clone()) {
                                    includes_order.push(p);
                                }
                            }
                        }
                        break;
                    }
                }
            }
        }
    }
    // Also run the C-compatible tokenizer so C-valid bare-`\r` configs (rejected by `gix-config`)
    // and any C-only syntax edge cases never hide `[include]`/`[includeIf]` FIFO or DAG bombs.
    if sec_err.is_none() {
        let mut edge_limit_hit = false;
        for_each_c_config_entry(&raw_bytes, |sec, _has_sub, key, val_opt| {
            if sec_err.is_some() || edge_limit_hit {
                return;
            }
            if (sec == "include" || sec == "includeif")
                && key.eq_ignore_ascii_case("path")
                && let Some(raw_path) = val_opt
                && !raw_path.is_empty()
            {
                let mut per_val = Vec::new();
                push_resolved_include_paths(
                    git_dir,
                    config_dir,
                    raw_path,
                    &mut per_val,
                    true,
                    &mut sec_err,
                );
                if sec_err.is_some() {
                    return;
                }
                for p in per_val {
                    if !gix_parsed {
                        if child_edge_keys.len() >= MAX_DISCOVERY_INCLUDES {
                            edge_limit_hit = true;
                            return;
                        }
                        child_edge_keys.push(canonical_config_visit_key(git_dir, &p));
                    }
                    if unique_includes.insert(p.clone()) {
                        if gix_parsed {
                            if child_edge_keys.len() >= MAX_DISCOVERY_INCLUDES {
                                edge_limit_hit = true;
                                return;
                            }
                            child_edge_keys.push(canonical_config_visit_key(git_dir, &p));
                        }
                        includes_order.push(p);
                    }
                }
            }
        });
        if edge_limit_hit {
            return Err(
                "Untrusted repository config include chain exceeds maximum safe depth/count"
                    .to_string(),
            );
        }
    }
    if let Some(msg) = sec_err {
        return Err(msg);
    }
    edges.insert(visit_key.clone(), child_edge_keys);
    for inc in includes_order {
        verify_config_includes_nonblocking(
            git_dir,
            &inc,
            visited,
            edges,
            node_bytes,
            total_resolutions,
            depth + 1,
        )?;
    }
    if depth == 0 {
        check_include_expansion_budget(
            &visit_key,
            edges,
            node_bytes,
            10,
            MAX_DISCOVERY_INCLUDES,
            MAX_EXPANDED_CONFIG_BYTES,
        )?;
    }
    Ok(())
}

/// Non-blocking pre-flight check invoked before `gix::ThreadSafeRepository::discover_opts` in
/// `discover_repository` so planted FIFOs or procfs symlinks at `.git`, `HEAD`, symref chains,
/// `commondir`, `gitdir`, `config` (+ `[include]` chains), `packed-refs`, `shallow`, `info/*`,
/// `reftable`, `objects/pack/*` (+ `multi-pack-index`), or `objects/info/alternates` fail closed
/// immediately instead of hanging startup.
pub(crate) fn verify_discovery_metadata_nonblocking(start_path: &Path) -> Result<()> {
    if start_path.symlink_metadata().is_err() {
        return Ok(());
    }
    let start_dir = if start_path.is_dir() {
        start_path
    } else {
        start_path.parent().unwrap_or(start_path)
    };
    let mut sec_err = None;
    // Match `gix::ThreadSafeRepository::discover_opts` by always walking upward from `start_dir`
    // regardless of whether `GIT_DIR` is set in the process environment.
    let meta = discover_git_metadata_dirs_with_watched_inner(start_dir, false, &mut sec_err);
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    let mut visited_cfgs = std::collections::BTreeSet::new();
    let mut cfg_edges = std::collections::BTreeMap::new();
    let mut cfg_node_bytes = std::collections::BTreeMap::new();
    let mut total_resolutions = 0usize;
    let mut watched_ignored = Vec::new();
    let mut pre_reads_ignored = Vec::new();
    let expanded_dirs = expand_with_precomposed_paths(&meta.dirs);
    for gd in &expanded_dirs {
        let common = resolve_commondir(
            gd,
            &mut sec_err,
            &mut watched_ignored,
            &mut pre_reads_ignored,
        );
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
    Ok(())
}

/// Parses a regular `.git` gitfile (`gitdir: <target>`) non-blockingly and returns its resolved
/// target path relative to `parent_dir`, or `Ok(None)` if `dot_git` is not a regular gitfile.
pub(crate) fn parse_gitfile_target_nonblocking(
    dot_git: &Path,
    parent_dir: &Path,
) -> Result<Option<PathBuf>> {
    let Ok(meta) = std::fs::symlink_metadata(dot_git) else {
        return Ok(None);
    };
    if meta.file_type().is_dir() {
        return Ok(None);
    }
    let raw = match read_raw_bytes_checked(dot_git) {
        ConfigReadOutcome::Bytes(b) => b,
        ConfigReadOutcome::SecurityViolation(msg) => return Err(TigError::Security(msg)),
        ConfigReadOutcome::MissingOrSkipped => return Ok(None),
    };
    if raw.contains(&0) {
        return Err(TigError::Security(format!(
            "Untrusted gitfile '{}' contains NUL byte",
            dot_git.display()
        )));
    }
    let first_line = raw
        .split(|&b| b == b'\n')
        .next()
        .unwrap_or(&raw)
        .strip_suffix(b"\r")
        .unwrap_or_else(|| raw.split(|&b| b == b'\n').next().unwrap_or(&raw));
    let Some(rest) = first_line.strip_prefix(b"gitdir:") else {
        return Ok(None);
    };
    let trimmed = gix::bstr::ByteSlice::trim_end(rest).trim_ascii_start();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let target = raw_bytes_to_path_buf(trimmed);
    let resolved = if target.is_absolute() {
        target
    } else {
        parent_dir.join(target)
    };
    Ok(Some(resolved))
}

/// Result of resolving a `.git` gitfile matching Git's `setup.c:read_gitfile_gently`.
pub(super) struct ResolvedGitfile {
    /// Exact authoritative gitdir target resolved by Git's `read_gitfile_gently`
    /// (requiring exact `b"gitdir: "` prefix and preserving leading spaces/tabs).
    pub(super) authoritative: Option<PathBuf>,
    /// All candidate gitdir targets to scan defensively (includes `authoritative` plus any
    /// trailing-whitespace-trimmed variant for `gix-discover` parity).
    pub(super) scan_dirs: Vec<PathBuf>,
}

pub(super) fn resolve_gitfile(
    gitfile: &Path,
    base_dir: &Path,
    security_error: &mut Option<String>,
    watched: &mut Vec<PathBuf>,
    pre_reads: &mut Vec<(PathBuf, u64)>,
) -> ResolvedGitfile {
    let mut scan_dirs = Vec::new();
    let mut authoritative = None;
    let mut current_file = gitfile.to_path_buf();
    let mut current_base = base_dir.to_path_buf();
    for hop in 0..8 {
        record_metadata_pre_read(current_file.clone(), watched, pre_reads);
        let raw_bytes = match read_raw_bytes_checked(&current_file) {
            ConfigReadOutcome::Bytes(b) => b,
            ConfigReadOutcome::MissingOrSkipped => break,
            ConfigReadOutcome::SecurityViolation(msg) => {
                if security_error.is_none() {
                    *security_error = Some(msg);
                }
                break;
            }
        };
        // Match Git's `setup.c:read_gitfile_gently` byte-for-byte:
        // 1. Strip trailing `\r` / `\n` from the full raw buffer FIRST.
        // 2. Require exact 8-byte `b"gitdir: "` prefix (preserving any extra leading spaces/tabs
        //    as literal directory-name bytes, matching both C Git and `gix-discover`).
        // 3. Truncate at the first NUL byte.
        let mut trimmed = raw_bytes.as_slice();
        while trimmed.last().is_some_and(|&b| b == b'\r' || b == b'\n') {
            trimmed = &trimmed[..trimmed.len() - 1];
        }
        let Some(after_prefix) = trimmed.strip_prefix(b"gitdir: ") else {
            break;
        };
        let c_bytes = after_prefix
            .split(|&b| b == 0)
            .next()
            .unwrap_or(after_prefix);
        if c_bytes.is_empty() {
            break;
        }
        let auth_target = raw_bytes_to_path_buf(c_bytes);
        let auth_resolved = if auth_target.is_absolute() {
            auth_target
        } else {
            current_base.join(auth_target)
        };
        let auth_lex = normalize_lexical_path(&auth_resolved);
        let display_raw = String::from_utf8_lossy(c_bytes);
        if is_forbidden_magic_include_path(&display_raw, &auth_resolved)
            || is_forbidden_magic_include_path(&display_raw, &auth_lex)
        {
            if security_error.is_none() {
                *security_error = Some(format!(
                    "Untrusted .git gitfile points into forbidden procfs/fd path '{display_raw}'"
                ));
            }
            return ResolvedGitfile {
                authoritative: None,
                scan_dirs,
            };
        }
        // Defensively scan the purely lexical normalization (`gix_path::normalize` parity:
        // `sym/../clean_gd` collapses lexically to `clean_gd` in `gix-discover` / `gix::submodule`).
        if auth_lex != auth_resolved && !auth_lex.is_file() && !scan_dirs.contains(&auth_lex) {
            scan_dirs.push(auth_lex);
        }

        // Also defensively scan `bstr::ByteSlice::trim_end()` trailing-whitespace-trimmed variant
        // (strips spaces, tabs, `\x0b`, `\x0c`, Unicode whitespace for exact `gix-discover` parity),
        // without allowing it to act as `authoritative`.
        let end_trimmed = gix::bstr::ByteSlice::trim_end(c_bytes);
        if !end_trimmed.is_empty() && end_trimmed != c_bytes {
            let alt_target = raw_bytes_to_path_buf(end_trimmed);
            let alt_resolved = if alt_target.is_absolute() {
                alt_target
            } else {
                current_base.join(alt_target)
            };
            let alt_lex = normalize_lexical_path(&alt_resolved);
            let alt_disp = String::from_utf8_lossy(end_trimmed);
            if is_forbidden_magic_include_path(&alt_disp, &alt_resolved)
                || is_forbidden_magic_include_path(&alt_disp, &alt_lex)
            {
                if security_error.is_none() {
                    *security_error = Some(format!(
                        "Untrusted .git gitfile points into forbidden procfs/fd path '{alt_disp}'"
                    ));
                }
                return ResolvedGitfile {
                    authoritative: None,
                    scan_dirs,
                };
            }
            if !alt_resolved.is_file() && !scan_dirs.contains(&alt_resolved) {
                scan_dirs.push(alt_resolved.clone());
            }
            if alt_lex != alt_resolved && !alt_lex.is_file() && !scan_dirs.contains(&alt_lex) {
                scan_dirs.push(alt_lex);
            }
        }

        if auth_resolved.is_file() {
            current_base = auth_resolved
                .parent()
                .unwrap_or(&current_base)
                .to_path_buf();
            current_file = auth_resolved;
        } else {
            if !scan_dirs.contains(&auth_resolved) {
                scan_dirs.push(auth_resolved.clone());
            }
            // Git's `read_gitfile_gently` only follows a single gitfile hop (dying on
            // chained gitfiles), so only hop 0 is `authoritative` while further hops stay
            // in `scan_dirs` defensively.
            if hop == 0 {
                authoritative = Some(auth_resolved);
            }
            break;
        }
    }
    ResolvedGitfile {
        authoritative,
        scan_dirs,
    }
}

pub(super) fn resolve_commondir(
    git_dir: &Path,
    security_error: &mut Option<String>,
    watched: &mut Vec<PathBuf>,
    pre_reads: &mut Vec<(PathBuf, u64)>,
) -> ResolvedCommonDir {
    let commondir_file = git_dir.join("commondir");
    record_metadata_pre_read(commondir_file.clone(), watched, pre_reads);
    let raw_bytes = match read_raw_bytes_checked(&commondir_file) {
        ConfigReadOutcome::Bytes(b) => b,
        ConfigReadOutcome::MissingOrSkipped => {
            return ResolvedCommonDir {
                authoritative: None,
                scan_dirs: Vec::new(),
            };
        }
        ConfigReadOutcome::SecurityViolation(msg) => {
            if security_error.is_none() {
                *security_error = Some(msg);
            }
            return ResolvedCommonDir {
                authoritative: None,
                scan_dirs: Vec::new(),
            };
        }
    };
    if raw_bytes.is_empty() {
        return ResolvedCommonDir {
            authoritative: None,
            scan_dirs: Vec::new(),
        };
    }

    // Match Git's `setup.c:get_common_dir_noenv` byte-for-byte:
    // 1. Do NOT strip UTF-8 BOM (`\xEF\xBB\xBF` is treated as literal path bytes by Git).
    // 2. Strip trailing `\r` / `\n` from the end of the full raw buffer FIRST.
    // 3. Interpret the resulting buffer as a NUL-terminated C-string (`c_bytes`).
    // 4. If `c_bytes` is empty (e.g. `b"\n"` or `b"\x00..."`), Git resolves `commondir`
    //    back to `git_dir` itself.
    let mut trimmed = raw_bytes.as_slice();
    while trimmed.last().is_some_and(|&b| b == b'\r' || b == b'\n') {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    let c_bytes = trimmed.split(|&b| b == 0).next().unwrap_or(trimmed);
    if c_bytes.is_empty() {
        return ResolvedCommonDir {
            authoritative: Some(git_dir.to_path_buf()),
            scan_dirs: Vec::new(),
        };
    }

    let target = raw_bytes_to_path_buf(c_bytes);
    let resolved = if target.is_absolute() {
        target
    } else {
        git_dir.join(target)
    };
    let resolved_lex = normalize_lexical_path(&resolved);
    let display_raw = String::from_utf8_lossy(c_bytes);
    if is_forbidden_magic_include_path(&display_raw, &resolved)
        || is_forbidden_magic_include_path(&display_raw, &resolved_lex)
    {
        if security_error.is_none() {
            *security_error = Some(format!(
                "Untrusted commondir file points into forbidden procfs/fd path '{display_raw}'"
            ));
        }
        return ResolvedCommonDir {
            authoritative: None,
            scan_dirs: Vec::new(),
        };
    }
    let mut scan_dirs = Vec::new();
    if resolved != git_dir {
        scan_dirs.push(resolved.clone());
    }
    if resolved_lex != resolved && resolved_lex != git_dir && !scan_dirs.contains(&resolved_lex) {
        scan_dirs.push(resolved_lex);
    }
    // Also defensively scan `bstr::ByteSlice::trim_end()` variant (strips spaces, tabs, `\x0b`,
    // `\x0c`, Unicode whitespace) for exact `gix-discover::path::from_plain_file` parity, without
    // allowing it to overwrite C Git's exact `authoritative` path.
    for gix_trimmed in [
        gix::bstr::ByteSlice::trim_end(c_bytes),
        gix::bstr::ByteSlice::trim_end(raw_bytes.as_slice()),
    ] {
        if !gix_trimmed.is_empty() && gix_trimmed != c_bytes && !gix_trimmed.contains(&0) {
            let alt_target = raw_bytes_to_path_buf(gix_trimmed);
            let alt_resolved = if alt_target.is_absolute() {
                alt_target
            } else {
                git_dir.join(alt_target)
            };
            let alt_lex = normalize_lexical_path(&alt_resolved);
            let alt_disp = String::from_utf8_lossy(gix_trimmed);
            if is_forbidden_magic_include_path(&alt_disp, &alt_resolved)
                || is_forbidden_magic_include_path(&alt_disp, &alt_lex)
            {
                if security_error.is_none() {
                    *security_error = Some(format!(
                        "Untrusted commondir file points into forbidden procfs/fd path '{alt_disp}'"
                    ));
                }
                return ResolvedCommonDir {
                    authoritative: None,
                    scan_dirs: Vec::new(),
                };
            }
            if alt_resolved != git_dir && !scan_dirs.contains(&alt_resolved) {
                scan_dirs.push(alt_resolved.clone());
            }
            if alt_lex != alt_resolved && alt_lex != git_dir && !scan_dirs.contains(&alt_lex) {
                scan_dirs.push(alt_lex);
            }
        }
    }
    ResolvedCommonDir {
        authoritative: Some(resolved),
        scan_dirs,
    }
}

/// Matches Git's `config.c` (`isspace`) / `attr.c` (`blank`) whitespace set:
/// strictly space, horizontal tab, CR, and LF (`0x0B` vertical tab and `0x0C` form feed
/// are NOT stripped as whitespace by C `git`'s config value parser).
#[inline]
pub(super) fn is_git_config_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

#[inline]
pub(super) fn trim_git_config_ws(s: &str) -> &str {
    s.trim_matches([' ', '\t', '\r', '\n'])
}

pub(super) fn is_magic_fs_path(p: &Path) -> bool {
    p.starts_with("/proc")
        || p.starts_with("/dev/fd")
        || p == Path::new("/dev/stdin")
        || p == Path::new("/dev/stdout")
        || p == Path::new("/dev/stderr")
        || p == Path::new("/dev/zero")
        || p == Path::new("/dev/full")
        || p == Path::new("/dev/random")
        || p == Path::new("/dev/urandom")
        || p == Path::new("/dev/tty")
}

/// Returns `true` if `raw`, `resolved`, or ANY intermediate or chained symlink hop
/// along `resolved` enters process-dependent magic filesystems (`/proc/...`, `/dev/fd/...`,
/// `/dev/stdin`, `/dev/stdout`, `/dev/stderr`) or exceeds 40 symlink hops.
pub(super) fn is_forbidden_magic_include_path(raw: &str, resolved: &Path) -> bool {
    use std::collections::VecDeque;
    use std::path::Component;

    let abs_resolved = if resolved.is_relative() {
        let Ok(cwd) = std::env::current_dir() else {
            return true;
        };
        cwd.join(resolved)
    } else {
        resolved.to_path_buf()
    };

    let norm = normalize_lexical_path(&abs_resolved);
    if raw.starts_with("/proc/")
        || raw == "/proc"
        || raw.starts_with("/dev/fd/")
        || raw == "/dev/fd"
        || raw == "/dev/stdin"
        || raw == "/dev/stdout"
        || raw == "/dev/stderr"
        || is_magic_fs_path(&norm)
    {
        return true;
    }

    let mut pending: VecDeque<std::path::PathBuf> = abs_resolved
        .components()
        .map(|c| PathBuf::from(c.as_os_str()))
        .collect();
    let mut cur = PathBuf::new();
    let mut symlink_hops = 0usize;

    while let Some(part) = pending.pop_front() {
        let mut comps = part.components();
        let Some(comp) = comps.next() else {
            continue;
        };
        match comp {
            Component::Prefix(pref) => {
                cur = PathBuf::from(pref.as_os_str());
            }
            Component::RootDir => {
                cur.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                cur.pop();
                if is_magic_fs_path(&cur) {
                    return true;
                }
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if is_magic_fs_path(&cur) {
                    return true;
                }
                if let Ok(meta) = std::fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    symlink_hops += 1;
                    if symlink_hops > 40 {
                        return true;
                    }
                    let Ok(target) = std::fs::read_link(&cur) else {
                        return true;
                    };
                    if is_magic_fs_path(&target)
                        || is_magic_fs_path(&normalize_lexical_path(&target))
                    {
                        return true;
                    }
                    if target.is_absolute() {
                        cur.clear();
                    } else {
                        cur.pop();
                    }
                    let target_parts: Vec<PathBuf> = target
                        .components()
                        .map(|c| PathBuf::from(c.as_os_str()))
                        .collect();
                    for tp in target_parts.into_iter().rev() {
                        pending.push_front(tp);
                    }
                }
            }
        }
    }
    is_magic_fs_path(&cur)
}

pub(super) fn push_resolved_include_paths(
    git_dir: &Path,
    config_dir: &Path,
    raw_val: &str,
    include_paths: &mut Vec<PathBuf>,
    is_repo_local: bool,
    security_error: &mut Option<String>,
) {
    let c_str = raw_val.split('\0').next().unwrap_or(raw_val);
    for candidate_str in [
        c_str,
        trim_git_config_ws(c_str),
        c_str.trim_ascii(),
        raw_val.trim_matches(['\r', '\n']),
        trim_git_config_ws(raw_val),
        raw_val.trim_ascii(),
    ] {
        if candidate_str.is_empty() || candidate_str.contains('\0') {
            continue;
        }
        if let Some(rest) = candidate_str
            .strip_prefix("%(prefix)/")
            .or_else(|| candidate_str.strip_prefix("%(prefix)\\"))
        {
            if is_repo_local {
                if security_error.is_none() {
                    *security_error = Some(format!(
                        "Untrusted repository config contains unscannable '%(prefix)' include path '{candidate_str}'"
                    ));
                }
            } else {
                #[cfg(windows)]
                let rel_rest = rest.trim_start_matches(['/', '\\']);
                #[cfg(not(windows))]
                let rel_rest = rest.trim_start_matches('/');
                for prefix in git_install_prefixes() {
                    let p = prefix.join(latin1_to_path_buf(rel_rest));
                    if !include_paths.contains(&p) {
                        include_paths.push(p);
                    }
                }
            }
            continue;
        }
        if candidate_str.starts_with('~') {
            #[cfg(windows)]
            let tilde_rest = candidate_str
                .strip_prefix("~/")
                .or_else(|| candidate_str.strip_prefix("~\\"));
            #[cfg(not(windows))]
            let tilde_rest = candidate_str.strip_prefix("~/");

            if let Some(rest) = tilde_rest {
                // Strip any additional leading slashes (e.g. `~//sub/inc.cfg`) so
                // `PathBuf::join` never discards `$HOME` the way joining `"/sub"` does.
                #[cfg(windows)]
                let rel_rest = rest.trim_start_matches(['/', '\\']);
                #[cfg(not(windows))]
                let rel_rest = rest.trim_start_matches('/');
                if let Some(home) = std::env::var_os("HOME")
                    && Path::new(&home).is_absolute()
                {
                    let p = PathBuf::from(home).join(latin1_to_path_buf(rel_rest));
                    if is_repo_local && is_forbidden_magic_include_path(candidate_str, &p) {
                        if security_error.is_none() {
                            *security_error = Some(format!(
                                "Untrusted repository config contains forbidden procfs/fd include path '{candidate_str}'"
                            ));
                        }
                        continue;
                    }
                    if !include_paths.contains(&p) {
                        include_paths.push(p);
                    }
                } else if is_repo_local && security_error.is_none() {
                    *security_error = Some(format!(
                        "Untrusted repository config contains '~/' include path '{candidate_str}' while HOME is unset or relative"
                    ));
                }
            } else if is_repo_local && security_error.is_none() {
                *security_error = Some(format!(
                    "Untrusted repository config contains forbidden tilde-user include path '{candidate_str}'"
                ));
            }
            continue;
        }
        let candidate = latin1_to_path_buf(candidate_str);
        if candidate.is_absolute() {
            if is_repo_local && is_forbidden_magic_include_path(candidate_str, &candidate) {
                if security_error.is_none() {
                    *security_error = Some(format!(
                        "Untrusted repository config contains forbidden procfs/fd include path '{candidate_str}'"
                    ));
                }
                continue;
            }
            if !include_paths.contains(&candidate) {
                include_paths.push(candidate);
            }
        } else {
            // Git's config.c (`handle_path_include`) resolves relative `include.path`
            // values against the directory of the config file containing the directive.
            // We also resolve against `git_dir` as defense-in-depth.
            let from_config_dir = config_dir.join(&candidate);
            if is_repo_local && is_forbidden_magic_include_path(candidate_str, &from_config_dir) {
                if security_error.is_none() {
                    *security_error = Some(format!(
                        "Untrusted repository config contains forbidden procfs/fd include path '{candidate_str}'"
                    ));
                }
                continue;
            }
            if !include_paths.contains(&from_config_dir) {
                include_paths.push(from_config_dir.clone());
            }
            let from_git_dir = git_dir.join(&candidate);
            if from_git_dir != from_config_dir {
                if is_repo_local && is_forbidden_magic_include_path(candidate_str, &from_git_dir) {
                    if security_error.is_none() {
                        *security_error = Some(format!(
                            "Untrusted repository config contains forbidden procfs/fd include path '{candidate_str}'"
                        ));
                    }
                    continue;
                }
                if !include_paths.contains(&from_git_dir) {
                    include_paths.push(from_git_dir);
                }
            }
        }
    }
}

/// Returns candidate Git installation prefixes derived from both the raw `PATH` binary
/// location and its canonicalized target (handling symlink layouts such as
/// `/usr/bin/git -> /usr/libexec/git-core/git`).
pub(super) fn git_install_prefixes() -> Vec<PathBuf> {
    let mut prefixes = Vec::new();
    if let Ok(git_bin) = resolve_safe_git_binary() {
        let git_path = PathBuf::from(git_bin);
        if let Some(prefix) = git_path.parent().and_then(Path::parent) {
            prefixes.push(prefix.to_path_buf());
        }
        if let Ok(resolved_bin) = git_path.canonicalize()
            && let Some(prefix) = resolved_bin.parent().and_then(Path::parent)
        {
            let p = prefix.to_path_buf();
            if !prefixes.contains(&p) {
                prefixes.push(p);
            }
        }
    }
    prefixes
}
