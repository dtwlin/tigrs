// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Repository sanitization plan caching and hardened `safe_git_command` / `apply_untrusted_repo_env` builders.

use super::MAX_GIT_CONFIG_OVERRIDES;
use super::config_scanner::{ConfigSanitizationScanner, RepoSanitizationPlan};
use super::git_discovery::discover_git_metadata_dirs_with_watched;
use super::io_helpers::{
    MAX_CONFIG_FILE_BYTES, compute_files_metadata_fingerprint, compute_single_file_fingerprint,
    expand_with_precomposed_paths, racy_clean_cutoff, read_raw_latin1_checked,
    verify_regular_git_metadata_file,
};
use super::refs_and_objects::verify_config_refspec_value_nonblocking;
use super::worktree_guard::collect_worktree_gitattributes_and_nested_gits;
use std::path::{Path, PathBuf};
use tigrs_core::error::{Result, TigError};

/// Controls how much repository state is scanned and validated when building a
/// [`RepoSanitizationPlan`] for a hardened `git` subprocess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GitCommandScope {
    /// Read-only metadata/plumbing queries (`rev-parse`, `symbolic-ref`, `for-each-ref`,
    /// `stash list`, `log -g`, `rev-list --count`) that read only `.git` config, refs,
    /// reflogs, `.git/index`, and commit/tag objects — never the working tree, `.gitignore`,
    /// worktree `.gitattributes`, `.gitmodules`, submodules, or full `HEAD^{tree}` expansion.
    MetadataOnly,
    /// Full repository, working-tree, submodule, index, and `HEAD^{tree}` sanitization
    /// (used by public [`safe_git_command`], [`apply_untrusted_repo_env`], and commands that
    /// touch the worktree, diffs, status, staging, blame, or grep).
    Full,
}

/// Builds an uncached [`RepoSanitizationPlan`] for `work_dir` at the requested `scope`,
/// returning both the plan and the pre-read per-file fingerprints used to reject concurrent
/// scan races.
pub(super) fn build_repo_config_sanitization_with_pre_reads(
    work_dir: &Path,
    scope: GitCommandScope,
) -> Result<(RepoSanitizationPlan, Vec<(PathBuf, u64)>)> {
    let mut scanner = ConfigSanitizationScanner::default();
    let meta = discover_git_metadata_dirs_with_watched(work_dir, &mut scanner.security_error);
    let canonical_work_dir = work_dir
        .canonicalize()
        .unwrap_or_else(|_| work_dir.to_path_buf());
    let effective_wt_root = meta.repo_worktree_root.clone().or_else(|| {
        if meta.work_dir_is_valid_bare {
            return None;
        }
        let wt_git = meta.dirs.last()?;
        let parent = wt_git.parent()?;
        let wt_git_canon = wt_git.canonicalize().unwrap_or_else(|_| wt_git.clone());
        let parent_canon = parent
            .canonicalize()
            .unwrap_or_else(|_| parent.to_path_buf());
        if wt_git.file_name() == Some(std::ffi::OsStr::new(".git"))
            && wt_git != work_dir
            && wt_git_canon != canonical_work_dir
            && (work_dir.starts_with(parent) || canonical_work_dir.starts_with(&parent_canon))
        {
            Some(parent.to_path_buf())
        } else {
            None
        }
    });
    scanner.watched_files.extend(meta.watched);
    scanner.pre_read_fingerprints.extend(meta.pre_reads);
    scanner.repo_worktree_root.clone_from(&effective_wt_root);
    // Harvest user-global and system `filter.*`/`diff.*`/`merge.*`/`hook.*` driver names and
    // `safe.directory` entries first so locked plumbing probes honor the user's explicit
    // `safe.directory` trust and neutralize global drivers.
    if !scanner.override_budget_exceeded && scanner.security_error.is_none() {
        scanner.scan_global_and_system_drivers(work_dir);
    }
    let primary_dir = meta.primary_repo_dir.or_else(|| meta.dirs.first().cloned());
    let primary_canon = primary_dir.as_ref().map(|p| {
        p.canonicalize()
            .unwrap_or_else(|_| super::paths::normalize_lexical_path(p))
    });
    let worktree_base = meta.dirs.last().cloned();
    let mut scan_dirs = expand_with_precomposed_paths(&meta.dirs);
    scan_dirs.sort_by_key(|dir| {
        let dir_canon = dir
            .canonicalize()
            .unwrap_or_else(|_| super::paths::normalize_lexical_path(dir));
        usize::from(primary_canon.as_ref() != Some(&dir_canon))
    });
    for git_dir in scan_dirs {
        if scanner.override_budget_exceeded || scanner.security_error.is_some() {
            break;
        }
        let wt_base = worktree_base.as_deref().unwrap_or(git_dir.as_path());
        let dir_canon = git_dir
            .canonicalize()
            .unwrap_or_else(|_| super::paths::normalize_lexical_path(&git_dir));
        let allow_repo_format = primary_canon.as_ref() == Some(&dir_canon);
        scanner.scan_git_dir(&git_dir, wt_base, allow_repo_format, false);
        if scope == GitCommandScope::Full {
            scanner.scan_modules_dir(&git_dir.join("modules"), 0);
        }
    }
    if !scanner.override_budget_exceeded
        && scanner.security_error.is_none()
        && let Some(ref wt_root) = effective_wt_root
    {
        if scope == GitCommandScope::Full {
            scanner.scan_gitmodules_file(&work_dir.join(".gitmodules"));
            if wt_root != work_dir {
                scanner.scan_gitmodules_file(&wt_root.join(".gitmodules"));
            }
        }
        let mut mm_roots = vec![work_dir.to_path_buf()];
        if wt_root != work_dir {
            mm_roots.push(wt_root.clone());
        }
        for root in expand_with_precomposed_paths(&mm_roots) {
            let mm_path = root.join(".mailmap");
            scanner.record_watched_pre_read(mm_path.clone());
            if let Err(msg) =
                verify_regular_git_metadata_file(&mm_path, Some(MAX_CONFIG_FILE_BYTES))
            {
                scanner.security_error = Some(msg);
                break;
            }
        }
    }
    if !scanner.override_budget_exceeded
        && scanner.security_error.is_none()
        && let Some(ref active_git_dir) = worktree_base
    {
        let active_common = primary_dir.as_deref().unwrap_or(active_git_dir.as_path());
        for ref_target in &scanner.config_ref_targets {
            if let Err(msg) =
                verify_config_refspec_value_nonblocking(ref_target, active_git_dir, active_common)
            {
                scanner.security_error = Some(msg);
                break;
            }
        }
        if scanner.security_error.is_none() {
            match scope {
                GitCommandScope::Full => {
                    let wt_roots = if let Some(ref active_wt_root) = effective_wt_root {
                        if active_wt_root == work_dir {
                            vec![active_wt_root.clone()]
                        } else {
                            vec![active_wt_root.clone(), work_dir.to_path_buf()]
                        }
                    } else {
                        Vec::new()
                    };
                    scanner.scan_index_and_head_submodules(
                        active_git_dir,
                        active_common,
                        &wt_roots,
                        0,
                    );
                }
                GitCommandScope::MetadataOnly => {
                    let _ = scanner.verify_active_git_dir_metadata(active_git_dir, active_common);
                }
            }
        }
    }
    if scope == GitCommandScope::Full
        && !scanner.override_budget_exceeded
        && scanner.security_error.is_none()
        && let Some(ref active_wt_root) = effective_wt_root
    {
        let mut attr_files = Vec::new();
        let mut gitignore_files = Vec::new();
        let mut nested_gits = Vec::new();
        for scan_root in expand_with_precomposed_paths(std::slice::from_ref(active_wt_root)) {
            if let Err(msg) = collect_worktree_gitattributes_and_nested_gits(
                &scan_root,
                &mut attr_files,
                &mut gitignore_files,
                &mut nested_gits,
            ) {
                scanner.security_error = Some(msg);
                break;
            }
        }
        if scanner.security_error.is_none() && work_dir != active_wt_root.as_path() {
            for scan_root in expand_with_precomposed_paths(&[work_dir.to_path_buf()]) {
                if let Err(msg) = collect_worktree_gitattributes_and_nested_gits(
                    &scan_root,
                    &mut attr_files,
                    &mut gitignore_files,
                    &mut nested_gits,
                ) {
                    scanner.security_error = Some(msg);
                    break;
                }
            }
        }
        for gi_file in gitignore_files {
            if scanner.override_budget_exceeded || scanner.security_error.is_some() {
                break;
            }
            scanner.record_watched_pre_read(gi_file.clone());
            if let Err(msg) =
                verify_regular_git_metadata_file(&gi_file, Some(MAX_CONFIG_FILE_BYTES))
            {
                scanner.security_error = Some(msg);
                break;
            }
        }
        for (sub_wt, sub_dot_git) in nested_gits {
            if scanner.override_budget_exceeded || scanner.security_error.is_some() {
                break;
            }
            scanner.scan_nested_git_entry(&sub_dot_git, &sub_wt, 0);
        }
        let mut drain_round = 0usize;
        while !scanner.submodule_gitdir_targets.is_empty()
            && !scanner.override_budget_exceeded
            && scanner.security_error.is_none()
        {
            drain_round += 1;
            if drain_round > 8 {
                scanner.security_error = Some(
                    "Untrusted repository exceeds maximum safe nested submodule depth (8)"
                        .to_string(),
                );
                break;
            }
            let pending = std::mem::take(&mut scanner.submodule_gitdir_targets);
            for (gd_path, base_wt) in pending {
                if scanner.override_budget_exceeded || scanner.security_error.is_some() {
                    break;
                }
                scanner.scan_nested_git_entry(&gd_path, &base_wt, drain_round);
            }
        }
        for wt_attrs in attr_files {
            if scanner.override_budget_exceeded || scanner.security_error.is_some() {
                break;
            }
            scanner.record_watched_pre_read(wt_attrs.clone());
            match read_raw_latin1_checked(&wt_attrs) {
                Ok(Some(content)) => {
                    for line in content.lines() {
                        if scanner.check_override_budget() {
                            break;
                        }
                        scanner.extract_attribute_drivers_from_line(line);
                    }
                }
                Err(msg) => {
                    if scanner.security_error.is_none() {
                        scanner.security_error = Some(msg);
                    }
                    break;
                }
                Ok(None) => {}
            }
        }
    }
    let pin_root = meta.repo_worktree_root.as_deref().unwrap_or(work_dir);
    scanner.into_plan(
        pin_root,
        meta.work_dir_has_valid_dot_git,
        meta.work_dir_is_valid_bare,
    )
}

/// Builds an uncached full-scope [`RepoSanitizationPlan`] for `work_dir`.
#[cfg(test)]
pub(super) fn build_repo_config_sanitization(work_dir: &Path) -> Result<RepoSanitizationPlan> {
    build_repo_config_sanitization_with_pre_reads(work_dir, GitCommandScope::Full)
        .map(|(plan, _)| plan)
}

/// Scans `git_dir`, `common_dir`, and all recursive `[include]` / `[includeIf]` directives
/// up to depth 16, returning every resolved `core.worktree` path.
///
/// Fails closed with [`TigError::Security`] if the repository configuration contains an
/// unscannable include path, special device/oversized config file, or exceeds the override cap.
pub(crate) fn collect_core_worktree_targets(
    git_dir: &Path,
    common_dir: &Path,
) -> Result<Vec<PathBuf>> {
    if common_dir != git_dir {
        // For linked worktrees, Git ignores `core.worktree` in `common_dir/config` and never
        // reads `common_dir/config.worktree`; only `<git_dir>/config` / `<git_dir>/config.worktree`
        // can specify an active `core.worktree` for this linked worktree. Still scan `common_dir`
        // so unscannable includes, special devices, procfs paths, or budget overflows fail closed.
        let mut common_scanner = ConfigSanitizationScanner::default();
        common_scanner.scan_git_dir(common_dir, common_dir, true, false);
        if let Some(msg) = common_scanner.security_error {
            return Err(TigError::Security(msg));
        }
        if common_scanner.override_budget_exceeded {
            return Err(TigError::Security(format!(
                "Repository configuration exceeds maximum safe Git config override cap ({MAX_GIT_CONFIG_OVERRIDES})"
            )));
        }
    }
    let mut scanner = ConfigSanitizationScanner::default();
    scanner.scan_git_dir(git_dir, git_dir, common_dir == git_dir, false);
    if let Some(msg) = scanner.security_error {
        return Err(TigError::Security(msg));
    }
    if scanner.override_budget_exceeded {
        return Err(TigError::Security(format!(
            "Repository configuration exceeds maximum safe Git config override cap ({MAX_GIT_CONFIG_OVERRIDES})"
        )));
    }
    Ok(scanner.core_worktree_targets)
}

/// Returns a cached [`RepoSanitizationPlan`] for `scope` if the metadata fingerprint of all
/// watched repository files matches, or rebuilds and updates the cache.
///
/// A cached [`GitCommandScope::Full`] plan is a strict superset of [`GitCommandScope::MetadataOnly`]
/// and may satisfy metadata-only lookups; a cached metadata-only plan never satisfies a full-scope
/// lookup. All filesystem `stat` calls and config scans execute outside the `PLAN_CACHE` lock.
pub(super) fn get_or_build_repo_sanitization_plan_scoped(
    work_dir: &Path,
    scope: GitCommandScope,
) -> Result<std::sync::Arc<RepoSanitizationPlan>> {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex, OnceLock};

    #[derive(Clone, PartialEq, Eq)]
    struct CacheKey {
        canonical_dir: PathBuf,
        scope: GitCommandScope,
        git_config_global: Option<std::ffi::OsString>,
        git_config_system: Option<std::ffi::OsString>,
        git_config_nosystem: Option<std::ffi::OsString>,
        xdg_config_home: Option<std::ffi::OsString>,
        home: Option<std::ffi::OsString>,
    }
    type CacheEntry = (CacheKey, u64, Arc<RepoSanitizationPlan>);
    static PLAN_CACHE: OnceLock<Mutex<VecDeque<CacheEntry>>> = OnceLock::new();
    let cache_mutex = PLAN_CACHE.get_or_init(|| Mutex::new(VecDeque::with_capacity(16)));
    let canonical_dir = work_dir
        .canonicalize()
        .unwrap_or_else(|_| work_dir.to_path_buf());
    let canonical_key = CacheKey {
        canonical_dir: canonical_dir.clone(),
        scope,
        git_config_global: std::env::var_os("GIT_CONFIG_GLOBAL"),
        git_config_system: std::env::var_os("GIT_CONFIG_SYSTEM"),
        git_config_nosystem: std::env::var_os("GIT_CONFIG_NOSYSTEM"),
        xdg_config_home: std::env::var_os("XDG_CONFIG_HOME"),
        home: std::env::var_os("HOME"),
    };
    let full_superset_key = (scope == GitCommandScope::MetadataOnly).then(|| CacheKey {
        scope: GitCommandScope::Full,
        ..canonical_key.clone()
    });
    let metadata_subset_key = (scope == GitCommandScope::Full).then(|| CacheKey {
        scope: GitCommandScope::MetadataOnly,
        ..canonical_key.clone()
    });

    // Collect exact match plus (for `MetadataOnly`) any `Full` superset entry so a stale
    // `MetadataOnly` entry never masks a fresh `Full` entry cached for the same repo.
    let cached_candidates: Vec<(u64, Arc<RepoSanitizationPlan>)> = cache_mutex
        .lock()
        .ok()
        .map(|guard| {
            let mut hits = Vec::with_capacity(2);
            if let Some((_, hash, plan)) = guard.iter().find(|(key, _, _)| key == &canonical_key) {
                hits.push((*hash, Arc::clone(plan)));
            }
            if let Some(ref full_key) = full_superset_key
                && let Some((_, hash, plan)) = guard.iter().find(|(key, _, _)| key == full_key)
            {
                hits.push((*hash, Arc::clone(plan)));
            }
            hits
        })
        .unwrap_or_default();

    for (cached_hash, cached_plan) in cached_candidates {
        let current_hash = compute_files_metadata_fingerprint(&cached_plan.watched_files);
        if cached_hash == current_hash {
            return Ok(cached_plan);
        }
    }

    let (raw_plan, pre_reads) =
        build_repo_config_sanitization_with_pre_reads(&canonical_dir, scope)?;
    let plan = Arc::new(raw_plan);

    // Reject caching if any watched file mutated between its pre-read stat and scan completion.
    let cutoff = racy_clean_cutoff();
    let scan_stable = pre_reads
        .iter()
        .all(|(p, pre_fp)| compute_single_file_fingerprint(p, cutoff) == *pre_fp);
    if scan_stable {
        let fingerprint = compute_files_metadata_fingerprint(&plan.watched_files);
        if let Ok(mut guard) = cache_mutex.lock() {
            guard.retain(|(key, _, _)| {
                key != &canonical_key
                    && metadata_subset_key
                        .as_ref()
                        .is_none_or(|sub_key| key != sub_key)
            });
            if guard.len() >= 16 {
                guard.pop_front();
            }
            guard.push_back((canonical_key, fingerprint, Arc::clone(&plan)));
        }
    }

    Ok(plan)
}

#[cfg(test)]
pub(super) fn get_or_build_repo_sanitization_plan(
    work_dir: &Path,
) -> Result<std::sync::Arc<RepoSanitizationPlan>> {
    get_or_build_repo_sanitization_plan_scoped(work_dir, GitCommandScope::Full)
}

/// Strips relative or empty segments (such as `.` or `""`) from `PATH` on `cmd` so an
/// untrusted repository containing `./git-remote-ssh`, `./git-remote-git`, or `./git` can
/// never hijack executable lookups when `current_dir` is inside the repository.
pub(super) fn sanitize_path_env(cmd: &mut std::process::Command) {
    if let Some(raw_path) = std::env::var_os("PATH") {
        let mut had_relative = false;
        let mut abs_dirs = Vec::new();
        for dir in std::env::split_paths(&raw_path) {
            if dir.is_absolute() {
                abs_dirs.push(dir);
            } else {
                had_relative = true;
            }
        }
        if had_relative {
            if abs_dirs.is_empty() {
                cmd.env("PATH", "/usr/bin:/bin");
            } else if let Ok(joined) = std::env::join_paths(abs_dirs) {
                cmd.env("PATH", joined);
            }
        }
    }
}

/// Removes inherited `GIT_CONFIG_KEY_*` and `GIT_CONFIG_VALUE_*` variables from `cmd`
/// so parent process or nested-shell overrides cannot leak into or break the child's
/// `GIT_CONFIG_COUNT` array.
pub(super) fn clear_inherited_git_config_env(cmd: &mut std::process::Command) {
    cmd.env_remove("GIT_CONFIG")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT");
    for (k, _) in std::env::vars_os() {
        let lossy = k.to_string_lossy();
        if lossy.starts_with("GIT_CONFIG_KEY_") || lossy.starts_with("GIT_CONFIG_VALUE_") {
            cmd.env_remove(&k);
        }
    }
}

/// Probes whether `git_bin` supports `GIT_CONFIG_COUNT` environment configuration (Git >= 2.32).
///
/// Runs in `/` with `GIT_DIR=/dev/null`, `GIT_CONFIG_GLOBAL=/dev/null`, and
/// `GIT_CONFIG_NOSYSTEM=1` so the probe never reads any repository-local configuration.
pub(super) fn probe_git_config_count_support_with(
    git_bin: &std::ffi::OsStr,
) -> std::result::Result<(), String> {
    let mut cmd = std::process::Command::new(git_bin);
    #[cfg(unix)]
    cmd.current_dir("/");
    clear_inherited_git_config_env(&mut cmd);
    let output = cmd
        .stdin(std::process::Stdio::null())
        .env_remove("GIT_CONFIG_SYSTEM")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_DIR", "/dev/null")
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "tigrs.probe")
        .env("GIT_CONFIG_VALUE_0", "ok")
        .args(["config", "--get", "tigrs.probe"])
        .output()
        .map_err(|e| {
            format!(
                "Failed to execute git while checking GIT_CONFIG_COUNT support (Git >= 2.32 required): {e}"
            )
        })?;
    if output.status.success() && output.stdout.trim_ascii() == b"ok" {
        Ok(())
    } else {
        Err(
            "Git >= 2.32 is required (installed git does not support GIT_CONFIG_COUNT environment configuration)"
                .to_string(),
        )
    }
}

/// Lazily probes and caches verified `git_bin` binaries that support `GIT_CONFIG_COUNT`
/// (Git >= 2.32). Failures are never cached so transient spawn errors cannot permanently
/// poison subsequent subprocesses.
pub(super) fn ensure_git_config_count_supported(git_bin: &std::ffi::OsStr) -> Result<()> {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};

    static GIT_CONFIG_COUNT_PROBE: OnceLock<Mutex<HashSet<std::ffi::OsString>>> = OnceLock::new();
    let verified = GIT_CONFIG_COUNT_PROBE.get_or_init(|| Mutex::new(HashSet::with_capacity(4)));
    if verified.lock().is_ok_and(|set| set.contains(git_bin)) {
        return Ok(());
    }

    probe_git_config_count_support_with(git_bin).map_err(TigError::Git)?;
    if let Ok(mut set) = verified.lock() {
        if set.len() >= 16 {
            set.clear();
        }
        set.insert(git_bin.to_os_string());
    }
    Ok(())
}

/// Injects config neutralization entries cleanly from slot 0 via `GIT_CONFIG_COUNT` /
/// `GIT_CONFIG_KEY_<N>` / `GIT_CONFIG_VALUE_<N>`, stripping legacy `GIT_CONFIG_PARAMETERS`,
/// `GIT_CONFIG`, and any inherited `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` slots, and
/// enforcing [`MAX_GIT_CONFIG_OVERRIDES`].
pub(super) fn apply_env_config_overrides(
    cmd: &mut std::process::Command,
    pairs: &[(std::ffi::OsString, std::ffi::OsString)],
    editor_value: &str,
    force_disable_all_protocols: bool,
) -> Result<()> {
    clear_inherited_git_config_env(cmd);

    let extra_slots = if force_disable_all_protocols { 3 } else { 2 };
    let total_count = pairs.len().checked_add(extra_slots).ok_or_else(|| {
        TigError::Security(format!(
            "Git config override count overflow (max {MAX_GIT_CONFIG_OVERRIDES})"
        ))
    })?;
    if total_count > MAX_GIT_CONFIG_OVERRIDES {
        return Err(TigError::Security(format!(
            "Git config override count ({total_count}) exceeds maximum safe cap ({MAX_GIT_CONFIG_OVERRIDES})"
        )));
    }

    let mut idx = 0usize;
    for (key, value) in pairs {
        cmd.env(format!("GIT_CONFIG_KEY_{idx}"), key);
        cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), value);
        idx += 1;
    }
    for editor_key in ["core.editor", "sequence.editor"] {
        cmd.env(format!("GIT_CONFIG_KEY_{idx}"), editor_key);
        cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), editor_value);
        idx += 1;
    }
    if force_disable_all_protocols {
        cmd.env(format!("GIT_CONFIG_KEY_{idx}"), "protocol.allow");
        cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), "never");
        idx += 1;
    }
    cmd.env("GIT_CONFIG_COUNT", idx.to_string());
    Ok(())
}

/// Injects repository-sanitization environment variables (`GIT_CONFIG_COUNT`,
/// `GIT_CONFIG_KEY_<N>`, `GIT_CONFIG_VALUE_<N>`, `GIT_ATTR_SOURCE`, `GIT_EDITOR`,
/// `GIT_LITERAL_PATHSPECS`, `GIT_WORK_TREE`, etc.) into `cmd` and strips
/// `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG`, and inherited `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*`
/// so that any `git` process spawned directly or via a shell in an untrusted repository cannot
/// execute repository-local hooks, `fsmonitor`, `filter`/`diff`/`merge` drivers, GPG programs,
/// repository-defined `core.editor` / `sequence.editor`, `core.worktree` escapes, or pathspec
/// magic injections.
///
/// # Errors
///
/// Returns [`TigError::Git`] if no executable `git` binary is found in any absolute `PATH`
/// directory or if the installed `git` binary does not support `GIT_CONFIG_COUNT` (Git >= 2.32
/// required), or [`TigError::Security`] if the repository exceeds [`MAX_GIT_CONFIG_OVERRIDES`]
/// or contains an unscannable config include / special device file.
/// Strips ambient repository-location environment variables so Tier-2 `git` subprocesses
/// always target the exact repository discovered from `work_dir` by Tier-1 `gix` (preventing
/// split-brain reads and cross-repository index corruption when invoked from Git hooks,
/// `git rebase -x`, `git submodule foreach`, or shells exporting `GIT_DIR` / `GIT_INDEX_FILE`).
fn strip_ambient_git_repo_env(cmd: &mut std::process::Command) {
    cmd.env_remove("GIT_DIR")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_SHALLOW_FILE")
        .env_remove("GIT_NAMESPACE")
        .env_remove("GIT_REPLACE_REF_BASE")
        .env_remove("GIT_CEILING_DIRECTORIES")
        .env_remove("GIT_GLOB_PATHSPECS")
        .env_remove("GIT_NOGLOB_PATHSPECS")
        .env_remove("GIT_ICASE_PATHSPECS");
}

/// Applies untrusted-repository Git environment sanitization to an arbitrary user-supplied
/// interactive command (`:!`, `:+`, `@`, or `$EDITOR`) running in `work_dir`.
pub fn apply_untrusted_repo_env(cmd: &mut std::process::Command, work_dir: &Path) -> Result<()> {
    let git_bin = resolve_safe_git_binary()?;
    ensure_git_config_count_supported(&git_bin)?;
    let plan = get_or_build_repo_sanitization_plan_scoped(work_dir, GitCommandScope::Full)?;
    let trusted_editor = std::env::var("GIT_EDITOR")
        .or_else(|_| std::env::var("VISUAL"))
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| "vi".to_string());

    sanitize_path_env(cmd);
    strip_ambient_git_repo_env(cmd);
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env(
            "GIT_GRAFT_FILE",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_PROTOCOL_FROM_USER", "0")
        .env("GIT_ATTR_SOURCE", plan.empty_tree_hash)
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env("GIT_PROXY_COMMAND", "/bin/false")
        .env("GIT_EDITOR", &trusted_editor);

    if plan.disable_transport_protocols {
        cmd.env("GIT_ALLOW_PROTOCOL", "");
    } else {
        // Restrict handover transports to standard network protocols only, blocking `file://`,
        // local bare-repository paths (`./evil.git` hooks), `ext::`, `fd::`, and arbitrary
        // `git-remote-*` helpers even if repo/user config sets `protocol.allow=always`.
        cmd.env("GIT_ALLOW_PROTOCOL", "http:https:ssh:git");
    }

    if let Some(ref wt) = plan.pin_work_tree {
        cmd.env("GIT_WORK_TREE", wt);
    } else {
        cmd.env_remove("GIT_WORK_TREE");
        if plan.work_dir_is_valid_bare {
            cmd.env("GIT_DIR", work_dir);
        }
    }

    apply_env_config_overrides(cmd, &plan.env_config_pairs, &trusted_editor, false)
}

pub(super) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    true
}

/// Resolves the `git` binary by walking only absolute directories in `PATH` (skipping `.`
/// and empty segments so a hostile repository containing `./git` cannot hijack `execvp`
/// when `current_dir(work_dir)` is set). Never falls back to a bare `"git"` lookup.
pub(super) fn resolve_safe_git_binary_from_path(
    path_os: Option<&std::ffi::OsStr>,
) -> Result<std::ffi::OsString> {
    if let Some(path_val) = path_os {
        for dir in std::env::split_paths(path_val) {
            if !dir.is_absolute() {
                continue;
            }
            let candidate = dir.join("git");
            if is_executable_file(&candidate) {
                return Ok(candidate.into_os_string());
            }
        }
    } else {
        for fallback in [
            "/usr/bin/git",
            "/usr/local/bin/git",
            "/opt/homebrew/bin/git",
        ] {
            let candidate = Path::new(fallback);
            if is_executable_file(candidate) {
                return Ok(candidate.as_os_str().to_os_string());
            }
        }
    }
    Err(TigError::Git(
        "Could not locate an executable 'git' binary in any absolute PATH directory".to_string(),
    ))
}

pub(super) fn resolve_safe_git_binary() -> Result<std::ffi::OsString> {
    resolve_safe_git_binary_from_path(std::env::var_os("PATH").as_deref())
}

fn build_hardened_git_command(
    work_dir: &Path,
    scope: GitCommandScope,
) -> Result<std::process::Command> {
    let git_bin = resolve_safe_git_binary()?;
    ensure_git_config_count_supported(&git_bin)?;
    let plan = get_or_build_repo_sanitization_plan_scoped(work_dir, scope)?;
    let mut cmd = std::process::Command::new(git_bin);
    sanitize_path_env(&mut cmd);
    strip_ambient_git_repo_env(&mut cmd);
    cmd.current_dir(work_dir)
        .stdin(std::process::Stdio::null())
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env(
            "GIT_GRAFT_FILE",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_PROTOCOL_FROM_USER", "0")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_ATTR_SOURCE", plan.empty_tree_hash)
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env("GIT_PROXY_COMMAND", "/bin/false")
        .env("GIT_EDITOR", "/bin/false")
        .args(["--no-optional-locks", "--literal-pathspecs"]);

    if let Some(ref wt) = plan.pin_work_tree {
        cmd.env("GIT_WORK_TREE", wt);
    } else {
        cmd.env_remove("GIT_WORK_TREE");
        if plan.work_dir_is_valid_bare {
            cmd.env("GIT_DIR", work_dir);
        }
    }

    apply_env_config_overrides(
        &mut cmd,
        &plan.env_config_pairs,
        "/bin/false",
        !plan.disable_transport_protocols,
    )?;

    Ok(cmd)
}

/// Creates a hardened `git` subprocess `Command` scoped to `work_dir`.
///
/// Explicitly disables repository-local `core.fsmonitor`, `core.hooksPath`, `diff.external`,
/// `core.attributesFile`, external protocol handlers, SSH commands, credential helpers,
/// neutralizes repository-local and user-global `filter`, `diff`, and `merge` drivers (including
/// those referenced in `$GIT_DIR/info/attributes` or containing `=` in subsection names)
/// exclusively via `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<N>` / `GIT_CONFIG_VALUE_<N>`, strips
/// `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG`, and inherited `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*`,
/// pins `GIT_WORK_TREE` and `core.worktree` to `work_dir` (or removes `GIT_WORK_TREE` for bare
/// repositories), forces literal pathspecs (`GIT_LITERAL_PATHSPECS=1`), and sets
/// `GIT_ATTR_SOURCE` to the hash-appropriate empty tree (`sha1` or `sha256`).
///
/// # Errors
///
/// Returns [`TigError::Git`] if no executable `git` binary is found in any absolute `PATH`
/// directory or if the installed `git` binary does not support `GIT_CONFIG_COUNT` (Git >= 2.32
/// required), or [`TigError::Security`] if the repository exceeds [`MAX_GIT_CONFIG_OVERRIDES`]
/// or contains an unscannable config include / special device file.
pub fn safe_git_command(work_dir: &Path) -> Result<std::process::Command> {
    build_hardened_git_command(work_dir, GitCommandScope::Full)
}

/// Creates a hardened `git` subprocess `Command` for read-only metadata/plumbing queries
/// (`rev-parse`, `symbolic-ref`, `for-each-ref`, `stash list`, `log -g`, `rev-list --count`)
/// that access only `.git` configuration, refs, reflogs, `.git/index`, and commit/tag objects.
///
/// Performs the full `.git/config` + `[include]` + global/system driver neutralization,
/// `.mailmap` check, config refspec check, and non-blocking `.git` metadata validation
/// (`HEAD`, `refs/**`, `logs/**`, `packed-refs`, `reftable/**`, `objects/pack/*`, `alternates`,
/// `index`, and `sharedindex.*` sparse-index trees), while intentionally skipping the
/// working-tree crawl (`.gitignore` / `.gitattributes` / nested `.git`), submodule probing, and
/// full `HEAD^{tree}` expansion that read-only metadata queries never read.
pub(crate) fn safe_git_command_metadata_only(work_dir: &Path) -> Result<std::process::Command> {
    build_hardened_git_command(work_dir, GitCommandScope::MetadataOnly)
}
