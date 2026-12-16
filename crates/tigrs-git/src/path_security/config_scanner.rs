// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Repository configuration sanitization scanner, driver harvesting, and `RepoSanitizationPlan` builder.

use super::MAX_GIT_CONFIG_OVERRIDES;
use super::git_discovery::{
    ConfigVisitKey, MAX_EXPANDED_CONFIG_BYTES, check_include_expansion_budget,
    git_install_prefixes, is_forbidden_magic_include_path, is_git_config_ws,
    push_resolved_include_paths, trim_git_config_ws,
};
use super::index_guard::parse_git_config_int;
use super::io_helpers::{
    ConfigReadOutcome, SHA1_EMPTY_TREE_HEX, SHA256_EMPTY_TREE_HEX, bytes_to_latin1,
    bytes_to_latin1_raw, compute_single_file_fingerprint, latin1_to_os_string, latin1_to_path_buf,
    racy_clean_cutoff, read_raw_bytes_checked, read_raw_latin1_checked,
};
use super::paths::normalize_lexical_path;
use std::path::{Path, PathBuf};
use tigrs_core::error::{Result, TigError};

/// Precomputed, immutable subprocess sanitization plan for a repository working directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RepoSanitizationPlan {
    /// Hash-appropriate empty tree object ID (`SHA1_EMPTY_TREE_HEX` or `SHA256_EMPTY_TREE_HEX`).
    pub empty_tree_hash: &'static str,
    /// Trusted worktree directory to pin via `GIT_WORK_TREE` and `core.worktree` when non-bare
    /// or when repository configuration attempts to override `core.worktree`.
    pub pin_work_tree: Option<PathBuf>,
    /// True when `work_dir` itself is a validated bare repository (so `GIT_DIR = work_dir`
    /// should be exported when `GIT_DIR` is unset and `pin_work_tree` is `None`).
    pub work_dir_is_valid_bare: bool,
    /// True when repository-local config defines first-writer-wins `remote.<name>.uploadpack`
    /// or `remote.<name>.receivepack`, requiring `GIT_ALLOW_PROTOCOL=""` + `protocol.allow=never`.
    pub disable_transport_protocols: bool,
    /// All `core.worktree` target paths discovered across `.git/config`, `config.worktree`,
    /// and recursive `[include]` / `[includeIf]` directives.
    pub core_worktree_targets: Vec<PathBuf>,
    /// Full `(key, value)` pairs injected via `GIT_CONFIG_KEY_<N>` / `GIT_CONFIG_VALUE_<N>`.
    pub env_config_pairs: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    /// Canonical list of config and attribute file paths inspected while building this plan.
    pub watched_files: Vec<PathBuf>,
}

pub(super) const LOCAL_EXCLUDES_FILE: u16 = 1 << 0;
pub(super) const LOCAL_BLAME_IGNORE_REVS_FILE: u16 = 1 << 1;
pub(super) const LOCAL_MAILMAP_FILE: u16 = 1 << 2;
pub(super) const LOCAL_DIFF_ORDER_FILE: u16 = 1 << 3;
pub(super) const LOCAL_REMOTE_PACK_COMMAND: u16 = 1 << 4;
pub(super) const LOCAL_HTTP_SSL_VERIFY: u16 = 1 << 5;
pub(super) const LOCAL_COMMIT_TEMPLATE: u16 = 1 << 6;
pub(super) const LOCAL_FORMAT_SIGNATURE_FILE: u16 = 1 << 7;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ConfigStreamMode {
    RepoLocal { is_nested_submodule: bool },
    GlobalOrSystem,
    GitmodulesOnly,
}

/// Parsed configuration file retained by [`ConfigSanitizationScanner`] with explicit
/// provenance flags so callers cannot conflate `allow_repo_format` and `in_include_if`.
pub(super) struct ScannedConfigFile {
    pub(super) worktree_base_dir: PathBuf,
    pub(super) file: gix::config::File,
    pub(super) allow_repo_format: bool,
    pub(super) in_include_if: bool,
    pub(super) is_nested_submodule: bool,
}

/// Stateful accumulator that discovers `filter`, `diff`, and `merge` drivers and object
/// format settings across repository config files, `[include]` chains, and `info/attributes`.
#[derive(Default)]
pub(super) struct ConfigSanitizationScanner {
    pub(super) visited_configs: std::collections::BTreeSet<(PathBuf, PathBuf)>,
    pub(super) visited_global_configs: std::collections::BTreeSet<(PathBuf, PathBuf)>,
    pub(super) include_edges: std::collections::BTreeMap<ConfigVisitKey, Vec<ConfigVisitKey>>,
    pub(super) include_node_bytes: std::collections::BTreeMap<ConfigVisitKey, u64>,
    pub(super) visited_nested_git_dirs: std::collections::BTreeSet<PathBuf>,
    pub(super) visited_nested_gitdir_worktrees: std::collections::BTreeSet<(PathBuf, PathBuf)>,
    pub(super) watched_files: Vec<PathBuf>,
    pub(super) pre_read_fingerprints: Vec<(PathBuf, u64)>,
    pub(super) config_files: Vec<ScannedConfigFile>,
    pub(super) repo_worktree_root: Option<PathBuf>,
    pub(super) user_safe_directories: Vec<String>,
    pub(super) repo_format_version: Option<u32>,
    pub(super) is_sha256: bool,
    pub(super) has_core_worktree: bool,
    pub(super) local_path_override_flags: u16,
    pub(super) override_budget_exceeded: bool,
    pub(super) security_error: Option<String>,
    pub(super) core_worktree_targets: Vec<PathBuf>,
    pub(super) core_worktree_targets_set: std::collections::BTreeSet<PathBuf>,
    pub(super) nested_worktree_targets:
        std::collections::HashMap<PathBuf, std::collections::BTreeSet<PathBuf>>,
    pub(super) total_nested_worktree_targets: usize,
    pub(super) nested_submodule_gitdir_rels:
        std::collections::HashMap<PathBuf, std::collections::BTreeSet<PathBuf>>,
    pub(super) submodule_gitdir_targets: Vec<(PathBuf, PathBuf)>,
    pub(super) submodule_gitdir_targets_set: std::collections::BTreeSet<(PathBuf, PathBuf)>,
    pub(super) total_include_resolutions: usize,
    pub(super) total_gitlinks_discovered: usize,
    pub(super) probe_deadline: Option<std::time::Instant>,
    pub(super) filter_drivers: std::collections::BTreeSet<String>,
    pub(super) diff_drivers: std::collections::BTreeSet<String>,
    pub(super) merge_drivers: std::collections::BTreeSet<String>,
    pub(super) alias_keys: std::collections::BTreeSet<String>,
    pub(super) alias_subsections: std::collections::BTreeSet<String>,
    pub(super) pager_keys: std::collections::BTreeSet<String>,
    pub(super) credential_urls: std::collections::BTreeSet<String>,
    pub(super) http_urls: std::collections::BTreeSet<String>,
    pub(super) http_ssl_verify_urls: std::collections::BTreeSet<String>,
    pub(super) protocol_names: std::collections::BTreeSet<String>,
    pub(super) remote_names: std::collections::BTreeSet<String>,
    pub(super) tool_names: std::collections::BTreeSet<String>,
    pub(super) trailer_names: std::collections::BTreeSet<String>,
    pub(super) browser_names: std::collections::BTreeSet<String>,
    pub(super) tar_formats: std::collections::BTreeSet<String>,
    pub(super) sendemail_identities: std::collections::BTreeSet<String>,
    pub(super) submodule_names: std::collections::BTreeSet<String>,
    pub(super) hook_names: std::collections::BTreeSet<String>,
    pub(super) hook_events: std::collections::BTreeSet<String>,
    pub(super) hook_friendly_with_command: std::collections::BTreeSet<String>,
    pub(super) hook_friendly_with_event: std::collections::BTreeSet<String>,
    pub(super) hook_friendly_if_satisfied: std::collections::BTreeSet<String>,
    pub(super) config_ref_targets: std::collections::BTreeSet<String>,
    pub(super) visited_config_resets:
        std::collections::HashMap<(PathBuf, PathBuf), std::collections::BTreeSet<String>>,
}

/// All 29 standard Git hook event names (`githooks(5)` as of Git 2.56).
pub(super) const KNOWN_GIT_HOOK_EVENTS: &[&str] = &[
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-checkout",
    "post-merge",
    "pre-push",
    "pre-receive",
    "update",
    "proc-receive",
    "post-receive",
    "post-update",
    "receive-report",
    "reference-transaction",
    "push-to-checkout",
    "pre-auto-gc",
    "post-rewrite",
    "sendemail-validate",
    "fsmonitor-watchman",
    "p4-changelist",
    "p4-prepare-changelist",
    "p4-post-changelist",
    "p4-pre-submit",
    "post-index-change",
];

/// Returns `true` if `name` matches any standard Git hook event name (`githooks(5)`).
pub(super) fn is_known_git_hook_event(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    KNOWN_GIT_HOOK_EVENTS.contains(&lower.as_str())
}

impl ConfigSanitizationScanner {
    /// Conservative estimate of `GIT_CONFIG_COUNT` entries accumulated so far, used to
    /// short-circuit hostile config/attribute bombs before exhausting memory.
    pub(super) fn record_config_ref_target(&mut self, val: String) {
        const MAX_CONFIG_REF_TARGETS: usize = 4_096;
        if self.config_ref_targets.contains(&val) {
            return;
        }
        if self.config_ref_targets.len() >= MAX_CONFIG_REF_TARGETS {
            if self.security_error.is_none() {
                self.security_error = Some(format!(
                    "Untrusted repository config exceeds maximum safe distinct branch/remote refspec count ({MAX_CONFIG_REF_TARGETS})"
                ));
            }
            return;
        }
        self.config_ref_targets.insert(val);
    }

    pub(super) fn estimated_override_count(&self) -> usize {
        // 83 static base + 51 empty-subsection + 29 known hook events + up to 2 worktree
        // + 2 editor + 7 conditional local path/http + 1 protocol.allow = 175.
        175usize
            .saturating_add(self.filter_drivers.len().saturating_mul(4))
            .saturating_add(self.diff_drivers.len().saturating_mul(3))
            .saturating_add(self.merge_drivers.len())
            .saturating_add(self.alias_keys.len())
            .saturating_add(self.alias_subsections.len())
            .saturating_add(self.pager_keys.len())
            .saturating_add(self.credential_urls.len())
            .saturating_add(self.http_urls.len().saturating_mul(13))
            .saturating_add(self.http_ssl_verify_urls.len())
            .saturating_add(self.protocol_names.len())
            .saturating_add(self.remote_names.len().saturating_mul(4))
            .saturating_add(self.tool_names.len().saturating_mul(7))
            .saturating_add(self.trailer_names.len().saturating_mul(2))
            .saturating_add(self.browser_names.len().saturating_mul(2))
            .saturating_add(self.tar_formats.len())
            .saturating_add(self.sendemail_identities.len().saturating_mul(5))
            .saturating_add(self.submodule_names.len().saturating_mul(2))
            .saturating_add(self.hook_names.len().saturating_mul(3))
            .saturating_add(self.hook_events.len())
    }

    pub(super) fn record_watched_pre_read(&mut self, path: PathBuf) {
        let fp = compute_single_file_fingerprint(&path, racy_clean_cutoff());
        self.pre_read_fingerprints.push((path.clone(), fp));
        self.watched_files.push(path);
    }

    pub(super) fn record_global_driver_section(
        &mut self,
        sec_part: &str,
        sub_raw: &str,
        sub_unescaped: &str,
        sub_git_header: &str,
    ) {
        if self.check_override_budget()
            || (sub_raw.is_empty() && sub_unescaped.is_empty() && sub_git_header.is_empty())
        {
            return;
        }
        let is_hook_section = sec_part.eq_ignore_ascii_case("hook");
        let target = if sec_part.eq_ignore_ascii_case("filter") {
            Some(&mut self.filter_drivers)
        } else if sec_part.eq_ignore_ascii_case("diff") {
            Some(&mut self.diff_drivers)
        } else if sec_part.eq_ignore_ascii_case("merge") {
            Some(&mut self.merge_drivers)
        } else if is_hook_section {
            Some(&mut self.hook_names)
        } else {
            None
        };
        if let Some(set) = target {
            for base_candidate in [sub_raw, sub_unescaped, sub_git_header] {
                let c_str = base_candidate.split('\0').next().unwrap_or(base_candidate);
                for candidate in [c_str, base_candidate] {
                    if !candidate.is_empty()
                        && !candidate.contains('\n')
                        && !candidate.contains('\r')
                        && !candidate.contains('\0')
                        && (!is_hook_section || !is_known_git_hook_event(candidate))
                    {
                        set.insert(candidate.to_string());
                        set.insert(candidate.to_ascii_lowercase());
                    }
                }
            }
        }
    }

    pub(super) fn check_override_budget(&mut self) -> bool {
        if self.override_budget_exceeded {
            return true;
        }
        if self.estimated_override_count() > MAX_GIT_CONFIG_OVERRIDES {
            self.override_budget_exceeded = true;
            return true;
        }
        false
    }

    pub(super) fn record_driver_section(
        &mut self,
        sec_part: &str,
        sub_raw: &str,
        sub_unescaped: &str,
        sub_git_header: &str,
    ) {
        if self.check_override_budget()
            || (sub_raw.is_empty() && sub_unescaped.is_empty() && sub_git_header.is_empty())
        {
            return;
        }
        let target = if sec_part.eq_ignore_ascii_case("filter") {
            Some(&mut self.filter_drivers)
        } else if sec_part.eq_ignore_ascii_case("diff") {
            Some(&mut self.diff_drivers)
        } else if sec_part.eq_ignore_ascii_case("merge") {
            Some(&mut self.merge_drivers)
        } else if sec_part.eq_ignore_ascii_case("credential") {
            Some(&mut self.credential_urls)
        } else if sec_part.eq_ignore_ascii_case("http") {
            Some(&mut self.http_urls)
        } else if sec_part.eq_ignore_ascii_case("protocol") {
            Some(&mut self.protocol_names)
        } else if sec_part.eq_ignore_ascii_case("alias") {
            Some(&mut self.alias_subsections)
        } else if sec_part.eq_ignore_ascii_case("remote") {
            Some(&mut self.remote_names)
        } else if sec_part.eq_ignore_ascii_case("difftool")
            || sec_part.eq_ignore_ascii_case("mergetool")
            || sec_part.eq_ignore_ascii_case("guitool")
            || sec_part.eq_ignore_ascii_case("man")
        {
            Some(&mut self.tool_names)
        } else if sec_part.eq_ignore_ascii_case("trailer") {
            Some(&mut self.trailer_names)
        } else if sec_part.eq_ignore_ascii_case("browser") {
            Some(&mut self.browser_names)
        } else if sec_part.eq_ignore_ascii_case("tar") {
            Some(&mut self.tar_formats)
        } else if sec_part.eq_ignore_ascii_case("sendemail") {
            Some(&mut self.sendemail_identities)
        } else if sec_part.eq_ignore_ascii_case("submodule") {
            Some(&mut self.submodule_names)
        } else if sec_part.eq_ignore_ascii_case("hook") {
            Some(&mut self.hook_names)
        } else {
            None
        };
        if let Some(set) = target {
            for base_candidate in [sub_raw, sub_unescaped, sub_git_header] {
                let c_str = base_candidate.split('\0').next().unwrap_or(base_candidate);
                for candidate in [c_str, base_candidate] {
                    if !candidate.is_empty()
                        && !candidate.contains('\n')
                        && !candidate.contains('\r')
                        && !candidate.contains('\0')
                    {
                        set.insert(candidate.to_string());
                        set.insert(candidate.to_ascii_lowercase());
                    }
                }
            }
        }
    }

    pub(super) fn ensure_probe_deadline(&mut self) -> std::time::Instant {
        *self
            .probe_deadline
            .get_or_insert_with(|| std::time::Instant::now() + std::time::Duration::from_secs(20))
    }

    pub(super) fn record_core_worktree_target(&mut self, worktree_base_dir: &Path, raw_val: &str) {
        const MAX_CORE_WORKTREE_TARGETS: usize = 256;
        self.has_core_worktree = true;
        let base = raw_val.split('\0').next().unwrap_or(raw_val);
        for c_str in [base, trim_git_config_ws(base), base.trim_ascii()] {
            if !c_str.is_empty() {
                let wt_path = latin1_to_path_buf(c_str);
                let resolved = if wt_path.is_absolute() {
                    wt_path
                } else {
                    worktree_base_dir.join(wt_path)
                };
                if is_forbidden_magic_include_path(c_str, &resolved) {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository config core.worktree '{c_str}' resolves through forbidden procfs/fd path"
                        ));
                    }
                    return;
                }
                if self.core_worktree_targets_set.insert(resolved.clone()) {
                    if self.core_worktree_targets.len() >= MAX_CORE_WORKTREE_TARGETS {
                        if self.security_error.is_none() {
                            self.security_error = Some(format!(
                                "Untrusted repository config exceeds maximum safe core.worktree target count ({MAX_CORE_WORKTREE_TARGETS})"
                            ));
                        }
                        return;
                    }
                    self.core_worktree_targets.push(resolved);
                }
            }
        }
    }

    /// Records `core.worktree` inside a nested submodule config (resolving relative paths
    /// against both `worktree_base_dir` and `git_dir` to handle nested linked worktrees).
    pub(super) fn record_nested_worktree_target(
        &mut self,
        git_dir: &Path,
        worktree_base_dir: &Path,
        raw_val: &str,
    ) {
        const MAX_NESTED_WORKTREE_TARGETS: usize = 1_024;
        let canon_gd = git_dir
            .canonicalize()
            .unwrap_or_else(|_| normalize_lexical_path(git_dir));
        let base = raw_val.split('\0').next().unwrap_or(raw_val);
        for c_str in [base, trim_git_config_ws(base), base.trim_ascii()] {
            if c_str.is_empty() {
                continue;
            }
            let wt_path = latin1_to_path_buf(c_str);
            let mut resolved_list = Vec::new();
            if wt_path.is_absolute() {
                resolved_list.push(wt_path);
            } else {
                resolved_list.push(git_dir.join(&wt_path));
                if worktree_base_dir != git_dir {
                    resolved_list.push(worktree_base_dir.join(&wt_path));
                }
            }
            for resolved in resolved_list {
                if is_forbidden_magic_include_path(c_str, &resolved) {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted nested repository config core.worktree '{c_str}' resolves through forbidden procfs/fd path"
                        ));
                    }
                    return;
                }
                let entry = self
                    .nested_worktree_targets
                    .entry(canon_gd.clone())
                    .or_default();
                if entry.insert(resolved) {
                    self.total_nested_worktree_targets += 1;
                    if self.total_nested_worktree_targets > MAX_NESTED_WORKTREE_TARGETS {
                        if self.security_error.is_none() {
                            self.security_error = Some(format!(
                                "Untrusted repository config exceeds maximum safe nested core.worktree count ({MAX_NESTED_WORKTREE_TARGETS})"
                            ));
                        }
                        return;
                    }
                }
            }
        }
    }

    pub(super) fn record_submodule_gitdir_target(
        &mut self,
        git_dir: &Path,
        worktree_base_dir: &Path,
        raw_val: &str,
        is_nested_submodule: bool,
    ) {
        const MAX_SUBMODULE_GITDIR_TARGETS: usize = 1_024;
        const MAX_NESTED_REL_GITDIRS: usize = 256;
        let canon_gd = if is_nested_submodule {
            Some(
                git_dir
                    .canonicalize()
                    .unwrap_or_else(|_| normalize_lexical_path(git_dir)),
            )
        } else {
            None
        };
        let base = raw_val.split('\0').next().unwrap_or(raw_val);
        for c_str in [base, trim_git_config_ws(base), base.trim_ascii()] {
            if c_str.is_empty() {
                continue;
            }
            let p = latin1_to_path_buf(c_str);
            let mut candidates: Vec<(PathBuf, PathBuf)> = Vec::new();
            if p.is_absolute() {
                candidates.push((p.clone(), p.parent().unwrap_or(git_dir).to_path_buf()));
            } else {
                if let Some(ref cgd) = canon_gd {
                    let rel_set = self
                        .nested_submodule_gitdir_rels
                        .entry(cgd.clone())
                        .or_default();
                    if rel_set.insert(p.clone()) && rel_set.len() > MAX_NESTED_REL_GITDIRS {
                        if self.security_error.is_none() {
                            self.security_error = Some(format!(
                                "Untrusted nested repository exceeds maximum safe submodule.*.gitdir count ({MAX_NESTED_REL_GITDIRS})"
                            ));
                        }
                        return;
                    }
                }
                // Git 2.56 (`extensions.submodulePathConfig`) resolves relative
                // `submodule.<name>.gitdir` paths against the repository worktree root; also
                // resolve against `git_dir` and `worktree_base_dir` as defense-in-depth.
                if let Some(ref repo_wt) = self.repo_worktree_root {
                    candidates.push((repo_wt.join(&p), repo_wt.clone()));
                }
                let gd_entry = (git_dir.join(&p), git_dir.to_path_buf());
                if !candidates.contains(&gd_entry) {
                    candidates.push(gd_entry);
                }
                let wt_entry = (worktree_base_dir.join(&p), worktree_base_dir.to_path_buf());
                if !candidates.contains(&wt_entry) {
                    candidates.push(wt_entry);
                }
            }
            for (resolved, base_dir) in candidates {
                if is_forbidden_magic_include_path(c_str, &resolved) {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository config submodule.*.gitdir '{c_str}' resolves through forbidden procfs/fd path"
                        ));
                    }
                    return;
                }
                let entry = (resolved, base_dir);
                if self.submodule_gitdir_targets_set.insert(entry.clone()) {
                    if self.submodule_gitdir_targets_set.len() > MAX_SUBMODULE_GITDIR_TARGETS {
                        if self.security_error.is_none() {
                            self.security_error = Some(format!(
                                "Untrusted repository config exceeds maximum safe submodule.*.gitdir target count ({MAX_SUBMODULE_GITDIR_TARGETS})"
                            ));
                        }
                        return;
                    }
                    self.submodule_gitdir_targets.push(entry);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn scan_git_config_stream(
        &mut self,
        git_dir: &Path,
        worktree_base_dir: &Path,
        config_dir: &Path,
        raw_content: &str,
        include_paths: &mut Vec<(PathBuf, bool)>,
        depth: usize,
        mode: ConfigStreamMode,
        allow_repo_format: bool,
        in_include_if: bool,
    ) -> std::collections::BTreeSet<String> {
        let is_repo_local = matches!(mode, ConfigStreamMode::RepoLocal { .. });
        let is_nested_submodule = matches!(
            mode,
            ConfigStreamMode::RepoLocal {
                is_nested_submodule: true
            }
        );
        let is_gitmodules_only = mode == ConfigStreamMode::GitmodulesOnly;
        let normalized = raw_content.replace("\r\n", "\n");
        let mut chars = normalized.chars().peekable();
        let mut in_include_section = false;
        let mut cur_include_is_if = false;
        let mut in_extensions_section = false;
        let mut in_core_section = false;
        let mut in_blame_section = false;
        let mut in_mailmap_section = false;
        let mut in_diff_section = false;
        let mut in_commit_section = false;
        let mut in_format_section = false;
        let mut in_safe_section = false;
        let mut in_alias_section = false;
        let mut in_pager_section = false;
        let mut in_gc_section = false;
        let mut in_remote_section = false;
        let mut in_branch_section = false;
        let mut in_url_section = false;
        let mut in_protocol_no_sub = false;
        let mut in_submodule_section = false;
        let mut in_http_section = false;
        let mut in_http_sub: Option<(String, String)> = None;
        let mut in_hook_no_sub = false;
        let mut in_hook_known_event: Option<String> = None;
        let mut in_hook_friendly: Option<String> = None;
        let mut file_hook_with_command: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut file_hook_with_event: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut file_net_resets: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();

        while let Some(&ch) = chars.peek() {
            if self.override_budget_exceeded || self.security_error.is_some() {
                break;
            }
            // 1. Skip leading Git config whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`)
            if is_git_config_ws(ch) {
                chars.next();
                continue;
            }
            // 2. Skip unquoted `#` or `;` comments to end of line
            if ch == '#' || ch == ';' {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
                continue;
            }
            // 3. Parse `[section "subsection"]` or `[section.subsection]` header
            if ch == '[' {
                chars.next(); // consume '['
                in_include_section = false;
                cur_include_is_if = false;
                in_extensions_section = false;
                in_core_section = false;
                in_blame_section = false;
                in_mailmap_section = false;
                in_diff_section = false;
                in_commit_section = false;
                in_format_section = false;
                in_safe_section = false;
                in_alias_section = false;
                in_pager_section = false;
                in_gc_section = false;
                in_remote_section = false;
                in_branch_section = false;
                in_url_section = false;
                in_protocol_no_sub = false;
                in_submodule_section = false;
                in_http_section = false;
                in_http_sub = None;
                in_hook_no_sub = false;
                in_hook_known_event = None;
                in_hook_friendly = None;

                let mut sec_name = String::new();
                let mut sub_raw = String::new();
                let mut sub_git_header = String::new();
                let mut has_sub = false;
                let mut in_quote = false;
                let mut in_dot_sub = false;
                let mut escaped = false;

                while let Some(c) = chars.next() {
                    if in_quote {
                        if escaped {
                            if c == '\n' {
                                escaped = false;
                                continue;
                            }
                            sub_raw.push('\\');
                            sub_raw.push(c);
                            // In Git's `config.c` (`parse_section_header`), `\c` inside a
                            // quoted subsection header strips `\` and appends literal `c`
                            // (`\n` -> `'n'`, `\t` -> `'t'`, `\b` -> `'b'`).
                            sub_git_header.push(c);
                            escaped = false;
                        } else if c == '\\' {
                            escaped = true;
                        } else if c == '"' {
                            in_quote = false;
                        } else {
                            sub_raw.push(c);
                            sub_git_header.push(c);
                        }
                    } else if c == '"' {
                        in_quote = true;
                        has_sub = true;
                    } else if c == ']' {
                        break;
                    } else if !has_sub && c == '.' {
                        in_dot_sub = true;
                        has_sub = true;
                    } else if in_dot_sub {
                        sub_raw.push(c);
                        sub_git_header.push(c);
                    } else if c == '\\' {
                        if let Some(&next_c) = chars.peek()
                            && next_c == '\n'
                        {
                            chars.next();
                            continue;
                        }
                        sec_name.push(c);
                    } else {
                        sec_name.push(c);
                    }
                }

                let sec_trimmed =
                    trim_git_config_ws(sec_name.split('\0').next().unwrap_or(&sec_name));
                if (is_repo_local || is_gitmodules_only) && in_quote {
                    if self.security_error.is_none() {
                        self.security_error = Some(
                            "Untrusted repository config section header contains unclosed quote"
                                .to_string(),
                        );
                    }
                    break;
                }
                if (is_repo_local || is_gitmodules_only)
                    && has_sub
                    && (sub_raw.contains('\r')
                        || sub_raw.contains('\n')
                        || sub_raw.contains('\0')
                        || sub_git_header.contains('\r')
                        || sub_git_header.contains('\n')
                        || sub_git_header.contains('\0'))
                {
                    if self.security_error.is_none() {
                        self.security_error = Some(
                            "Untrusted repository config subsection contains forbidden CR/LF/NUL byte"
                                .to_string(),
                        );
                    }
                    break;
                }
                if is_gitmodules_only {
                    if has_sub && sec_trimmed.eq_ignore_ascii_case("submodule") {
                        let raw_ref = if in_dot_sub {
                            trim_git_config_ws(&sub_raw)
                        } else {
                            sub_raw.as_str()
                        };
                        let git_hdr_ref = if in_dot_sub {
                            trim_git_config_ws(&sub_git_header)
                        } else {
                            sub_git_header.as_str()
                        };
                        self.record_driver_section("submodule", raw_ref, git_hdr_ref, git_hdr_ref);
                    }
                    continue;
                }
                if is_repo_local && sec_trimmed.eq_ignore_ascii_case("hookcmd") {
                    if self.security_error.is_none() {
                        self.security_error = Some(
                            "Untrusted repository config defines forbidden [hookcmd] section"
                                .to_string(),
                        );
                    }
                    break;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("hook") && !has_sub {
                    in_hook_no_sub = true;
                } else if sec_trimmed.eq_ignore_ascii_case("include")
                    || sec_trimmed.eq_ignore_ascii_case("includeif")
                {
                    in_include_section = true;
                    cur_include_is_if = sec_trimmed.eq_ignore_ascii_case("includeif");
                } else if is_repo_local
                    && allow_repo_format
                    && depth == 0
                    && sec_trimmed.eq_ignore_ascii_case("extensions")
                    && !has_sub
                {
                    in_extensions_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("core") && !has_sub {
                    in_core_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("blame") && !has_sub {
                    in_blame_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("mailmap") && !has_sub {
                    in_mailmap_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("diff") && !has_sub {
                    in_diff_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("commit") && !has_sub {
                    in_commit_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("format") && !has_sub {
                    in_format_section = true;
                } else if mode == ConfigStreamMode::GlobalOrSystem
                    && sec_trimmed.eq_ignore_ascii_case("safe")
                    && !has_sub
                {
                    in_safe_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("alias") && !has_sub {
                    in_alias_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("pager") && !has_sub {
                    in_pager_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("gc") && !has_sub {
                    in_gc_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("http") && !has_sub {
                    in_http_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("url") && !has_sub {
                    in_url_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("protocol") && !has_sub
                {
                    in_protocol_no_sub = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("submodule") && !has_sub
                {
                    in_submodule_section = true;
                } else if has_sub {
                    let raw_ref = if in_dot_sub {
                        trim_git_config_ws(&sub_raw)
                    } else {
                        sub_raw.as_str()
                    };
                    let git_hdr_ref = if in_dot_sub {
                        trim_git_config_ws(&sub_git_header)
                    } else {
                        sub_git_header.as_str()
                    };
                    if is_repo_local && sec_trimmed.eq_ignore_ascii_case("hook") {
                        if raw_ref.is_empty()
                            || git_hdr_ref.is_empty()
                            || is_known_git_hook_event(raw_ref)
                            || is_known_git_hook_event(git_hdr_ref)
                        {
                            in_hook_known_event = Some(git_hdr_ref.to_string());
                        } else {
                            // Git lowercases legacy `[hook.<Name>]` dot-subsections to match
                            // `[hook "<name>"]`.
                            let hook_key = if in_dot_sub {
                                git_hdr_ref.to_ascii_lowercase()
                            } else {
                                git_hdr_ref.to_string()
                            };
                            in_hook_friendly = Some(hook_key);
                            self.record_driver_section(
                                sec_trimmed,
                                raw_ref,
                                git_hdr_ref,
                                git_hdr_ref,
                            );
                        }
                    } else if is_repo_local {
                        if sec_trimmed.eq_ignore_ascii_case("remote") {
                            in_remote_section = true;
                        } else if sec_trimmed.eq_ignore_ascii_case("branch") {
                            in_branch_section = true;
                        } else if sec_trimmed.eq_ignore_ascii_case("url") {
                            in_url_section = true;
                        } else if sec_trimmed.eq_ignore_ascii_case("submodule") {
                            in_submodule_section = true;
                        } else if sec_trimmed.eq_ignore_ascii_case("http") {
                            in_http_sub = Some((raw_ref.to_string(), git_hdr_ref.to_string()));
                        }
                        self.record_driver_section(sec_trimmed, raw_ref, git_hdr_ref, git_hdr_ref);
                    } else {
                        self.record_global_driver_section(
                            sec_trimmed,
                            raw_ref,
                            git_hdr_ref,
                            git_hdr_ref,
                        );
                    }
                }
                continue;
            }

            // 4. Parse `key = value` (or valueless boolean `key`) up to unquoted `\n`, `#`, or `;`
            let mut key_buf = String::new();
            let mut saw_equals = false;
            while let Some(&c) = chars.peek() {
                if c == '\\' {
                    chars.next();
                    if let Some(&next_c) = chars.peek()
                        && next_c == '\n'
                    {
                        chars.next();
                        continue;
                    }
                    key_buf.push('\\');
                    continue;
                } else if c == '=' {
                    chars.next();
                    saw_equals = true;
                    break;
                } else if c == '\n' || c == '#' || c == ';' {
                    break;
                }
                key_buf.push(c);
                chars.next();
            }

            // Mirror `config.c:parse_value()`:
            // - Unquoted whitespace is deferred (`pending_spaces`) and only emitted if followed
            //   by a subsequent character or quote, whereas spaces inside `"..."` or escaped via
            //   `\ ` are preserved immediately.
            // - `[` is NOT a delimiter in `parse_value()` (e.g. `dummy = [core]` assigns `"[core]"`).
            let mut val_buf = String::new();
            if saw_equals {
                let mut in_quote = false;
                let mut escaped = false;
                let mut pending_spaces = String::new();
                while let Some(&c) = chars.peek() {
                    if in_quote {
                        chars.next();
                        if escaped {
                            if c == '\n' {
                                escaped = false;
                                continue;
                            }
                            let decoded = match c {
                                'n' => '\n',
                                't' => '\t',
                                'b' => '\x08',
                                other => other,
                            };
                            val_buf.push(decoded);
                            escaped = false;
                        } else if c == '\\' {
                            escaped = true;
                        } else if c == '"' {
                            in_quote = false;
                        } else {
                            val_buf.push(c);
                        }
                    } else if c == '"' {
                        chars.next();
                        if !val_buf.is_empty() {
                            val_buf.push_str(&pending_spaces);
                        }
                        pending_spaces.clear();
                        in_quote = true;
                    } else if c == '\\' {
                        chars.next();
                        if let Some(next_c) = chars.next() {
                            if next_c == '\n' {
                                continue;
                            }
                            if !val_buf.is_empty() {
                                val_buf.push_str(&pending_spaces);
                            }
                            pending_spaces.clear();
                            let decoded = match next_c {
                                'n' => '\n',
                                't' => '\t',
                                'b' => '\x08',
                                other => other,
                            };
                            val_buf.push(decoded);
                        }
                    } else if c == '\n' || c == '#' || c == ';' {
                        break;
                    } else if is_git_config_ws(c) {
                        pending_spaces.push(c);
                        chars.next();
                    } else {
                        if !val_buf.is_empty() {
                            val_buf.push_str(&pending_spaces);
                        }
                        pending_spaces.clear();
                        val_buf.push(c);
                        chars.next();
                    }
                }
                if is_gitmodules_only && in_quote {
                    if self.security_error.is_none() {
                        self.security_error = Some(
                            "Untrusted repository .gitmodules value contains unclosed quote"
                                .to_string(),
                        );
                    }
                    break;
                }
            }
            if is_gitmodules_only {
                continue;
            }

            let key = trim_git_config_ws(key_buf.split('\0').next().unwrap_or(&key_buf));
            let val_trimmed = trim_git_config_ws(&val_buf);
            if in_include_section && key.eq_ignore_ascii_case("path") && !val_buf.is_empty() {
                let mut inline_includes = Vec::new();
                push_resolved_include_paths(
                    git_dir,
                    config_dir,
                    &val_buf,
                    &mut inline_includes,
                    is_repo_local,
                    &mut self.security_error,
                );
                let child_in_if = in_include_if || cur_include_is_if;
                for inc in inline_includes {
                    if is_repo_local {
                        const MAX_INCLUDE_RESOLUTIONS: usize = 1_024;
                        self.total_include_resolutions += 1;
                        if self.total_include_resolutions > MAX_INCLUDE_RESOLUTIONS {
                            if self.security_error.is_none() {
                                self.security_error = Some(format!(
                                    "Untrusted repository config exceeds maximum safe [include] count ({MAX_INCLUDE_RESOLUTIONS})"
                                ));
                            }
                            break;
                        }
                        let inc_dir = inc.parent().unwrap_or(git_dir);
                        let inc_key = (
                            inc_dir
                                .canonicalize()
                                .unwrap_or_else(|_| normalize_lexical_path(inc_dir)),
                            inc.canonicalize()
                                .unwrap_or_else(|_| normalize_lexical_path(&inc)),
                        );
                        include_paths.push((inc_key.0, false));
                        include_paths.push((inc_key.1, true));
                        let child_resets = self.collect_config_with_includes(
                            git_dir,
                            worktree_base_dir,
                            &inc,
                            depth + 1,
                            false,
                            child_in_if,
                            is_nested_submodule,
                        );
                        for cleared in child_resets {
                            file_hook_with_event.remove(&cleared);
                            file_net_resets.insert(cleared);
                        }
                    } else {
                        self.collect_global_drivers_with_includes(&inc, depth + 1, child_in_if);
                    }
                }
            } else if in_core_section && key.eq_ignore_ascii_case("worktree") {
                if is_nested_submodule {
                    self.record_nested_worktree_target(git_dir, worktree_base_dir, &val_buf);
                } else {
                    self.record_core_worktree_target(worktree_base_dir, &val_buf);
                }
            } else if in_core_section
                && allow_repo_format
                && !is_nested_submodule
                && depth == 0
                && key.eq_ignore_ascii_case("repositoryformatversion")
            {
                if let Some(v) = parse_git_config_int(&val_buf)
                    && v >= 0
                {
                    self.repo_format_version = Some(u32::try_from(v).unwrap_or(u32::MAX));
                }
            } else if in_core_section && key.eq_ignore_ascii_case("excludesfile") {
                self.local_path_override_flags |= LOCAL_EXCLUDES_FILE;
            } else if in_blame_section && key.eq_ignore_ascii_case("ignorerevsfile") {
                self.local_path_override_flags |= LOCAL_BLAME_IGNORE_REVS_FILE;
            } else if in_mailmap_section && key.eq_ignore_ascii_case("file") {
                self.local_path_override_flags |= LOCAL_MAILMAP_FILE;
            } else if in_diff_section && key.eq_ignore_ascii_case("orderfile") {
                self.local_path_override_flags |= LOCAL_DIFF_ORDER_FILE;
            } else if in_commit_section && key.eq_ignore_ascii_case("template") {
                self.local_path_override_flags |= LOCAL_COMMIT_TEMPLATE;
            } else if in_format_section && key.eq_ignore_ascii_case("signaturefile") {
                self.local_path_override_flags |= LOCAL_FORMAT_SIGNATURE_FILE;
            } else if in_safe_section && !in_include_if && key.eq_ignore_ascii_case("directory") {
                let sd = val_buf.split('\0').next().unwrap_or(&val_buf);
                if sd.is_empty() {
                    self.user_safe_directories.clear();
                } else if self.user_safe_directories.len() < 256
                    && !sd.contains('\n')
                    && !sd.contains('\r')
                {
                    self.user_safe_directories.push(sd.to_string());
                }
            } else if in_extensions_section
                && !is_nested_submodule
                && key.eq_ignore_ascii_case("objectformat")
            {
                if val_trimmed.eq_ignore_ascii_case("sha256") {
                    self.is_sha256 = true;
                } else if val_trimmed.eq_ignore_ascii_case("sha1") {
                    self.is_sha256 = false;
                }
            } else if in_gc_section && key.eq_ignore_ascii_case("recentobjectshook") {
                if self.security_error.is_none() {
                    self.security_error = Some(
                        "Untrusted repository config defines un-neutralizable multi-valued gc.recentObjectsHook"
                            .to_string(),
                    );
                }
                break;
            } else if (in_remote_section
                && (key.eq_ignore_ascii_case("uploadpack")
                    || key.eq_ignore_ascii_case("receivepack")))
                || (in_url_section
                    && (key.eq_ignore_ascii_case("insteadof")
                        || key.eq_ignore_ascii_case("pushinsteadof")))
                || (in_protocol_no_sub && key.eq_ignore_ascii_case("allow"))
            {
                self.local_path_override_flags |= LOCAL_REMOTE_PACK_COMMAND;
            } else if (in_branch_section && key.eq_ignore_ascii_case("merge"))
                || (in_remote_section
                    && (key.eq_ignore_ascii_case("fetch") || key.eq_ignore_ascii_case("push")))
            {
                self.record_config_ref_target(val_buf.clone());
            } else if in_submodule_section && key.eq_ignore_ascii_case("gitdir") {
                self.record_submodule_gitdir_target(
                    git_dir,
                    worktree_base_dir,
                    &val_buf,
                    is_nested_submodule,
                );
            } else if in_http_section && key.eq_ignore_ascii_case("sslverify") {
                self.local_path_override_flags |= LOCAL_HTTP_SSL_VERIFY;
            } else if let Some((ref raw_url, ref hdr_url)) = in_http_sub
                && key.eq_ignore_ascii_case("sslverify")
            {
                self.record_http_ssl_verify_sub(raw_url, hdr_url);
            } else if in_hook_no_sub
                && (key.eq_ignore_ascii_case("command") || key.eq_ignore_ascii_case("event"))
            {
                if self.security_error.is_none() {
                    self.security_error = Some(
                        "Untrusted repository config defines command/event under subsectionless [hook] section"
                            .to_string(),
                    );
                }
                break;
            } else if let Some(ref ev_name) = in_hook_known_event {
                if key.eq_ignore_ascii_case("command") {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository config defines un-neutralizable [hook \"{ev_name}\"] command"
                        ));
                    }
                    break;
                }
            } else if let Some(ref friendly) = in_hook_friendly {
                if key.eq_ignore_ascii_case("command") {
                    if in_include_if {
                        file_hook_with_command.insert(friendly.clone());
                    } else {
                        self.hook_friendly_with_command.insert(friendly.clone());
                    }
                } else if key.eq_ignore_ascii_case("event") {
                    let ev =
                        trim_git_config_ws(val_trimmed.split('\0').next().unwrap_or(val_trimmed));
                    if ev.is_empty() {
                        // A conditional or unconditional `event = ""` reset can clear a prior
                        // event at runtime, so clear unconditionally (fail-closed) and promote
                        // any previously `includeIf`-satisfied command hook to unsatisfied.
                        file_hook_with_event.remove(friendly);
                        file_net_resets.insert(friendly.clone());
                        self.hook_friendly_with_event.remove(friendly);
                        if self.hook_friendly_if_satisfied.remove(friendly) {
                            self.hook_friendly_with_command.insert(friendly.clone());
                        }
                    } else {
                        file_hook_with_event.insert(friendly.clone());
                        file_net_resets.remove(friendly);
                        if !in_include_if {
                            self.hook_friendly_with_event.insert(friendly.clone());
                        }
                        if ev
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                            && !self.check_override_budget()
                        {
                            self.hook_events.insert(ev.to_ascii_lowercase());
                        }
                    }
                }
            } else if in_alias_section
                && key.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !self.check_override_budget()
            {
                self.alias_keys.insert(key.to_ascii_lowercase());
            } else if in_pager_section
                && key.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                && !self.check_override_budget()
            {
                self.pager_keys.insert(key.to_ascii_lowercase());
            }
        }
        for name in file_hook_with_command {
            if file_hook_with_event.contains(&name) {
                self.hook_friendly_if_satisfied.insert(name);
            } else {
                self.hook_friendly_with_command.insert(name);
            }
        }
        file_net_resets
    }

    pub(super) fn record_http_ssl_verify_sub(&mut self, sub_raw: &str, sub_git_header: &str) {
        if self.check_override_budget() {
            return;
        }
        if sub_raw.is_empty() && sub_git_header.is_empty() {
            self.http_ssl_verify_urls.insert(String::new());
            return;
        }
        for base_candidate in [sub_raw, sub_git_header] {
            let c_str = base_candidate.split('\0').next().unwrap_or(base_candidate);
            for candidate in [c_str, base_candidate] {
                if !candidate.is_empty()
                    && !candidate.contains('\n')
                    && !candidate.contains('\r')
                    && !candidate.contains('\0')
                {
                    self.http_ssl_verify_urls.insert(candidate.to_string());
                    self.http_ssl_verify_urls
                        .insert(candidate.to_ascii_lowercase());
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn collect_config_with_includes(
        &mut self,
        git_dir: &Path,
        worktree_base_dir: &Path,
        initial_cfg: &Path,
        depth: usize,
        allow_repo_format: bool,
        in_include_if: bool,
        is_nested_submodule: bool,
    ) -> std::collections::BTreeSet<String> {
        if self.override_budget_exceeded || self.security_error.is_some() {
            return std::collections::BTreeSet::new();
        }
        // Git's `MAX_INCLUDE_DEPTH` in `config.c` is 10; fail closed beyond depth 16 so
        // an attacker cannot shadow depth-16 nodes inside a non-matching `[includeIf]` chain.
        if depth > 16 {
            self.security_error = Some(
                "Untrusted repository config exceeds maximum safe include depth (16)".to_string(),
            );
            return std::collections::BTreeSet::new();
        }
        let config_dir = initial_cfg.parent().unwrap_or(git_dir).to_path_buf();
        let canon_config_dir = config_dir
            .canonicalize()
            .unwrap_or_else(|_| normalize_lexical_path(&config_dir));
        let canonical = initial_cfg
            .canonicalize()
            .unwrap_or_else(|_| normalize_lexical_path(initial_cfg));
        let visit_key = (canon_config_dir, canonical);
        if !self.visited_configs.insert(visit_key.clone()) {
            // Even when `initial_cfg` was previously visited at a deeper depth (e.g. `config`
            // reaching `config.worktree` at depth 11 via an unmatched `[includeIf]`), a fresh
            // depth-0 root must still enforce its own full depth-10 expansion budget.
            if depth == 0
                && self.security_error.is_none()
                && let Err(msg) = check_include_expansion_budget(
                    &visit_key,
                    &self.include_edges,
                    &self.include_node_bytes,
                    10,
                    1_024,
                    MAX_EXPANDED_CONFIG_BYTES,
                )
            {
                self.security_error = Some(msg);
                return std::collections::BTreeSet::new();
            }
            // Replay any net `event = ""` hook resets recorded when this file was first visited
            // (so a dead `[includeIf]` earlier in the config cannot shadow a later `[include]`
            // that clears a friendly hook's event list).
            if let Some(resets) = self.visited_config_resets.get(&visit_key).cloned() {
                for name in &resets {
                    self.hook_friendly_with_event.remove(name);
                    if self.hook_friendly_if_satisfied.remove(name) {
                        self.hook_friendly_with_command.insert(name.clone());
                    }
                }
                return resets;
            }
            return std::collections::BTreeSet::new();
        }
        self.record_watched_pre_read(initial_cfg.to_path_buf());
        let raw_bytes = match read_raw_bytes_checked(initial_cfg) {
            ConfigReadOutcome::Bytes(b) => b,
            ConfigReadOutcome::SecurityViolation(msg) => {
                if self.security_error.is_none() {
                    self.security_error = Some(msg);
                }
                return std::collections::BTreeSet::new();
            }
            ConfigReadOutcome::MissingOrSkipped => {
                return std::collections::BTreeSet::new();
            }
        };
        // C `git`'s `config.c` truncates `section.subsection.key` at raw NUL (`\0`) bytes inside
        // quoted subsection headers (e.g. `[include "path\0"] x = evil.inc`), so any NUL byte in
        // a repository-local config file must fail closed immediately.
        if raw_bytes.contains(&0) {
            if self.security_error.is_none() {
                self.security_error = Some(format!(
                    "Untrusted repository config '{}' contains forbidden NUL byte",
                    initial_cfg.display()
                ));
            }
            return std::collections::BTreeSet::new();
        }
        self.include_node_bytes
            .insert(visit_key.clone(), raw_bytes.len() as u64);
        let raw_content = bytes_to_latin1(&raw_bytes);
        let mut inline_key_pairs = Vec::new();
        let mut net_resets = self.scan_git_config_stream(
            git_dir,
            worktree_base_dir,
            &config_dir,
            &raw_content,
            &mut inline_key_pairs,
            depth,
            ConfigStreamMode::RepoLocal {
                is_nested_submodule,
            },
            allow_repo_format,
            in_include_if,
        );
        // Reconstruct the set of canonical `(config_dir, file)` keys already processed inline
        // during `scan_git_config_stream` so the `gix` fallback loop below never replays them
        // post-stream (which would wrongly trigger `visited_config_resets` after parent sections).
        // Preserve edge multiplicities in `self.include_edges` for DAG expansion budget checks.
        let mut inline_processed: std::collections::BTreeSet<(PathBuf, PathBuf)> =
            std::collections::BTreeSet::new();
        let mut node_edge_keys: Vec<ConfigVisitKey> = Vec::new();
        for pair in inline_key_pairs.as_chunks::<2>().0 {
            let child_key = (pair[0].0.clone(), pair[1].0.clone());
            node_edge_keys.push(child_key.clone());
            inline_processed.insert(child_key);
        }

        if self.override_budget_exceeded || self.security_error.is_some() {
            return net_resets;
        }

        let mut gix_only_includes = Vec::new();
        if let Ok(file) = gix::config::File::try_from(gix::bstr::BStr::new(&raw_bytes)) {
            for section in file.sections() {
                let section_name = section.header().name();
                if section_name.eq_ignore_ascii_case(b"include")
                    || section_name.eq_ignore_ascii_case(b"includeif")
                {
                    let child_in_if =
                        in_include_if || section_name.eq_ignore_ascii_case(b"includeif");
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("path") {
                            for val in section.values(key_str) {
                                let raw_path = bytes_to_latin1_raw(val.as_ref());
                                let mut gix_incs = Vec::new();
                                push_resolved_include_paths(
                                    git_dir,
                                    &config_dir,
                                    &raw_path,
                                    &mut gix_incs,
                                    true,
                                    &mut self.security_error,
                                );
                                for p in gix_incs {
                                    let p_dir = p.parent().unwrap_or(git_dir);
                                    let p_key = (
                                        p_dir
                                            .canonicalize()
                                            .unwrap_or_else(|_| normalize_lexical_path(p_dir)),
                                        p.canonicalize()
                                            .unwrap_or_else(|_| normalize_lexical_path(&p)),
                                    );
                                    if !inline_processed.contains(&p_key) {
                                        node_edge_keys.push(p_key);
                                        gix_only_includes.push((p, child_in_if));
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
            }
            self.config_files.push(ScannedConfigFile {
                worktree_base_dir: worktree_base_dir.to_path_buf(),
                file,
                allow_repo_format,
                in_include_if,
                is_nested_submodule,
            });
        }
        self.include_edges.insert(visit_key.clone(), node_edge_keys);

        for (inc, child_in_if) in gix_only_includes {
            const MAX_INCLUDE_RESOLUTIONS: usize = 1_024;
            self.total_include_resolutions += 1;
            if self.total_include_resolutions > MAX_INCLUDE_RESOLUTIONS {
                if self.security_error.is_none() {
                    self.security_error = Some(format!(
                        "Untrusted repository config exceeds maximum safe [include] count ({MAX_INCLUDE_RESOLUTIONS})"
                    ));
                }
                break;
            }
            let child_resets = self.collect_config_with_includes(
                git_dir,
                worktree_base_dir,
                &inc,
                depth + 1,
                false,
                child_in_if,
                is_nested_submodule,
            );
            net_resets.extend(child_resets);
        }
        if depth == 0
            && self.security_error.is_none()
            && let Err(msg) = check_include_expansion_budget(
                &visit_key,
                &self.include_edges,
                &self.include_node_bytes,
                10,
                1_024,
                MAX_EXPANDED_CONFIG_BYTES,
            )
        {
            self.security_error = Some(msg);
        }
        if !net_resets.is_empty() {
            self.visited_config_resets
                .insert(visit_key, net_resets.clone());
        }
        net_resets
    }

    /// Recursively scans a user-global or system Git config file solely to harvest declared
    /// `filter.*`, `diff.*`, `merge.*`, and `hook.*` driver names (plus unconditional
    /// `safe.directory` entries) without altering any non-driver user preferences.
    pub(super) fn collect_global_drivers_with_includes(
        &mut self,
        cfg_path: &Path,
        depth: usize,
        in_include_if: bool,
    ) {
        if depth > 16 || self.override_budget_exceeded {
            return;
        }
        if cfg_path == Path::new("/dev/null") || cfg_path.as_os_str().is_empty() {
            return;
        }
        let config_dir = cfg_path
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf();
        let canon_config_dir = config_dir
            .canonicalize()
            .unwrap_or_else(|_| normalize_lexical_path(&config_dir));
        let canonical = cfg_path
            .canonicalize()
            .unwrap_or_else(|_| normalize_lexical_path(cfg_path));
        let visit_key = (canon_config_dir, canonical);
        if !self.visited_global_configs.insert(visit_key) {
            return;
        }
        self.record_watched_pre_read(cfg_path.to_path_buf());
        let ConfigReadOutcome::Bytes(raw_bytes) = read_raw_bytes_checked(cfg_path) else {
            return;
        };

        let raw_content = bytes_to_latin1(&raw_bytes);
        let mut include_paths = Vec::new();
        let _ = self.scan_git_config_stream(
            &config_dir,
            &config_dir,
            &config_dir,
            &raw_content,
            &mut include_paths,
            depth,
            ConfigStreamMode::GlobalOrSystem,
            false,
            in_include_if,
        );

        if let Ok(file) = gix::config::File::try_from(gix::bstr::BStr::new(&raw_bytes)) {
            let mut discovered = Vec::new();
            let mut ignored_err = None;
            for section in file.sections() {
                let header = section.header();
                let section_name = bytes_to_latin1_raw(header.name().as_ref());
                if section_name.eq_ignore_ascii_case("include")
                    || section_name.eq_ignore_ascii_case("includeif")
                {
                    let child_in_if =
                        in_include_if || section_name.eq_ignore_ascii_case("includeif");
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("path") {
                            for val in section.values(key_str) {
                                let raw_path = bytes_to_latin1_raw(val.as_ref());
                                let mut gix_incs = Vec::new();
                                push_resolved_include_paths(
                                    &config_dir,
                                    &config_dir,
                                    &raw_path,
                                    &mut gix_incs,
                                    false,
                                    &mut ignored_err,
                                );
                                for p in gix_incs {
                                    include_paths.push((p, child_in_if));
                                }
                            }
                            break;
                        }
                    }
                } else if let Some(sub) = header.subsection_name() {
                    let sub_str = bytes_to_latin1_raw(sub.as_ref());
                    if !sub_str.is_empty() {
                        discovered.push((section_name, sub_str));
                    }
                }
            }
            for (sec, sub) in discovered {
                self.record_global_driver_section(&sec, &sub, &sub, &sub);
            }
        }

        for (inc, child_in_if) in include_paths {
            self.collect_global_drivers_with_includes(&inc, depth + 1, child_in_if);
        }
    }

    /// Scans system, XDG, and user-global Git configuration files in Git's exact precedence
    /// order (`system -> XDG -> ~/.gitconfig`) so `safe.directory = ""` resets in user config
    /// properly override system config while harvesting all global/system driver names.
    pub(super) fn scan_global_and_system_drivers(&mut self, work_dir: &Path) {
        let mut roots = Vec::new();

        let no_system = std::env::var("GIT_CONFIG_NOSYSTEM").is_ok_and(|v| {
            let trimmed = v.trim();
            !trimmed.is_empty()
                && !trimmed.eq_ignore_ascii_case("0")
                && !trimmed.eq_ignore_ascii_case("false")
                && !trimmed.eq_ignore_ascii_case("no")
                && !trimmed.eq_ignore_ascii_case("off")
        });
        if !no_system {
            if let Some(sys_override) = std::env::var_os("GIT_CONFIG_SYSTEM") {
                if !sys_override.is_empty() {
                    let p = PathBuf::from(sys_override);
                    roots.push(if p.is_absolute() { p } else { work_dir.join(p) });
                }
            } else {
                roots.push(PathBuf::from("/etc/gitconfig"));
                roots.push(PathBuf::from("/usr/local/etc/gitconfig"));
                roots.push(PathBuf::from("/opt/homebrew/etc/gitconfig"));
                for prefix in git_install_prefixes() {
                    let prefix_etc = prefix.join("etc").join("gitconfig");
                    if !roots.contains(&prefix_etc) {
                        roots.push(prefix_etc);
                    }
                }
            }
        }

        if let Some(global_override) = std::env::var_os("GIT_CONFIG_GLOBAL") {
            if !global_override.is_empty() {
                let p = PathBuf::from(global_override);
                roots.push(if p.is_absolute() { p } else { work_dir.join(p) });
            }
        } else {
            if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
                && !xdg.is_empty()
            {
                roots.push(PathBuf::from(xdg).join("git").join("config"));
            } else if let Some(home) = std::env::var_os("HOME")
                && !home.is_empty()
            {
                roots.push(
                    PathBuf::from(&home)
                        .join(".config")
                        .join("git")
                        .join("config"),
                );
            }
            if let Some(home) = std::env::var_os("HOME")
                && !home.is_empty()
            {
                roots.push(PathBuf::from(home).join(".gitconfig"));
            }
        }

        for cfg in roots {
            self.collect_global_drivers_with_includes(&cfg, 0, false);
        }
    }

    pub(super) fn scan_git_dir(
        &mut self,
        git_dir: &Path,
        worktree_base_dir: &Path,
        allow_repo_format: bool,
        is_nested_submodule: bool,
    ) {
        let start_idx = self.config_files.len();
        for cfg_name in ["config", "config.worktree"] {
            let cfg_path = git_dir.join(cfg_name);
            let is_primary_config = allow_repo_format && cfg_name == "config";
            let _ = self.collect_config_with_includes(
                git_dir,
                worktree_base_dir,
                &cfg_path,
                0,
                is_primary_config,
                false,
                is_nested_submodule,
            );
        }

        for idx in start_idx..self.config_files.len() {
            let entry = &self.config_files[idx];
            let file = &entry.file;
            let cfg_wt_base = entry.worktree_base_dir.clone();
            let in_include_if = entry.in_include_if;
            let cfg_is_nested = entry.is_nested_submodule;
            let mut worktree_vals = Vec::new();
            for key_variant in ["worktree", "workTree", "WORKTREE"] {
                if let Some(wt_val) = file.string_by("core", None, key_variant) {
                    worktree_vals.push(bytes_to_latin1_raw(wt_val.as_ref()));
                }
            }
            let mut discovered = Vec::new();
            let mut discovered_hook_events = Vec::new();
            let mut discovered_http_ssl_subs = Vec::new();
            let mut discovered_submodule_gitdirs = Vec::new();
            let mut discovered_config_ref_targets = Vec::new();
            let mut file_hook_with_command = std::collections::BTreeSet::new();
            let mut file_hook_with_event = std::collections::BTreeSet::new();
            for section in file.sections() {
                let header = section.header();
                let section_name = bytes_to_latin1_raw(header.name().as_ref());
                if let Some(sub) = header.subsection_name()
                    && sub.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0)
                {
                    if self.security_error.is_none() {
                        self.security_error = Some(
                            "Untrusted repository config subsection contains forbidden CR/LF/NUL byte"
                                .to_string(),
                        );
                    }
                    break;
                }
                if section_name.eq_ignore_ascii_case("hookcmd") {
                    if self.security_error.is_none() {
                        self.security_error = Some(
                            "Untrusted repository config defines forbidden [hookcmd] section"
                                .to_string(),
                        );
                    }
                    break;
                } else if section_name.eq_ignore_ascii_case("hook") {
                    let Some(sub) = header.subsection_name() else {
                        for key_name in section.value_names() {
                            let trimmed_key = trim_git_config_ws(key_name.as_ref());
                            if trimmed_key.eq_ignore_ascii_case("command")
                                || trimmed_key.eq_ignore_ascii_case("event")
                            {
                                if self.security_error.is_none() {
                                    self.security_error = Some(
                                        "Untrusted repository config defines command/event under subsectionless [hook] section"
                                            .to_string(),
                                    );
                                }
                                break;
                            }
                        }
                        if self.security_error.is_some() {
                            break;
                        }
                        continue;
                    };
                    let sub_str = bytes_to_latin1_raw(sub.as_ref());
                    if sub_str.is_empty() || is_known_git_hook_event(&sub_str) {
                        for key_name in section.value_names() {
                            if trim_git_config_ws(key_name.as_ref()).eq_ignore_ascii_case("command")
                            {
                                if self.security_error.is_none() {
                                    self.security_error = Some(format!(
                                        "Untrusted repository config defines un-neutralizable [hook \"{sub_str}\"] command"
                                    ));
                                }
                                break;
                            }
                        }
                        if self.security_error.is_some() {
                            break;
                        }
                        continue;
                    }
                    let mut read_event = false;
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        let trimmed_key = trim_git_config_ws(key_str);
                        if trimmed_key.eq_ignore_ascii_case("command") {
                            if in_include_if {
                                file_hook_with_command.insert(sub_str.clone());
                            } else {
                                self.hook_friendly_with_command.insert(sub_str.clone());
                            }
                        } else if !read_event && trimmed_key.eq_ignore_ascii_case("event") {
                            read_event = true;
                            // Ordered `hook_friendly_with_event` state is tracked exclusively by
                            // the inline-include-ordered stream pass so out-of-order `gix` replay
                            // can never undo an included `event = ""` reset or reset-then-set.
                            for val in section.values(key_str) {
                                let ev_raw = bytes_to_latin1_raw(val.as_ref());
                                let ev = trim_git_config_ws(
                                    ev_raw.split('\0').next().unwrap_or(&ev_raw),
                                );
                                if ev.is_empty() {
                                    file_hook_with_event.remove(&sub_str);
                                } else {
                                    file_hook_with_event.insert(sub_str.clone());
                                    if ev
                                        .chars()
                                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                                    {
                                        discovered_hook_events.push(ev.to_ascii_lowercase());
                                    }
                                }
                            }
                        }
                    }
                    discovered.push((section_name, sub_str));
                    continue;
                } else if section_name.eq_ignore_ascii_case("gc")
                    && header.subsection_name().is_none()
                {
                    for key_name in section.value_names() {
                        if trim_git_config_ws(key_name.as_ref())
                            .eq_ignore_ascii_case("recentobjectshook")
                        {
                            if self.security_error.is_none() {
                                self.security_error = Some(
                                    "Untrusted repository config defines un-neutralizable multi-valued gc.recentObjectsHook"
                                        .to_string(),
                                );
                            }
                            break;
                        }
                    }
                    if self.security_error.is_some() {
                        break;
                    }
                } else if section_name.eq_ignore_ascii_case("remote")
                    && header.subsection_name().is_some()
                {
                    let mut read_fetch = false;
                    let mut read_push = false;
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        let trimmed_key = trim_git_config_ws(key_str);
                        if trimmed_key.eq_ignore_ascii_case("uploadpack")
                            || trimmed_key.eq_ignore_ascii_case("receivepack")
                        {
                            self.local_path_override_flags |= LOCAL_REMOTE_PACK_COMMAND;
                        } else if !read_fetch && trimmed_key.eq_ignore_ascii_case("fetch") {
                            read_fetch = true;
                            for val in section.values(key_str) {
                                discovered_config_ref_targets
                                    .push(bytes_to_latin1_raw(val.as_ref()));
                            }
                        } else if !read_push && trimmed_key.eq_ignore_ascii_case("push") {
                            read_push = true;
                            for val in section.values(key_str) {
                                discovered_config_ref_targets
                                    .push(bytes_to_latin1_raw(val.as_ref()));
                            }
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("branch")
                    && header.subsection_name().is_some()
                {
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("merge") {
                            for val in section.values(key_str) {
                                discovered_config_ref_targets
                                    .push(bytes_to_latin1_raw(val.as_ref()));
                            }
                            break;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("http") {
                    for key_name in section.value_names() {
                        if trim_git_config_ws(key_name.as_ref()).eq_ignore_ascii_case("sslverify") {
                            if let Some(sub) = header.subsection_name() {
                                discovered_http_ssl_subs.push(bytes_to_latin1_raw(sub.as_ref()));
                            } else {
                                self.local_path_override_flags |= LOCAL_HTTP_SSL_VERIFY;
                            }
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("url") {
                    for key_name in section.value_names() {
                        let trimmed_key = trim_git_config_ws(key_name.as_ref());
                        if trimmed_key.eq_ignore_ascii_case("insteadof")
                            || trimmed_key.eq_ignore_ascii_case("pushinsteadof")
                        {
                            self.local_path_override_flags |= LOCAL_REMOTE_PACK_COMMAND;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("protocol")
                    && header.subsection_name().is_none()
                {
                    for key_name in section.value_names() {
                        if trim_git_config_ws(key_name.as_ref()).eq_ignore_ascii_case("allow") {
                            self.local_path_override_flags |= LOCAL_REMOTE_PACK_COMMAND;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("submodule") {
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("gitdir") {
                            for val in section.values(key_str) {
                                discovered_submodule_gitdirs
                                    .push(bytes_to_latin1_raw(val.as_ref()));
                            }
                            break;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("core")
                    && header.subsection_name().is_none()
                {
                    let mut read_worktree = false;
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        let trimmed_key = trim_git_config_ws(key_str);
                        if !read_worktree && trimmed_key.eq_ignore_ascii_case("worktree") {
                            read_worktree = true;
                            for val in section.values(key_str) {
                                worktree_vals.push(bytes_to_latin1_raw(val.as_ref()));
                            }
                            if !cfg_is_nested && worktree_vals.is_empty() {
                                self.has_core_worktree = true;
                            }
                        } else if trimmed_key.eq_ignore_ascii_case("excludesfile") {
                            self.local_path_override_flags |= LOCAL_EXCLUDES_FILE;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("blame")
                    && header.subsection_name().is_none()
                {
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("ignorerevsfile") {
                            self.local_path_override_flags |= LOCAL_BLAME_IGNORE_REVS_FILE;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("mailmap")
                    && header.subsection_name().is_none()
                {
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("file") {
                            self.local_path_override_flags |= LOCAL_MAILMAP_FILE;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("diff")
                    && header.subsection_name().is_none()
                {
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("orderfile") {
                            self.local_path_override_flags |= LOCAL_DIFF_ORDER_FILE;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("commit")
                    && header.subsection_name().is_none()
                {
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("template") {
                            self.local_path_override_flags |= LOCAL_COMMIT_TEMPLATE;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("format")
                    && header.subsection_name().is_none()
                {
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("signaturefile") {
                            self.local_path_override_flags |= LOCAL_FORMAT_SIGNATURE_FILE;
                        }
                    }
                }
                if let Some(sub) = header.subsection_name() {
                    let sub_str = bytes_to_latin1_raw(sub.as_ref());
                    if !sub_str.is_empty() {
                        discovered.push((section_name, sub_str));
                    }
                }
            }
            for name in file_hook_with_command {
                if !file_hook_with_event.contains(&name) {
                    self.hook_friendly_with_command.insert(name);
                }
            }
            for wt_val in worktree_vals {
                if cfg_is_nested {
                    self.record_nested_worktree_target(git_dir, &cfg_wt_base, &wt_val);
                } else {
                    self.record_core_worktree_target(&cfg_wt_base, &wt_val);
                }
            }
            for sub_gd in discovered_submodule_gitdirs {
                self.record_submodule_gitdir_target(git_dir, &cfg_wt_base, &sub_gd, cfg_is_nested);
            }
            for (sec, sub) in discovered {
                self.record_driver_section(&sec, &sub, &sub, &sub);
            }
            for ssl_sub in discovered_http_ssl_subs {
                self.record_http_ssl_verify_sub(&ssl_sub, &ssl_sub);
            }
            for ev in discovered_hook_events {
                if !self.check_override_budget() {
                    self.hook_events.insert(ev);
                }
            }
            for target in discovered_config_ref_targets {
                self.record_config_ref_target(target);
            }
        }

        let info_attrs = git_dir.join("info").join("attributes");
        self.record_watched_pre_read(info_attrs.clone());
        match read_raw_latin1_checked(&info_attrs) {
            Ok(Some(content)) => {
                for line in content.lines() {
                    if self.check_override_budget() {
                        break;
                    }
                    self.extract_attribute_drivers_from_line(line);
                }
            }
            Err(msg) => {
                if self.security_error.is_none() {
                    self.security_error = Some(msg);
                }
            }
            Ok(None) => {}
        }
    }

    pub(super) fn into_plan(
        self,
        work_dir: &Path,
        work_dir_has_valid_dot_git: bool,
        work_dir_is_valid_bare: bool,
    ) -> Result<(RepoSanitizationPlan, Vec<(PathBuf, u64)>)> {
        if let Some(msg) = self.security_error {
            return Err(TigError::Security(msg));
        }
        if self.override_budget_exceeded {
            return Err(TigError::Security(format!(
                "Repository configuration exceeds maximum safe Git config override cap ({MAX_GIT_CONFIG_OVERRIDES})"
            )));
        }
        for name in &self.hook_friendly_with_command {
            if !self.hook_friendly_with_event.contains(name) {
                return Err(TigError::Security(format!(
                    "Untrusted repository config defines un-neutralizable [hook \"{name}\"] command without an explicit event key"
                )));
            }
        }

        let mut raw_pairs: Vec<(String, String)> = vec![
            ("core.fsmonitor".to_string(), "false".to_string()),
            ("core.hooksPath".to_string(), "/dev/null".to_string()),
            ("core.attributesFile".to_string(), "/dev/null".to_string()),
            ("core.useReplaceRefs".to_string(), "false".to_string()),
            ("core.multiPackIndex".to_string(), "false".to_string()),
            ("core.commitGraph".to_string(), "false".to_string()),
            ("core.disambiguate".to_string(), "none".to_string()),
            ("diff.renames".to_string(), "true".to_string()),
            ("status.renames".to_string(), "true".to_string()),
            ("index.threads".to_string(), "1".to_string()),
            ("grep.threads".to_string(), "1".to_string()),
            ("grep.fallbackToNoIndex".to_string(), "false".to_string()),
            ("mailmap.blob".to_string(), String::new()),
            ("diff.renameLimit".to_string(), "1000".to_string()),
            ("status.renameLimit".to_string(), "1000".to_string()),
            ("merge.renameLimit".to_string(), "1000".to_string()),
            ("checkout.workers".to_string(), "1".to_string()),
            (
                "core.alternateRefsCommand".to_string(),
                "/bin/false".to_string(),
            ),
            ("diff.external".to_string(), String::new()),
            ("core.pager".to_string(), "cat".to_string()),
            ("interactive.diffFilter".to_string(), String::new()),
            ("core.sshCommand".to_string(), "/bin/false".to_string()),
            ("core.gitProxy".to_string(), "/bin/false".to_string()),
            ("core.askPass".to_string(), "/bin/false".to_string()),
            ("credential.helper".to_string(), String::new()),
            ("protocol.ext.allow".to_string(), "never".to_string()),
            ("protocol.fd.allow".to_string(), "never".to_string()),
            ("protocol.file.allow".to_string(), "never".to_string()),
            ("promisor.acceptFromServer".to_string(), "none".to_string()),
            ("help.autoCorrect".to_string(), "0".to_string()),
            ("gpg.program".to_string(), "/bin/false".to_string()),
            ("gpg.openpgp.program".to_string(), "/bin/false".to_string()),
            ("gpg.x509.program".to_string(), "/bin/false".to_string()),
            ("gpg.ssh.program".to_string(), "/bin/false".to_string()),
            (
                "gpg.ssh.defaultKeyCommand".to_string(),
                "/bin/false".to_string(),
            ),
            (
                "uploadpack.packObjectsHook".to_string(),
                "/bin/false".to_string(),
            ),
            ("web.browser".to_string(), "/bin/false".to_string()),
            ("help.browser".to_string(), "/bin/false".to_string()),
            ("instaweb.browser".to_string(), "/bin/false".to_string()),
            ("instaweb.httpd".to_string(), "/bin/false".to_string()),
            ("imap.tunnel".to_string(), "/bin/false".to_string()),
            ("sendemail.identity".to_string(), String::new()),
            ("sendemail.smtpServer".to_string(), "/bin/false".to_string()),
            (
                "sendemail.sendmailCmd".to_string(),
                "/bin/false".to_string(),
            ),
            ("sendemail.toCmd".to_string(), "/bin/false".to_string()),
            ("sendemail.ccCmd".to_string(), "/bin/false".to_string()),
            ("sendemail.headerCmd".to_string(), "/bin/false".to_string()),
            ("sendemail.validate".to_string(), "false".to_string()),
            ("http.proxy".to_string(), String::new()),
            ("http.cookieFile".to_string(), String::new()),
            ("http.sslKey".to_string(), String::new()),
            ("http.sslCert".to_string(), String::new()),
            ("http.sslCAInfo".to_string(), String::new()),
            ("http.sslCAPath".to_string(), String::new()),
            ("http.proxySSLKey".to_string(), String::new()),
            ("http.proxySSLCert".to_string(), String::new()),
            ("http.proxySSLCAInfo".to_string(), String::new()),
            ("http.curloptResolve".to_string(), String::new()),
            ("http.saveCookies".to_string(), "false".to_string()),
            ("http.extraHeader".to_string(), String::new()),
            ("http.pinnedPubkey".to_string(), String::new()),
            ("https.proxy".to_string(), String::new()),
            ("gc.auto".to_string(), "0".to_string()),
            ("maintenance.auto".to_string(), "false".to_string()),
            ("init.templateDir".to_string(), String::new()),
            ("fetch.bundleURI".to_string(), String::new()),
            ("transfer.bundleURI".to_string(), "false".to_string()),
            ("fetch.writeCommitGraph".to_string(), "false".to_string()),
            ("diff.ignoreSubmodules".to_string(), "all".to_string()),
            ("status.submoduleSummary".to_string(), "false".to_string()),
            ("diff.submodule".to_string(), "short".to_string()),
            ("submodule.recurse".to_string(), "false".to_string()),
            ("fetch.recurseSubmodules".to_string(), "false".to_string()),
            ("push.recurseSubmodules".to_string(), "no".to_string()),
            ("color.ui".to_string(), "false".to_string()),
            ("color.diff".to_string(), "false".to_string()),
            ("color.status".to_string(), "false".to_string()),
            ("diff.noprefix".to_string(), "false".to_string()),
            ("diff.mnemonicPrefix".to_string(), "false".to_string()),
            ("diff.suppressBlankEmpty".to_string(), "false".to_string()),
            ("diff.relative".to_string(), "false".to_string()),
            ("apply.whitespace".to_string(), "nowarn".to_string()),
            // Unconditionally neutralize empty-subsection drivers (`[filter ""]`, `[diff ""]`,
            // `[merge ""]`, `[credential ""]`, `[remote ""]`, `[*tool ""]`, `[man ""]`,
            // `[trailer ""]`, `[browser ""]`, `[hook ""]`).
            ("filter..clean".to_string(), String::new()),
            ("filter..smudge".to_string(), String::new()),
            ("filter..process".to_string(), String::new()),
            ("filter..required".to_string(), "false".to_string()),
            ("diff..command".to_string(), String::new()),
            ("diff..textconv".to_string(), String::new()),
            ("diff..cachetextconv".to_string(), "false".to_string()),
            ("merge..driver".to_string(), String::new()),
            ("credential..helper".to_string(), String::new()),
            ("protocol..allow".to_string(), "never".to_string()),
            ("alias..command".to_string(), String::new()),
            ("http..proxy".to_string(), String::new()),
            ("http..cookieFile".to_string(), String::new()),
            ("http..sslKey".to_string(), String::new()),
            ("http..sslCert".to_string(), String::new()),
            ("http..sslCAInfo".to_string(), String::new()),
            ("http..sslCAPath".to_string(), String::new()),
            ("http..proxySSLKey".to_string(), String::new()),
            ("http..proxySSLCert".to_string(), String::new()),
            ("http..proxySSLCAInfo".to_string(), String::new()),
            ("http..curloptResolve".to_string(), String::new()),
            ("http..saveCookies".to_string(), "false".to_string()),
            ("http..extraHeader".to_string(), String::new()),
            ("http..pinnedPubkey".to_string(), String::new()),
            ("remote..uploadpack".to_string(), "/bin/false".to_string()),
            ("remote..receivepack".to_string(), "/bin/false".to_string()),
            ("remote..proxy".to_string(), String::new()),
            ("remote..vcs".to_string(), String::new()),
            ("difftool..cmd".to_string(), String::new()),
            ("difftool..path".to_string(), "/bin/false".to_string()),
            ("mergetool..cmd".to_string(), String::new()),
            ("mergetool..path".to_string(), "/bin/false".to_string()),
            ("guitool..cmd".to_string(), String::new()),
            ("man..cmd".to_string(), String::new()),
            ("man..path".to_string(), "/bin/false".to_string()),
            ("trailer..cmd".to_string(), String::new()),
            ("trailer..command".to_string(), String::new()),
            ("browser..cmd".to_string(), String::new()),
            ("browser..path".to_string(), "/bin/false".to_string()),
            ("tar..command".to_string(), "/bin/false".to_string()),
            (
                "sendemail..smtpServer".to_string(),
                "/bin/false".to_string(),
            ),
            (
                "sendemail..sendmailCmd".to_string(),
                "/bin/false".to_string(),
            ),
            ("sendemail..toCmd".to_string(), "/bin/false".to_string()),
            ("sendemail..ccCmd".to_string(), "/bin/false".to_string()),
            ("sendemail..headerCmd".to_string(), "/bin/false".to_string()),
            ("submodule..update".to_string(), "none".to_string()),
            ("submodule..ignore".to_string(), "all".to_string()),
            ("hook..enabled".to_string(), "false".to_string()),
            ("hook..event".to_string(), String::new()),
            ("hook..command".to_string(), String::new()),
        ];

        // Statically disable all 29 native `githooks(5)` events for Git 2.56+ config-based hooks
        // (covers both repository-local and global/system friendly-name hooks).
        for &ev in KNOWN_GIT_HOOK_EVENTS {
            raw_pairs.push((format!("hook.{ev}.enabled"), "false".to_string()));
        }

        // Neutralize repo-local path-bearing settings ONLY when the repository config itself
        // defines them, so user-global `core.excludesFile`, `blame.ignoreRevsFile`, and
        // `mailmap.file` remain aligned with Tier-1 `gix` on normal repositories.
        if self.local_path_override_flags & LOCAL_EXCLUDES_FILE != 0 {
            raw_pairs.push(("core.excludesFile".to_string(), String::new()));
        }
        if self.local_path_override_flags & LOCAL_BLAME_IGNORE_REVS_FILE != 0 {
            raw_pairs.push(("blame.ignoreRevsFile".to_string(), String::new()));
        }
        if self.local_path_override_flags & LOCAL_MAILMAP_FILE != 0 {
            raw_pairs.push(("mailmap.file".to_string(), String::new()));
        }
        if self.local_path_override_flags & LOCAL_DIFF_ORDER_FILE != 0 {
            raw_pairs.push(("diff.orderFile".to_string(), "/dev/null".to_string()));
        }
        if self.local_path_override_flags & LOCAL_COMMIT_TEMPLATE != 0 {
            raw_pairs.push(("commit.template".to_string(), "/dev/null".to_string()));
        }
        if self.local_path_override_flags & LOCAL_FORMAT_SIGNATURE_FILE != 0 {
            raw_pairs.push(("format.signatureFile".to_string(), "/dev/null".to_string()));
        }
        if self.local_path_override_flags & LOCAL_HTTP_SSL_VERIFY != 0 {
            raw_pairs.push(("http.sslVerify".to_string(), "true".to_string()));
        }
        let disable_transport_protocols =
            self.local_path_override_flags & LOCAL_REMOTE_PACK_COMMAND != 0;
        if disable_transport_protocols {
            raw_pairs.push(("protocol.allow".to_string(), "never".to_string()));
        }

        for name in self.filter_drivers {
            raw_pairs.push((format!("filter.{name}.clean"), String::new()));
            raw_pairs.push((format!("filter.{name}.smudge"), String::new()));
            raw_pairs.push((format!("filter.{name}.process"), String::new()));
            raw_pairs.push((format!("filter.{name}.required"), "false".to_string()));
        }
        for name in self.diff_drivers {
            raw_pairs.push((format!("diff.{name}.command"), String::new()));
            raw_pairs.push((format!("diff.{name}.textconv"), String::new()));
            raw_pairs.push((format!("diff.{name}.cachetextconv"), "false".to_string()));
        }
        for name in self.merge_drivers {
            raw_pairs.push((format!("merge.{name}.driver"), String::new()));
        }
        for alias in self.alias_keys {
            raw_pairs.push((format!("alias.{alias}"), String::new()));
        }
        for alias_sub in self.alias_subsections {
            raw_pairs.push((format!("alias.{alias_sub}.command"), String::new()));
        }
        for pager_cmd in self.pager_keys {
            raw_pairs.push((format!("pager.{pager_cmd}"), "false".to_string()));
        }
        for cred_url in self.credential_urls {
            raw_pairs.push((format!("credential.{cred_url}.helper"), String::new()));
        }
        for http_url in self.http_urls {
            raw_pairs.push((format!("http.{http_url}.proxy"), String::new()));
            raw_pairs.push((format!("http.{http_url}.cookieFile"), String::new()));
            raw_pairs.push((format!("http.{http_url}.sslKey"), String::new()));
            raw_pairs.push((format!("http.{http_url}.sslCert"), String::new()));
            raw_pairs.push((format!("http.{http_url}.sslCAInfo"), String::new()));
            raw_pairs.push((format!("http.{http_url}.sslCAPath"), String::new()));
            raw_pairs.push((format!("http.{http_url}.proxySSLKey"), String::new()));
            raw_pairs.push((format!("http.{http_url}.proxySSLCert"), String::new()));
            raw_pairs.push((format!("http.{http_url}.proxySSLCAInfo"), String::new()));
            raw_pairs.push((format!("http.{http_url}.curloptResolve"), String::new()));
            raw_pairs.push((format!("http.{http_url}.saveCookies"), "false".to_string()));
            raw_pairs.push((format!("http.{http_url}.extraHeader"), String::new()));
            raw_pairs.push((format!("http.{http_url}.pinnedPubkey"), String::new()));
        }
        for ssl_url in self.http_ssl_verify_urls {
            raw_pairs.push((format!("http.{ssl_url}.sslVerify"), "true".to_string()));
        }
        for proto in self.protocol_names {
            raw_pairs.push((format!("protocol.{proto}.allow"), "never".to_string()));
        }
        for remote in self.remote_names {
            raw_pairs.push((
                format!("remote.{remote}.uploadpack"),
                "/bin/false".to_string(),
            ));
            raw_pairs.push((
                format!("remote.{remote}.receivepack"),
                "/bin/false".to_string(),
            ));
            raw_pairs.push((format!("remote.{remote}.proxy"), String::new()));
            raw_pairs.push((format!("remote.{remote}.vcs"), String::new()));
        }
        for tool in self.tool_names {
            raw_pairs.push((format!("difftool.{tool}.cmd"), String::new()));
            raw_pairs.push((format!("difftool.{tool}.path"), "/bin/false".to_string()));
            raw_pairs.push((format!("mergetool.{tool}.cmd"), String::new()));
            raw_pairs.push((format!("mergetool.{tool}.path"), "/bin/false".to_string()));
            raw_pairs.push((format!("guitool.{tool}.cmd"), String::new()));
            raw_pairs.push((format!("man.{tool}.cmd"), String::new()));
            raw_pairs.push((format!("man.{tool}.path"), "/bin/false".to_string()));
        }
        for trailer in self.trailer_names {
            raw_pairs.push((format!("trailer.{trailer}.cmd"), String::new()));
            raw_pairs.push((format!("trailer.{trailer}.command"), String::new()));
        }
        for browser in self.browser_names {
            raw_pairs.push((format!("browser.{browser}.cmd"), String::new()));
            raw_pairs.push((format!("browser.{browser}.path"), "/bin/false".to_string()));
        }
        for fmt in self.tar_formats {
            raw_pairs.push((format!("tar.{fmt}.command"), "/bin/false".to_string()));
        }
        for ident in self.sendemail_identities {
            raw_pairs.push((
                format!("sendemail.{ident}.smtpServer"),
                "/bin/false".to_string(),
            ));
            raw_pairs.push((
                format!("sendemail.{ident}.sendmailCmd"),
                "/bin/false".to_string(),
            ));
            raw_pairs.push((format!("sendemail.{ident}.toCmd"), "/bin/false".to_string()));
            raw_pairs.push((format!("sendemail.{ident}.ccCmd"), "/bin/false".to_string()));
            raw_pairs.push((
                format!("sendemail.{ident}.headerCmd"),
                "/bin/false".to_string(),
            ));
        }
        for submod in self.submodule_names {
            raw_pairs.push((format!("submodule.{submod}.update"), "none".to_string()));
            raw_pairs.push((format!("submodule.{submod}.ignore"), "all".to_string()));
        }
        for hook_name in self.hook_names {
            // Never emit `hook.<event>.command=` for a known `githooks(5)` event name: Git 2.56+
            // treats multi-valued `hook.<event>.command=""` as an executable empty command and
            // fails `git commit` with `error: cannot run : No such file or directory`.
            if is_known_git_hook_event(&hook_name) {
                continue;
            }
            raw_pairs.push((format!("hook.{hook_name}.enabled"), "false".to_string()));
            raw_pairs.push((format!("hook.{hook_name}.event"), String::new()));
            raw_pairs.push((format!("hook.{hook_name}.command"), String::new()));
        }
        for hook_ev in self.hook_events {
            if !KNOWN_GIT_HOOK_EVENTS.contains(&hook_ev.as_str()) {
                raw_pairs.push((format!("hook.{hook_ev}.enabled"), "false".to_string()));
            }
        }

        let mut env_config_pairs: Vec<(std::ffi::OsString, std::ffi::OsString)> = raw_pairs
            .iter()
            .map(|(k, v)| (latin1_to_os_string(k), latin1_to_os_string(v)))
            .collect();

        let pin_work_tree = if work_dir_has_valid_dot_git || self.has_core_worktree {
            let wt_os = work_dir.as_os_str().to_os_string();
            env_config_pairs.push((
                std::ffi::OsString::from("core.bare"),
                std::ffi::OsString::from("false"),
            ));
            env_config_pairs.push((std::ffi::OsString::from("core.worktree"), wt_os));
            Some(work_dir.to_path_buf())
        } else {
            None
        };

        // Reserve 3 slots for `core.editor`, `sequence.editor`, and `protocol.allow` added per invocation.
        if env_config_pairs.len().saturating_add(3) > MAX_GIT_CONFIG_OVERRIDES {
            return Err(TigError::Security(format!(
                "Repository configuration exceeds maximum safe Git config override cap ({MAX_GIT_CONFIG_OVERRIDES})"
            )));
        }

        // Git ignores `[extensions]` when `core.repositoryformatversion` is `0` or omitted.
        let empty_tree_hash = if self.is_sha256 && self.repo_format_version.unwrap_or(0) >= 1 {
            SHA256_EMPTY_TREE_HEX
        } else {
            SHA1_EMPTY_TREE_HEX
        };

        Ok((
            RepoSanitizationPlan {
                empty_tree_hash,
                pin_work_tree,
                work_dir_is_valid_bare,
                disable_transport_protocols,
                core_worktree_targets: self.core_worktree_targets,
                env_config_pairs,
                watched_files: self.watched_files,
            },
            self.pre_read_fingerprints,
        ))
    }

    /// Parses a single line from `$GIT_DIR/info/attributes` or `.gitattributes` (including
    /// C-style quoted patterns without trailing spaces such as `"*"filter=evil`, lines starting
    /// with vertical tab `\x0b#`, and lines containing interior `\0` bytes truncated by
    /// `attr.c:parse_attr_line`) and inserts any discovered `filter`, `diff`, or `merge` driver
    /// names while enforcing `MAX_GIT_CONFIG_OVERRIDES` inside the token loop.
    pub(super) fn extract_attribute_drivers_from_line(&mut self, line: &str) {
        let stripped_nul = if line.contains('\0') {
            Some(line.replace('\0', ""))
        } else {
            None
        };
        let segments = line.split('\0').chain(stripped_nul.as_deref());

        for segment in segments {
            if self.override_budget_exceeded {
                return;
            }
            let line_no_bom = segment.strip_prefix('\u{FEFF}').unwrap_or(segment);
            let git_trimmed = line_no_bom.trim_matches([' ', '\t', '\r', '\n']);
            if git_trimmed.is_empty() || git_trimmed.starts_with('#') {
                continue;
            }

            let mut candidate_slices = vec![git_trimmed];
            let unicode_trimmed = line_no_bom.trim();
            if unicode_trimmed != git_trimmed && !unicode_trimmed.is_empty() {
                candidate_slices.push(unicode_trimmed);
            }
            for base_slice in [git_trimmed, unicode_trimmed] {
                if let Some(after_open_quote) = base_slice.strip_prefix('"') {
                    let mut escaped = false;
                    for (idx, ch) in after_open_quote.char_indices() {
                        if escaped {
                            escaped = false;
                            continue;
                        }
                        if ch == '\\' {
                            escaped = true;
                        } else if ch == '"' {
                            let remainder = after_open_quote[idx + 1..].trim();
                            if !remainder.is_empty() {
                                candidate_slices.push(remainder);
                            }
                            break;
                        }
                    }
                }
            }

            for slice in candidate_slices {
                let iter_git = slice.split([' ', '\t', '\r', '\n']);
                let iter_unicode = slice.split_whitespace();
                for raw_token in iter_git.chain(iter_unicode) {
                    if self.check_override_budget() {
                        return;
                    }
                    if raw_token.is_empty() {
                        continue;
                    }
                    let mut subtokens = vec![raw_token];
                    if let Some((_, after_q)) = raw_token.rsplit_once('"')
                        && !after_q.is_empty()
                    {
                        subtokens.push(after_q);
                    }
                    for sub in subtokens {
                        let token = sub
                            .strip_prefix('-')
                            .or_else(|| sub.strip_prefix('!'))
                            .unwrap_or(sub);
                        if let Some((prefix, raw_name)) = token.split_once('=') {
                            let clean_name = raw_name.trim_matches('"').trim_matches('\'');
                            if prefix.eq_ignore_ascii_case("filter") {
                                insert_safe_driver_name(&mut self.filter_drivers, raw_name);
                                insert_safe_driver_name(&mut self.filter_drivers, clean_name);
                            } else if prefix.eq_ignore_ascii_case("diff") {
                                insert_safe_driver_name(&mut self.diff_drivers, raw_name);
                                insert_safe_driver_name(&mut self.diff_drivers, clean_name);
                            } else if prefix.eq_ignore_ascii_case("merge") {
                                insert_safe_driver_name(&mut self.merge_drivers, raw_name);
                                insert_safe_driver_name(&mut self.merge_drivers, clean_name);
                            }
                            if self.check_override_budget() {
                                return;
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(super) fn insert_safe_driver_name(set: &mut std::collections::BTreeSet<String>, name: &str) {
    if !name.is_empty() && !name.contains('\0') && !name.contains('\n') && !name.contains('\r') {
        set.insert(name.to_string());
        set.insert(name.to_ascii_lowercase());
    }
}
