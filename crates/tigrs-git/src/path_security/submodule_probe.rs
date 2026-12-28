// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Submodule `.gitmodules`, `.git/modules/`, index, and `HEAD` gitlink probing for config sanitization.

use super::MAX_GIT_CONFIG_OVERRIDES;
use super::command::{
    clear_inherited_git_config_env, ensure_git_config_count_supported, resolve_safe_git_binary,
    sanitize_path_env,
};
use super::config_scanner::{ConfigSanitizationScanner, ConfigStreamMode, KNOWN_GIT_HOOK_EVENTS};
use super::git_discovery::{
    is_forbidden_magic_include_path, is_valid_git_dir, resolve_commondir, resolve_gitfile,
    verify_git_dir_metadata_nonblocking,
};
use super::io_helpers::{
    ConfigReadOutcome, MAX_CONFIG_FILE_BYTES, bytes_to_latin1, bytes_to_latin1_raw,
    expand_with_precomposed_paths, is_searchable_dir, is_valid_git_head_bytes,
    join_raw_index_path_in_worktree, latin1_to_os_string, os_eq_ignore_ascii_case,
    read_raw_bytes_checked,
};
use super::paths::normalize_lexical_path;
use super::refs_and_objects::{
    DirVisitKey, dir_visit_key, obj_dirs_have_promisor_pack, resolve_head_commit_oid_nonblocking,
    verify_loose_object_nonblocking,
};
use super::tree_dag::{
    MAX_TREE_DAG_DEPTH, MAX_TREE_DAG_UNIQUE_PAIRS, TreeDagMemo, open_hardened_fallback_odb,
    resolve_head_commit_and_tree_header_first,
    verify_sha256_trees_dag_and_collect_gitlinks_nonblocking, verify_tree_dag_bounded_in_repo,
    verify_tree_diff_dag_bounded_with_odb,
};
use super::worktree_guard::verify_raw_index_entry_safety;
use std::path::{Path, PathBuf};
use tigrs_core::error::{Result, TigError};

impl ConfigSanitizationScanner {
    /// Returns `true` when scanned repository configuration enables partial clone / promisor.
    pub(super) fn has_partial_clone_config(&self) -> bool {
        for entry in &self.config_files {
            if entry.is_nested_submodule {
                continue;
            }
            for section in entry.file.sections() {
                let name = section.header().name();
                if entry.allow_repo_format && name.eq_ignore_ascii_case(b"extensions") {
                    for key in section.value_names() {
                        let key_str: &str = key.as_ref();
                        if key_str.eq_ignore_ascii_case("partialclone")
                            && section.values(key_str).into_iter().any(|v| {
                                let b: &[u8] = v.as_ref();
                                !b.trim_ascii().is_empty()
                            })
                        {
                            return true;
                        }
                    }
                } else if name.eq_ignore_ascii_case(b"remote") {
                    for key in section.value_names() {
                        let key_str: &str = key.as_ref();
                        if key_str.eq_ignore_ascii_case("partialclonefilter") {
                            return true;
                        }
                        if key_str.eq_ignore_ascii_case("promisor")
                            && section.values(key_str).into_iter().any(|v| {
                                let b: &[u8] = v.as_ref();
                                let b = b.trim_ascii();
                                b.eq_ignore_ascii_case(b"true")
                                    || b == b"1"
                                    || b.eq_ignore_ascii_case(b"yes")
                                    || b.eq_ignore_ascii_case(b"on")
                            })
                        {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    /// Parses raw `.gitmodules` bytes (from the worktree, index `:0:.gitmodules`, or
    /// `HEAD:.gitmodules`) using the C-compatible `config.c` stream lexer AND `gix-config`
    /// fallback to harvest all `[submodule "<name>"]` subsections.
    pub(super) fn scan_gitmodules_bytes(&mut self, raw_bytes: &[u8], source_label: &str) {
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        if raw_bytes.contains(&0) {
            if self.security_error.is_none() {
                self.security_error = Some(format!(
                    "Untrusted repository .gitmodules '{source_label}' contains forbidden NUL byte"
                ));
            }
            return;
        }
        let raw_content = bytes_to_latin1(raw_bytes);
        let dummy_dir = Path::new(".");
        let mut ignored_includes = Vec::new();
        let _ = self.scan_git_config_stream(
            dummy_dir,
            dummy_dir,
            dummy_dir,
            &raw_content,
            &mut ignored_includes,
            0,
            ConfigStreamMode::GitmodulesOnly,
            false,
            false,
        );
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        if let Ok(file) = gix::config::File::try_from(gix::bstr::BStr::new(raw_bytes)) {
            for section in file.sections() {
                let header = section.header();
                if header.name().eq_ignore_ascii_case(b"submodule")
                    && let Some(sub) = header.subsection_name()
                {
                    if sub.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0) {
                        if self.security_error.is_none() {
                            self.security_error = Some(
                                "Untrusted repository .gitmodules subsection contains forbidden CR/LF/NUL byte"
                                    .to_string(),
                            );
                        }
                        return;
                    }
                    let sub_str = bytes_to_latin1_raw(sub.as_ref());
                    if !sub_str.is_empty() {
                        self.record_driver_section("submodule", &sub_str, &sub_str, &sub_str);
                    }
                }
            }
        }
    }

    /// Scans a worktree `.gitmodules` file to harvest `[submodule "<name>"]` subsections so
    /// `submodule.<name>.ignore=all` and `submodule.<name>.update=none` neutralize submodule
    /// recursion even when `.gitmodules` overrides `diff.ignoreSubmodules`.
    pub(super) fn scan_gitmodules_file(&mut self, path: &Path) {
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        self.record_watched_pre_read(path.to_path_buf());
        let raw_bytes = match read_raw_bytes_checked(path) {
            ConfigReadOutcome::Bytes(b) => b,
            ConfigReadOutcome::SecurityViolation(msg) => {
                if self.security_error.is_none() {
                    self.security_error = Some(msg);
                }
                return;
            }
            ConfigReadOutcome::MissingOrSkipped => return,
        };
        let label = path.display().to_string();
        self.scan_gitmodules_bytes(&raw_bytes, &label);
    }

    /// Scans a nested submodule or embedded-gitlink `.git` directory or gitfile so every
    /// submodule-local driver (`filter.*`, `diff.*`, `merge.*`, `hook.*`, `info/attributes`)
    /// is neutralized in `GIT_CONFIG_COUNT` (which Git propagates into submodule child processes).
    pub(super) fn scan_nested_git_entry(&mut self, dot_git: &Path, sub_wt: &Path, depth: usize) {
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        if depth > 8 {
            self.security_error = Some(
                "Untrusted repository exceeds maximum safe nested submodule depth (8)".to_string(),
            );
            return;
        }
        self.record_watched_pre_read(dot_git.to_path_buf());
        if dot_git.symlink_metadata().is_err() {
            return;
        }
        if is_forbidden_magic_include_path("", dot_git) {
            if self.security_error.is_none() {
                self.security_error = Some(format!(
                    "Untrusted nested submodule .git entry '{}' resolves through forbidden procfs/fd path",
                    dot_git.display()
                ));
            }
            return;
        }

        let mut git_dirs_to_scan: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
        if dot_git.is_dir() {
            let common = resolve_commondir(
                dot_git,
                &mut self.security_error,
                &mut self.watched_files,
                &mut self.pre_read_fingerprints,
            );
            let effective_common = if dot_git.join("commondir").symlink_metadata().is_ok() {
                common.authoritative.clone()
            } else {
                Some(dot_git.to_path_buf())
            };
            for c in common.scan_dirs {
                git_dirs_to_scan.push((c.clone(), Some(c)));
            }
            git_dirs_to_scan.push((dot_git.to_path_buf(), effective_common));
        } else {
            let gf = resolve_gitfile(
                dot_git,
                sub_wt,
                &mut self.security_error,
                &mut self.watched_files,
                &mut self.pre_read_fingerprints,
            );
            for target_dir in gf.scan_dirs {
                let common = resolve_commondir(
                    &target_dir,
                    &mut self.security_error,
                    &mut self.watched_files,
                    &mut self.pre_read_fingerprints,
                );
                let effective_common = if target_dir.join("commondir").symlink_metadata().is_ok() {
                    common.authoritative.clone()
                } else {
                    Some(target_dir.clone())
                };
                for c in common.scan_dirs {
                    git_dirs_to_scan.push((c.clone(), Some(c)));
                }
                git_dirs_to_scan.push((target_dir, effective_common));
            }
        }

        for (raw_gd, common_for_gd) in git_dirs_to_scan {
            if self.override_budget_exceeded || self.security_error.is_some() {
                break;
            }
            for gd in expand_with_precomposed_paths(&[raw_gd]) {
                if self.override_budget_exceeded || self.security_error.is_some() {
                    break;
                }
                let canon = gd
                    .canonicalize()
                    .unwrap_or_else(|_| normalize_lexical_path(&gd));
                if self.visited_nested_git_dirs.insert(canon.clone()) {
                    self.scan_git_dir(&gd, sub_wt, false, true);
                    self.scan_modules_dir(&gd.join("modules"), depth + 1);
                }
                if let Some(ref auth_common) = common_for_gd {
                    let common_canon = auth_common
                        .canonicalize()
                        .unwrap_or_else(|_| normalize_lexical_path(auth_common));
                    let mut candidate_wts = vec![sub_wt.to_path_buf()];
                    for key_canon in [&canon, &common_canon] {
                        if let Some(nested_wts) = self.nested_worktree_targets.get(key_canon) {
                            for wt in nested_wts {
                                if !candidate_wts.contains(wt) {
                                    candidate_wts.push(wt.clone());
                                }
                            }
                        }
                    }
                    let mut new_wts = Vec::new();
                    for wt in candidate_wts {
                        let wt_canon = wt
                            .canonicalize()
                            .unwrap_or_else(|_| normalize_lexical_path(&wt));
                        if self
                            .visited_nested_gitdir_worktrees
                            .insert((canon.clone(), wt_canon))
                        {
                            // Watch `<wt>/.gitmodules` unconditionally (even if absent) so creating
                            // one later invalidates `PLAN_CACHE`.
                            self.scan_gitmodules_file(&wt.join(".gitmodules"));
                            self.resolve_nested_submodule_gitdirs_for_wt(
                                &canon,
                                &common_canon,
                                &wt,
                            );
                            new_wts.push(wt);
                        }
                    }
                    if !new_wts.is_empty() {
                        self.scan_index_and_head_submodules(&gd, auth_common, &new_wts, depth + 1);
                    }
                }
            }
        }

        if !self.override_budget_exceeded && self.security_error.is_none() {
            self.scan_gitmodules_file(&sub_wt.join(".gitmodules"));
        }
    }

    /// Resolves any relative `submodule.<gc>.gitdir` paths recorded under `canon` / `common_canon`
    /// against a newly discovered submodule worktree `wt` and enqueues them for scanning.
    pub(super) fn resolve_nested_submodule_gitdirs_for_wt(
        &mut self,
        canon: &Path,
        common_canon: &Path,
        wt: &Path,
    ) {
        let mut rel_sub_gitdirs = Vec::new();
        for key_canon in [canon, common_canon] {
            if let Some(rels) = self.nested_submodule_gitdir_rels.get(key_canon) {
                for rel in rels {
                    rel_sub_gitdirs.push(rel.clone());
                }
            }
        }
        for rel in rel_sub_gitdirs {
            let resolved = wt.join(&rel);
            if is_forbidden_magic_include_path("", &resolved) {
                if self.security_error.is_none() {
                    self.security_error = Some(format!(
                        "Untrusted nested submodule.*.gitdir '{}' resolves through forbidden procfs/fd path",
                        resolved.display()
                    ));
                }
                break;
            }
            let entry = (resolved, wt.to_path_buf());
            if self.submodule_gitdir_targets_set.insert(entry.clone()) {
                if self.submodule_gitdir_targets_set.len() > 1_024 {
                    if self.security_error.is_none() {
                        self.security_error = Some(
                            "Untrusted repository exceeds maximum safe submodule.*.gitdir target count (1024)"
                                .to_string(),
                        );
                    }
                    break;
                }
                self.submodule_gitdir_targets.push(entry);
            }
        }
    }

    /// Walks `<git_dir>/modules/**` to discover and scan every submodule metadata directory
    /// stored under `.git/modules/`. Fails closed if `modules/` exceeds 256 directories or
    /// depth 16, or traverses a forbidden procfs/fd symlink.
    pub(super) fn scan_modules_dir(&mut self, modules_dir: &Path, depth: usize) {
        const MAX_MODULES_ENTRIES: usize = 131_072;
        const MAX_MODULE_PROBE_ENTRIES: usize = 8_192;
        const MAX_LFS_PROBE_DIRS: usize = 70_000;
        const MAX_LFS_PROBE_ENTRIES: usize = 262_144;
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        if depth > 8 {
            self.security_error = Some(
                "Untrusted repository exceeds maximum safe nested submodule depth (8)".to_string(),
            );
            return;
        }
        self.record_watched_pre_read(modules_dir.to_path_buf());
        if modules_dir.symlink_metadata().is_err() {
            return;
        }
        if is_forbidden_magic_include_path("", modules_dir) {
            if self.security_error.is_none() {
                self.security_error = Some(format!(
                    "Untrusted repository modules directory '{}' resolves through forbidden procfs/fd path",
                    modules_dir.display()
                ));
            }
            return;
        }
        if !modules_dir.is_dir() {
            return;
        }

        let is_git_metadata_dir = |p: &Path| -> bool {
            p.join("config").symlink_metadata().is_ok()
                || p.join("config.worktree").symlink_metadata().is_ok()
                || p.join("HEAD").symlink_metadata().is_ok()
                || p.join("info").join("attributes").symlink_metadata().is_ok()
        };
        // Non-`HEAD` markers used inside a validated module gitdir's `refs/` and `logs/`
        // hierarchies, where `logs/HEAD` and `refs/remotes/<remote>/HEAD` are ordinary Git files
        // rather than nested Git repositories.
        let is_non_head_git_metadata_dir = |p: &Path| -> bool {
            p.join("config").symlink_metadata().is_ok()
                || p.join("config.worktree").symlink_metadata().is_ok()
                || p.join("commondir").symlink_metadata().is_ok()
                || p.join("gitdir").symlink_metadata().is_ok()
                || p.join("objects").symlink_metadata().is_ok()
                || p.join("info").join("attributes").symlink_metadata().is_ok()
        };
        // Git LFS stores blobs under `lfs/objects/<xx>/<yy>/<oid>`, so a plain `objects/` directory
        // (without Git ODB `pack/` or `info/` entries) must not disqualify `lfs/` from the dedicated
        // `MAX_LFS_PROBE_DIRS` probe; a symlinked/non-dir `objects` or any other Git repository
        // marker still routes `lfs/` through full nested git-directory scanning.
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
                                && !is_git_metadata_dir(&child)
                                && !dir_has_subdir_or_symlink(&child)
                        });
                        if !allowed {
                            return true;
                        }
                    }
                }
                false
            };

        let mut outer_visited: std::collections::HashSet<DirVisitKey> =
            std::collections::HashSet::new();
        if let Some(k) = dir_visit_key(modules_dir) {
            outer_visited.insert(k);
        }
        let mut queue = std::collections::VecDeque::new();
        queue.push_back((modules_dir.to_path_buf(), 0usize, false));
        let mut visited_dirs = 0usize;
        let mut outer_entries_seen = 0usize;
        while let Some((dir, rel_depth, parent_is_validated_gitdir)) = queue.pop_front() {
            if self.override_budget_exceeded || self.security_error.is_some() {
                break;
            }
            if rel_depth > 16 || visited_dirs >= 8_192 {
                if self.security_error.is_none() {
                    self.security_error = Some(
                        "Untrusted repository .git/modules exceeds maximum safe directory/depth limit"
                            .to_string(),
                    );
                }
                break;
            }
            visited_dirs += 1;

            let is_git_subdir = dir != modules_dir && is_git_metadata_dir(&dir);
            let mut is_validated_module_gitdir = false;
            if is_git_subdir {
                let common = resolve_commondir(
                    &dir,
                    &mut self.security_error,
                    &mut self.watched_files,
                    &mut self.pre_read_fingerprints,
                );
                is_validated_module_gitdir = is_valid_git_dir(
                    &dir,
                    &common,
                    &mut self.security_error,
                    &mut self.watched_files,
                    &mut self.pre_read_fingerprints,
                );
                let canon = dir
                    .canonicalize()
                    .unwrap_or_else(|_| normalize_lexical_path(&dir));
                let effective_common = if dir.join("commondir").symlink_metadata().is_ok() {
                    common.authoritative.clone()
                } else {
                    Some(dir.clone())
                };
                if self.visited_nested_git_dirs.insert(canon.clone()) {
                    for c in common.scan_dirs {
                        let c_canon = c
                            .canonicalize()
                            .unwrap_or_else(|_| normalize_lexical_path(&c));
                        if self.visited_nested_git_dirs.insert(c_canon) {
                            self.scan_git_dir(&c, &dir, false, true);
                        }
                    }
                    self.scan_git_dir(&dir, &dir, false, true);
                }
                if let Some(ref auth_common) = effective_common {
                    let common_canon = auth_common
                        .canonicalize()
                        .unwrap_or_else(|_| normalize_lexical_path(auth_common));
                    let mut candidate_wts = Vec::new();
                    for key_canon in [&canon, &common_canon] {
                        if let Some(nested_wts) = self.nested_worktree_targets.get(key_canon) {
                            for wt in nested_wts {
                                if !candidate_wts.contains(wt) {
                                    candidate_wts.push(wt.clone());
                                }
                            }
                        }
                    }
                    if candidate_wts.is_empty() {
                        candidate_wts.push(dir.clone());
                    }
                    let mut new_wts = Vec::new();
                    for wt in candidate_wts {
                        let wt_canon = wt
                            .canonicalize()
                            .unwrap_or_else(|_| normalize_lexical_path(&wt));
                        if self
                            .visited_nested_gitdir_worktrees
                            .insert((canon.clone(), wt_canon))
                        {
                            self.scan_gitmodules_file(&wt.join(".gitmodules"));
                            self.resolve_nested_submodule_gitdirs_for_wt(
                                &canon,
                                &common_canon,
                                &wt,
                            );
                            new_wts.push(wt);
                        }
                    }
                    if !new_wts.is_empty() {
                        self.scan_index_and_head_submodules(&dir, auth_common, &new_wts, depth + 1);
                    }
                }
            }

            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(err) => {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Failed to inspect repository modules directory '{}': {err}",
                            dir.display()
                        ));
                    }
                    return;
                }
            };
            let mut subdirs = Vec::new();
            let dir_is_validated_objects =
                parent_is_validated_gitdir && dir.file_name().is_some_and(|n| n == "objects");
            let mut objects_loose_fanouts = 0usize;
            for entry_res in entries {
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(err) => {
                        if self.security_error.is_none() {
                            self.security_error = Some(format!(
                                "Failed to read modules directory entry under '{}': {err}",
                                dir.display()
                            ));
                        }
                        return;
                    }
                };
                let name = entry.file_name();
                let path = entry.path();
                let is_symlink = path
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_type().is_symlink());
                if is_symlink && is_forbidden_magic_include_path("", &path) {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository modules entry '{}' resolves through forbidden procfs/fd path",
                            path.display()
                        ));
                    }
                    return;
                }
                // Standard flat loose-object `00..ff` fanout dirs inside a validated module's
                // `objects/` directory are capped at 256 per `objects/` dir and do not consume
                // `outer_entries_seen`, preventing repos with 32+ submodules from exceeding 8,192.
                if dir_is_validated_objects
                    && !is_symlink
                    && path.is_dir()
                    && objects_loose_fanouts < 256
                    && name
                        .to_str()
                        .is_some_and(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    && !is_git_metadata_dir(&path)
                    && !dir_has_subdir_or_symlink(&path)
                {
                    objects_loose_fanouts += 1;
                    continue;
                }
                outer_entries_seen += 1;
                if outer_entries_seen > MAX_MODULES_ENTRIES {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository .git/modules exceeds maximum safe entry count ({MAX_MODULES_ENTRIES})"
                        ));
                    }
                    return;
                }
                if !path.is_dir() {
                    continue;
                }
                // Inside a validated module gitdir's `objects/` directory, skip `pack` (allowing
                // flat `multi-pack-index.d`) and `info` (allowing flat `commit-graphs`) ONLY when
                // they hold no Git metadata AND no unexpected subdirectories or symlinks.
                if dir_is_validated_objects {
                    if os_eq_ignore_ascii_case(&name, "pack")
                        && !is_git_metadata_dir(&path)
                        && !dir_has_unexpected_subdir_or_symlink(&path, Some("multi-pack-index.d"))
                    {
                        continue;
                    }
                    if os_eq_ignore_ascii_case(&name, "info")
                        && !is_git_metadata_dir(&path)
                        && !dir_has_unexpected_subdir_or_symlink(&path, Some("commit-graphs"))
                    {
                        continue;
                    }
                }
                // Inside a validated module gitdir, skip flat metadata directories (`hooks`,
                // `reftable`, `info`, `branches`) ONLY when they contain no Git metadata and no
                // subdirectories/symlinks. For `refs` and `logs` (which legitimately contain
                // `logs/HEAD`, `refs/remotes/<remote>/HEAD`, and branch subdirs), run a dedicated
                // bounded probe using non-`HEAD` gitdir markers so normal branch hierarchies never
                // spill into the outer module queue.
                if is_validated_module_gitdir {
                    match name.to_str() {
                        Some("hooks" | "reftable" | "info" | "branches")
                            if !is_git_metadata_dir(&path) && !dir_has_subdir_or_symlink(&path) =>
                        {
                            continue;
                        }
                        Some("refs" | "logs") if !is_non_head_git_metadata_dir(&path) => {
                            let mut probe_visited: std::collections::HashSet<DirVisitKey> =
                                std::collections::HashSet::new();
                            if let Some(k) = dir_visit_key(&path) {
                                probe_visited.insert(k);
                            }
                            let mut probe_q = std::collections::VecDeque::new();
                            probe_q.push_back((path.clone(), 0usize));
                            let mut probed = 0usize;
                            let mut probe_entries_seen = 0usize;
                            while let Some((pdir, pdepth)) = probe_q.pop_front() {
                                if pdepth > 16 || probed >= 4_096 {
                                    if self.security_error.is_none() {
                                        self.security_error = Some(
                                            "Untrusted repository .git/modules refs/logs exceeds maximum safe directory/depth limit"
                                                .to_string(),
                                        );
                                    }
                                    return;
                                }
                                probed += 1;
                                let pentries = match std::fs::read_dir(&pdir) {
                                    Ok(pe) => pe,
                                    Err(err) => {
                                        if self.security_error.is_none() {
                                            self.security_error = Some(format!(
                                                "Failed to inspect modules refs/logs directory '{}': {err}",
                                                pdir.display()
                                            ));
                                        }
                                        return;
                                    }
                                };
                                for pe_res in pentries {
                                    probe_entries_seen += 1;
                                    if probe_entries_seen > MAX_MODULE_PROBE_ENTRIES {
                                        if self.security_error.is_none() {
                                            self.security_error = Some(format!(
                                                "Untrusted repository .git/modules refs/logs exceeds maximum safe entry count ({MAX_MODULE_PROBE_ENTRIES})"
                                            ));
                                        }
                                        return;
                                    }
                                    let pe = match pe_res {
                                        Ok(e) => e,
                                        Err(err) => {
                                            if self.security_error.is_none() {
                                                self.security_error = Some(format!(
                                                    "Failed to read modules refs/logs entry under '{}': {err}",
                                                    pdir.display()
                                                ));
                                            }
                                            return;
                                        }
                                    };
                                    let pp = pe.path();
                                    if pp
                                        .symlink_metadata()
                                        .is_ok_and(|m| m.file_type().is_symlink())
                                        && is_forbidden_magic_include_path("", &pp)
                                    {
                                        if self.security_error.is_none() {
                                            self.security_error = Some(format!(
                                                "Untrusted repository modules entry '{}' resolves through forbidden procfs/fd path",
                                                pp.display()
                                            ));
                                        }
                                        return;
                                    }
                                    if pp.is_dir() {
                                        if is_non_head_git_metadata_dir(&pp) {
                                            subdirs.push(pp);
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
                        _ => {}
                    }
                    if name.to_str().is_some_and(|s| s.eq_ignore_ascii_case("lfs"))
                        && !is_lfs_git_dir_candidate(&path)
                    {
                        let mut lfs_visited: std::collections::HashSet<DirVisitKey> =
                            std::collections::HashSet::new();
                        if let Some(k) = dir_visit_key(&path) {
                            lfs_visited.insert(k);
                        }
                        let mut lfs_q = std::collections::VecDeque::new();
                        lfs_q.push_back((path.clone(), 0usize));
                        let mut lfs_probed = 0usize;
                        let mut lfs_entries_seen = 0usize;
                        while let Some((ldir, ldepth)) = lfs_q.pop_front() {
                            if ldepth > 8 || lfs_probed >= MAX_LFS_PROBE_DIRS {
                                if self.security_error.is_none() {
                                    self.security_error = Some(
                                        "Untrusted repository .git/modules lfs exceeds maximum safe directory/depth limit"
                                            .to_string(),
                                    );
                                }
                                return;
                            }
                            lfs_probed += 1;
                            let lentries = match std::fs::read_dir(&ldir) {
                                Ok(le) => le,
                                Err(err) => {
                                    if self.security_error.is_none() {
                                        self.security_error = Some(format!(
                                            "Failed to inspect modules lfs directory '{}': {err}",
                                            ldir.display()
                                        ));
                                    }
                                    return;
                                }
                            };
                            for le_res in lentries {
                                lfs_entries_seen += 1;
                                if lfs_entries_seen > MAX_LFS_PROBE_ENTRIES {
                                    if self.security_error.is_none() {
                                        self.security_error = Some(format!(
                                            "Untrusted repository .git/modules lfs exceeds maximum safe entry count ({MAX_LFS_PROBE_ENTRIES})"
                                        ));
                                    }
                                    return;
                                }
                                let le = match le_res {
                                    Ok(e) => e,
                                    Err(err) => {
                                        if self.security_error.is_none() {
                                            self.security_error = Some(format!(
                                                "Failed to read modules lfs entry under '{}': {err}",
                                                ldir.display()
                                            ));
                                        }
                                        return;
                                    }
                                };
                                let lp = le.path();
                                if lp
                                    .symlink_metadata()
                                    .is_ok_and(|m| m.file_type().is_symlink())
                                    && is_forbidden_magic_include_path("", &lp)
                                {
                                    if self.security_error.is_none() {
                                        self.security_error = Some(format!(
                                            "Untrusted repository modules lfs entry '{}' resolves through forbidden procfs/fd path",
                                            lp.display()
                                        ));
                                    }
                                    return;
                                }
                                if lp.is_dir() {
                                    if is_non_head_git_metadata_dir(&lp) {
                                        subdirs.push(lp);
                                    } else if let Some(k) = dir_visit_key(&lp)
                                        && lfs_visited.insert(k)
                                    {
                                        lfs_q.push_back((lp, ldepth + 1));
                                    }
                                }
                            }
                        }
                        continue;
                    }
                }
                subdirs.push(path);
            }
            subdirs.sort();
            for subdir in subdirs {
                if let Some(k) = dir_visit_key(&subdir)
                    && outer_visited.insert(k)
                {
                    queue.push_back((subdir, rel_depth + 1, is_validated_module_gitdir));
                }
            }
        }
    }

    /// Recursively collects `160000` (`Commit`) gitlink entries from a `gix` tree object without
    /// trusting `.git/index`'s unverified `TREE` cache-tree extension, validating every loose
    /// tree object non-blockingly before opening it.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn collect_gitlinks_from_gix_tree(
        &mut self,
        repo: &gix::Repository,
        tree_id: gix::ObjectId,
        obj_dirs: &[PathBuf],
        prefix: &[u8],
        out: &mut std::collections::BTreeSet<Vec<u8>>,
        visited_trees: &mut usize,
        tree_memo: &mut std::collections::HashMap<gix::ObjectId, Vec<Vec<u8>>>,
        tree_depth: usize,
        is_partial: bool,
    ) {
        self.collect_gitlinks_from_odb_tree(
            &repo.objects,
            tree_id,
            obj_dirs,
            prefix,
            out,
            visited_trees,
            tree_memo,
            tree_depth,
            is_partial,
        );
    }

    /// Recursively collects `160000` (`Commit`) gitlink entries directly from a [`gix::odb::Handle`]
    /// without requiring a full [`gix::Repository`] (supporting bare-`\r` configs and reftable
    /// repos in-process without spawning per-tree `git ls-tree` subprocesses), memoizing visited
    /// subtree OIDs so shared DAG subtrees are traversed at most once.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn collect_gitlinks_from_odb_tree(
        &mut self,
        odb: &gix::odb::Handle,
        tree_id: gix::ObjectId,
        obj_dirs: &[PathBuf],
        prefix: &[u8],
        out: &mut std::collections::BTreeSet<Vec<u8>>,
        visited_trees: &mut usize,
        tree_memo: &mut std::collections::HashMap<gix::ObjectId, Vec<Vec<u8>>>,
        tree_depth: usize,
        is_partial: bool,
    ) {
        const MAX_DISCOVERED_GITLINKS: usize = 4_096;
        let rels = self.collect_subtree_gitlinks_memoized(
            odb,
            tree_id,
            obj_dirs,
            visited_trees,
            tree_memo,
            tree_depth,
            is_partial,
        );
        for rel in rels {
            let mut full =
                Vec::with_capacity(prefix.len() + usize::from(!prefix.is_empty()) + rel.len());
            if !prefix.is_empty() {
                full.extend_from_slice(prefix);
                full.push(b'/');
            }
            full.extend_from_slice(&rel);
            if out.insert(full) {
                self.total_gitlinks_discovered += 1;
                if out.len() > MAX_DISCOVERED_GITLINKS
                    || self.total_gitlinks_discovered > MAX_DISCOVERED_GITLINKS
                {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository exceeds maximum safe gitlink count ({MAX_DISCOVERED_GITLINKS})"
                        ));
                    }
                    return;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_subtree_gitlinks_memoized(
        &mut self,
        odb: &gix::odb::Handle,
        tree_id: gix::ObjectId,
        obj_dirs: &[PathBuf],
        visited_trees: &mut usize,
        tree_memo: &mut std::collections::HashMap<gix::ObjectId, Vec<Vec<u8>>>,
        tree_depth: usize,
        is_partial: bool,
    ) -> Vec<Vec<u8>> {
        use gix::objs::{FindExt as _, FindHeader as _};
        const MAX_DISCOVERED_GITLINKS: usize = 4_096;
        const MAX_TREE_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
        if self.override_budget_exceeded || self.security_error.is_some() {
            return Vec::new();
        }
        if tree_depth > MAX_TREE_DAG_DEPTH {
            if self.security_error.is_none() {
                self.security_error = Some(
                    "Untrusted repository tree exceeds maximum safe submodule scan depth/budget"
                        .to_string(),
                );
            }
            return Vec::new();
        }
        if tree_id.is_empty_tree() {
            return Vec::new();
        }
        if let Some(cached) = tree_memo.get(&tree_id) {
            return cached.clone();
        }
        if *visited_trees >= MAX_TREE_DAG_UNIQUE_PAIRS {
            if self.security_error.is_none() {
                self.security_error = Some(
                    "Untrusted repository tree exceeds maximum safe submodule scan depth/budget"
                        .to_string(),
                );
            }
            return Vec::new();
        }
        *visited_trees += 1;
        if let Err(msg) = verify_loose_object_nonblocking(obj_dirs, tree_id) {
            if self.security_error.is_none() {
                self.security_error = Some(msg);
            }
            return Vec::new();
        }
        match odb.try_header(&tree_id) {
            Ok(Some(hdr)) if hdr.size > MAX_TREE_OBJECT_BYTES => {
                if self.security_error.is_none() {
                    self.security_error = Some(format!(
                        "Repository tree object exceeds maximum safe size ({MAX_TREE_OBJECT_BYTES} bytes)"
                    ));
                }
                return Vec::new();
            }
            Ok(Some(_)) => {}
            Ok(None) if is_partial => {
                if tree_memo.len() < MAX_TREE_DAG_UNIQUE_PAIRS {
                    tree_memo.insert(tree_id, Vec::new());
                }
                return Vec::new();
            }
            _ => {
                if self.security_error.is_none() {
                    self.security_error = Some(
                        "Failed to inspect repository tree header while scanning for nested gitlinks"
                            .to_string(),
                    );
                }
                return Vec::new();
            }
        }
        let mut buf = Vec::new();
        let tree_iter = match odb.find_tree_iter(&tree_id, &mut buf) {
            Ok(iter) => iter,
            Err(_) if is_partial => {
                if tree_memo.len() < MAX_TREE_DAG_UNIQUE_PAIRS {
                    tree_memo.insert(tree_id, Vec::new());
                }
                return Vec::new();
            }
            Err(_) => {
                if self.security_error.is_none() {
                    self.security_error = Some(
                        "Failed to inspect repository tree while scanning for nested gitlinks"
                            .to_string(),
                    );
                }
                return Vec::new();
            }
        };
        let mut local_gitlinks: Vec<Vec<u8>> = Vec::new();
        let mut child_trees: Vec<(gix::ObjectId, Vec<u8>)> = Vec::new();
        for entry_res in tree_iter {
            let Ok(entry) = entry_res else {
                if self.security_error.is_none() {
                    self.security_error = Some(
                        "Untrusted repository tree contains malformed entry while scanning for gitlinks"
                            .to_string(),
                    );
                }
                return Vec::new();
            };
            let kind = entry.mode.kind();
            if kind != gix::object::tree::EntryKind::Commit
                && kind != gix::object::tree::EntryKind::Tree
            {
                continue;
            }
            let name: &[u8] = entry.filename.as_ref();
            if kind == gix::object::tree::EntryKind::Commit {
                local_gitlinks.push(name.to_vec());
                if local_gitlinks.len() > MAX_DISCOVERED_GITLINKS {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository exceeds maximum safe gitlink count ({MAX_DISCOVERED_GITLINKS})"
                        ));
                    }
                    return Vec::new();
                }
            } else {
                child_trees.push((entry.oid.to_owned(), name.to_vec()));
            }
        }
        drop(buf);
        for (child_oid, child_name) in child_trees {
            let child_gitlinks = self.collect_subtree_gitlinks_memoized(
                odb,
                child_oid,
                obj_dirs,
                visited_trees,
                tree_memo,
                tree_depth + 1,
                is_partial,
            );
            if self.override_budget_exceeded || self.security_error.is_some() {
                return Vec::new();
            }
            for child_rel in child_gitlinks {
                let mut rel = Vec::with_capacity(child_name.len() + 1 + child_rel.len());
                rel.extend_from_slice(&child_name);
                rel.push(b'/');
                rel.extend_from_slice(&child_rel);
                local_gitlinks.push(rel);
                if local_gitlinks.len() > MAX_DISCOVERED_GITLINKS {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository exceeds maximum safe gitlink count ({MAX_DISCOVERED_GITLINKS})"
                        ));
                    }
                    return Vec::new();
                }
            }
        }
        if tree_memo.len() < MAX_TREE_DAG_UNIQUE_PAIRS {
            tree_memo.insert(tree_id, local_gitlinks.clone());
        }
        local_gitlinks
    }

    /// Builds a locked, read-only Git plumbing command scoped strictly to `git_dir`/`common_dir`
    /// with global/system configs disabled, replace objects disabled, no network protocols,
    /// relative `PATH` segments removed, user `safe.directory` entries forwarded, and every known
    /// safety key plus already-discovered drivers neutralized via `GIT_CONFIG_COUNT`.
    pub(super) fn build_locked_probe_git_command(
        &self,
        git_bin: &std::ffi::OsStr,
        git_dir: &Path,
        common_dir: &Path,
        wt_root: Option<&Path>,
    ) -> Result<std::process::Command> {
        let mut cmd = std::process::Command::new(git_bin);
        clear_inherited_git_config_env(&mut cmd);
        sanitize_path_env(&mut cmd);
        cmd.env("GIT_DIR", git_dir)
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .env_remove("GIT_NAMESPACE")
            .env_remove("GIT_REPLACE_REF_BASE")
            .env_remove("GIT_GLOB_PATHSPECS")
            .env_remove("GIT_NOGLOB_PATHSPECS")
            .env_remove("GIT_ICASE_PATHSPECS")
            .env_remove("GIT_CONFIG_SYSTEM")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env(
                "GIT_GRAFT_FILE",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_LITERAL_PATHSPECS", "1")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_PROTOCOL_FROM_USER", "0")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_PAGER", "cat")
            .env("GIT_PROXY_COMMAND", "/bin/false")
            .env("GIT_EDITOR", "/bin/false")
            .stderr(std::process::Stdio::null());
        if common_dir != git_dir {
            cmd.env("GIT_COMMON_DIR", common_dir);
        }
        if let Some(wt) = wt_root {
            cmd.env("GIT_WORK_TREE", wt);
            if wt.is_dir() {
                cmd.current_dir(wt);
            }
        }
        let mut pairs: Vec<(String, String)> = vec![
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
            ("protocol.allow".to_string(), "never".to_string()),
            ("submodule.recurse".to_string(), "false".to_string()),
            ("gc.auto".to_string(), "0".to_string()),
            ("maintenance.auto".to_string(), "false".to_string()),
            ("core.editor".to_string(), "/bin/false".to_string()),
            ("sequence.editor".to_string(), "/bin/false".to_string()),
            ("filter..clean".to_string(), String::new()),
            ("filter..smudge".to_string(), String::new()),
            ("filter..process".to_string(), String::new()),
            ("diff..command".to_string(), String::new()),
            ("diff..textconv".to_string(), String::new()),
        ];
        for sd in &self.user_safe_directories {
            pairs.push(("safe.directory".to_string(), sd.clone()));
        }
        for &ev in KNOWN_GIT_HOOK_EVENTS {
            pairs.push((format!("hook.{ev}.enabled"), "false".to_string()));
        }
        for name in &self.filter_drivers {
            pairs.push((format!("filter.{name}.clean"), String::new()));
            pairs.push((format!("filter.{name}.smudge"), String::new()));
            pairs.push((format!("filter.{name}.process"), String::new()));
        }
        for name in &self.diff_drivers {
            pairs.push((format!("diff.{name}.command"), String::new()));
            pairs.push((format!("diff.{name}.textconv"), String::new()));
        }
        if pairs.len() > MAX_GIT_CONFIG_OVERRIDES {
            return Err(TigError::Security(format!(
                "Repository configuration exceeds maximum safe Git config override cap ({MAX_GIT_CONFIG_OVERRIDES})"
            )));
        }
        for (idx, (k, v)) in pairs.iter().enumerate() {
            cmd.env(format!("GIT_CONFIG_KEY_{idx}"), latin1_to_os_string(k));
            cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), latin1_to_os_string(v));
        }
        cmd.env("GIT_CONFIG_COUNT", pairs.len().to_string());
        cmd.arg("--no-optional-locks");
        Ok(cmd)
    }

    /// Runs a locked read-only plumbing command with a hard execution timeout (clamped to the
    /// cumulative scan deadline) and bounded stdout read, killing the child immediately on
    /// timeout or oversized output so planted FIFOs or object bombs can never hang or exhaust RAM.
    pub(super) fn run_locked_probe_command(
        cmd: std::process::Command,
        stdin_bytes: Option<&[u8]>,
        max_bytes: u64,
        scan_deadline: std::time::Instant,
    ) -> std::result::Result<Vec<u8>, String> {
        Self::run_locked_probe_command_inner(cmd, stdin_bytes, max_bytes, scan_deadline)
            .map_err(|(_, msg)| msg)
    }

    fn run_locked_probe_command_inner(
        mut cmd: std::process::Command,
        stdin_bytes: Option<&[u8]>,
        max_bytes: u64,
        scan_deadline: std::time::Instant,
    ) -> std::result::Result<Vec<u8>, (Option<i32>, String)> {
        use std::io::{Read as _, Write as _};
        use std::time::{Duration, Instant};

        const PER_CMD_TIMEOUT: Duration = Duration::from_secs(10);
        let now = Instant::now();
        let Some(remaining_scan) = scan_deadline.checked_duration_since(now) else {
            return Err((
                None,
                "Locked git metadata probe exceeded cumulative timeout budget".to_string(),
            ));
        };
        let timeout = remaining_scan.min(PER_CMD_TIMEOUT);
        let deadline = now + timeout;

        if stdin_bytes.is_some() {
            cmd.stdin(std::process::Stdio::piped());
        } else {
            cmd.stdin(std::process::Stdio::null());
        }
        cmd.stdout(std::process::Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| {
            (
                None,
                format!("Failed to spawn locked git metadata probe: {e}"),
            )
        })?;
        if let Some(input) = stdin_bytes
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = stdin.write_all(input);
        }

        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let reader_handle = child.stdout.take().map(|stdout| {
            std::thread::spawn(move || {
                let mut out = Vec::new();
                let res = stdout
                    .take(max_bytes.saturating_add(1))
                    .read_to_end(&mut out)
                    .map(|_| out);
                let _ = tx.send(res);
            })
        });

        let out = if reader_handle.is_some() {
            match rx.recv_timeout(timeout) {
                Ok(Ok(buf)) => buf,
                Ok(Err(e)) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = reader_handle {
                        let _ = h.join();
                    }
                    return Err((
                        None,
                        format!("Failed to read locked git metadata probe output: {e}"),
                    ));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = reader_handle {
                        let _ = h.join();
                    }
                    return Err((None, "Locked git metadata probe timed out".to_string()));
                }
            }
        } else {
            Vec::new()
        };

        if let Some(h) = reader_handle {
            let _ = h.join();
        }

        if out.len() as u64 > max_bytes {
            let _ = child.kill();
            let _ = child.wait();
            return Err((
                None,
                format!(
                    "Repository metadata probe output exceeds maximum safe size ({max_bytes} bytes)"
                ),
            ));
        }

        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err((
                            None,
                            "Locked git metadata probe timed out waiting for exit".to_string(),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err((
                        None,
                        format!("Failed waiting for locked git metadata probe: {e}"),
                    ));
                }
            }
        };

        if !status.success() {
            return Err((
                status.code(),
                format!("Locked git metadata probe failed with status {status}"),
            ));
        }
        Ok(out)
    }

    /// Locked read-only Git plumbing fallback for repositories that in-process `gix` cannot
    /// fully inspect (reftable backends, SHA-256 repositories, or C-valid bare-`\r` configs).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn probe_index_and_head_via_locked_git(
        &mut self,
        git_dir: &Path,
        common_dir: &Path,
        wt_root: &Path,
        gix_repo: Option<&gix::Repository>,
        obj_dirs: &[PathBuf],
        need_index: bool,
        need_head: bool,
        gitlink_paths: &mut std::collections::BTreeSet<Vec<u8>>,
    ) {
        const MAX_PROBE_LIST_BYTES: u64 = 64 * 1024 * 1024;
        const MAX_DISCOVERED_GITLINKS: usize = 4_096;
        const MAX_SPARSE_TREE_PROBES: usize = 1_024;
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        let git_bin = match resolve_safe_git_binary() {
            Ok(b) => b,
            Err(e) => {
                self.security_error = Some(e.to_string());
                return;
            }
        };
        if let Err(e) = ensure_git_config_count_supported(&git_bin) {
            self.security_error = Some(e.to_string());
            return;
        }
        let deadline = self.ensure_probe_deadline();
        let is_partial = self.has_partial_clone_config() || obj_dirs_have_promisor_pack(obj_dirs);

        let mut head_tree_hex: Option<String> = None;
        let mut head_tree_present = false;
        let mut blob_oids: Vec<String> = Vec::new();
        let mut sparse_trees: Vec<(String, Vec<u8>)> = Vec::new();
        let mut seen_sparse_oids: std::collections::BTreeSet<(String, Vec<u8>)> =
            std::collections::BTreeSet::new();
        let mut remaining_probe_bytes: u64 = MAX_PROBE_LIST_BYTES;

        // 1. Header-first `HEAD` resolution (`cat-file --batch-check` before inflating any tag,
        //    commit, or tree), enforcing `<= 16 MiB` on tags/commit and `<= 64 MiB` on
        //    `HEAD^{tree}` before querying `<tree_oid>:.gitmodules` or `:0:.gitmodules`.
        if need_head {
            match resolve_head_commit_and_tree_header_first(
                obj_dirs,
                |args, stdin_bytes, max_bytes| {
                    let mut cmd =
                        self.build_locked_probe_git_command(&git_bin, git_dir, common_dir, None)?;
                    cmd.args(args);
                    Self::run_locked_probe_command(cmd, stdin_bytes, max_bytes, deadline).map_err(
                        |msg| {
                            TigError::Security(format!(
                                "Untrusted repository metadata probe failed for '{}': {msg}",
                                git_dir.display()
                            ))
                        },
                    )
                },
            ) {
                Ok(Some(verified)) => {
                    head_tree_hex = Some(verified.tree_hex);
                    head_tree_present = verified.tree_present;
                }
                Ok(None) => {}
                Err(TigError::Security(msg)) => {
                    self.security_error = Some(msg);
                    return;
                }
                Err(e) => {
                    self.security_error = Some(e.to_string());
                    return;
                }
            }
        }

        let mut gm_queries = String::new();
        if need_head
            && head_tree_present
            && let Some(ref tree_hex) = head_tree_hex
        {
            gm_queries.push_str(tree_hex);
            gm_queries.push_str(":.gitmodules\n");
        }
        if need_index {
            gm_queries.push_str(":0:.gitmodules\n");
        }
        if !gm_queries.is_empty() {
            let mut cmd =
                match self.build_locked_probe_git_command(&git_bin, git_dir, common_dir, None) {
                    Ok(c) => c,
                    Err(e) => {
                        self.security_error = Some(e.to_string());
                        return;
                    }
                };
            cmd.args(["cat-file", "--batch-check"]);
            let batch_out = match Self::run_locked_probe_command(
                cmd,
                Some(gm_queries.as_bytes()),
                64 * 1024,
                deadline,
            ) {
                Ok(b) => b,
                Err(msg) => {
                    self.security_error = Some(format!(
                        "Untrusted repository metadata probe failed for '{}': {msg}",
                        git_dir.display()
                    ));
                    return;
                }
            };
            let text = String::from_utf8_lossy(&batch_out);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_ascii_whitespace().collect();
                if parts.len() == 3 {
                    let (oid, kind, size_str) = (parts[0], parts[1], parts[2]);
                    if kind == "blob" {
                        let Ok(sz) = size_str.parse::<u64>() else {
                            self.security_error = Some(
                                "Repository .gitmodules object reported invalid size".to_string(),
                            );
                            return;
                        };
                        if sz > MAX_CONFIG_FILE_BYTES {
                            self.security_error = Some(format!(
                                "Repository index/HEAD .gitmodules blob exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)"
                            ));
                            return;
                        }
                        if !blob_oids.iter().any(|existing| existing == oid) {
                            blob_oids.push(oid.to_string());
                        }
                    }
                } else if parts.last().is_some_and(|&s| s == "ambiguous") {
                    self.security_error = Some(
                        "Repository metadata probe encountered ambiguous object reference"
                            .to_string(),
                    );
                    return;
                }
            }
        }

        // 2. When in-process `gix` could not open `.git/index` (e.g. SHA-256 or bare-`\r`
        //    config), inspect all staged entries via `git ls-files --sparse --stage -z`
        //    (falling back to `--stage -z` on Git < 2.35 without `--sparse`).
        let has_index_file = git_dir.join("index").symlink_metadata().is_ok();
        if need_index && has_index_file {
            let mut cmd = match self.build_locked_probe_git_command(
                &git_bin,
                git_dir,
                common_dir,
                Some(wt_root),
            ) {
                Ok(c) => c,
                Err(e) => {
                    self.security_error = Some(e.to_string());
                    return;
                }
            };
            cmd.args(["ls-files", "--sparse", "--stage", "-z"]);
            let ls_out = match Self::run_locked_probe_command_inner(
                cmd,
                None,
                remaining_probe_bytes,
                deadline,
            ) {
                Ok(b) => b,
                Err((Some(129), _)) => {
                    let mut fallback_cmd = match self.build_locked_probe_git_command(
                        &git_bin,
                        git_dir,
                        common_dir,
                        Some(wt_root),
                    ) {
                        Ok(c) => c,
                        Err(e) => {
                            self.security_error = Some(e.to_string());
                            return;
                        }
                    };
                    fallback_cmd.args(["ls-files", "--stage", "-z"]);
                    match Self::run_locked_probe_command(
                        fallback_cmd,
                        None,
                        remaining_probe_bytes,
                        deadline,
                    ) {
                        Ok(b) => b,
                        Err(msg) => {
                            self.security_error = Some(format!(
                                "Untrusted repository index probe failed for '{}': {msg}",
                                git_dir.display()
                            ));
                            return;
                        }
                    }
                }
                Err((_, msg)) => {
                    self.security_error = Some(format!(
                        "Untrusted repository index probe failed for '{}': {msg}",
                        git_dir.display()
                    ));
                    return;
                }
            };
            remaining_probe_bytes = remaining_probe_bytes.saturating_sub(ls_out.len() as u64);
            let mut unmerged_gitmodule_oids: Vec<String> = Vec::new();
            for rec in ls_out.split(|&b| b == 0) {
                if rec.is_empty() {
                    continue;
                }
                let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
                    continue;
                };
                let meta = &rec[..tab_pos];
                let path = &rec[tab_pos + 1..];
                let mut parts = meta.split(|&b| b == b' ');
                let Some(mode) = parts.next() else {
                    continue;
                };
                let Some(oid_bytes) = parts.next() else {
                    continue;
                };
                if !matches!(
                    mode,
                    b"100644" | b"100755" | b"120000" | b"160000" | b"040000"
                ) {
                    self.security_error = Some(format!(
                        "Untrusted repository index entry '{}' has non-canonical mode '{}'",
                        String::from_utf8_lossy(path),
                        String::from_utf8_lossy(mode)
                    ));
                    return;
                }
                if let Err(msg) =
                    verify_raw_index_entry_safety(&[wt_root.to_path_buf()], path, mode == b"040000")
                {
                    self.security_error = Some(msg);
                    return;
                }
                if mode == b"160000" {
                    if gitlink_paths.insert(path.to_vec()) {
                        self.total_gitlinks_discovered += 1;
                        if gitlink_paths.len() > MAX_DISCOVERED_GITLINKS
                            || self.total_gitlinks_discovered > MAX_DISCOVERED_GITLINKS
                        {
                            self.security_error = Some(format!(
                                "Untrusted repository exceeds maximum safe gitlink count ({MAX_DISCOVERED_GITLINKS})"
                            ));
                            return;
                        }
                    }
                } else if mode == b"040000" {
                    if let Ok(oid_str) = std::str::from_utf8(oid_bytes) {
                        let trimmed_prefix = path.strip_suffix(b"/").unwrap_or(path).to_vec();
                        let pair = (oid_str.to_string(), trimmed_prefix);
                        if seen_sparse_oids.insert(pair.clone()) {
                            if sparse_trees.len() >= MAX_SPARSE_TREE_PROBES {
                                self.security_error = Some(format!(
                                    "Untrusted repository exceeds maximum safe sparse-tree probe count ({MAX_SPARSE_TREE_PROBES})"
                                ));
                                return;
                            }
                            sparse_trees.push(pair);
                        }
                    }
                } else if path == b".gitmodules"
                    && let Ok(oid_str) = std::str::from_utf8(oid_bytes)
                    && !blob_oids.iter().any(|existing| existing == oid_str)
                    && !unmerged_gitmodule_oids
                        .iter()
                        .any(|existing| existing == oid_str)
                {
                    unmerged_gitmodule_oids.push(oid_str.to_string());
                }
            }
            if !unmerged_gitmodule_oids.is_empty() {
                let mut check_input = String::new();
                for oid_str in &unmerged_gitmodule_oids {
                    check_input.push_str(oid_str);
                    check_input.push('\n');
                }
                let mut sz_cmd = match self
                    .build_locked_probe_git_command(&git_bin, git_dir, common_dir, None)
                {
                    Ok(c) => c,
                    Err(e) => {
                        self.security_error = Some(e.to_string());
                        return;
                    }
                };
                sz_cmd.args(["cat-file", "--batch-check"]);
                let check_out = match Self::run_locked_probe_command(
                    sz_cmd,
                    Some(check_input.as_bytes()),
                    64 * 1024,
                    deadline,
                ) {
                    Ok(b) => b,
                    Err(msg) => {
                        self.security_error = Some(msg);
                        return;
                    }
                };
                for line in String::from_utf8_lossy(&check_out).lines() {
                    let parts: Vec<&str> = line.split_ascii_whitespace().collect();
                    if parts.len() == 2 && parts[1] == "missing" {
                        if is_partial {
                            continue;
                        }
                        self.security_error = Some(
                            "Repository .gitmodules object could not be found in ODB".to_string(),
                        );
                        return;
                    }
                    if parts.len() == 3 && parts[1] == "blob" {
                        let Ok(sz) = parts[2].parse::<u64>() else {
                            self.security_error = Some(
                                "Repository unmerged .gitmodules object reported invalid size"
                                    .to_string(),
                            );
                            return;
                        };
                        if sz > MAX_CONFIG_FILE_BYTES {
                            self.security_error = Some(format!(
                                "Repository index/HEAD .gitmodules blob exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)"
                            ));
                            return;
                        }
                        if !blob_oids.iter().any(|existing| existing == parts[0]) {
                            blob_oids.push(parts[0].to_string());
                        }
                    }
                }
            }
        }

        // 3. Scan any discovered `.gitmodules` blobs via bounded `cat-file blob <oid>`.
        for oid in blob_oids {
            if self.override_budget_exceeded || self.security_error.is_some() {
                return;
            }
            let mut cmd =
                match self.build_locked_probe_git_command(&git_bin, git_dir, common_dir, None) {
                    Ok(c) => c,
                    Err(e) => {
                        self.security_error = Some(e.to_string());
                        return;
                    }
                };
            cmd.args(["cat-file", "blob", &oid]);
            match Self::run_locked_probe_command(cmd, None, MAX_CONFIG_FILE_BYTES, deadline) {
                Ok(blob_bytes) => {
                    self.scan_gitmodules_bytes(&blob_bytes, "<index/HEAD .gitmodules>");
                }
                Err(msg) => {
                    self.security_error = Some(format!(
                        "Failed to read repository .gitmodules blob '{oid}': {msg}"
                    ));
                    return;
                }
            }
        }

        let verify_sha1_hex_tree = |tree_hex: &str| -> std::result::Result<(), String> {
            use gix::objs::FindHeader as _;
            let trimmed = tree_hex.trim();
            let Ok(tid) = gix::ObjectId::from_hex(trimmed.as_bytes()) else {
                return Err(format!(
                    "Untrusted repository tree OID '{trimmed}' reported by Git probe is malformed"
                ));
            };
            let cancel = tigrs_core::cancel::CancellationToken::none();
            if let Some(repo) = gix_repo {
                if !tid.is_empty_tree() && repo.objects.try_header(&tid).ok().flatten().is_none() {
                    if is_partial {
                        return Ok(());
                    }
                    return Err(format!(
                        "Untrusted repository tree object {tid} reported by Git probe could not be verified in ODB"
                    ));
                }
                verify_tree_dag_bounded_in_repo(repo, tid, Some(obj_dirs), &cancel)
                    .map_err(|e| e.to_string())
            } else {
                let odb = open_hardened_fallback_odb(&common_dir.join("objects"), tid.kind())
                    .map_err(|e| e.to_string())?;
                if !tid.is_empty_tree() && odb.try_header(&tid).ok().flatten().is_none() {
                    if is_partial {
                        return Ok(());
                    }
                    return Err(format!(
                        "Untrusted repository tree object {tid} reported by Git probe could not be verified in ODB"
                    ));
                }
                let mut memo = TreeDagMemo::new();
                let mut cum = 0u64;
                verify_tree_diff_dag_bounded_with_odb(
                    &odb,
                    None,
                    Some(obj_dirs),
                    None,
                    Some(tid),
                    &mut memo,
                    &mut cum,
                    &cancel,
                )
                .map(|_| ())
                .map_err(|e| e.to_string())
            }
        };

        // 4. Expand any sparse-index `040000` tree entries in-process (for SHA-1, zero per-tree
        //    subprocesses) or in a single batched `cat-file --batch` pass (for SHA-256).
        if !sparse_trees.is_empty()
            && !self.override_budget_exceeded
            && self.security_error.is_none()
        {
            let mut sha256_sparse: Vec<(String, Vec<u8>)> = Vec::new();
            let mut sha1_sparse: Vec<(gix::ObjectId, Vec<u8>)> = Vec::new();
            for (tree_oid, prefix) in sparse_trees {
                let trimmed = tree_oid.trim();
                if trimmed.len() == 64 {
                    sha256_sparse.push((trimmed.to_ascii_lowercase(), prefix));
                } else if let Ok(tid) = gix::ObjectId::from_hex(trimmed.as_bytes()) {
                    sha1_sparse.push((tid, prefix));
                } else {
                    self.security_error = Some(format!(
                        "Untrusted repository tree OID '{trimmed}' reported by Git probe is malformed"
                    ));
                    return;
                }
            }

            if !sha1_sparse.is_empty() {
                use gix::objs::FindHeader as _;
                let fallback_odb = if gix_repo.is_none() {
                    match open_hardened_fallback_odb(
                        &common_dir.join("objects"),
                        gix::hash::Kind::Sha1,
                    ) {
                        Ok(odb) => Some(odb),
                        Err(e) => {
                            self.security_error = Some(e.to_string());
                            return;
                        }
                    }
                } else {
                    None
                };
                let odb: &gix::odb::Handle = match (gix_repo, fallback_odb.as_ref()) {
                    (Some(repo), _) => &repo.objects,
                    (None, Some(odb)) => odb,
                    (None, None) => return,
                };
                let mut dag_memo = TreeDagMemo::new();
                let mut dag_cum_bytes = 0u64;
                let dag_cancel = tigrs_core::cancel::CancellationToken::none();
                let mut visited_trees = 0usize;
                let mut gitlink_memo: std::collections::HashMap<gix::ObjectId, Vec<Vec<u8>>> =
                    std::collections::HashMap::new();
                for (tid, prefix) in sha1_sparse {
                    if self.override_budget_exceeded || self.security_error.is_some() {
                        return;
                    }
                    if !tid.is_empty_tree() && odb.try_header(&tid).ok().flatten().is_none() {
                        if is_partial {
                            continue;
                        }
                        self.security_error = Some(format!(
                            "Untrusted repository tree object {tid} reported by Git probe could not be verified in ODB"
                        ));
                        return;
                    }
                    if let Err(err) = verify_tree_diff_dag_bounded_with_odb(
                        odb,
                        gix_repo,
                        Some(obj_dirs),
                        None,
                        Some(tid),
                        &mut dag_memo,
                        &mut dag_cum_bytes,
                        &dag_cancel,
                    ) {
                        self.security_error = Some(err.to_string());
                        return;
                    }
                    self.collect_gitlinks_from_odb_tree(
                        odb,
                        tid,
                        obj_dirs,
                        &prefix,
                        gitlink_paths,
                        &mut visited_trees,
                        &mut gitlink_memo,
                        0,
                        is_partial,
                    );
                }
            }

            if !sha256_sparse.is_empty() {
                let root_hexes: Vec<&str> =
                    sha256_sparse.iter().map(|(hex, _)| hex.as_str()).collect();
                let gitlinks_by_tree =
                    match verify_sha256_trees_dag_and_collect_gitlinks_nonblocking(
                        git_dir,
                        common_dir,
                        obj_dirs,
                        &root_hexes,
                        !is_partial,
                        MAX_DISCOVERED_GITLINKS,
                    ) {
                        Ok(map) => map,
                        Err(e) => {
                            self.security_error = Some(e.to_string());
                            return;
                        }
                    };
                for (root_hex, prefix) in sha256_sparse {
                    if let Some(rels) = gitlinks_by_tree.get(&root_hex) {
                        for rel in rels {
                            let mut full = Vec::with_capacity(
                                prefix.len() + usize::from(!prefix.is_empty()) + rel.len(),
                            );
                            if !prefix.is_empty() {
                                full.extend_from_slice(&prefix);
                                full.push(b'/');
                            }
                            full.extend_from_slice(rel);
                            if gitlink_paths.insert(full) {
                                self.total_gitlinks_discovered += 1;
                                if gitlink_paths.len() > MAX_DISCOVERED_GITLINKS
                                    || self.total_gitlinks_discovered > MAX_DISCOVERED_GITLINKS
                                {
                                    self.security_error = Some(format!(
                                        "Untrusted repository exceeds maximum safe gitlink count ({MAX_DISCOVERED_GITLINKS})"
                                    ));
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 5. Inspect `HEAD^{tree}` directly without ever consulting `.git/index` or its unverified
        //    `TREE` cache-tree extension (avoiding `git diff-index --cached`, which trusts forged
        //    subtree `TREE` entries via `cache_tree_matches_traversal`).
        //    - For SHA-256 trees (64 hex chars), validate the DAG and collect gitlinks in a single
        //      non-blocking `cat-file --batch` pass that tolerates missing promisor subtrees when
        //      `is_partial` is true.
        //    - For SHA-1 partial clones, validate the DAG and walk locally present subtrees
        //      in-process so unfetched promisor subtrees do not fail `git ls-tree -r -z` under
        //      `GIT_NO_LAZY_FETCH=1`.
        //    - For non-partial SHA-1 repos, run `git ls-tree -r -z` in the locked child process
        //      so huge pack `.idx` files (e.g. ~400 MiB on Linux kernel) are never faulted into
        //      the parent `tigrs` process's resident memory.
        if need_head && let Some(ref head_hex) = head_tree_hex {
            let trimmed_head = head_hex.trim();
            if trimmed_head.len() == 64 {
                let lower_head = trimmed_head.to_ascii_lowercase();
                let gitlinks_by_tree =
                    match verify_sha256_trees_dag_and_collect_gitlinks_nonblocking(
                        git_dir,
                        common_dir,
                        obj_dirs,
                        &[lower_head.as_str()],
                        !is_partial,
                        MAX_DISCOVERED_GITLINKS,
                    ) {
                        Ok(map) => map,
                        Err(e) => {
                            self.security_error = Some(e.to_string());
                            return;
                        }
                    };
                if let Some(rels) = gitlinks_by_tree.get(&lower_head) {
                    for rel in rels {
                        if gitlink_paths.insert(rel.clone()) {
                            self.total_gitlinks_discovered += 1;
                            if gitlink_paths.len() > MAX_DISCOVERED_GITLINKS
                                || self.total_gitlinks_discovered > MAX_DISCOVERED_GITLINKS
                            {
                                self.security_error = Some(format!(
                                    "Untrusted repository exceeds maximum safe gitlink count ({MAX_DISCOVERED_GITLINKS})"
                                ));
                                return;
                            }
                        }
                    }
                }
            } else {
                if let Err(msg) = verify_sha1_hex_tree(trimmed_head) {
                    self.security_error = Some(msg);
                    return;
                }
                if is_partial {
                    let Ok(tid) = gix::ObjectId::from_hex(trimmed_head.as_bytes()) else {
                        self.security_error = Some(format!(
                            "Untrusted repository tree OID '{trimmed_head}' reported by Git probe is malformed"
                        ));
                        return;
                    };
                    let fallback_odb = if gix_repo.is_none() {
                        match open_hardened_fallback_odb(&common_dir.join("objects"), tid.kind()) {
                            Ok(odb) => Some(odb),
                            Err(e) => {
                                self.security_error = Some(e.to_string());
                                return;
                            }
                        }
                    } else {
                        None
                    };
                    let odb: &gix::odb::Handle = match (gix_repo, fallback_odb.as_ref()) {
                        (Some(repo), _) => &repo.objects,
                        (None, Some(odb)) => odb,
                        (None, None) => return,
                    };
                    let mut visited_trees = 0usize;
                    let mut gitlink_memo: std::collections::HashMap<gix::ObjectId, Vec<Vec<u8>>> =
                        std::collections::HashMap::new();
                    self.collect_gitlinks_from_odb_tree(
                        odb,
                        tid,
                        obj_dirs,
                        b"",
                        gitlink_paths,
                        &mut visited_trees,
                        &mut gitlink_memo,
                        0,
                        true,
                    );
                } else {
                    let mut cmd = match self
                        .build_locked_probe_git_command(&git_bin, git_dir, common_dir, None)
                    {
                        Ok(c) => c,
                        Err(e) => {
                            self.security_error = Some(e.to_string());
                            return;
                        }
                    };
                    cmd.args(["ls-tree", "-r", "-z", trimmed_head]);
                    let tree_out = match Self::run_locked_probe_command(
                        cmd,
                        None,
                        remaining_probe_bytes,
                        deadline,
                    ) {
                        Ok(b) => b,
                        Err(msg) => {
                            self.security_error = Some(format!(
                                "Failed to inspect HEAD tree gitlinks for '{}': {msg}",
                                git_dir.display()
                            ));
                            return;
                        }
                    };
                    for rec in tree_out.split(|&b| b == 0) {
                        if rec.is_empty() {
                            continue;
                        }
                        let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
                            continue;
                        };
                        if rec[..tab_pos].starts_with(b"160000 ")
                            && gitlink_paths.insert(rec[tab_pos + 1..].to_vec())
                        {
                            self.total_gitlinks_discovered += 1;
                            if gitlink_paths.len() > MAX_DISCOVERED_GITLINKS
                                || self.total_gitlinks_discovered > MAX_DISCOVERED_GITLINKS
                            {
                                self.security_error = Some(format!(
                                    "Untrusted repository exceeds maximum safe gitlink count ({MAX_DISCOVERED_GITLINKS})"
                                ));
                                return;
                            }
                        }
                    }
                }
            }
        }
    }

    /// Non-blockingly validates `HEAD`, `packed-refs`, `reftable/tables.list`, `refs/**`,
    /// `logs/**`, `objects/pack/*` (+ MIDX), `alternates`, and `.git/index` + `sharedindex.*`
    /// (including sparse-index `040000` trees) across both raw and NFC-precomposed
    /// `(git_dir, common_dir)` paths, recording all watched files and pre-read fingerprints.
    ///
    /// Returns `Some((has_index_file, is_reftable, obj_dirs))` when `git_dir` has a valid Git
    /// directory layout (`objects/`, `refs/`, valid `HEAD`) and passes all metadata checks;
    /// returns `None` if layout is incomplete or a security error was recorded.
    pub(super) fn verify_active_git_dir_metadata(
        &mut self,
        git_dir: &Path,
        common_dir: &Path,
    ) -> Option<(bool, bool, Vec<PathBuf>)> {
        let index_path = git_dir.join("index");
        let head_path = git_dir.join("HEAD");
        self.record_watched_pre_read(git_dir.to_path_buf());
        self.record_watched_pre_read(index_path.clone());
        self.record_watched_pre_read(head_path.clone());
        self.record_watched_pre_read(common_dir.join("packed-refs"));
        self.record_watched_pre_read(common_dir.join("objects/info/alternates"));
        self.record_watched_pre_read(common_dir.join("objects/pack"));
        self.record_watched_pre_read(common_dir.join("objects/pack/multi-pack-index"));
        let common_reftable_dir = common_dir.join("reftable");
        let git_reftable_dir = git_dir.join("reftable");
        let has_reftable_dir = common_reftable_dir.symlink_metadata().is_ok()
            || git_reftable_dir.symlink_metadata().is_ok();
        if common_reftable_dir.symlink_metadata().is_ok() {
            self.record_watched_pre_read(common_reftable_dir.join("tables.list"));
        }
        if git_dir != common_dir && git_reftable_dir.symlink_metadata().is_ok() {
            self.record_watched_pre_read(git_reftable_dir.join("tables.list"));
        }

        let has_index_file = index_path.symlink_metadata().is_ok();
        let has_head_file = head_path.symlink_metadata().is_ok();
        if !has_index_file && !has_head_file {
            return None;
        }
        if (has_index_file && is_forbidden_magic_include_path("", &index_path))
            || (has_head_file && is_forbidden_magic_include_path("", &head_path))
        {
            if self.security_error.is_none() {
                self.security_error = Some(format!(
                    "Untrusted repository metadata in '{}' resolves through forbidden procfs/fd path",
                    git_dir.display()
                ));
            }
            return None;
        }

        let mut head_is_valid = false;
        let mut head_points_to_reftable_sentinel = false;
        if has_head_file {
            if let Ok(lmeta) = std::fs::symlink_metadata(&head_path)
                && lmeta.file_type().is_symlink()
            {
                if let Ok(target) = std::fs::read_link(&head_path) {
                    #[cfg(unix)]
                    let ok = {
                        use std::os::unix::ffi::OsStrExt;
                        target.as_os_str().as_bytes().starts_with(b"refs/")
                    };
                    #[cfg(not(unix))]
                    let ok = target.to_string_lossy().starts_with("refs/");
                    head_is_valid = ok;
                }
            } else {
                match read_raw_bytes_checked(&head_path) {
                    ConfigReadOutcome::Bytes(head_raw) => {
                        head_is_valid = is_valid_git_head_bytes(&head_raw);
                        if let Ok(head_text) = std::str::from_utf8(&head_raw)
                            && let Some(target) = head_text.strip_prefix("ref:").map(str::trim)
                            && target == "refs/heads/.invalid"
                        {
                            head_points_to_reftable_sentinel = true;
                        }
                    }
                    ConfigReadOutcome::SecurityViolation(msg) => {
                        if self.security_error.is_none() {
                            self.security_error = Some(msg);
                        }
                        return None;
                    }
                    ConfigReadOutcome::MissingOrSkipped => {}
                }
            }
        }

        // Match Git's `setup.c:is_git_directory` strictly (`objects/`, `refs/`, and valid `HEAD`)
        // so decoy `.git` directories with missing `HEAD` or missing `refs/` never trigger
        // false-positive fail-closed probe errors.
        let is_reftable = has_reftable_dir || head_points_to_reftable_sentinel;
        let obj_base = if git_dir.join("commondir").symlink_metadata().is_ok() {
            common_dir
        } else {
            git_dir
        };
        let has_valid_git_layout = is_searchable_dir(&obj_base.join("objects"))
            && is_searchable_dir(&obj_base.join("refs"))
            && head_is_valid;
        if !has_valid_git_layout {
            return None;
        }

        // Non-blockingly validate index, packed-refs, chained HEAD symrefs (recording all
        // watched ref files), reftable tables, packfiles, and alternates across BOTH the raw
        // and NFC-precomposed `(git_dir, common_dir)` paths BEFORE `gix` or locked Git plumbing
        // opens them (so `core.precomposeUnicode = true` cannot redirect `gix::open_opts` into
        // an unvalidated NFC sibling FIFO).
        let gd_candidates = expand_with_precomposed_paths(&[git_dir.to_path_buf()]);
        let cd_candidates = expand_with_precomposed_paths(&[common_dir.to_path_buf()]);
        let mut obj_dirs = Vec::new();
        for gd in &gd_candidates {
            for cd in &cd_candidates {
                match verify_git_dir_metadata_nonblocking(
                    gd,
                    cd,
                    Some((&mut self.watched_files, &mut self.pre_read_fingerprints)),
                ) {
                    Ok(dirs) => {
                        for d in dirs {
                            if !obj_dirs.contains(&d) {
                                obj_dirs.push(d);
                            }
                        }
                    }
                    Err(msg) => {
                        if self.security_error.is_none() {
                            self.security_error = Some(msg);
                        }
                        return None;
                    }
                }
            }
        }

        Some((has_index_file, is_reftable, obj_dirs))
    }

    /// Inspects the repository's Git index (`:0:.gitmodules`, sparse `040000` trees, and all
    /// `160000` gitlink entries at any depth) and `HEAD` (`HEAD:.gitmodules` and `HEAD`-only
    /// gitlinks) in-process via isolated `gix`, falling back to locked read-only Git plumbing
    /// for reftable backends, SHA-256 repositories, or C-valid configs `gix` rejects.
    pub(super) fn scan_index_and_head_submodules(
        &mut self,
        git_dir: &Path,
        common_dir: &Path,
        wt_roots: &[PathBuf],
        depth: usize,
    ) {
        const MAX_DISCOVERED_GITLINKS: usize = 4_096;
        const MAX_SPARSE_TREE_PROBES: usize = 1_024;
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        if depth > 8 {
            self.security_error = Some(
                "Untrusted repository exceeds maximum safe nested submodule depth (8)".to_string(),
            );
            return;
        }
        let Some((has_index_file, is_reftable, obj_dirs)) =
            self.verify_active_git_dir_metadata(git_dir, common_dir)
        else {
            return;
        };

        let primary_wt = wt_roots.first().map_or(git_dir, PathBuf::as_path);
        let mut gitlink_paths: std::collections::BTreeSet<Vec<u8>> =
            std::collections::BTreeSet::new();
        let mut gitmodules_oids: Vec<gix::ObjectId> = Vec::new();
        let mut gix_index_ok = false;
        let mut gix_head_ok = false;
        let gix_repo = gix::open_opts(
            git_dir,
            crate::discovery::isolated_hardened_open_options().open_path_as_is(true),
        )
        .ok();

        let is_partial = self.has_partial_clone_config() || obj_dirs_have_promisor_pack(&obj_dirs);
        if let Some(ref repo) = gix_repo {
            use gix::objs::FindHeader as _;
            let mut sparse_trees: Vec<(Vec<u8>, gix::ObjectId)> = Vec::new();
            let mut seen_sparse: std::collections::BTreeSet<(Vec<u8>, gix::ObjectId)> =
                std::collections::BTreeSet::new();
            match repo.open_index() {
                Ok(index) => {
                    gix_index_ok = true;
                    let wt_scan_roots = expand_with_precomposed_paths(wt_roots);
                    for entry in index.entries() {
                        let mode = entry.mode;
                        if mode != gix::index::entry::Mode::FILE
                            && mode != gix::index::entry::Mode::FILE_EXECUTABLE
                            && mode != gix::index::entry::Mode::SYMLINK
                            && mode != gix::index::entry::Mode::COMMIT
                            && mode != gix::index::entry::Mode::DIR
                        {
                            self.security_error = Some(format!(
                                "Untrusted repository index entry '{}' has non-canonical mode 0o{:06o}",
                                entry.path(&index),
                                mode.bits()
                            ));
                            return;
                        }
                        let path = entry.path(&index);
                        if let Err(msg) = verify_raw_index_entry_safety(
                            &wt_scan_roots,
                            path.as_ref(),
                            mode == gix::index::entry::Mode::DIR,
                        ) {
                            self.security_error = Some(msg);
                            return;
                        }
                        if mode == gix::index::entry::Mode::COMMIT {
                            if gitlink_paths.insert(path.to_vec()) {
                                self.total_gitlinks_discovered += 1;
                                if gitlink_paths.len() > MAX_DISCOVERED_GITLINKS
                                    || self.total_gitlinks_discovered > MAX_DISCOVERED_GITLINKS
                                {
                                    self.security_error = Some(format!(
                                        "Untrusted repository exceeds maximum safe gitlink count ({MAX_DISCOVERED_GITLINKS})"
                                    ));
                                    return;
                                }
                            }
                        } else if entry.mode == gix::index::entry::Mode::DIR {
                            let trimmed = path.strip_suffix(b"/").unwrap_or(path.as_ref()).to_vec();
                            let pair = (trimmed, entry.id);
                            if seen_sparse.insert(pair.clone()) {
                                if sparse_trees.len() >= MAX_SPARSE_TREE_PROBES {
                                    self.security_error = Some(format!(
                                        "Untrusted repository exceeds maximum safe sparse-tree probe count ({MAX_SPARSE_TREE_PROBES})"
                                    ));
                                    return;
                                }
                                sparse_trees.push(pair);
                            }
                        } else if path == b".gitmodules"
                            && matches!(
                                entry.mode,
                                gix::index::entry::Mode::FILE
                                    | gix::index::entry::Mode::FILE_EXECUTABLE
                            )
                            && !gitmodules_oids.contains(&entry.id)
                        {
                            gitmodules_oids.push(entry.id);
                        }
                    }
                }
                Err(_) => {
                    if !has_index_file {
                        gix_index_ok = true;
                    }
                }
            }

            let mut visited_trees = 0usize;
            let mut gitlink_memo: std::collections::HashMap<gix::ObjectId, Vec<Vec<u8>>> =
                std::collections::HashMap::new();
            let mut dag_memo = TreeDagMemo::new();
            let mut dag_cum_bytes = 0u64;
            let dag_cancel = tigrs_core::cancel::CancellationToken::none();
            for (prefix, tree_id) in sparse_trees {
                if let Err(err) = verify_tree_diff_dag_bounded_with_odb(
                    &repo.objects,
                    Some(repo),
                    Some(&obj_dirs),
                    None,
                    Some(tree_id),
                    &mut dag_memo,
                    &mut dag_cum_bytes,
                    &dag_cancel,
                ) {
                    self.security_error = Some(err.to_string());
                    return;
                }
                self.collect_gitlinks_from_gix_tree(
                    repo,
                    tree_id,
                    &obj_dirs,
                    &prefix,
                    &mut gitlink_paths,
                    &mut visited_trees,
                    &mut gitlink_memo,
                    0,
                    is_partial,
                );
            }

            if !is_reftable && self.security_error.is_none() {
                match resolve_head_commit_oid_nonblocking(repo, &obj_dirs) {
                    Ok(None) => {
                        gix_head_ok = true;
                    }
                    Ok(Some(commit_oid)) => {
                        if let Ok(commit) = repo.find_commit(commit_oid)
                            && let Ok(head_tree_oid) = commit.tree_id()
                        {
                            const MAX_TREE_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
                            let tree_oid = head_tree_oid.detach();
                            if let Err(msg) = verify_loose_object_nonblocking(&obj_dirs, tree_oid) {
                                self.security_error = Some(msg);
                                return;
                            }
                            if let Ok(hdr) = repo.find_header(tree_oid)
                                && hdr.size() > MAX_TREE_OBJECT_BYTES
                            {
                                self.security_error = Some(format!(
                                    "Repository HEAD tree object exceeds maximum safe size ({MAX_TREE_OBJECT_BYTES} bytes)"
                                ));
                                return;
                            }
                            if let Err(err) = verify_tree_diff_dag_bounded_with_odb(
                                &repo.objects,
                                Some(repo),
                                Some(&obj_dirs),
                                None,
                                Some(tree_oid),
                                &mut dag_memo,
                                &mut dag_cum_bytes,
                                &dag_cancel,
                            ) {
                                self.security_error = Some(err.to_string());
                                return;
                            }
                            if is_partial
                                && !tree_oid.is_empty_tree()
                                && matches!(repo.objects.try_header(&tree_oid), Ok(None))
                            {
                                gix_head_ok = true;
                            } else if let Ok(head_tree) = repo.find_tree(tree_oid) {
                                gix_head_ok = true;
                                if let Ok(Some(entry)) =
                                    head_tree.lookup_entry_by_path(".gitmodules")
                                    && entry.mode().is_blob()
                                {
                                    let oid = entry.object_id();
                                    if !gitmodules_oids.contains(&oid) {
                                        gitmodules_oids.push(oid);
                                    }
                                }
                                self.collect_gitlinks_from_gix_tree(
                                    repo,
                                    tree_oid,
                                    &obj_dirs,
                                    b"",
                                    &mut gitlink_paths,
                                    &mut visited_trees,
                                    &mut gitlink_memo,
                                    0,
                                    is_partial,
                                );
                            }
                        }
                    }
                    Err(TigError::Security(msg)) => {
                        self.security_error = Some(msg);
                        return;
                    }
                    Err(_) => {}
                }
            }

            for oid in gitmodules_oids {
                if self.override_budget_exceeded || self.security_error.is_some() {
                    break;
                }
                if let Err(msg) = verify_loose_object_nonblocking(&obj_dirs, oid) {
                    self.security_error = Some(msg);
                    return;
                }
                if is_partial && matches!(repo.objects.try_header(&oid), Ok(None)) {
                    continue;
                }
                match repo.find_header(oid) {
                    Ok(hdr) => {
                        if hdr.size() > MAX_CONFIG_FILE_BYTES {
                            if self.security_error.is_none() {
                                self.security_error = Some(format!(
                                    "Repository index/HEAD .gitmodules blob exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)"
                                ));
                            }
                            break;
                        }
                        match repo.find_blob(oid) {
                            Ok(blob) => {
                                self.scan_gitmodules_bytes(&blob.data, "<index/HEAD .gitmodules>");
                            }
                            Err(err) => {
                                if self.security_error.is_none() {
                                    self.security_error = Some(format!(
                                        "Failed to read repository index/HEAD .gitmodules blob: {err}"
                                    ));
                                }
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        if self.security_error.is_none() {
                            self.security_error = Some(format!(
                                "Failed to inspect repository index/HEAD .gitmodules blob header: {err}"
                            ));
                        }
                        break;
                    }
                }
            }
        }

        if (!gix_index_ok || !gix_head_ok)
            && !self.override_budget_exceeded
            && self.security_error.is_none()
        {
            self.probe_index_and_head_via_locked_git(
                git_dir,
                common_dir,
                primary_wt,
                gix_repo.as_ref(),
                &obj_dirs,
                !gix_index_ok,
                !gix_head_ok,
                &mut gitlink_paths,
            );
        }

        let expanded_wts = expand_with_precomposed_paths(wt_roots);
        for raw_gitlink in gitlink_paths {
            if self.override_budget_exceeded || self.security_error.is_some() {
                break;
            }
            let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(
                gix::bstr::BStr::new(raw_gitlink.as_slice()),
            ));
            for wt_root in &expanded_wts {
                if self.override_budget_exceeded || self.security_error.is_some() {
                    break;
                }
                let mut sub_wts = Vec::with_capacity(2);
                if let Some(p) = join_raw_index_path_in_worktree(wt_root, raw_gitlink.as_slice()) {
                    sub_wts.push(p);
                }
                if pre.as_ref() != raw_gitlink.as_slice()
                    && let Some(p) = join_raw_index_path_in_worktree(wt_root, pre.as_ref())
                    && !sub_wts.contains(&p)
                {
                    sub_wts.push(p);
                }
                for sub_wt in sub_wts {
                    if self.override_budget_exceeded || self.security_error.is_some() {
                        break;
                    }
                    let sub_dot_git = sub_wt.join(".git");
                    if sub_dot_git.symlink_metadata().is_ok() {
                        self.scan_nested_git_entry(&sub_dot_git, &sub_wt, depth);
                    }
                }
            }
        }
    }
}
