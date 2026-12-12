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
    join_raw_index_path_in_worktree, latin1_to_os_string, read_raw_bytes_checked,
};
use super::paths::normalize_lexical_path;
use super::refs_and_objects::{
    DirVisitKey, dir_visit_key, resolve_head_commit_oid_nonblocking,
    verify_loose_object_nonblocking,
};
use super::tree_dag::{
    TreeDagMemo, open_hardened_fallback_odb, verify_sha256_trees_dag_bounded_nonblocking,
    verify_tree_dag_bounded_in_repo, verify_tree_diff_dag_bounded_with_odb,
};
use super::worktree_guard::verify_raw_index_entry_safety;
use std::path::{Path, PathBuf};
use tigrs_core::error::{Result, TigError};

impl ConfigSanitizationScanner {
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
        const MAX_MODULES_ENTRIES: usize = 8_192;
        const MAX_MODULE_PROBE_ENTRIES: usize = 8_192;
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
            if rel_depth > 16 || visited_dirs >= 256 {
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
            for entry_res in entries {
                outer_entries_seen += 1;
                if outer_entries_seen > MAX_MODULES_ENTRIES {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository .git/modules exceeds maximum safe entry count ({MAX_MODULES_ENTRIES})"
                        ));
                    }
                    return;
                }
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
                if path
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_type().is_symlink())
                    && is_forbidden_magic_include_path("", &path)
                {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository modules entry '{}' resolves through forbidden procfs/fd path",
                            path.display()
                        ));
                    }
                    return;
                }
                if !path.is_dir() {
                    continue;
                }
                // Inside a validated module gitdir's `objects/` directory, skip standard loose-object
                // 2-hex-digit fanout dirs (`00`..`ff`), `pack`, and `info` ONLY when they hold no
                // Git metadata AND contain no subdirectories or symlinks (closing 2-level nested
                // submodules like `.git/modules/foo/objects/00/evil`).
                if dir_is_validated_objects {
                    let is_std_objects_child = name.to_str().is_some_and(|s| {
                        s == "pack"
                            || s == "info"
                            || (s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    });
                    if is_std_objects_child
                        && !is_git_metadata_dir(&path)
                        && !dir_has_subdir_or_symlink(&path)
                    {
                        continue;
                    }
                }
                // Inside a validated module gitdir, skip flat metadata directories (`hooks`,
                // `reftable`, `info`, `branches`) ONLY when they contain no Git metadata and no
                // subdirectories/symlinks. For `refs` and `logs` (which legitimately have branch
                // subdirs), run a dedicated bounded probe that enqueues any nested gitdir without
                // penalizing the 256-module budget for normal branch hierarchies.
                if is_validated_module_gitdir {
                    match name.to_str() {
                        Some("hooks" | "reftable" | "info" | "branches")
                            if !is_git_metadata_dir(&path) && !dir_has_subdir_or_symlink(&path) =>
                        {
                            continue;
                        }
                        Some("refs" | "logs") if !is_git_metadata_dir(&path) => {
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
                                        if is_git_metadata_dir(&pp) {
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
        tree_depth: usize,
    ) {
        const MAX_SCAN_TREES: usize = 65_536;
        const MAX_DISCOVERED_GITLINKS: usize = 4_096;
        const MAX_TREE_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        if tree_depth > 64 || *visited_trees >= MAX_SCAN_TREES {
            if self.security_error.is_none() {
                self.security_error = Some(
                    "Untrusted repository tree exceeds maximum safe submodule scan depth/budget"
                        .to_string(),
                );
            }
            return;
        }
        *visited_trees += 1;
        if let Err(msg) = verify_loose_object_nonblocking(obj_dirs, tree_id) {
            if self.security_error.is_none() {
                self.security_error = Some(msg);
            }
            return;
        }
        match repo.find_header(tree_id) {
            Ok(hdr) if hdr.size() > MAX_TREE_OBJECT_BYTES => {
                if self.security_error.is_none() {
                    self.security_error = Some(format!(
                        "Repository tree object exceeds maximum safe size ({MAX_TREE_OBJECT_BYTES} bytes)"
                    ));
                }
                return;
            }
            Ok(_) => {}
            Err(_) => {
                if self.security_error.is_none() {
                    self.security_error = Some(
                        "Failed to inspect repository tree header while scanning for nested gitlinks"
                            .to_string(),
                    );
                }
                return;
            }
        }
        let Ok(tree) = repo.find_tree(tree_id) else {
            if self.security_error.is_none() {
                self.security_error = Some(
                    "Failed to inspect repository tree while scanning for nested gitlinks"
                        .to_string(),
                );
            }
            return;
        };
        for entry_res in tree.iter() {
            let Ok(entry) = entry_res else {
                if self.security_error.is_none() {
                    self.security_error = Some(
                        "Untrusted repository tree contains malformed entry while scanning for gitlinks"
                            .to_string(),
                    );
                }
                return;
            };
            let kind = entry.mode().kind();
            if kind != gix::object::tree::EntryKind::Commit
                && kind != gix::object::tree::EntryKind::Tree
            {
                continue;
            }
            let name: &[u8] = entry.filename().as_ref();
            let mut full =
                Vec::with_capacity(prefix.len() + usize::from(!prefix.is_empty()) + name.len());
            if !prefix.is_empty() {
                full.extend_from_slice(prefix);
                full.push(b'/');
            }
            full.extend_from_slice(name);
            if kind == gix::object::tree::EntryKind::Commit {
                if out.insert(full) {
                    self.total_gitlinks_discovered += 1;
                    if out.len() > MAX_DISCOVERED_GITLINKS
                        || self.total_gitlinks_discovered > MAX_DISCOVERED_GITLINKS
                    {
                        self.security_error = Some(format!(
                            "Untrusted repository exceeds maximum safe gitlink count ({MAX_DISCOVERED_GITLINKS})"
                        ));
                        return;
                    }
                }
            } else {
                self.collect_gitlinks_from_gix_tree(
                    repo,
                    entry.object_id(),
                    obj_dirs,
                    &full,
                    out,
                    visited_trees,
                    tree_depth + 1,
                );
            }
        }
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
        mut cmd: std::process::Command,
        stdin_bytes: Option<&[u8]>,
        max_bytes: u64,
        scan_deadline: std::time::Instant,
    ) -> std::result::Result<Vec<u8>, String> {
        use std::io::{Read as _, Write as _};
        use std::time::{Duration, Instant};

        const PER_CMD_TIMEOUT: Duration = Duration::from_secs(10);
        let now = Instant::now();
        let Some(remaining_scan) = scan_deadline.checked_duration_since(now) else {
            return Err("Locked git metadata probe exceeded cumulative timeout budget".to_string());
        };
        let timeout = remaining_scan.min(PER_CMD_TIMEOUT);
        let deadline = now + timeout;

        if stdin_bytes.is_some() {
            cmd.stdin(std::process::Stdio::piped());
        } else {
            cmd.stdin(std::process::Stdio::null());
        }
        cmd.stdout(std::process::Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn locked git metadata probe: {e}"))?;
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
                    return Err(format!(
                        "Failed to read locked git metadata probe output: {e}"
                    ));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = reader_handle {
                        let _ = h.join();
                    }
                    return Err("Locked git metadata probe timed out".to_string());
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
            return Err(format!(
                "Repository metadata probe output exceeds maximum safe size ({max_bytes} bytes)"
            ));
        }

        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(
                            "Locked git metadata probe timed out waiting for exit".to_string()
                        );
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("Failed waiting for locked git metadata probe: {e}"));
                }
            }
        };

        if !status.success() {
            return Err(format!(
                "Locked git metadata probe failed with status {status}"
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
        const MAX_SPARSE_TREE_PROBES: usize = 64;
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

        let mut head_tree_hex: Option<String> = None;
        let mut blob_oids: Vec<String> = Vec::new();
        let mut sparse_trees: Vec<(String, Vec<u8>)> = Vec::new();
        let mut seen_sparse_oids: std::collections::BTreeSet<(String, Vec<u8>)> =
            std::collections::BTreeSet::new();
        let mut remaining_probe_bytes: u64 = MAX_PROBE_LIST_BYTES;

        // 1. Single `cat-file --batch-check` queries `HEAD^{tree}`, `HEAD:.gitmodules`,
        //    and `:0:.gitmodules` in one ~2 ms spawn.
        if need_head || need_index {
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
                Some(b"HEAD^{tree}\nHEAD:.gitmodules\n:0:.gitmodules\n"),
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
            for (line_idx, line) in text.lines().enumerate() {
                let parts: Vec<&str> = line.split_ascii_whitespace().collect();
                if parts.len() == 3 {
                    let (oid, kind, size_str) = (parts[0], parts[1], parts[2]);
                    if line_idx == 0 && kind == "tree" {
                        head_tree_hex = Some(oid.to_string());
                    } else if (line_idx == 1 || line_idx == 2) && kind == "blob" {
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
        //    config), inspect all staged entries via `git ls-files --stage -z`.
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
            let ls_out =
                match Self::run_locked_probe_command(cmd, None, remaining_probe_bytes, deadline) {
                    Ok(b) => b,
                    Err(msg) => {
                        self.security_error = Some(format!(
                            "Untrusted repository index probe failed for '{}': {msg}",
                            git_dir.display()
                        ));
                        return;
                    }
                };
            remaining_probe_bytes = remaining_probe_bytes.saturating_sub(ls_out.len() as u64);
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
                {
                    let mut sz_cmd = match self
                        .build_locked_probe_git_command(&git_bin, git_dir, common_dir, None)
                    {
                        Ok(c) => c,
                        Err(e) => {
                            self.security_error = Some(e.to_string());
                            return;
                        }
                    };
                    sz_cmd.args(["cat-file", "-s", oid_str]);
                    match Self::run_locked_probe_command(sz_cmd, None, 1024, deadline) {
                        Ok(sz_bytes) => {
                            let sz_str = String::from_utf8_lossy(&sz_bytes);
                            let Ok(sz) = sz_str.trim().parse::<u64>() else {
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
                            blob_oids.push(oid_str.to_string());
                        }
                        Err(msg) => {
                            self.security_error = Some(msg);
                            return;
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

        let verify_hex_tree = |tree_hex: &str| -> std::result::Result<(), String> {
            use gix::objs::FindHeader as _;
            let trimmed = tree_hex.trim();
            if trimmed.len() == 64 {
                return verify_sha256_trees_dag_bounded_nonblocking(
                    git_dir,
                    common_dir,
                    obj_dirs,
                    &[trimmed],
                    true,
                )
                .map_err(|e| e.to_string());
            }
            let Ok(tid) = gix::ObjectId::from_hex(trimmed.as_bytes()) else {
                return Err(format!(
                    "Untrusted repository tree OID '{trimmed}' reported by Git probe is malformed"
                ));
            };
            let cancel = tigrs_core::cancel::CancellationToken::none();
            if let Some(repo) = gix_repo {
                if !tid.is_empty_tree() && repo.objects.try_header(&tid).ok().flatten().is_none() {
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

        // 4. Expand any sparse-index `040000` tree entries via `git ls-tree -r -z` under a
        //    cumulative byte budget.
        for (tree_oid, prefix) in sparse_trees {
            if self.override_budget_exceeded || self.security_error.is_some() {
                return;
            }
            if let Err(msg) = verify_hex_tree(&tree_oid) {
                self.security_error = Some(msg);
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
            cmd.args(["ls-tree", "-r", "-z", &tree_oid]);
            let tree_out =
                match Self::run_locked_probe_command(cmd, None, remaining_probe_bytes, deadline) {
                    Ok(b) => b,
                    Err(msg) => {
                        self.security_error =
                            Some(format!("Failed to expand sparse tree '{tree_oid}': {msg}"));
                        return;
                    }
                };
            remaining_probe_bytes = remaining_probe_bytes.saturating_sub(tree_out.len() as u64);
            for rec in tree_out.split(|&b| b == 0) {
                if rec.is_empty() {
                    continue;
                }
                let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
                    continue;
                };
                if rec[..tab_pos].starts_with(b"160000 ") {
                    let rel = &rec[tab_pos + 1..];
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

        // 5. Inspect `HEAD^{tree}` directly without ever consulting `.git/index` or its unverified
        //    `TREE` cache-tree extension (avoiding `git diff-index --cached`, which trusts forged
        //    subtree `TREE` entries via `cache_tree_matches_traversal`). Run `git ls-tree -r -z`
        //    in the locked child process so huge pack `.idx` files (e.g. ~400 MiB on Linux kernel)
        //    are never faulted into the parent `tigrs` process's resident memory.
        if need_head && let Some(ref head_hex) = head_tree_hex {
            if let Err(msg) = verify_hex_tree(head_hex) {
                self.security_error = Some(msg);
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
            cmd.args(["ls-tree", "-r", "-z", head_hex]);
            let tree_out =
                match Self::run_locked_probe_command(cmd, None, remaining_probe_bytes, deadline) {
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
        let has_env_common_dir = std::env::var_os("GIT_DIR").is_some_and(|v| !v.is_empty())
            && std::env::var_os("GIT_COMMON_DIR").is_some_and(|v| !v.is_empty());
        let obj_base = if git_dir.join("commondir").symlink_metadata().is_ok() || has_env_common_dir
        {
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
        const MAX_SPARSE_TREE_PROBES: usize = 64;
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

        if let Some(ref repo) = gix_repo {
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
                    0,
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
                            if let Ok(head_tree) = repo.find_tree(tree_oid) {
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
                                    0,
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
