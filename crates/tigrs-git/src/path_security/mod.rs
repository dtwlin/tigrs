// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Path traversal security, repository metadata validation, and Git subprocess sandboxing.
//!
//! Enforces that all file and directory reads stay strictly within the repository
//! worktree boundary, validates `.git` metadata non-blockingly before `gix` or `git`
//! opens any file, guards against tree-DAG and config-include bombs, and builds
//! hardened `GIT_CONFIG_COUNT` sanitization plans for all external `git` commands.

mod command;
mod config_scanner;
mod git_discovery;
mod index_guard;
mod io_helpers;
mod paths;
mod refs_and_objects;
mod submodule_probe;
mod tree_dag;
mod worktree_guard;

#[cfg(test)]
mod tests;

/// Maximum number of `GIT_CONFIG_KEY_<N>` / `GIT_CONFIG_VALUE_<N>` entries that
/// [`safe_git_command`] or [`apply_untrusted_repo_env`] will emit for a single subprocess.
///
/// Bounding the override table prevents a hostile repository from triggering `E2BIG` or
/// scanner resource exhaustion via thousands of synthetic `[filter "..."]` or `.gitattributes`
/// driver declarations.
pub const MAX_GIT_CONFIG_OVERRIDES: usize = 16_384;

pub use command::{apply_untrusted_repo_env, safe_git_command};
pub use git_discovery::discover_git_metadata_dirs;
pub use paths::{
    RepoRelOsPath, RepoRelPath, WorktreeSafePath, verify_relative_os_path, verify_relative_path,
    verify_strict_repo_relative_os_path, verify_strict_repo_relative_path,
    verify_worktree_os_path_safety, verify_worktree_path_safety,
};

pub(crate) use command::{collect_core_worktree_targets, safe_git_command_metadata_only};
pub(crate) use git_discovery::{
    parse_gitfile_target_nonblocking, verify_discovery_metadata_nonblocking,
};
pub(crate) use index_guard::{
    verify_git_index_and_shared_indexes_nonblocking, verify_status_pre_index_nonblocking,
};
pub(crate) use io_helpers::{
    open_readonly_nonblocking, open_readonly_nonblocking_nofollow, read_bounded_regular_file,
};
pub(crate) use paths::verify_worktree_parent_os_path_safety;
pub(crate) use refs_and_objects::{
    resolve_head_commit_oid_nonblocking, verify_git_refs_and_logs_nonblocking,
    verify_loose_object_hexes_for_dir_nonblocking, verify_loose_object_in_repo_nonblocking,
    verify_loose_object_nonblocking, verify_objects_and_alternates_nonblocking,
    verify_repo_head_objects_nonblocking, verify_single_ref_spec_nonblocking,
    verify_work_dir_refs_and_logs_nonblocking, verify_work_dir_single_ref_spec_nonblocking,
};
pub(crate) use tree_dag::{
    MAX_SINGLE_TREE_OBJECT_BYTES, MAX_TREE_DAG_DEPTH, TreeDagMemo, peel_object_to_kind_bounded,
    resolve_commit_header_first_for_dir, verify_blame_cli_history_tree_dags_nonblocking,
    verify_head_tree_dag_for_dir_nonblocking, verify_index_sparse_trees_bounded_in_repo,
    verify_rev_base_header_bounded_for_dir, verify_tree_dag_bounded_in_repo,
    verify_tree_diff_dag_bounded_in_repo, verify_tree_diff_dag_bounded_with_odb,
    verify_tree_entries_sorted,
};
pub(crate) use worktree_guard::{
    WorktreeAttrSafety, resolve_nested_head_oid_locked, verify_grep_raw_paths_in_worktree,
    verify_index_file_entries_nonblocking, verify_nested_git_nonblocking,
    verify_related_git_dir_nonblocking, verify_status_prerequisites_nonblocking,
    verify_worktree_file_nonblocking, verify_worktree_gitattributes_for_path_cached,
    verify_worktree_gitignores_for_rel_path_nonblocking, verify_worktree_status_files_nonblocking,
};
