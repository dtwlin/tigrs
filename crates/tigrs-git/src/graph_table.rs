// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Zero-copy commit-graph header and commit count reader.

use std::path::Path;
use std::sync::Arc;

/// Commit-graph handle providing zero-copy detection and commit-count inspection
/// over `.git/objects/info/commit-graph` (or `commit-graphs` chains).
#[derive(Clone, Default)]
pub struct GraphOidTable {
    graph: Option<Arc<gix_commitgraph::Graph>>,
}

impl GraphOidTable {
    /// Discovers and opens an existing SHA-1 commit-graph in `common_dir`, if present.
    #[must_use]
    pub fn open(common_dir: &Path) -> Self {
        Self::open_with_hash(common_dir, gix::hash::Kind::Sha1)
    }

    /// Discovers and opens an existing commit-graph in `common_dir` for the given `object_hash`,
    /// if present.
    #[must_use]
    pub fn open_with_hash(common_dir: &Path, object_hash: gix::hash::Kind) -> Self {
        const MAX_COMMIT_GRAPH_ALLOC_BYTES: usize = 256 * 1024 * 1024;
        let info_dir = common_dir.join("objects").join("info");
        let single_file = info_dir.join("commit-graph");
        let chain_dir = info_dir.join("commit-graphs");

        if single_file.exists()
            && let Ok(graph) = gix_commitgraph::at(
                &single_file,
                object_hash,
                Some(MAX_COMMIT_GRAPH_ALLOC_BYTES),
            )
        {
            return Self {
                graph: Some(Arc::new(graph)),
            };
        }

        if chain_dir.exists()
            && let Ok(graph) =
                gix_commitgraph::at(&chain_dir, object_hash, Some(MAX_COMMIT_GRAPH_ALLOC_BYTES))
        {
            return Self {
                graph: Some(Arc::new(graph)),
            };
        }

        if info_dir.exists()
            && let Ok(graph) =
                gix_commitgraph::at(&info_dir, object_hash, Some(MAX_COMMIT_GRAPH_ALLOC_BYTES))
        {
            return Self {
                graph: Some(Arc::new(graph)),
            };
        }

        Self { graph: None }
    }

    /// Returns `true` if backed by a memory-mapped commit-graph file.
    #[inline]
    #[must_use]
    pub const fn is_commitgraph(&self) -> bool {
        self.graph.is_some()
    }

    /// Returns the number of commits recorded in the commit-graph (or `0` when absent).
    #[must_use]
    pub fn len(&self) -> usize {
        self.graph.as_ref().map_or(0, |g| g.num_commits() as usize)
    }

    /// Returns `true` if no commit-graph is loaded or the commit-graph contains zero commits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_graph_oid_table_fallback_open_on_nonexistent_dir() {
        let temp = tempfile::tempdir().unwrap();
        let table = GraphOidTable::open(temp.path());

        assert!(!table.is_commitgraph());
        assert!(table.is_empty());
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn test_graph_oid_table_commit_graph_workflow() {
        let temp = tempfile::tempdir().unwrap();
        let repo_path = temp.path();

        let run_cmd = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(repo_path)
                .status()
                .expect("run git");
            assert!(status.success());
        };

        run_cmd(&["init"]);
        run_cmd(&["config", "user.name", "Test"]);
        run_cmd(&["config", "user.email", "test@example.com"]);
        run_cmd(&["config", "core.commitGraph", "true"]);
        run_cmd(&["config", "gc.writeCommitGraph", "true"]);

        std::fs::write(repo_path.join("file.txt"), "hello").unwrap();
        run_cmd(&["add", "file.txt"]);
        run_cmd(&["commit", "-m", "init"]);
        run_cmd(&["commit-graph", "write", "--reachable"]);

        let git_dir = repo_path.join(".git");
        let table = GraphOidTable::open(&git_dir);
        if table.is_commitgraph() {
            assert!(!table.is_empty());
            assert_eq!(table.len(), 1);
        }
    }

    #[test]
    fn test_graph_oid_table_split_chain_corrupt_file_and_default() {
        let default_table = GraphOidTable::default();
        assert!(!default_table.is_commitgraph());
        assert!(default_table.is_empty());
        assert_eq!(default_table.len(), 0);

        let temp = tempfile::tempdir().unwrap();
        let repo_path = temp.path();
        let run_cmd = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(repo_path)
                .status()
                .expect("run git");
            assert!(status.success(), "git {args:?} failed");
        };

        run_cmd(&["init", "-b", "main"]);
        run_cmd(&["config", "user.name", "Graph Tester"]);
        run_cmd(&["config", "user.email", "graph@example.com"]);
        std::fs::write(repo_path.join("a.txt"), "one\n").unwrap();
        run_cmd(&["add", "a.txt"]);
        run_cmd(&["commit", "-m", "commit 1"]);
        run_cmd(&["commit-graph", "write", "--reachable", "--split"]);

        std::fs::write(repo_path.join("a.txt"), "two\n").unwrap();
        run_cmd(&["add", "a.txt"]);
        run_cmd(&["commit", "-m", "commit 2"]);
        run_cmd(&["commit-graph", "write", "--reachable", "--split=no-merge"]);

        let git_dir = repo_path.join(".git");
        let chain_dir = git_dir.join("objects/info/commit-graphs");
        assert!(chain_dir.exists(), "expected split commit-graphs directory");
        assert!(
            !git_dir.join("objects/info/commit-graph").exists(),
            "split write should use commit-graphs chain rather than single commit-graph file"
        );

        let chain_table = GraphOidTable::open(&git_dir);
        assert!(chain_table.is_commitgraph());
        assert!(!chain_table.is_empty());
        assert_eq!(chain_table.len(), 2);

        // Corrupt single-file commit-graph must not panic; if no valid chain exists it degrades to empty.
        std::fs::remove_dir_all(&chain_dir).unwrap();
        std::fs::write(git_dir.join("objects/info/commit-graph"), b"NOT_A_CG_FILE").unwrap();
        let corrupt_table = GraphOidTable::open(&git_dir);
        assert!(!corrupt_table.is_commitgraph());
        assert!(corrupt_table.is_empty());
        assert_eq!(corrupt_table.len(), 0);
    }

    #[test]
    fn test_graph_oid_table_open_with_hash_sha256() {
        let temp = tempfile::tempdir().unwrap();
        let repo_path = temp.path();
        let Ok(init) = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "-b", "main", "--object-format=sha256"])
            .current_dir(repo_path)
            .output()
        else {
            return;
        };
        if !init.status.success() {
            return;
        }
        let run = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(repo_path)
                .status()
                .expect("run git")
                .success();
            assert!(ok, "git {args:?} failed");
        };
        run(&["config", "user.name", "Graph Tester"]);
        run(&["config", "user.email", "graph@example.com"]);
        run(&["commit", "--allow-empty", "-m", "c1"]);
        run(&["commit", "--allow-empty", "-m", "c2"]);
        run(&["commit-graph", "write", "--reachable"]);

        let git_dir = repo_path.join(".git");
        let sha256_table = GraphOidTable::open_with_hash(&git_dir, gix::hash::Kind::Sha256);
        assert!(sha256_table.is_commitgraph());
        assert_eq!(sha256_table.len(), 2);
    }
}
