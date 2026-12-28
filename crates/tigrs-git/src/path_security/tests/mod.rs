// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Unit and security regression tests for [`crate::path_security`].

mod config_and_discovery_coverage;
mod core_and_config;
mod core_coverage;
mod maintenance_regressions;
mod refs_and_index_coverage;
mod rounds_03_to_14;
mod rounds_15_to_21;
mod rounds_22_to_26;
mod rounds_27_to_31;
mod submodule_probe_coverage;
mod tree_dag_coverage;
mod worktree_guard_coverage;
