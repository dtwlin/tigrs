// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Session-scoped display configuration, terminal capabilities, and editor settings.

use crate::options::ViewOptions;
use crate::term_cap::TerminalCapabilities;
use std::path::PathBuf;

/// Session-scoped configuration, terminal capabilities, and runtime overrides.
#[derive(Default)]
pub struct SessionConfig {
    /// Active display options and configuration toggles.
    pub options: ViewOptions,
    /// Snapshot of [`ViewOptions`] as last loaded or saved to `config.toml` (for `●` unsaved indicators).
    pub saved_options_baseline: ViewOptions,
    /// Active target `config.toml` path for saving configuration (`None` falls back to `Config::default_config_path()`).
    pub config_file_path: Option<PathBuf>,
    /// Deserialized [`tigrs_core::Config`] retaining `[keybindings]`, `[colors]`, and custom user sections across saves.
    pub loaded_config: tigrs_core::Config,
    /// Explicit CLI `--read-only` / `--update-mode` override preserved across `:source` and `ResetAll`.
    pub cli_read_only_override: Option<bool>,
    /// Negotiated terminal capabilities.
    pub caps: TerminalCapabilities,
    /// Value of `core.editor` cached from git config at startup.
    pub core_editor: Option<String>,
    /// Session-scoped runtime override that disables `+LINE` if an external editor fails.
    pub editor_line_number_disabled: bool,
    /// Whether per-frame render statistics are logged to stderr.
    pub debug_frame_stats: bool,
    /// Active revwalk specification (range, exclusions, pathspecs) preserved when reloading
    /// commit history on runtime `commit-order` changes.
    pub active_revwalk_spec: Option<tigrs_git::RevwalkSpec>,
}
