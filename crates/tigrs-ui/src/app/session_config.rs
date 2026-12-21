// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Session-scoped display configuration, terminal capabilities, and editor settings.

use crate::options::ViewOptions;
use crate::term_cap::TerminalCapabilities;
use std::path::PathBuf;

/// Session-scoped configuration, terminal capabilities, and runtime overrides.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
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
    /// On-disk `general.read_only` value prior to any CLI `--read-only` / `--update-mode` override.
    pub persisted_read_only: Option<bool>,
    /// True once the user explicitly edits `read-only` interactively during the session.
    pub read_only_modified_in_session: bool,
    /// Explicit CLI `--mouse` / `--no-mouse` override preserved across `:source` and `ResetAll`.
    pub cli_mouse_override: Option<bool>,
    /// On-disk `general.mouse` value prior to any CLI `--mouse` / `--no-mouse` override.
    pub persisted_mouse: Option<bool>,
    /// True once the user explicitly edits `mouse` interactively during the session.
    pub mouse_modified_in_session: bool,
    /// On-disk `general.line_graphics` value prior to any ephemeral terminal-capability downgrade.
    pub persisted_line_graphics: Option<tigrs_core::LineGraphics>,
    /// True once the user explicitly edits `line-graphics` interactively during the session.
    pub line_graphics_modified_in_session: bool,
    /// Ephemeral CLI pathspec activation for `view.file_filter` (isolated from `config.toml` saves).
    pub cli_file_filter_override: Option<bool>,
    /// On-disk `view.file_filter` value prior to ephemeral CLI pathspec activation.
    pub persisted_file_filter: Option<bool>,
    /// True once the user explicitly edits `file-filter` interactively during the session.
    pub file_filter_modified_in_session: bool,
    /// Ephemeral CLI revision-arg activation for `view.rev_filter` (isolated from `config.toml` saves).
    pub cli_rev_filter_override: Option<bool>,
    /// On-disk `view.rev_filter` value prior to ephemeral CLI revision-arg activation.
    pub persisted_rev_filter: Option<bool>,
    /// True once the user explicitly edits `rev-filter` interactively during the session.
    pub rev_filter_modified_in_session: bool,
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
    /// Original unresolved CLI revision tokens paired with normalized repo-root-relative pathspecs
    /// so `Action::Refresh` (`R`) and shell handover (`:!`) re-resolve moving refs like `HEAD`
    /// and branch tips without re-prepending subdirectory prefixes or failing on deleted bare paths.
    pub active_rev_args: Option<tigrs_git::ParsedRevArgs>,
}
