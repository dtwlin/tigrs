// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Interactive help view displaying active keybindings and commands.

use super::ViewportCursor;
use crate::canvas::{Canvas, CellAttrs, RenderContext};
use crate::options::{LineGraphics, ViewOptions};
use std::io::Write;
use tigrs_core::error::Result;

/// Width of the left selection indicator gutter (`"  "` or `"▸ "`).
const GUTTER_COL_WIDTH: usize = 2;
/// Fixed display column width for the key shortcut column (`<= 16` chars + `>= 2` spaces).
const KEY_COL_WIDTH: usize = 18;
/// Fixed display column width for the canonical action/command column (`<= 20` chars + `>= 2` spaces).
const ACTION_COL_WIDTH: usize = 22;

/// A row in the help view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelpRow {
    /// Section header (e.g. `View Switching`).
    Section(String),
    /// Keybinding description row (`(key, action, description)`).
    Binding {
        /// Formatted key sequence column.
        key: String,
        /// Canonical action name or command column.
        action: String,
        /// Human-readable description of the binding.
        description: String,
    },
    /// Blank spacer line.
    Blank,
}

/// The interactive help view component.
#[derive(Debug)]
pub struct HelpView {
    rows: Vec<HelpRow>,
    nav: ViewportCursor,
}

impl Default for HelpView {
    fn default() -> Self {
        Self::new()
    }
}

impl HelpView {
    /// Creates a new help view populated from the default Tig keymap.
    pub fn new() -> Self {
        Self::from_keymap(&crate::keymap::KeymapEngine::default())
    }

    /// Creates a help view whose key shortcut column is derived dynamically from `keymap` (English).
    pub fn from_keymap(keymap: &crate::keymap::KeymapEngine) -> Self {
        Self::from_keymap_with_locale(keymap, tigrs_core::Locale::En)
    }

    /// Creates a help view whose key shortcut column is derived dynamically from `keymap`
    /// and whose sections and descriptions are localized for `locale`.
    #[allow(clippy::too_many_lines)]
    pub fn from_keymap_with_locale(
        keymap: &crate::keymap::KeymapEngine,
        locale: tigrs_core::Locale,
    ) -> Self {
        use crate::app::layout::ViewKind;
        use crate::canvas::display_width_graphemes;
        use crate::keymap::{Action, Key, KeySequence, KeymapScope};
        use crate::options::OptionId;
        use crossterm::event::{KeyCode, KeyModifiers};

        const MAX_KEY_W: usize = KEY_COL_WIDTH - 2;
        const MAX_ACT_W: usize = ACTION_COL_WIDTH - 2;
        let cat = crate::i18n::catalog(locale);

        let format_compact_key = |k: Key| -> String {
            let has_ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
            let has_alt = k.modifiers.contains(KeyModifiers::ALT);
            let has_shift = k.modifiers.contains(KeyModifiers::SHIFT);
            if has_ctrl || has_alt || has_shift {
                let mut out = String::from("<");
                if has_ctrl {
                    out.push_str("C-");
                }
                if has_alt {
                    out.push_str("M-");
                }
                if has_shift {
                    out.push_str("S-");
                }
                match k.code {
                    KeyCode::Char(c) => out.push(c.to_ascii_lowercase()),
                    KeyCode::PageDown => out.push_str("PgDn"),
                    KeyCode::PageUp => out.push_str("PgUp"),
                    _ => {
                        let full = Key::from_code(k.code).to_string();
                        out.push_str(full.trim_start_matches('<').trim_end_matches('>'));
                    }
                }
                out.push('>');
                out
            } else {
                match k.code {
                    KeyCode::PageDown => "<PgDn>".to_string(),
                    KeyCode::PageUp => "<PgUp>".to_string(),
                    KeyCode::Char('<') => "<".to_string(),
                    KeyCode::Char('#') => "#".to_string(),
                    _ => k.to_string(),
                }
            }
        };

        let format_seq = |seq: &KeySequence| -> String {
            let mut s = String::new();
            for &k in seq.as_slice() {
                s.push_str(&format_compact_key(k));
            }
            s
        };

        let join_keys = |seqs: &[KeySequence], sep: &str, max_w: usize| -> String {
            if seqs.is_empty() {
                return cat.help.unbound.to_string();
            }
            let mut out = String::new();
            for seq in seqs {
                let tok = format_seq(seq);
                if out.is_empty() {
                    if display_width_graphemes(&tok) <= max_w {
                        out.push_str(&tok);
                    } else {
                        out.push_str(tigrs_core::ansi::truncate_display_width(&tok, max_w));
                        break;
                    }
                } else {
                    let cand_w = display_width_graphemes(&out)
                        + display_width_graphemes(sep)
                        + display_width_graphemes(&tok);
                    if cand_w <= max_w {
                        out.push_str(sep);
                        out.push_str(&tok);
                    }
                }
            }
            out
        };

        let keys_for = |scope: KeymapScope, action: Action| -> String {
            let seqs = keymap.keys_for_action_in_scope(scope, &action);
            join_keys(&seqs, ", ", MAX_KEY_W)
        };

        let pair_keys = |scope: KeymapScope, a: Action, b: Action| -> String {
            let a_seqs = keymap.keys_for_action_in_scope(scope, &a);
            let b_seqs = keymap.keys_for_action_in_scope(scope, &b);
            let a_str = a_seqs.first().map_or_else(|| "—".to_string(), format_seq);
            let b_str = b_seqs.first().map_or_else(|| "—".to_string(), format_seq);
            let combined = format!("{a_str} / {b_str}");
            if display_width_graphemes(&combined) <= MAX_KEY_W {
                combined
            } else {
                tigrs_core::ansi::truncate_display_width(&combined, MAX_KEY_W).to_string()
            }
        };

        let triple_keys = |scope: KeymapScope, a: Action, b: Action, c: Action| -> String {
            let pick = |act: Action| {
                keymap
                    .keys_for_action_in_scope(scope, &act)
                    .first()
                    .map_or_else(|| "—".to_string(), format_seq)
            };
            let combined = format!("{} / {} / {}", pick(a), pick(b), pick(c));
            if display_width_graphemes(&combined) <= MAX_KEY_W {
                combined
            } else {
                tigrs_core::ansi::truncate_display_width(&combined, MAX_KEY_W).to_string()
            }
        };

        let mut rows = Vec::new();

        let add_section = |rows: &mut Vec<HelpRow>, title: &str| {
            if !rows.is_empty() {
                rows.push(HelpRow::Blank);
            }
            rows.push(HelpRow::Section(title.to_string()));
        };

        let add_binding = |rows: &mut Vec<HelpRow>, key: &str, action: &str, desc: &str| {
            rows.push(HelpRow::Binding {
                key: tigrs_core::ansi::truncate_display_width(key, MAX_KEY_W).to_string(),
                action: tigrs_core::ansi::truncate_display_width(action, MAX_ACT_W).to_string(),
                description: desc.to_string(),
            });
        };

        add_section(
            &mut rows,
            &crate::i18n::fmt::fmt1(cat.help.sec_about, tigrs_core::APP_VERSION),
        );
        add_binding(
            &mut rows,
            cat.help.version_label,
            &format!("tigrs {}", tigrs_core::APP_VERSION),
            cat.help.desc_about_version,
        );
        let ver_key = keys_for(KeymapScope::Generic, Action::ShowVersion);
        add_binding(
            &mut rows,
            &format!("{ver_key}, --version"),
            ":version",
            cat.help.desc_show_version,
        );

        add_section(&mut rows, cat.help.sec_view_switching);
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::OpenView(ViewKind::Main)),
            "view-main",
            cat.help.desc_view_main,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::OpenView(ViewKind::Diff)),
            "view-diff",
            cat.help.desc_view_diff,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::OpenView(ViewKind::Log)),
            "view-log",
            cat.help.desc_view_log,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::OpenView(ViewKind::Reflog)),
            "view-reflog",
            cat.help.desc_view_reflog,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::OpenView(ViewKind::Tree)),
            "view-tree",
            cat.help.desc_view_tree,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::OpenView(ViewKind::Blob)),
            "view-blob",
            cat.help.desc_view_blob,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::OpenView(ViewKind::Blame)),
            "view-blame",
            cat.help.desc_view_blame,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::OpenView(ViewKind::Refs)),
            "view-refs",
            cat.help.desc_view_refs,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::OpenView(ViewKind::Status)),
            "view-status",
            cat.help.desc_view_status,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::ViewStage),
            "view-stage",
            cat.help.desc_view_stage,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::OpenView(ViewKind::Stash)),
            "view-stash",
            cat.help.desc_view_stash,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::OpenView(ViewKind::Grep)),
            "view-grep",
            cat.help.desc_view_grep,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::OpenView(ViewKind::Pager)),
            "view-pager",
            cat.help.desc_view_pager,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::OpenView(ViewKind::Help)),
            "view-help",
            cat.help.desc_view_help,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::ViewClose),
            "view-close",
            cat.help.desc_view_close,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::Quit),
            "quit",
            cat.help.desc_quit,
        );

        add_section(&mut rows, cat.help.sec_navigation);
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::MoveDown),
            "move-down",
            cat.help.desc_move_down,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::MoveUp),
            "move-up",
            cat.help.desc_move_up,
        );
        add_binding(
            &mut rows,
            &pair_keys(KeymapScope::Generic, Action::Next, Action::Previous),
            "next / previous",
            cat.help.desc_next_prev,
        );
        add_binding(
            &mut rows,
            &pair_keys(
                KeymapScope::Generic,
                Action::MoveHalfPageDown,
                Action::MoveHalfPageUp,
            ),
            "half-page-down",
            cat.help.desc_half_page,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::MovePageDown),
            "page-down",
            cat.help.desc_page_down,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::MovePageUp),
            "page-up",
            cat.help.desc_page_up,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::MoveFirstLine),
            "scroll-top",
            cat.help.desc_scroll_top,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::MoveLastLine),
            "scroll-bottom",
            cat.help.desc_scroll_bottom,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Main, Action::GotoHead),
            "goto-head",
            cat.help.desc_goto_head,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::Enter),
            "enter",
            cat.help.desc_enter,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::ViewNext),
            "view-next",
            cat.help.desc_view_next,
        );
        add_binding(
            &mut rows,
            &pair_keys(KeymapScope::Generic, Action::Back, Action::Parent),
            "back / parent",
            cat.help.desc_back_parent,
        );
        add_binding(
            &mut rows,
            &pair_keys(
                KeymapScope::Generic,
                Action::ScrollLeft,
                Action::ScrollRight,
            ),
            "scroll-left / right",
            cat.help.desc_scroll_lr,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Diff, Action::ScrollFirstCol),
            "scroll-first-col",
            cat.help.desc_scroll_first_col,
        );

        add_section(&mut rows, cat.help.sec_diff_review);
        add_binding(
            &mut rows,
            &keys_for(
                KeymapScope::Diff,
                Action::ToggleOption(OptionId::DiffLayout),
            ),
            "toggle-diff-layout",
            cat.help.desc_diff_layout,
        );
        add_binding(
            &mut rows,
            &pair_keys(
                KeymapScope::Diff,
                Action::ToggleOption(OptionId::WordDiff),
                Action::ToggleOption(OptionId::IgnoreSpace),
            ),
            "toggle-word-diff",
            cat.help.desc_word_diff_ws,
        );
        add_binding(
            &mut rows,
            &keys_for(
                KeymapScope::Diff,
                Action::ToggleOption(OptionId::SyntaxHighlighting),
            ),
            "toggle-syntax",
            cat.help.desc_syntax,
        );
        add_binding(
            &mut rows,
            &keys_for(
                KeymapScope::Diff,
                Action::ToggleOption(OptionId::SyntaxTheme),
            ),
            "cycle-syntax-theme",
            cat.help.desc_syntax_theme,
        );
        add_binding(
            &mut rows,
            &keys_for(
                KeymapScope::Diff,
                Action::ToggleOption(OptionId::ColorMoved),
            ),
            ":toggle color-moved",
            cat.help.desc_color_moved,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Diff, Action::ToggleFileFold),
            "toggle-fold",
            cat.help.desc_toggle_fold,
        );
        add_binding(
            &mut rows,
            &pair_keys(
                KeymapScope::Diff,
                Action::FoldAllFiles,
                Action::UnfoldAllFiles,
            ),
            "fold-all / unfold",
            cat.help.desc_fold_unfold_all,
        );
        add_binding(
            &mut rows,
            &pair_keys(KeymapScope::Diff, Action::NextFile, Action::PrevFile),
            "next-file / prev",
            cat.help.desc_next_prev_file,
        );
        add_binding(
            &mut rows,
            &pair_keys(KeymapScope::Diff, Action::NextHunk, Action::PrevHunk),
            "next-hunk / prev",
            cat.help.desc_next_prev_hunk,
        );
        add_binding(
            &mut rows,
            &pair_keys(
                KeymapScope::Diff,
                Action::ExpandHunkContext,
                Action::ShrinkHunkContext,
            ),
            "expand / shrink",
            cat.help.desc_expand_shrink,
        );
        add_binding(
            &mut rows,
            &pair_keys(
                KeymapScope::Diff,
                Action::ToggleDiffContext(1),
                Action::ToggleDiffContext(-1),
            ),
            "toggle-diff-context",
            cat.help.desc_diff_context,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Diff, Action::ToggleOption(OptionId::WrapLines)),
            ":toggle wrap-lines",
            cat.help.desc_wrap_lines,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Diff, Action::ToggleDiffFileDetails),
            "file-details",
            cat.help.desc_file_details,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Diff, Action::YankDiffText),
            "yank-diff",
            cat.help.desc_yank_diff,
        );

        add_section(&mut rows, cat.help.sec_status_staging);
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Stage, Action::StatusUpdate),
            "status-update",
            cat.help.desc_status_update,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Stage, Action::StageUpdateLine),
            "stage-single-line",
            cat.help.desc_stage_single_line,
        );
        add_binding(
            &mut rows,
            &pair_keys(
                KeymapScope::Stage,
                Action::StageUpdatePart,
                Action::StageSplitChunk,
            ),
            "stage-part / split",
            cat.help.desc_stage_part_split,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Stage, Action::StatusRevert),
            "status-revert",
            cat.help.desc_status_revert,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::Edit),
            "edit",
            cat.help.desc_edit,
        );

        add_section(&mut rows, cat.help.sec_options_config);
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::Options),
            "options",
            cat.help.desc_options,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::Maximize),
            "maximize",
            cat.help.desc_maximize,
        );
        add_binding(
            &mut rows,
            &keys_for(
                KeymapScope::Generic,
                Action::ToggleOption(OptionId::LineNumber),
            ),
            "toggle-line-number",
            cat.help.desc_line_number,
        );
        add_binding(
            &mut rows,
            &triple_keys(
                KeymapScope::Main,
                Action::ToggleOption(OptionId::Date),
                Action::ToggleOption(OptionId::Author),
                Action::ToggleOption(OptionId::Id),
            ),
            "toggle-columns",
            cat.help.desc_toggle_columns,
        );
        add_binding(
            &mut rows,
            &pair_keys(
                KeymapScope::Main,
                Action::ToggleOption(OptionId::CommitTitleGraph),
                Action::ToggleOption(OptionId::CommitTitleRefs),
            ),
            "toggle-graph / refs",
            cat.help.desc_toggle_graph_refs,
        );
        add_binding(
            &mut rows,
            &pair_keys(
                KeymapScope::Generic,
                Action::ToggleSortOrder,
                Action::ToggleSortField,
            ),
            "toggle-sort",
            cat.help.desc_toggle_sort,
        );
        add_binding(
            &mut rows,
            &keys_for(
                KeymapScope::Main,
                Action::ToggleOption(OptionId::MainSpotlight),
            ),
            "toggle-spotlight",
            cat.help.desc_toggle_spotlight,
        );
        add_binding(
            &mut rows,
            &pair_keys(
                KeymapScope::Generic,
                Action::ToggleOption(OptionId::FileFilter),
                Action::ToggleOption(OptionId::RevFilter),
            ),
            "toggle-filters",
            cat.help.desc_toggle_filters,
        );
        add_binding(
            &mut rows,
            &keys_for(
                KeymapScope::Generic,
                Action::ToggleOption(OptionId::LineGraphics),
            ),
            "toggle-graphics",
            cat.help.desc_toggle_graphics,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::Refresh),
            "refresh",
            cat.help.desc_refresh,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::StopLoading),
            "stop-loading",
            cat.help.desc_stop_loading,
        );

        add_section(&mut rows, cat.help.sec_search);
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::Search),
            "search",
            cat.help.desc_search,
        );
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::SearchBack),
            "search-back",
            cat.help.desc_search_back,
        );
        add_binding(
            &mut rows,
            &pair_keys(KeymapScope::Generic, Action::FindNext, Action::FindPrev),
            "find-next / prev",
            cat.help.desc_find_next_prev,
        );

        add_section(&mut rows, cat.help.sec_prompt_commands);
        add_binding(
            &mut rows,
            &keys_for(KeymapScope::Generic, Action::Prompt),
            "prompt",
            cat.help.desc_prompt,
        );
        add_binding(&mut rows, ":set <opt>=<val>", ":set", cat.help.desc_cmd_set);
        add_binding(
            &mut rows,
            ":toggle <opt>",
            ":toggle",
            cat.help.desc_cmd_toggle,
        );
        add_binding(
            &mut rows,
            ":save-config",
            ":wconfig",
            cat.help.desc_cmd_save_config,
        );
        add_binding(
            &mut rows,
            ":<number>",
            ":goto-line",
            cat.help.desc_cmd_goto_line,
        );
        add_binding(&mut rows, ":!<command>", ":exec", cat.help.desc_cmd_exec);

        // Append any custom user-defined external/internal Run bindings from config.toml.
        let custom_runs: Vec<_> = keymap
            .all_bindings()
            .into_iter()
            .filter_map(|(scope, seq, action)| match action {
                Action::Run(cmd) => Some((scope, seq, cmd)),
                _ => None,
            })
            .collect();
        if !custom_runs.is_empty() {
            add_section(&mut rows, cat.help.sec_custom_keybindings);
            for (scope, seq, cmd) in custom_runs {
                let key_str = format_seq(&seq);
                let act_str = format!("[{}]", scope.as_str());
                add_binding(&mut rows, &key_str, &act_str, &cmd.command);
            }
        }

        Self {
            rows,
            nav: ViewportCursor::new(),
        }
    }

    /// Returns all help rows in display order.
    #[inline]
    #[must_use]
    pub fn rows(&self) -> &[HelpRow] {
        &self.rows
    }

    /// Total number of rows in the help view.
    pub fn line_count(&self) -> usize {
        self.rows.len()
    }

    /// Selected row index.
    pub fn cursor(&self) -> usize {
        self.nav.cursor()
    }

    /// Moves cursor down.
    pub fn move_down(&mut self, n: usize, visible_height: usize) {
        self.nav.move_down_by(n, self.rows.len(), visible_height);
    }

    /// Moves cursor up.
    pub fn move_up(&mut self, n: usize, visible_height: usize) {
        self.nav.move_up_by(n, visible_height);
    }

    /// Scrolls to top.
    pub fn scroll_top(&mut self) {
        self.nav.scroll_top();
    }

    /// Moves cursor page down.
    pub fn page_down(&mut self, visible_height: usize) {
        self.nav.page_down(self.rows.len(), visible_height);
    }

    /// Moves cursor page up.
    pub fn page_up(&mut self, visible_height: usize) {
        self.nav.page_up(visible_height);
    }

    /// Sets cursor position.
    pub fn set_cursor(&mut self, pos: usize, visible_height: usize) {
        self.nav.set_cursor(pos, self.rows.len(), visible_height);
    }

    /// Returns searchable text for a given row index.
    pub fn row_text(&self, idx: usize) -> Option<String> {
        match self.rows.get(idx)? {
            HelpRow::Section(title) => Some(title.clone()),
            HelpRow::Binding {
                key,
                action,
                description,
            } => Some(format!("{key} {action} {description}")),
            HelpRow::Blank => None,
        }
    }

    /// Scrolls to bottom.
    pub fn scroll_bottom(&mut self, visible_height: usize) {
        self.nav.scroll_bottom(self.rows.len(), visible_height);
    }

    /// Returns the current vertical scroll offset.
    #[inline]
    #[must_use]
    pub fn scroll_offset(&self) -> usize {
        self.nav.scroll_offset()
    }

    /// Scrolls the viewport down by `n` lines, keeping cursor within the viewport.
    pub fn scroll_line_down(&mut self, n: usize, visible_height: usize) {
        self.nav
            .scroll_line_down(n, self.rows.len(), visible_height);
    }

    /// Scrolls the viewport up by `n` lines, keeping cursor within the viewport.
    pub fn scroll_line_up(&mut self, n: usize, visible_height: usize) {
        self.nav.scroll_line_up(n, visible_height);
    }

    /// Renders the help view into the writer using default UTF-8 line graphics.
    pub fn render<W: Write>(&self, w: &mut W, width: usize, height: usize) -> Result<()> {
        self.render_with_graphics(w, width, height, LineGraphics::Utf8)
    }

    /// Renders the help view into the writer honoring the active `LineGraphics` mode.
    pub fn render_with_graphics<W: Write>(
        &self,
        w: &mut W,
        width: usize,
        height: usize,
        line_graphics: LineGraphics,
    ) -> Result<()> {
        let options = ViewOptions {
            line_graphics,
            ..Default::default()
        };
        crate::canvas::render_view_to_writer(
            self,
            w,
            width.min(u16::MAX as usize) as u16,
            height.min(u16::MAX as usize) as u16,
            &options,
            &crate::term_cap::TerminalCapabilities::default(),
        )
    }

    fn render_to_canvas(&self, canvas: &mut Canvas<'_>, ctx: &RenderContext<'_>) {
        let width = canvas.width();
        let height = canvas.height();
        if width == 0 || height == 0 {
            return;
        }

        let cat = crate::i18n::catalog(ctx.options.locale());
        let ver = tigrs_core::APP_VERSION;
        let title_left = crate::i18n::fmt::fmt1(cat.help.title_left, ver);
        let title_right = cat.help.title_right;
        super::chrome::render_title_bar(canvas, ctx, &title_left, Some(title_right));

        let content_height = height.saturating_sub(2);
        let start = self.scroll_offset();
        let end = (start + content_height).min(self.rows.len());

        let (rule_ch, cursor_glyph) = match ctx.options.line_graphics {
            LineGraphics::Utf8 => ('─', "▸ "),
            LineGraphics::Ascii => ('-', "> "),
        };
        let base_style = ctx.base_style();
        let section_style = ctx.semantic_style(ctx.palette.author_fg, CellAttrs::BOLD, false);
        let rule_style = ctx.muted_style(false);
        let key_style = ctx.semantic_style(ctx.palette.commit_id_fg, CellAttrs::BOLD, false);
        let action_style = ctx.semantic_style(ctx.palette.ref_branch_fg, CellAttrs::empty(), false);

        for row_idx in 0..content_height {
            let y = row_idx + 1;
            let item_idx = start + row_idx;

            if item_idx < end {
                let is_selected = item_idx == self.cursor();
                let row_style = ctx.row_style(is_selected);
                canvas.fill_row(y, row_style);

                match &self.rows[item_idx] {
                    HelpRow::Section(title) => {
                        let gutter = if is_selected { cursor_glyph } else { "  " };
                        let st = if is_selected {
                            row_style.add_attrs(CellAttrs::BOLD)
                        } else {
                            section_style
                        };
                        let mut col = canvas.put_str_padded(0, y, gutter, GUTTER_COL_WIDTH, st);
                        col += canvas.put_str(col, y, title, st);
                        let rem = width.saturating_sub(col);
                        if rem > 1 && !is_selected {
                            col += canvas.put_char(col, y, ' ', rule_style);
                            canvas.fill_rect(
                                col,
                                y,
                                width.saturating_sub(col),
                                1,
                                rule_ch,
                                rule_style,
                            );
                        }
                    }
                    HelpRow::Binding {
                        key,
                        action,
                        description,
                    } => {
                        if is_selected {
                            let mut col = canvas.put_str_padded(
                                0,
                                y,
                                cursor_glyph,
                                GUTTER_COL_WIDTH,
                                row_style,
                            );
                            col += canvas.put_str_padded(col, y, key, KEY_COL_WIDTH, row_style);
                            col +=
                                canvas.put_str_padded(col, y, action, ACTION_COL_WIDTH, row_style);
                            canvas.put_str(col, y, description, row_style);
                        } else {
                            let mut col =
                                canvas.put_str_padded(0, y, "  ", GUTTER_COL_WIDTH, base_style);
                            col += canvas.put_str_padded(col, y, key, KEY_COL_WIDTH, key_style);
                            col += canvas.put_str_padded(
                                col,
                                y,
                                action,
                                ACTION_COL_WIDTH,
                                action_style,
                            );
                            canvas.put_str(col, y, description, base_style);
                        }
                    }
                    HelpRow::Blank => {}
                }
            } else {
                canvas.fill_row(y, base_style);
            }
        }

        let row_total = self.rows.len();
        let (current, pct) = super::chrome::format_position_pct(self.cursor(), row_total);
        let status_left = crate::i18n::fmt::fmt4(
            cat.help.status_left,
            ver,
            &current.to_string(),
            &row_total.to_string(),
            &pct.to_string(),
        );
        let status_right = cat.help.status_right;
        super::chrome::render_status_bar(canvas, ctx, &status_left, Some(status_right));
    }
}

impl super::View for HelpView {
    fn kind(&self) -> crate::app::layout::ViewKind {
        crate::app::layout::ViewKind::Help
    }

    fn line_count(&self) -> usize {
        self.line_count()
    }

    fn nav(&self) -> &ViewportCursor {
        &self.nav
    }

    fn nav_mut(&mut self) -> &mut ViewportCursor {
        &mut self.nav
    }

    fn render(&self, canvas: &mut Canvas<'_>, ctx: &RenderContext<'_>) {
        self.render_to_canvas(canvas, ctx);
    }

    fn matches_search(
        &self,
        index: usize,
        pat: &crate::search::SearchPattern,
        _locale: tigrs_core::Locale,
    ) -> bool {
        self.row_text(index).is_some_and(|text| pat.is_match(&text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::display_width_graphemes;

    #[test]
    fn test_help_view_navigation_and_render() {
        let mut view = HelpView::new();
        assert!(view.line_count() > 10);
        assert_eq!(view.cursor(), 0);

        view.move_down(5, 10);
        assert_eq!(view.cursor(), 5);

        view.move_up(2, 10);
        assert_eq!(view.cursor(), 3);

        let total = view.line_count();
        view.scroll_bottom(10);
        assert_eq!(view.cursor(), total - 1);

        view.scroll_top();
        assert_eq!(view.cursor(), 0);

        assert!(view.row_text(0).is_some());

        let mut buf = Vec::new();
        view.render(&mut buf, 80, 24).unwrap();
        let output = String::from_utf8_lossy(&buf);
        assert!(
            output.contains("view-main")
                || output.contains("Navigation")
                || output.contains("Views")
        );
    }

    #[test]
    fn test_help_view_column_widths_never_collide() {
        let view = HelpView::new();
        for (idx, row) in view.rows.iter().enumerate() {
            if let HelpRow::Binding {
                key,
                action,
                description,
            } = row
            {
                let key_w = display_width_graphemes(key);
                let act_w = display_width_graphemes(action);
                assert!(
                    key_w <= KEY_COL_WIDTH - 2,
                    "Row {idx} key {key:?} width {key_w} exceeds max {}",
                    KEY_COL_WIDTH - 2
                );
                assert!(
                    act_w <= ACTION_COL_WIDTH - 2,
                    "Row {idx} action {action:?} width {act_w} exceeds max {}",
                    ACTION_COL_WIDTH - 2
                );
                assert!(
                    !description.is_empty(),
                    "Row {idx} ({key}) must have a non-empty description"
                );
            }
        }
    }

    #[test]
    fn test_help_view_semantic_styling_and_ascii_fallback() {
        let mut view = HelpView::new();
        view.move_down(1, 24); // select row 1 (a Binding row) so row 0 (Section) is unselected

        let mut term_utf8 = crate::headless::HeadlessTerminal::new(100, 24);
        view.render_with_graphics(&mut term_utf8, 100, 24, LineGraphics::Utf8)
            .unwrap();

        // Top bar has right-aligned quick hints on wide terminals
        term_utf8.assert_line_contains(0, "/:Search  o:Options  q:Close");
        // Bottom status bar has right-aligned navigation hints on wide terminals
        term_utf8.assert_line_contains(23, "j/k:Move  Space/-:Page");

        // Unselected section row (y = 1) has Bold Cyan header (without "===") and UTF-8 horizontal rule
        term_utf8.assert_line_contains(1, "About tigrs");
        assert!(!term_utf8.line_text(1).contains("==="));
        term_utf8.assert_line_contains(1, "───");
        assert_eq!(
            term_utf8.cell(2, 1).unwrap().fg,
            Some(crate::headless::Color::Cyan)
        );
        assert!(term_utf8.is_bold(2, 1));

        // Unselected binding row (y = 3, item_idx = 2): key in Bold Yellow, action in Green
        assert_eq!(
            term_utf8.cell(2, 3).unwrap().fg,
            Some(crate::headless::Color::Yellow)
        );
        assert!(term_utf8.is_bold(2, 3));
        assert_eq!(
            term_utf8.cell(2 + KEY_COL_WIDTH, 3).unwrap().fg,
            Some(crate::headless::Color::Green)
        );

        // Selected binding row (y = 2, item_idx = 1) has cursor glyph and Reverse video
        term_utf8.assert_line_contains(2, "▸ ");
        assert!(term_utf8.line_has_reverse(2));

        // ASCII line_graphics uses '-' rule and '> ' cursor glyph
        let mut term_ascii = crate::headless::HeadlessTerminal::new(100, 24);
        view.render_with_graphics(&mut term_ascii, 100, 24, LineGraphics::Ascii)
            .unwrap();
        term_ascii.assert_line_contains(1, "---");
        term_ascii.assert_line_contains(2, "> ");
    }

    #[test]
    fn test_help_view_paging_and_narrow_render() {
        let mut view = HelpView::new();
        let total = view.line_count();

        view.page_down(10);
        assert_eq!(view.cursor(), 10);

        view.page_up(10);
        assert_eq!(view.cursor(), 0);

        // Clamped move down
        view.move_down(100_000, 10);
        assert_eq!(view.cursor(), total - 1);

        view.move_up(100_000, 10);
        assert_eq!(view.cursor(), 0);

        // Narrow render check
        let mut narrow_buf = Vec::new();
        view.render(&mut narrow_buf, 20, 10).unwrap();
        assert!(!narrow_buf.is_empty());
    }

    #[test]
    fn test_help_view_row_text_search_and_sections() {
        let view = HelpView::default();
        let mut found_section = false;
        let mut found_binding = false;
        let mut found_blank = false;
        let mut found_diff_layout = false;

        for i in 0..view.line_count() {
            match view.row_text(i) {
                None => found_blank = true,
                Some(text) => {
                    if text.contains("toggle-diff-layout") {
                        found_diff_layout = true;
                    }
                    if text.contains("View Switching") || text.contains("Navigation") {
                        found_section = true;
                    } else if text.contains("view-") || text.contains("move-") {
                        found_binding = true;
                    }
                }
            }
        }

        assert!(found_section);
        assert!(found_binding);
        assert!(found_blank);
        assert!(found_diff_layout);
        assert!(view.row_text(view.line_count() + 10).is_none());
    }

    #[test]
    fn test_help_view_scroll_line_viewport() {
        let mut view = HelpView::new();
        view.scroll_line_down(5, 10);
        assert_eq!(view.scroll_offset(), 5);
        assert_eq!(view.cursor(), 5);

        view.scroll_line_up(3, 10);
        assert_eq!(view.scroll_offset(), 2);

        view.scroll_line_up(100, 10);
        assert_eq!(view.scroll_offset(), 0);

        // Zero visible height should not panic
        view.scroll_line_down(1, 0);
        view.scroll_line_up(1, 0);
    }

    #[test]
    fn test_help_view_from_keymap_reflects_custom_rebindings() {
        let mut km = crate::keymap::KeymapEngine::default();
        km.bind_str("diff", "v", "none").unwrap();
        km.bind_str("diff", "V", "toggle-diff-layout").unwrap();
        km.bind_str("main", "<C-S-g>", "!git gc").unwrap();

        let view = HelpView::from_keymap(&km);
        let has_rebound_layout = view.rows.iter().any(|r| {
            matches!(
                r,
                HelpRow::Binding { key, action, .. }
                    if action == "toggle-diff-layout" && key == "V"
            )
        });
        assert!(
            has_rebound_layout,
            "HelpView::from_keymap must show rebound diff-layout key 'V'"
        );
        let has_custom_run = view.rows.iter().any(|r| {
            matches!(
                r,
                HelpRow::Binding { key, action, description }
                    if key == "<C-S-g>" && action == "[main]" && description == "git gc"
            )
        });
        assert!(
            has_custom_run,
            "HelpView::from_keymap must list custom Run bindings"
        );
    }
}
