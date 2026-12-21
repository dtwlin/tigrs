// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Compile-time-verified translation catalog schema for `tigrs-ui`.
//!
//! Every supported locale provides a static [`Catalog`] struct; missing fields
//! are compile errors, and unused fields are flagged by Rust's `dead_code` lint.
//! Section structs are generated via declarative macros so [`Catalog::iter_fields`]
//! stays automatically exhaustive with zero duplicated field lists.

use super::fmt::fmt1;
use crate::options::{OptionCategory, OptionId, UiThemeId};
use crate::view::ChangesKind;
use std::borrow::Cow;
use tigrs_git::{CommitDiff, StatusSection, SyntheticDiffKind};
use unicode_width::UnicodeWidthStr;

/// Generates a flat `&'static str` catalog section struct together with a
/// `#[cfg(test)] push_fields` iterator from a single field list.
macro_rules! define_catalog_section {
    (
        $(#[$meta:meta])*
        pub(crate) struct $name:ident ($prefix:literal) {
            $(
                $(#[$fmeta:meta])*
                pub $field:ident: &'static str,
            )+
        }
    ) => {
        $(#[$meta])*
        pub(crate) struct $name {
            $(
                $(#[$fmeta])*
                pub $field: &'static str,
            )+
        }

        #[cfg(test)]
        impl $name {
            pub(crate) fn push_fields(&self, out: &mut Vec<(&'static str, &'static str)>) {
                $(
                    out.push((concat!($prefix, ".", stringify!($field)), self.$field));
                )+
            }
        }
    };
}

/// Generates [`OptionEntries`], [`OptionEntries::get`], and its test field iterator
/// from a single exhaustive `(field => OptionId::Variant)` list.
macro_rules! define_option_entries {
    (
        $(#[$meta:meta])*
        pub(crate) struct $name:ident {
            $($field:ident => $variant:ident),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        pub(crate) struct $name {
            $(pub $field: OptionText,)+
        }

        impl $name {
            /// Returns the localized `(title, desc)` pair for `id`.
            #[must_use]
            pub(crate) const fn get(&self, id: OptionId) -> OptionText {
                match id {
                    $(OptionId::$variant => self.$field,)+
                }
            }

            #[cfg(test)]
            pub(crate) fn push_fields(&self, out: &mut Vec<(&'static str, &'static str)>) {
                $(
                    out.push((concat!("options.entries.", stringify!($field), ".title"), self.$field.title));
                    out.push((concat!("options.entries.", stringify!($field), ".desc"), self.$field.desc));
                )+
            }
        }
    };
}

/// Root translation catalog for one [`tigrs_core::Locale`].
pub(crate) struct Catalog {
    pub chrome: ChromeStrings,
    pub views: ViewStrings,
    pub diff: DiffStrings,
    pub options: OptionStrings,
    pub help: HelpStrings,
    pub notices: NoticeStrings,
    pub context_menu: ContextMenuStrings,
}

#[cfg(test)]
impl Catalog {
    /// Exhaustively yields `(field_path, value)` for every string in this catalog.
    pub(crate) fn iter_fields(&self) -> Vec<(&'static str, &'static str)> {
        let mut out = Vec::with_capacity(448);
        let Self {
            chrome,
            views,
            diff,
            options,
            help,
            notices,
            context_menu,
        } = self;
        chrome.push_fields(&mut out);
        views.push_fields(&mut out);
        diff.push_fields(&mut out);
        options.push_fields(&mut out);
        help.push_fields(&mut out);
        notices.push_fields(&mut out);
        context_menu.push_fields(&mut out);
        out
    }
}

define_catalog_section! {
    /// Shared status-bar and generic chrome labels.
    pub(crate) struct ChromeStrings ("chrome") {
        pub of_total_parens: &'static str,
        pub loading_suffix: &'static str,
        pub binary_paren: &'static str,
        pub grafted: &'static str,
    }
}

define_catalog_section! {
    /// Per-view titles, empty states, row text, and status-bar chrome.
    pub(crate) struct ViewStrings ("views") {
        // MainView
        pub main_title_pct: &'static str,
        pub main_title_count: &'static str,
        pub main_loading: &'static str,
        pub main_empty: &'static str,
        pub main_spotlight_author: &'static str,
        pub main_spotlight_ancestry: &'static str,
        pub main_status_bar: &'static str,
        pub main_not_committed_yet: &'static str,
        pub changes_untracked: &'static str,
        pub changes_unstaged: &'static str,
        pub changes_staged: &'static str,

        // StatusView
        pub status_title_one: &'static str,
        pub status_title_many: &'static str,
        pub status_section_staged: &'static str,
        pub status_section_unstaged: &'static str,
        pub status_section_untracked: &'static str,
        pub status_section_unmerged: &'static str,
        pub status_label_new_file: &'static str,
        pub status_label_deleted: &'static str,
        pub status_label_renamed: &'static str,
        pub status_label_copied: &'static str,
        pub status_label_typechange: &'static str,
        pub status_label_unmerged: &'static str,
        pub status_label_untracked: &'static str,
        pub status_label_modified: &'static str,
        pub status_clean_notice: &'static str,
        pub status_hint_staged: &'static str,
        pub status_hint_unstaged: &'static str,
        pub status_hint_untracked: &'static str,
        pub status_hint_unmerged: &'static str,
        pub status_bar_selected: &'static str,
        pub status_bar_plain: &'static str,

        // LogView
        pub log_title_commit: &'static str,
        pub log_title_empty: &'static str,
        pub log_empty: &'static str,
        pub log_bin: &'static str,
        pub log_status_file: &'static str,
        pub log_status_plain: &'static str,
        pub stat_file_one: &'static str,
        pub stat_file_many: &'static str,
        pub stat_ins_one: &'static str,
        pub stat_ins_many: &'static str,
        pub stat_del_one: &'static str,
        pub stat_del_many: &'static str,

        // TreeView
        pub tree_title_one: &'static str,
        pub tree_title_many: &'static str,
        pub tree_kind_parent: &'static str,
        pub tree_kind_dir: &'static str,
        pub tree_kind_file: &'static str,
        pub tree_status_selected: &'static str,
        pub tree_status_plain: &'static str,

        // BlobView
        pub blob_title_binary: &'static str,
        pub blob_title_lines_one: &'static str,
        pub blob_title_lines_many: &'static str,
        pub blob_binary_notice: &'static str,
        pub blob_status_binary: &'static str,
        pub blob_status_lines: &'static str,

        // BlameView
        pub blame_title_binary: &'static str,
        pub blame_title_lines_one: &'static str,
        pub blame_title_lines_many: &'static str,
        pub blame_binary_notice: &'static str,
        pub blame_loading_empty: &'static str,
        pub blame_empty_file: &'static str,
        pub blame_loading_author: &'static str,
        pub blame_status_msg: &'static str,
        pub blame_status_binary: &'static str,
        pub blame_status_summary: &'static str,
        pub blame_status_line: &'static str,

        // RefsView
        pub refs_title_one: &'static str,
        pub refs_title_many: &'static str,
        pub refs_empty: &'static str,
        pub refs_status: &'static str,

        // StashView
        pub stash_title_one: &'static str,
        pub stash_title_many: &'static str,
        pub stash_empty: &'static str,
        pub stash_status: &'static str,

        // ReflogView
        pub reflog_title_one: &'static str,
        pub reflog_title_many: &'static str,
        pub reflog_empty: &'static str,
        pub reflog_status: &'static str,

        // GrepView
        pub grep_title_one: &'static str,
        pub grep_title_many: &'static str,
        pub grep_empty: &'static str,
        pub grep_status: &'static str,

        // PagerView
        pub pager_title_one: &'static str,
        pub pager_title_many: &'static str,
        pub pager_status: &'static str,
    }
}

impl ViewStrings {
    /// Returns the localized title for a [`StatusSection`].
    #[must_use]
    pub(crate) const fn status_section_title(&self, section: StatusSection) -> &'static str {
        match section {
            StatusSection::Staged => self.status_section_staged,
            StatusSection::Unstaged => self.status_section_unstaged,
            StatusSection::Untracked => self.status_section_untracked,
            StatusSection::Unmerged => self.status_section_unmerged,
        }
    }

    /// Returns the localized label for a `StatusItem::status_code`.
    #[must_use]
    pub(crate) const fn status_item_label(&self, status_code: char) -> &'static str {
        match status_code {
            'A' => self.status_label_new_file,
            'D' => self.status_label_deleted,
            'R' => self.status_label_renamed,
            'C' => self.status_label_copied,
            'T' => self.status_label_typechange,
            'U' => self.status_label_unmerged,
            '?' => self.status_label_untracked,
            _ => self.status_label_modified,
        }
    }

    /// Display-column width reserved for the status label column (`>= 12` cols).
    #[must_use]
    pub(crate) fn status_label_col_width(&self) -> usize {
        let labels = [
            self.status_label_new_file,
            self.status_label_deleted,
            self.status_label_renamed,
            self.status_label_copied,
            self.status_label_typechange,
            self.status_label_unmerged,
            self.status_label_untracked,
            self.status_label_modified,
        ];
        labels
            .iter()
            .map(|s| UnicodeWidthStr::width(*s))
            .max()
            .unwrap_or(12)
            .max(12)
    }

    /// Returns the localized row title for a [`ChangesKind`].
    #[must_use]
    pub(crate) const fn changes_kind_title(&self, kind: ChangesKind) -> &'static str {
        match kind {
            ChangesKind::Untracked => self.changes_untracked,
            ChangesKind::Unstaged => self.changes_unstaged,
            ChangesKind::Staged => self.changes_staged,
        }
    }
}

define_catalog_section! {
    /// Diff layout, headers, banners, popover, and diff-action messages.
    pub(crate) struct DiffStrings ("diff") {
        // Synthetic status diff headers
        pub working_tree: &'static str,
        pub synthetic_staged_section: &'static str,
        pub synthetic_unstaged_section: &'static str,
        pub synthetic_untracked_section: &'static str,
        pub synthetic_unmerged_section: &'static str,
        pub synthetic_staged_file: &'static str,
        pub synthetic_unstaged_file: &'static str,
        pub synthetic_untracked_file: &'static str,
        pub synthetic_unmerged_file: &'static str,

        // Diffstat / shallow / binary
        pub shallow_boundary_notice: &'static str,
        pub zero_files_changed: &'static str,
        pub binary_files_differ: &'static str,

        // Invisible change badges
        pub badge_mode_no_content: &'static str,
        pub badge_mode: &'static str,
        pub badge_crlf_to_lf: &'static str,
        pub badge_lf_to_crlf: &'static str,
        pub badge_whitespace_only: &'static str,
        pub badge_generated: &'static str,

        // Fold badges & banner hints
        pub folded_badge_one: &'static str,
        pub folded_badge_many: &'static str,
        pub folded_generated_badge_one: &'static str,
        pub folded_generated_badge_many: &'static str,
        pub banner_hints: &'static str,

        // Fancy file header verbs
        pub fancy_added: &'static str,
        pub fancy_deleted: &'static str,
        pub fancy_renamed: &'static str,
        pub fancy_copied: &'static str,
        pub fancy_modified: &'static str,
        pub fancy_type_changed: &'static str,
        pub fancy_mode_changed: &'static str,

        // Hunk header (Banner mode)
        pub hunk_extra_ctx: &'static str,
        pub hunk_lines_range_ascii: &'static str,
        pub hunk_lines_range_utf8: &'static str,
        pub hunk_expand_all: &'static str,
        pub hunk_expand: &'static str,
        pub hunk_unchanged_one_ascii: &'static str,
        pub hunk_unchanged_many_ascii: &'static str,
        pub hunk_unchanged_one_utf8: &'static str,
        pub hunk_unchanged_many_utf8: &'static str,

        // DiffView chrome & action toasts
        pub title_breadcrumb: &'static str,
        pub sticky_pinned_ascii: &'static str,
        pub status_hint_staged: &'static str,
        pub status_hint_unstaged: &'static str,
        pub status_hint_untracked: &'static str,
        pub status_bar_status_diff: &'static str,
        pub status_bar_plain: &'static str,
        pub status_bar_file: &'static str,
        pub status_suffix_wrap: &'static str,
        pub status_suffix_col: &'static str,
        pub status_suffix_folded: &'static str,
        pub status_suffix_narrow_fallback: &'static str,
        pub toast_folded: &'static str,
        pub toast_unfolded: &'static str,
        pub toast_folded_all: &'static str,
        pub toast_unfolded_all: &'static str,
        pub toast_expanded_hunk: &'static str,
        pub toast_hunk_already_default: &'static str,
        pub toast_reset_hunk_context: &'static str,
        pub toast_shrank_hunk: &'static str,
        pub toast_jumped_to: &'static str,

        // File Details popover (`i`)
        pub popover_title: &'static str,
        pub popover_footer: &'static str,
        pub popover_status_modified: &'static str,
        pub popover_status_added: &'static str,
        pub popover_status_deleted: &'static str,
        pub popover_status_renamed: &'static str,
        pub popover_status_copied: &'static str,
        pub popover_status_type_changed: &'static str,
        pub popover_mode_change: &'static str,
        pub popover_mode_single: &'static str,
        pub popover_lang_text: &'static str,
        pub popover_label_path: &'static str,
        pub popover_label_status: &'static str,
        pub popover_label_blobs: &'static str,
        pub popover_label_header: &'static str,
        pub popover_label_changes: &'static str,
        pub popover_label_language: &'static str,
        pub popover_changes_one: &'static str,
        pub popover_changes_many: &'static str,
    }
}

impl DiffStrings {
    /// Returns the localized title for `diff` when it is a synthetic status diff,
    /// or borrows `diff.title` verbatim for real commit diffs.
    #[must_use]
    pub(crate) fn diff_title<'a>(&self, diff: &'a CommitDiff) -> Cow<'a, str> {
        match &diff.synthetic_kind {
            Some(SyntheticDiffKind::StagedSection) => Cow::Borrowed(self.synthetic_staged_section),
            Some(SyntheticDiffKind::UnstagedSection) => {
                Cow::Borrowed(self.synthetic_unstaged_section)
            }
            Some(SyntheticDiffKind::UntrackedSection) => {
                Cow::Borrowed(self.synthetic_untracked_section)
            }
            Some(SyntheticDiffKind::UnmergedSection) => {
                Cow::Borrowed(self.synthetic_unmerged_section)
            }
            Some(SyntheticDiffKind::StagedFile(path)) => {
                Cow::Owned(fmt1(self.synthetic_staged_file, path))
            }
            Some(SyntheticDiffKind::UnstagedFile(path)) => {
                Cow::Owned(fmt1(self.synthetic_unstaged_file, path))
            }
            Some(SyntheticDiffKind::UntrackedFile(path)) => {
                Cow::Owned(fmt1(self.synthetic_untracked_file, path))
            }
            Some(SyntheticDiffKind::UnmergedFile(path)) => {
                Cow::Owned(fmt1(self.synthetic_unmerged_file, path))
            }
            None => Cow::Borrowed(diff.title.as_ref()),
        }
    }
}

/// Human title and description for one [`OptionId`].
#[derive(Clone, Copy)]
pub(crate) struct OptionText {
    pub title: &'static str,
    pub desc: &'static str,
}

define_option_entries! {
    /// Exhaustive localized titles and descriptions for all 44 [`OptionId`] variants.
    pub(crate) struct OptionEntries {
        line_number => LineNumber,
        date => Date,
        author => Author,
        committer => Committer,
        line_graphics => LineGraphics,
        commit_title_graph => CommitTitleGraph,
        file_name => FileName,
        file_size => FileSize,
        ignore_space => IgnoreSpace,
        word_diff => WordDiff,
        commit_order => CommitOrder,
        commit_title_refs => CommitTitleRefs,
        show_changes => ShowChanges,
        show_untracked => ShowUntracked,
        id => Id,
        file_filter => FileFilter,
        rev_filter => RevFilter,
        commit_title_overflow => CommitTitleOverflow,
        status_show_untracked_dirs => StatusShowUntrackedDirs,
        vertical_split => VerticalSplit,
        diff_presentation => DiffPresentation,
        diff_layout => DiffLayout,
        diff_indicator => DiffIndicator,
        word_diff_pairing => WordDiffPairing,
        mouse => Mouse,
        mouse_scroll => MouseScroll,
        syntax_highlighting => SyntaxHighlighting,
        syntax_theme => SyntaxTheme,
        read_only => ReadOnly,
        ui_theme => UiTheme,
        wrap_lines => WrapLines,
        color_moved => ColorMoved,
        diff_sticky_header => DiffStickyHeader,
        diff_hints => DiffHints,
        diff_collapse_generated => DiffCollapseGenerated,
        main_author_color => MainAuthorColor,
        main_spotlight => MainSpotlight,
        main_spotlight_dim_others => MainSpotlightDimOthers,
        main_dim_unreachable => MainDimUnreachable,
        main_push_status => MainPushStatus,
        main_date_heat => MainDateHeat,
        main_subject_rules => MainSubjectRules,
        main_unique_prefix => MainUniquePrefix,
        main_dim_merges => MainDimMerges,
        language => Language,
    }
}

/// Generates [`OptionStrings`] (all scalar fields + nested `entries: OptionEntries`)
/// with a single field list driving both the struct and its test iterator.
macro_rules! define_option_strings {
    (
        $(#[$meta:meta])*
        pub(crate) struct OptionStrings {
            entries: OptionEntries;
            $(pub $field:ident: &'static str,)+
        }
    ) => {
        $(#[$meta])*
        pub(crate) struct OptionStrings {
            $(pub $field: &'static str,)+
            pub entries: OptionEntries,
        }

        #[cfg(test)]
        impl OptionStrings {
            pub(crate) fn push_fields(&self, out: &mut Vec<(&'static str, &'static str)>) {
                $(
                    out.push((concat!("options.", stringify!($field)), self.$field));
                )+
                self.entries.push_fields(out);
            }
        }
    };
}

define_option_strings! {
    /// Interactive Options & Config Panel strings, widgets, and option notices.
    pub(crate) struct OptionStrings {
        entries: OptionEntries;
        // Category tabs
        pub cat_appearance: &'static str,
        pub cat_diff: &'static str,
        pub cat_history: &'static str,
        pub cat_files: &'static str,
        pub cat_all: &'static str,

        // Display values
        pub val_on: &'static str,
        pub val_off: &'static str,
        pub diff_context_full: &'static str,
        pub diff_context_lines_one: &'static str,
        pub diff_context_lines_many: &'static str,
        pub mouse_scroll_lines_one: &'static str,
        pub mouse_scroll_lines_many: &'static str,
        pub mouse_disabled_notice: &'static str,
        pub split_drag_cols: &'static str,
        pub split_drag_rows: &'static str,
        pub lang_auto_label: &'static str,
        pub theme_family_adaptive: &'static str,
        pub theme_family_dark: &'static str,
        pub theme_family_light: &'static str,
        pub theme_family_high_contrast: &'static str,

        // Drawer chrome & key-line verbs
        pub panel_title: &'static str,
        pub badge_unsaved: &'static str,
        pub filter_empty: &'static str,
        pub confirm_reset_all: &'static str,
        pub hint_move: &'static str,
        pub hint_change: &'static str,
        pub hint_search: &'static str,
        pub hint_save: &'static str,
        pub hint_reset: &'static str,
        pub hint_close: &'static str,
        pub hint_done: &'static str,
        pub hint_clear_search: &'static str,

        // Language restart / override UX
        pub lang_restart_hint: &'static str,
        pub lang_session_override_cli: &'static str,
        pub lang_session_override_env: &'static str,
        pub lang_set_restart_toast: &'static str,
        pub lang_set_override_toast: &'static str,
        pub lang_list_toast: &'static str,

        // Option status messages
        pub reset_all_toast: &'static str,
        pub reset_all_restart_toast: &'static str,
        pub read_only_enabled_toggle: &'static str,
        pub read_only_disabled_toggle: &'static str,
        pub read_only_enabled_set: &'static str,
        pub read_only_disabled_set: &'static str,
        pub ui_theme_cycle_toast: &'static str,
        pub ui_theme_set_toast: &'static str,
        pub available_ui_themes: &'static str,
        pub available_syntax_themes: &'static str,

        // Special menu entries (non-OptionId)
        pub diff_context_title: &'static str,
        pub diff_context_desc: &'static str,
        pub reset_all_title: &'static str,
        pub reset_all_desc: &'static str,
    }
}

impl OptionStrings {
    /// Returns the localized category tab label.
    #[must_use]
    pub(crate) const fn category_label(&self, cat: OptionCategory) -> &'static str {
        match cat {
            OptionCategory::Appearance => self.cat_appearance,
            OptionCategory::Diff => self.cat_diff,
            OptionCategory::History => self.cat_history,
            OptionCategory::Files => self.cat_files,
        }
    }

    /// Returns the localized theme family label for `theme`.
    #[must_use]
    pub(crate) const fn theme_family_label(&self, theme: UiThemeId) -> &'static str {
        match theme {
            UiThemeId::Default => self.theme_family_adaptive,
            UiThemeId::CatppuccinMocha
            | UiThemeId::Dracula
            | UiThemeId::TokyoNight
            | UiThemeId::GruvboxDark
            | UiThemeId::Nord
            | UiThemeId::SolarizedDark
            | UiThemeId::GithubDark => self.theme_family_dark,
            UiThemeId::CatppuccinLatte
            | UiThemeId::GithubLight
            | UiThemeId::SolarizedLight
            | UiThemeId::GruvboxLight => self.theme_family_light,
            UiThemeId::HighContrastDark | UiThemeId::HighContrastLight => {
                self.theme_family_high_contrast
            }
        }
    }
}

define_catalog_section! {
    /// Interactive Help View sections, chrome, and keybinding descriptions.
    pub(crate) struct HelpStrings ("help") {
        pub title_left: &'static str,
        pub title_right: &'static str,
        pub status_left: &'static str,
        pub status_right: &'static str,
        pub unbound: &'static str,
        pub version_label: &'static str,

        // Section headers
        pub sec_about: &'static str,
        pub sec_view_switching: &'static str,
        pub sec_navigation: &'static str,
        pub sec_diff_review: &'static str,
        pub sec_status_staging: &'static str,
        pub sec_options_config: &'static str,
        pub sec_search: &'static str,
        pub sec_prompt_commands: &'static str,
        pub sec_mouse: &'static str,
        pub sec_custom_keybindings: &'static str,

        // About
        pub desc_about_version: &'static str,
        pub desc_show_version: &'static str,

        // View Switching
        pub desc_view_main: &'static str,
        pub desc_view_diff: &'static str,
        pub desc_view_log: &'static str,
        pub desc_view_reflog: &'static str,
        pub desc_view_tree: &'static str,
        pub desc_view_blob: &'static str,
        pub desc_view_blame: &'static str,
        pub desc_view_refs: &'static str,
        pub desc_view_status: &'static str,
        pub desc_view_stage: &'static str,
        pub desc_view_stash: &'static str,
        pub desc_view_grep: &'static str,
        pub desc_view_pager: &'static str,
        pub desc_view_help: &'static str,
        pub desc_view_close: &'static str,
        pub desc_quit: &'static str,

        // Navigation
        pub desc_move_down: &'static str,
        pub desc_move_up: &'static str,
        pub desc_next_prev: &'static str,
        pub desc_half_page: &'static str,
        pub desc_page_down: &'static str,
        pub desc_page_up: &'static str,
        pub desc_scroll_top: &'static str,
        pub desc_scroll_bottom: &'static str,
        pub desc_goto_head: &'static str,
        pub desc_enter: &'static str,
        pub desc_view_next: &'static str,
        pub desc_back_parent: &'static str,
        pub desc_scroll_lr: &'static str,
        pub desc_scroll_first_col: &'static str,

        // Diff & Code Review
        pub desc_diff_layout: &'static str,
        pub desc_word_diff_ws: &'static str,
        pub desc_syntax: &'static str,
        pub desc_syntax_theme: &'static str,
        pub desc_color_moved: &'static str,
        pub desc_toggle_fold: &'static str,
        pub desc_fold_unfold_all: &'static str,
        pub desc_next_prev_file: &'static str,
        pub desc_next_prev_hunk: &'static str,
        pub desc_expand_shrink: &'static str,
        pub desc_diff_context: &'static str,
        pub desc_wrap_lines: &'static str,
        pub desc_file_details: &'static str,
        pub desc_yank_diff: &'static str,

        // Status & Staging
        pub desc_status_update: &'static str,
        pub desc_stage_single_line: &'static str,
        pub desc_stage_part_split: &'static str,
        pub desc_status_revert: &'static str,
        pub desc_edit: &'static str,

        // Options & Configuration
        pub desc_options: &'static str,
        pub desc_maximize: &'static str,
        pub desc_line_number: &'static str,
        pub desc_toggle_columns: &'static str,
        pub desc_toggle_graph_refs: &'static str,
        pub desc_toggle_sort: &'static str,
        pub desc_toggle_spotlight: &'static str,
        pub desc_toggle_filters: &'static str,
        pub desc_toggle_graphics: &'static str,
        pub desc_refresh: &'static str,
        pub desc_stop_loading: &'static str,

        // Search
        pub desc_search: &'static str,
        pub desc_search_back: &'static str,
        pub desc_find_next_prev: &'static str,

        // Prompt & Colon Commands
        pub desc_prompt: &'static str,
        pub desc_cmd_set: &'static str,
        pub desc_cmd_toggle: &'static str,
        pub desc_cmd_save_config: &'static str,
        pub desc_cmd_goto_line: &'static str,
        pub desc_cmd_exec: &'static str,

        // Mouse
        pub desc_mouse_click: &'static str,
        pub desc_mouse_diff_select: &'static str,
        pub desc_mouse_right_click: &'static str,
        pub desc_mouse_wheel: &'static str,
        pub desc_mouse_split_drag: &'static str,
        pub desc_mouse_disable: &'static str,
    }
}

define_catalog_section! {
    /// Non-error interactive notices, prompts, confirmations, and status toasts.
    pub(crate) struct NoticeStrings ("notices") {
        pub read_only_warning: &'static str,
        pub edit_nothing_to_edit: &'static str,
        pub edit_deleted: &'static str,
        pub edit_not_a_file: &'static str,
        pub edit_unreadable: &'static str,
        pub edit_piped_mode: &'static str,
        pub edit_lineno_disabled: &'static str,
        pub confirm_run: &'static str,
        pub unknown_command: &'static str,
        pub cannot_resolve_revision: &'static str,
        pub searching_for: &'static str,
        pub grep_found_one: &'static str,
        pub grep_found_many: &'static str,
        pub command_started_bg: &'static str,
        pub command_done: &'static str,
        pub command_failed: &'static str,
        pub search_wrapped_top: &'static str,
        pub search_wrapped_bottom: &'static str,
        pub search_not_found: &'static str,
        pub search_hit_bottom: &'static str,
        pub search_hit_top: &'static str,
        pub search_cancelled: &'static str,
        pub search_no_previous: &'static str,
        pub chunk_cannot_split: &'static str,
        pub no_merge_tool: &'static str,
        pub sorting_fixed: &'static str,
        pub stopped_loading: &'static str,
        pub version_toast: &'static str,
        pub refreshed: &'static str,
        pub refreshing: &'static str,
        pub loading_blame: &'static str,
        pub blame_no_parents: &'static str,
        pub blame_start_of_history: &'static str,
        pub copied_truncated: &'static str,
        pub copied: &'static str,
        pub copied_lines_truncated: &'static str,
        pub copied_lines: &'static str,
        pub revert_commit_diff_blocked: &'static str,
        pub revert_section_diff_blocked: &'static str,
        pub no_diff_hunk_selected: &'static str,
        pub revert_staged_blocked: &'static str,
        pub revert_unmerged_blocked: &'static str,
        pub revert_submodule_blocked: &'static str,
        pub stage_line_unmerged_blocked: &'static str,
        pub stage_line_typechange_blocked: &'static str,
        pub stage_line_symlink_blocked: &'static str,
        pub stage_line_submodule_blocked: &'static str,
        pub no_stage_content: &'static str,
        pub no_file_chosen: &'static str,
        pub no_pager_content: &'static str,
        pub view_maximized: &'static str,
        pub view_split_restored: &'static str,
        pub no_split_to_maximize: &'static str,
        pub saved_config_modified_one: &'static str,
        pub saved_config_modified_many: &'static str,
        pub saved_config_total_one: &'static str,
        pub saved_config_total_many: &'static str,
        pub saved_config_restart_suffix: &'static str,
        pub sourced_config: &'static str,
        pub sourced_config_restart_suffix: &'static str,
        pub config_warning_single: &'static str,
        pub config_warning_multi: &'static str,
    }
}

define_catalog_section! {
    /// Right-click context menu actions, Discard confirmation labels, and status notices.
    pub(crate) struct ContextMenuStrings ("context_menu") {
        pub open_diff: &'static str,
        pub open_section: &'static str,
        pub open_directory: &'static str,
        pub open_submodule: &'static str,
        pub open_blob: &'static str,
        pub open_in_blob: &'static str,
        pub open_commit_diff: &'static str,
        pub open_status: &'static str,
        pub browse_tree: &'static str,
        pub view_blob: &'static str,
        pub blame: &'static str,
        pub parent_dir: &'static str,
        pub parent_commit: &'static str,
        pub back: &'static str,
        pub goto_head: &'static str,
        pub cycle_spotlight: &'static str,
        pub fold_unfold: &'static str,
        pub expand_context: &'static str,
        pub change_layout: &'static str,
        pub file_details: &'static str,
        pub edit: &'static str,
        pub edit_at_line: &'static str,
        pub copy_sha: &'static str,
        pub copy_path: &'static str,
        pub copy_line: &'static str,
        pub copy_selection: &'static str,
        pub stage_file: &'static str,
        pub unstage_file: &'static str,
        pub stage_hunk: &'static str,
        pub unstage_hunk: &'static str,
        pub stage_line: &'static str,
        pub unstage_line: &'static str,
        pub stage_both_lines: &'static str,
        pub unstage_both_lines: &'static str,
        pub discard_file: &'static str,
        pub discard_hunk: &'static str,
        pub delete_untracked_file: &'static str,
        pub refresh: &'static str,
        pub search: &'static str,
        pub maximize_pane: &'static str,
        pub restore_split: &'static str,
        pub close_pane: &'static str,
        pub options: &'static str,
        pub confirm_discard_file: &'static str,
        pub confirm_discard_hunk: &'static str,
        pub confirm_delete_untracked: &'static str,
        pub btn_cancel: &'static str,
        pub btn_discard: &'static str,
        pub btn_delete: &'static str,
        pub stale_selection: &'static str,
        pub too_small_menu: &'static str,
        pub too_small_confirm: &'static str,
        pub copied_sha: &'static str,
        pub copied_path: &'static str,
        pub checking_target: &'static str,
    }
}
