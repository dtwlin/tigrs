// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Direct [`Canvas`] rendering for [`MainView`].

use super::{
    AuthorEntry, CommitHighlightMeta, FLAG_HAS_ISSUE_REF, FLAG_IS_ME, FLAG_REACHABLE_FROM_HEAD,
    FLAG_UNMERGED, FLAG_UNPUSHED, MainRow, MainView, SubjectRuleKind, date_heat_bucket,
    fnv1a_author_hash,
};
use crate::canvas::{Canvas, CellAttrs, Color, RenderContext, Style};
use std::io::Write;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

/// Abbreviated object ID displayed for synthetic uncommitted-changes rows.
///
/// Matches upstream Tig, which renders the null object ID for these rows.
pub(super) const CHANGES_SHORT_ID: &str = "0000000";

/// Author name displayed for synthetic uncommitted-changes rows.
///
/// Matches upstream Tig's `unknown_ident` (`src/util.c`).
pub(super) const CHANGES_AUTHOR: &str = "Not Committed Yet";

impl MainView {
    /// Renders the entire view onto the provided buffered writer using default options.
    pub fn render<W: Write>(&self, w: &mut W, width: u16, height: u16) -> std::io::Result<()> {
        self.render_with_options(w, width, height, &crate::options::ViewOptions::default())
    }

    /// Renders the entire view onto the provided buffered writer using specified options.
    pub fn render_with_options<W: Write>(
        &self,
        w: &mut W,
        width: u16,
        height: u16,
        options: &crate::options::ViewOptions,
    ) -> std::io::Result<()> {
        crate::canvas::render_view_to_writer(
            self,
            w,
            width,
            height,
            options,
            &crate::term_cap::TerminalCapabilities::default(),
        )
        .map_err(|err| match err {
            tigrs_core::TigError::Io(io) => io,
            other => std::io::Error::other(other.to_string()),
        })
    }

    pub(super) fn render_to_canvas(&self, canvas: &mut Canvas<'_>, ctx: &RenderContext<'_>) {
        let width = canvas.width();
        let height = canvas.height();
        if width == 0 || height == 0 {
            return;
        }

        let content_height = height.saturating_sub(2);
        let options = ctx.options;
        let palette = ctx.palette;
        let locale = options.locale();
        let cat = crate::i18n::catalog(locale);

        // 1. Render Header Line (Row 0)
        let header_text = if let Some(percent) = self.load_percent() {
            crate::i18n::fmt::fmt2(
                cat.views.main_title_pct,
                &self.branch_name,
                &percent.to_string(),
            )
        } else {
            let loading = if self.is_loading {
                cat.chrome.loading_suffix
            } else {
                ""
            };
            crate::i18n::fmt::fmt3(
                cat.views.main_title_count,
                &self.branch_name,
                &self.commits.len().to_string(),
                loading,
            )
        };
        super::super::chrome::render_title_bar(canvas, ctx, &header_text, None);

        // Precompute spotlight state (`P2`)
        let selected_commit_idx = self.commit_index(self.nav.cursor);
        let selected_author_id = selected_commit_idx
            .and_then(|i| self.highlight_meta.get(i))
            .map(|m| m.author_id);
        let ancestry_set = if options.main_spotlight
            == tigrs_core::config_enums::MainSpotlight::Ancestry
            && let Some(sel_idx) = selected_commit_idx
        {
            Some(self.ancestry_lineage_set(sel_idx))
        } else {
            None
        };

        // 2. Render Virtual Viewport Rows (Rows 1 .. height - 1)
        let base_style = ctx.base_style();
        if self.row_count() == 0 {
            let msg = if self.is_loading {
                cat.views.main_loading
            } else {
                cat.views.main_empty
            };
            super::super::chrome::render_empty_placeholder(canvas, ctx, content_height, msg);
        } else {
            let compiled_subject_rules =
                if options.main_subject_rules && !options.custom_subject_rules.is_empty() {
                    Some(options.compiled_subject_rules())
                } else {
                    None
                };
            let mut date_buf = String::with_capacity(24);
            for row in 0..content_height {
                let y = row + 1;
                let row_idx = self.nav.scroll_offset + row;
                match self.row(row_idx) {
                    Some(main_row) => {
                        self.render_row(
                            canvas,
                            y,
                            main_row,
                            row_idx,
                            ctx,
                            selected_author_id,
                            ancestry_set.as_deref(),
                            compiled_subject_rules.as_deref().map(Vec::as_slice),
                            &mut date_buf,
                        );
                    }
                    None => canvas.fill_row(y, base_style),
                }
            }
        }

        // 3. Render Status Bar (`P2` Spotlight readout)
        let row_count = self.row_count();
        let status_pct = ((self.nav.cursor + 1) * 100)
            .checked_div(row_count)
            .unwrap_or(100);
        let spotlight_suffix = match options.main_spotlight {
            tigrs_core::config_enums::MainSpotlight::Off => String::new(),
            tigrs_core::config_enums::MainSpotlight::Author => {
                if let Some(aid) = selected_author_id
                    && let Some(entry) = self.author_entry(aid)
                {
                    crate::i18n::fmt::fmt3(
                        cat.views.main_spotlight_author,
                        &entry.name,
                        &entry.commit_count.to_string(),
                        &self.commits.len().to_string(),
                    )
                } else {
                    String::new()
                }
            }
            tigrs_core::config_enums::MainSpotlight::Ancestry => {
                let count = ancestry_set
                    .as_deref()
                    .map_or(0, std::collections::HashSet::len);
                crate::i18n::fmt::fmt2(
                    cat.views.main_spotlight_ancestry,
                    &count.to_string(),
                    &self.commits.len().to_string(),
                )
            }
        };
        let current_line = if row_count == 0 {
            0
        } else {
            self.nav.cursor + 1
        };
        let status_text = crate::i18n::fmt::fmt5(
            cat.views.main_status_bar,
            &self.branch_name,
            &current_line.to_string(),
            &row_count.to_string(),
            &status_pct.to_string(),
            &spotlight_suffix,
        );
        super::super::chrome::render_status_bar(canvas, ctx, &status_text, None);
        let _ = palette;
    }

    /// Renders one content row (a changes row or a commit) directly onto `canvas` at row `y`.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn render_row(
        &self,
        canvas: &mut Canvas<'_>,
        y: usize,
        main_row: MainRow<'_>,
        row_idx: usize,
        ctx: &RenderContext<'_>,
        selected_author_id: Option<u32>,
        ancestry_set: Option<&std::collections::HashSet<usize>>,
        compiled_subject_rules: Option<&[crate::options::CompiledSubjectRule]>,
        date_buf: &mut String,
    ) {
        let width = canvas.width();
        let options = ctx.options;
        let palette = ctx.palette;
        let is_selected = row_idx == self.nav.cursor;
        let use_color = !options.no_color;
        let use_colored_cursor = is_selected && use_color && palette.cursor_row.bg.is_some();

        let commit_idx = self.commit_index(row_idx);
        let meta = commit_idx
            .and_then(|i| self.highlight_meta.get(i))
            .copied()
            .unwrap_or_default();
        let author_entry = commit_idx.and_then(|_| self.author_entry(meta.author_id));

        // Determine Spotlight (`P2`) and Reachability (`P5`) state for this row
        let (is_spotlight_match, is_spotlight_dimmed) = match options.main_spotlight {
            tigrs_core::config_enums::MainSpotlight::Off => (false, false),
            tigrs_core::config_enums::MainSpotlight::Author => {
                let matched = commit_idx.is_some() && selected_author_id == Some(meta.author_id);
                (matched, !matched && options.main_spotlight_dim_others)
            }
            tigrs_core::config_enums::MainSpotlight::Ancestry => {
                let matched = commit_idx
                    .and_then(|i| ancestry_set.map(|s| s.contains(&i)))
                    .unwrap_or(false);
                (matched, !matched && options.main_spotlight_dim_others)
            }
        };
        let head_in_view = self
            .head_commit_id
            .is_some_and(|hid| self.commit_index_for_id(&hid).is_some());
        let is_unreachable_dimmed = commit_idx.is_some()
            && options.main_dim_unreachable
            && self.has_explicit_reachability
            && head_in_view
            && (meta.flags & FLAG_REACHABLE_FROM_HEAD) == 0;
        let is_row_dimmed = (is_spotlight_dimmed || is_unreachable_dimmed) && !is_selected;

        let row_base_style = if is_selected {
            if use_colored_cursor {
                Style {
                    fg: palette.cursor_row.fg,
                    bg: palette.cursor_row.bg,
                    attrs: palette.cursor_row.attrs | CellAttrs::BOLD,
                }
            } else {
                Style::attrs_only(CellAttrs::REVERSE)
            }
        } else {
            let mut st = ctx.base_style();
            if is_row_dimmed {
                st.attrs |= CellAttrs::DIM;
                if use_color && let Some(muted_fg) = palette.muted_style.fg {
                    st.fg = Some(muted_fg);
                }
            }
            st
        };

        let paint_columns = use_color
            && (!is_selected
                || (use_colored_cursor
                    && !matches!(
                        palette.category,
                        crate::ui_theme::ThemeCategory::HighContrastDark
                            | crate::ui_theme::ThemeCategory::HighContrastLight
                    )));

        let styled_fg = |fg: Color, extra_attrs: CellAttrs| -> Style {
            if !paint_columns {
                return row_base_style.add_attrs(extra_attrs);
            }
            let resolved = palette.resolve_row_fg(fg, is_selected);
            Style {
                fg: Some(resolved),
                bg: row_base_style.bg,
                attrs: row_base_style.attrs | extra_attrs,
            }
        };

        canvas.fill_row(y, row_base_style);

        let locale = options.locale();
        let cat = crate::i18n::catalog(locale);
        let fields = row_fields(main_row, self.now_secs, locale);
        let mut col = 0usize;

        // `P2`: Left-edge spotlight gutter indicator (`▎` in UTF-8, `|` in ASCII)
        if options.main_spotlight != tigrs_core::config_enums::MainSpotlight::Off && col < width {
            if is_spotlight_match {
                let bar = match options.line_graphics {
                    crate::options::LineGraphics::Utf8 => '▎',
                    crate::options::LineGraphics::Ascii => '|',
                };
                let bar_style = if paint_columns {
                    let bar_color = author_entry.map_or(palette.ref_head_fg, |e| {
                        palette.author_hues[e.hue_idx as usize % 10]
                    });
                    Style {
                        fg: Some(palette.resolve_row_fg(bar_color, is_selected)),
                        bg: row_base_style.bg,
                        attrs: row_base_style.attrs.difference(CellAttrs::DIM),
                    }
                } else {
                    row_base_style
                };
                col += canvas.put_char(col, y, bar, bar_style);
            } else {
                col += canvas.put_char(col, y, ' ', row_base_style);
            }
        }

        // Optional Commit ID (`P0`, `P6` Push-Status, `P10` Unique Prefix)
        if options.commit_id && col < width {
            let is_unpushed = options.main_push_status && (meta.flags & FLAG_UNPUSHED) != 0;
            let is_unmerged = options.main_push_status && (meta.flags & FLAG_UNMERGED) != 0;
            let sha_color = if is_unpushed {
                palette.sha_unpushed_fg
            } else if is_unmerged {
                palette.sha_unmerged_fg
            } else {
                palette.commit_id_fg
            };
            let arrow = if is_unpushed {
                match options.line_graphics {
                    crate::options::LineGraphics::Utf8 => "↑",
                    crate::options::LineGraphics::Ascii => "^",
                }
            } else {
                ""
            };
            // Reserve 1 extra column when push-status arrows (`↑`/`^`) are enabled so a 7-char
            // SHA plus arrow always retains a trailing separating space before Date/Author.
            let sha_col_w = if options.main_push_status { 9 } else { 8 };
            let target_end = (col + sha_col_w).min(width);
            if let MainRow::Commit(commit) = main_row
                && options.main_unique_prefix
                && paint_columns
                && !is_selected
            {
                let uniq_len = self
                    .unique_prefix_len(&commit.id)
                    .min(fields.short_id.len());
                let (uniq_part, tail_part) = fields.short_id.split_at(uniq_len);
                let bold_sha = Style {
                    fg: Some(sha_color),
                    bg: row_base_style.bg,
                    attrs: (row_base_style.attrs | CellAttrs::BOLD).difference(CellAttrs::DIM),
                };
                let dim_sha = Style {
                    fg: Some(sha_color),
                    bg: row_base_style.bg,
                    attrs: (row_base_style.attrs | CellAttrs::DIM).difference(CellAttrs::BOLD),
                };
                if !arrow.is_empty() && col < target_end {
                    col += canvas.put_str_max(col, y, arrow, target_end - col, bold_sha);
                }
                if col < target_end {
                    col += canvas.put_str_max(col, y, uniq_part, target_end - col, bold_sha);
                }
                if col < target_end {
                    col += canvas.put_str_max(col, y, tail_part, target_end - col, dim_sha);
                }
                if col < target_end {
                    canvas.fill_rect(col, y, target_end - col, 1, ' ', row_base_style);
                    col = target_end;
                }
            } else {
                let display_id = if arrow.is_empty() {
                    std::borrow::Cow::Borrowed(fields.short_id.as_str())
                } else {
                    std::borrow::Cow::Owned(format!("{arrow}{}", fields.short_id))
                };
                let sha_st = styled_fg(sha_color, CellAttrs::empty());
                col += canvas.put_str_padded(col, y, &display_id, sha_col_w, sha_st);
            }
        }

        // Date column (`P0` & `P7` 6-Bucket Relative Date Heatmap)
        if options.date_format != crate::options::DateFormat::Off && col < width {
            let date_style = if paint_columns && !is_row_dimmed {
                let date_color = if options.main_date_heat {
                    let bucket = date_heat_bucket(fields.time_secs, self.now_secs);
                    palette.date_heat[bucket]
                } else {
                    palette.date_fg
                };
                styled_fg(date_color, CellAttrs::empty())
            } else {
                row_base_style
            };
            let date_sep_style = if options.author_format == crate::options::AuthorFormat::Off {
                row_base_style
            } else {
                date_style
            };
            match options.date_format {
                crate::options::DateFormat::Relative => {
                    tigrs_git::format_relative_date_into(
                        date_buf,
                        fields.time_secs,
                        self.now_secs,
                        locale,
                    );
                    let col_w = locale.relative_date_col_width();
                    col += canvas.put_str_padded(col, y, date_buf, col_w, date_style);
                    col += canvas.put_char(col, y, ' ', date_sep_style);
                }
                crate::options::DateFormat::Short => {
                    let date_str = crate::options::format_timestamp(fields.time_secs, false);
                    col += canvas.put_str_padded(col, y, &date_str, 10, date_style);
                    col += canvas.put_char(col, y, ' ', date_sep_style);
                }
                crate::options::DateFormat::Iso => {
                    let date_str = crate::options::format_timestamp(fields.time_secs, true);
                    col += canvas.put_str_padded(col, y, &date_str, 16, date_style);
                    col += canvas.put_char(col, y, ' ', date_sep_style);
                }
                crate::options::DateFormat::Off => {}
            }
        }

        // Author column (`P0`, `P1` Deterministic 10-Hue Hash, `P3` "me" Marker)
        if options.author_format != crate::options::AuthorFormat::Off && col < width {
            let is_me = (meta.flags & FLAG_IS_ME) != 0
                && options.main_author_color != tigrs_core::config_enums::MainAuthorColor::Off;
            let extra = if paint_columns && (is_me || is_spotlight_match) {
                CellAttrs::BOLD
            } else {
                CellAttrs::empty()
            };
            let author_style = if paint_columns && !is_row_dimmed {
                let ac = Self::resolve_author_color(fields.author, author_entry, options, palette);
                styled_fg(ac, extra)
            } else {
                row_base_style.add_attrs(extra)
            };
            let display_author = if matches!(main_row, MainRow::Changes(_)) {
                cat.views.main_not_committed_yet
            } else {
                fields.author
            };
            let raw_author = match options.author_format {
                crate::options::AuthorFormat::Full => std::borrow::Cow::Borrowed(display_author),
                crate::options::AuthorFormat::Abbreviated => {
                    std::borrow::Cow::Owned(crate::options::abbreviate_author(display_author))
                }
                crate::options::AuthorFormat::Email => {
                    std::borrow::Cow::Owned(crate::options::author_email_prefix(display_author))
                }
                crate::options::AuthorFormat::Off => std::borrow::Cow::Borrowed(""),
            };
            if is_me {
                let me_glyph = match options.line_graphics {
                    crate::options::LineGraphics::Utf8 => "● ",
                    crate::options::LineGraphics::Ascii => "* ",
                };
                let decorated = format!("{me_glyph}{raw_author}");
                col += canvas.put_str_padded(col, y, &decorated, 15, author_style);
            } else {
                col += canvas.put_str_padded(col, y, &raw_author, 15, author_style);
            }
            if col < width {
                let author_sep_style = if !is_selected
                    && !is_row_dimmed
                    && !is_me
                    && !is_spotlight_match
                    && options.commit_title_graph != crate::options::GraphDisplay::No
                {
                    author_style
                } else {
                    row_base_style
                };
                col += canvas.put_char(col, y, ' ', author_sep_style);
            }
        }

        // Graph marker with DAG lanes (`P0`)
        if options.commit_title_graph != crate::options::GraphDisplay::No && col < width {
            let rem = width.saturating_sub(col);
            col += self.paint_graph_column(
                canvas,
                col,
                y,
                main_row,
                row_idx,
                row_base_style,
                paint_columns,
                is_selected,
                options,
                palette,
                rem,
            );
            if col < width {
                col += canvas.put_char(col, y, ' ', row_base_style);
            }
        }

        // `P6`: Compact unpushed `↑` indicator when `id` column is hidden
        if !options.commit_id
            && options.main_push_status
            && (meta.flags & FLAG_UNPUSHED) != 0
            && col < width
        {
            let up_glyph = match options.line_graphics {
                crate::options::LineGraphics::Utf8 => '↑',
                crate::options::LineGraphics::Ascii => '^',
            };
            let st = if paint_columns {
                styled_fg(palette.sha_unpushed_fg, CellAttrs::BOLD)
            } else {
                row_base_style
            };
            col += canvas.put_char(col, y, up_glyph, st);
            if col < width {
                col += canvas.put_char(col, y, ' ', row_base_style);
            }
        }

        // Ref badges (`P0` & `P8` Co-Located Ref Merging, e.g. `[main ⇄ origin]`, `<v1.0>`)
        if let MainRow::Commit(commit) = main_row
            && options.commit_title_refs
            && let Some(badges) = self.ref_badges.get(&commit.id)
        {
            for (badge, color) in badges {
                if col >= width {
                    break;
                }
                let badge_style = if paint_columns {
                    let badge_fg = match color {
                        Color::Red | Color::BrightRed => palette.ref_remote_fg,
                        Color::Yellow | Color::BrightYellow => palette.ref_tag_fg,
                        Color::Magenta | Color::BrightMagenta => palette.ref_stash_fg,
                        Color::Cyan | Color::BrightCyan => palette.ref_head_fg,
                        _ => palette.ref_branch_fg,
                    };
                    styled_fg(badge_fg, CellAttrs::empty())
                } else {
                    row_base_style
                };
                let (written, truncated) = canvas.put_str_max_checked(
                    col,
                    y,
                    badge,
                    width.saturating_sub(col),
                    badge_style,
                );
                col += written;
                if truncated {
                    return;
                }
                if col < width {
                    col += canvas.put_char(col, y, ' ', row_base_style);
                }
            }
        }

        let remaining_width = width.saturating_sub(col);
        if remaining_width > 0 {
            Self::paint_styled_subject(
                canvas,
                col,
                y,
                fields.title,
                remaining_width,
                options,
                palette,
                compiled_subject_rules,
                meta,
                row_base_style,
                paint_columns,
                is_selected,
                matches!(main_row, MainRow::Changes(_)),
                is_row_dimmed,
            );
        }
    }

    fn resolve_author_color(
        author: &str,
        entry: Option<&AuthorEntry>,
        options: &crate::options::ViewOptions,
        palette: &crate::ui_theme::UiPalette,
    ) -> Color {
        // 1. Check explicit `[colors.authors]` override first (`P1`)
        if !options.author_colors.is_empty() {
            for (key, spec_str) in &options.author_colors {
                if author.eq_ignore_ascii_case(key) || author.contains(key.as_str()) {
                    let first_tok = spec_str.split_whitespace().next().unwrap_or(spec_str);
                    if let Some(c) = crate::diff::style_from_spec(&tigrs_core::ColorSpec::String(
                        first_tok.to_string(),
                    ))
                    .fg
                    {
                        return c;
                    }
                }
            }
        }
        // 2. Apply `main_author_color` mode (`Hash`, `Me`, `Off`)
        match options.main_author_color {
            tigrs_core::config_enums::MainAuthorColor::Off => palette.author_fg,
            tigrs_core::config_enums::MainAuthorColor::Me => {
                if entry.is_some_and(|e| e.is_me) {
                    palette.ref_head_fg
                } else {
                    palette.muted_style.fg.unwrap_or(Color::BrightBlack)
                }
            }
            tigrs_core::config_enums::MainAuthorColor::Hash => {
                if let Some(e) = entry {
                    if e.is_me {
                        palette.ref_head_fg
                    } else {
                        palette.author_hues[e.hue_idx as usize % 10]
                    }
                } else {
                    palette.author_hues[fnv1a_author_hash(author)]
                }
            }
        }
    }

    /// Paints the graph cell for a row directly onto `canvas`, returning columns written.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn paint_graph_column(
        &self,
        canvas: &mut Canvas<'_>,
        x: usize,
        y: usize,
        main_row: MainRow<'_>,
        row_idx: usize,
        row_base_style: Style,
        paint_columns: bool,
        is_selected: bool,
        options: &crate::options::ViewOptions,
        palette: &crate::ui_theme::UiPalette,
        max_cols: usize,
    ) -> usize {
        match main_row {
            MainRow::Changes(_) => {
                let glyph = match options.line_graphics {
                    crate::options::LineGraphics::Utf8 => " ○",
                    crate::options::LineGraphics::Ascii => " o",
                };
                let st = if paint_columns {
                    let fg = if palette.id == tigrs_core::config_enums::UiThemeId::Default {
                        Color::BrightCyan
                    } else {
                        palette.ref_head_fg
                    };
                    Style {
                        fg: Some(palette.resolve_row_fg(fg, is_selected)),
                        bg: row_base_style.bg,
                        attrs: row_base_style.attrs,
                    }
                } else {
                    row_base_style
                };
                canvas.put_str_max(x, y, glyph, max_cols, st)
            }
            MainRow::Commit(commit) => {
                match self
                    .commit_index(row_idx)
                    .and_then(|i| self.graph_rows.get(i))
                {
                    Some(graph) => graph.render_to_canvas(
                        canvas,
                        x,
                        y,
                        options.line_graphics,
                        palette,
                        row_base_style,
                        paint_columns,
                        is_selected,
                        max_cols,
                    ),
                    None => canvas.put_char(
                        x,
                        y,
                        if commit.is_merge() { 'M' } else { '*' },
                        row_base_style,
                    ),
                }
            }
        }
    }

    /// Paints the commit subject onto `canvas` with `P9` semantic token rules,
    /// `P11` merge dimming, and `commit-title-overflow` coloring.
    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    pub(super) fn paint_styled_subject(
        canvas: &mut Canvas<'_>,
        x: usize,
        y: usize,
        title: &str,
        max_width: usize,
        options: &crate::options::ViewOptions,
        palette: &crate::ui_theme::UiPalette,
        compiled_subject_rules: Option<&[crate::options::CompiledSubjectRule]>,
        meta: CommitHighlightMeta,
        row_base_style: Style,
        paint_columns: bool,
        is_selected: bool,
        is_changes: bool,
        is_row_dimmed: bool,
    ) {
        if !paint_columns {
            canvas.put_str_max(x, y, title, max_width, row_base_style);
            return;
        }

        let fg_style = |fg: Color, extra: CellAttrs| -> Style {
            Style {
                fg: Some(palette.resolve_row_fg(fg, is_selected)),
                bg: row_base_style.bg,
                attrs: row_base_style.attrs | extra,
            }
        };

        if is_changes {
            let st = fg_style(palette.status_untracked_fg, CellAttrs::empty());
            canvas.put_str_max(x, y, title, max_width, st);
            return;
        }

        // If `commit-title-overflow` is set, preserve exact overflow coloring past `limit`
        if let Some(limit) = options.commit_title_overflow {
            let overflow_st = fg_style(palette.title_overflow_fg, CellAttrs::empty());
            let mut col = 0usize;
            for g in title.graphemes(true) {
                let gw = UnicodeWidthStr::width(g).min(2);
                if gw == 0 {
                    continue;
                }
                if col + gw > max_width {
                    break;
                }
                let st = if col >= limit {
                    overflow_st
                } else {
                    row_base_style
                };
                let adv = canvas.put_grapheme(x + col, y, g, st);
                if adv == 0 {
                    break;
                }
                col += adv;
            }
            return;
        }

        // Check custom `[[main.subject-rules]]` first (`P9`), using pre-compiled regexes
        // and applying all configured style attributes (`bold`, `dim`, `italic`, `underline`).
        if let Some(rules) = compiled_subject_rules {
            for rule in rules {
                if rule.regex.is_match(title) {
                    let mut st = row_base_style;
                    st.attrs |= rule.attrs;
                    if let Some(c) = rule.fg {
                        st.fg = Some(palette.resolve_row_fg(c, is_selected));
                    }
                    canvas.put_str_max(x, y, title, max_width, st);
                    return;
                }
            }
        }

        // `P11`: Merge commit dimming
        if options.main_dim_merges && meta.subject_kind == SubjectRuleKind::MergeCommit {
            canvas.put_str_max(
                x,
                y,
                title,
                max_width,
                row_base_style.add_attrs(CellAttrs::DIM),
            );
            return;
        }

        // `P9`: Built-in semantic subject rules
        let issue_style = fg_style(palette.ref_head_fg, CellAttrs::UNDERLINE);
        if options.main_subject_rules && !is_row_dimmed {
            match meta.subject_kind {
                SubjectRuleKind::FixupSquash => {
                    let prefix_end = title.find('!').map_or(title.len(), |i| i + 1);
                    let (prefix, rest) = title.split_at(prefix_end);
                    let p_st = fg_style(palette.title_overflow_fg, CellAttrs::BOLD);
                    let (written, truncated) =
                        canvas.put_str_max_checked(x, y, prefix, max_width, p_st);
                    if !truncated && written < max_width {
                        paint_subject_with_issue_tokens(
                            canvas,
                            x + written,
                            y,
                            rest,
                            max_width - written,
                            (meta.flags & FLAG_HAS_ISSUE_REF) != 0,
                            row_base_style,
                            issue_style,
                        );
                    }
                    return;
                }
                SubjectRuleKind::Revert => {
                    let ws_len = title.len() - title.trim_start().len();
                    let trimmed = &title[ws_len..];
                    let kw_len = if trimmed.starts_with("Revert") { 6 } else { 7 };
                    let (prefix, rest) = title.split_at((ws_len + kw_len).min(title.len()));
                    let p_st = fg_style(palette.ref_remote_fg, CellAttrs::BOLD);
                    let (written, truncated) =
                        canvas.put_str_max_checked(x, y, prefix, max_width, p_st);
                    if !truncated && written < max_width {
                        paint_subject_with_issue_tokens(
                            canvas,
                            x + written,
                            y,
                            rest,
                            max_width - written,
                            (meta.flags & FLAG_HAS_ISSUE_REF) != 0,
                            row_base_style,
                            issue_style,
                        );
                    }
                    return;
                }
                SubjectRuleKind::Wip => {
                    let st = fg_style(palette.commit_id_fg, CellAttrs::BOLD);
                    canvas.put_str_max(x, y, title, max_width, st);
                    return;
                }
                SubjectRuleKind::BreakingConventional | SubjectRuleKind::Conventional => {
                    let is_breaking = meta.subject_kind == SubjectRuleKind::BreakingConventional;
                    if (is_breaking || palette.id != tigrs_core::config_enums::UiThemeId::Default)
                        && let Some(colon_idx) = title.find(':')
                    {
                        let (prefix, rest) = title.split_at(colon_idx + 1);
                        let p_st = if is_breaking {
                            fg_style(palette.title_overflow_fg, CellAttrs::BOLD)
                        } else {
                            row_base_style.add_attrs(CellAttrs::BOLD)
                        };
                        let (written, truncated) =
                            canvas.put_str_max_checked(x, y, prefix, max_width, p_st);
                        if !truncated && written < max_width {
                            paint_subject_with_issue_tokens(
                                canvas,
                                x + written,
                                y,
                                rest,
                                max_width - written,
                                (meta.flags & FLAG_HAS_ISSUE_REF) != 0,
                                row_base_style,
                                issue_style,
                            );
                        }
                        return;
                    } else if (meta.flags & FLAG_HAS_ISSUE_REF) != 0 {
                        paint_subject_with_issue_tokens(
                            canvas,
                            x,
                            y,
                            title,
                            max_width,
                            true,
                            row_base_style,
                            issue_style,
                        );
                        return;
                    }
                }
                SubjectRuleKind::Normal | SubjectRuleKind::MergeCommit => {
                    if (meta.flags & FLAG_HAS_ISSUE_REF) != 0 {
                        paint_subject_with_issue_tokens(
                            canvas,
                            x,
                            y,
                            title,
                            max_width,
                            true,
                            row_base_style,
                            issue_style,
                        );
                        return;
                    }
                }
            }
        }

        canvas.put_str_max(x, y, title, max_width, row_base_style);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn paint_subject_with_issue_tokens(
    canvas: &mut Canvas<'_>,
    x: usize,
    y: usize,
    s: &str,
    max_width: usize,
    highlight_issues: bool,
    base_style: Style,
    issue_style: Style,
) {
    if !highlight_issues {
        canvas.put_str_max(x, y, s, max_width, base_style);
        return;
    }
    let bytes = s.as_bytes();
    let mut last = 0usize;
    let mut i = 0usize;
    let mut col = 0usize;
    while i < bytes.len() && col < max_width {
        if bytes[i] == b'#' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            if last < i {
                let (written, truncated) = canvas.put_str_max_checked(
                    x + col,
                    y,
                    &s[last..i],
                    max_width - col,
                    base_style,
                );
                col += written;
                if truncated || col >= max_width {
                    return;
                }
            }
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let (written, truncated) =
                canvas.put_str_max_checked(x + col, y, &s[start..i], max_width - col, issue_style);
            col += written;
            if truncated || col >= max_width {
                return;
            }
            last = i;
        } else {
            i += 1;
        }
    }
    if last < bytes.len() && col < max_width {
        canvas.put_str_max(x + col, y, &s[last..], max_width - col, base_style);
    }
}

/// Column values for one rendered row, unifying commits and changes rows.
struct RowFields<'a> {
    /// Abbreviated object ID, or the null ID for changes rows.
    short_id: String,
    /// Timestamp used by the date column.
    time_secs: i64,
    /// Author name displayed in the author column.
    author: &'a str,
    /// Row title displayed after all fixed-width columns.
    title: &'a str,
}

/// Extracts the shared column values for `main_row`.
fn row_fields(main_row: MainRow<'_>, now_secs: i64, locale: tigrs_core::Locale) -> RowFields<'_> {
    match main_row {
        MainRow::Commit(commit) => RowFields {
            short_id: commit.short_id(),
            time_secs: commit.author_time_secs,
            author: &commit.author_name,
            title: &commit.summary,
        },
        MainRow::Changes(change) => RowFields {
            short_id: CHANGES_SHORT_ID.to_string(),
            time_secs: now_secs,
            author: CHANGES_AUTHOR,
            title: crate::i18n::catalog(locale)
                .views
                .changes_kind_title(change.kind),
        },
    }
}
