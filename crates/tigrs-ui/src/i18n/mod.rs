// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Static UI translation catalogs and template formatting for `tigrs-ui`.
//!
//! The active [`tigrs_core::Locale`] is resolved once at startup and frozen for
//! the lifetime of the session, so every lookup is an $O(1)$ pointer return with
//! zero runtime allocation or synchronization.

pub(crate) mod catalog;
mod de;
mod en;
mod es;
pub(crate) mod fmt;
mod fr;
mod ja;
mod pt_br;
mod zh_cn;
mod zh_tw;

pub(crate) use catalog::Catalog;
use tigrs_core::Locale;

/// Returns the static UI string [`Catalog`] for `locale`.
#[inline]
#[must_use]
pub(crate) const fn catalog(locale: Locale) -> &'static Catalog {
    match locale {
        Locale::En => &en::STRINGS,
        Locale::ZhCn => &zh_cn::STRINGS,
        Locale::ZhTw => &zh_tw::STRINGS,
        Locale::Es => &es::STRINGS,
        Locale::Ja => &ja::STRINGS,
        Locale::Fr => &fr::STRINGS,
        Locale::De => &de::STRINGS,
        Locale::PtBr => &pt_br::STRINGS,
    }
}

/// Formats a localized diffstat summary line (`" N files changed, M insertions(+), K deletions(-)"`).
///
/// When `include_zeros` is `true` (used by `DiffView` headers), both insertions and deletions
/// are always included; when `false` (used by `LogView`), zero insertions/deletions are omitted.
#[must_use]
pub(crate) fn format_diffstat_summary(
    locale: Locale,
    files_changed: usize,
    insertions: usize,
    deletions: usize,
    include_zeros: bool,
) -> String {
    let cat = catalog(locale);
    let files_str = fmt::fmt_plural1(
        locale,
        files_changed,
        cat.views.stat_file_one,
        cat.views.stat_file_many,
    );
    let ins_str = if include_zeros || insertions > 0 {
        Some(fmt::fmt_plural1(
            locale,
            insertions,
            cat.views.stat_ins_one,
            cat.views.stat_ins_many,
        ))
    } else {
        None
    };
    let del_str = if include_zeros || deletions > 0 {
        Some(fmt::fmt_plural1(
            locale,
            deletions,
            cat.views.stat_del_one,
            cat.views.stat_del_many,
        ))
    } else {
        None
    };

    match (ins_str, del_str) {
        (Some(ins), Some(del)) => format!(" {files_str}, {ins}, {del}"),
        (Some(ins), None) => format!(" {files_str}, {ins}"),
        (None, Some(del)) => format!(" {files_str}, {del}"),
        (None, None) => format!(" {files_str}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{catalog, fmt, format_diffstat_summary};
    use crate::options::{OPTIONS_REGISTRY, OptionCategory};
    use std::borrow::Cow;
    use std::collections::BTreeMap;
    use tigrs_core::{Language, Locale};
    use unicode_width::UnicodeWidthStr;

    /// Strictly parses every `{` and `}` in `template`, failing on stray/unclosed
    /// braces, non-digit tokens, or multi-digit placeholders, and returns placeholder
    /// occurrence counts (`index -> occurrences`).
    fn parse_placeholders_strict(template: &str) -> Result<BTreeMap<u8, usize>, String> {
        let mut counts = BTreeMap::new();
        let bytes = template.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'{' => {
                    if i + 2 < bytes.len() && bytes[i + 1].is_ascii_digit() && bytes[i + 2] == b'}'
                    {
                        *counts.entry(bytes[i + 1] - b'0').or_insert(0) += 1;
                        i += 3;
                    } else {
                        return Err(format!("malformed '{{' at byte {i} in {template:?}"));
                    }
                }
                b'}' => {
                    return Err(format!("stray '}}' at byte {i} in {template:?}"));
                }
                _ => i += 1,
            }
        }
        Ok(counts)
    }

    #[test]
    fn all_catalog_fields_are_non_empty_and_control_char_free() {
        for &locale in Locale::ALL {
            let cat = catalog(locale);
            let fields = cat.iter_fields();
            assert!(
                fields.len() > 250,
                "expected full catalog coverage, got {}",
                fields.len()
            );
            for (name, value) in fields {
                assert!(!value.is_empty(), "locale {locale} has empty field {name}");
                let stripped = tigrs_core::ansi::strip_control_chars(value);
                assert!(
                    matches!(stripped, Cow::Borrowed(_)),
                    "locale {locale} field {name} contains control characters: {value:?}"
                );
            }
        }
    }

    #[test]
    fn all_locales_have_strict_placeholder_syntax_and_exact_count_parity() {
        let en_fields = catalog(Locale::En).iter_fields();
        let mut en_parsed = Vec::with_capacity(en_fields.len());
        for (en_name, en_val) in &en_fields {
            let counts = parse_placeholders_strict(en_val)
                .unwrap_or_else(|e| panic!("English field {en_name} failed brace check: {e}"));
            en_parsed.push((*en_name, *en_val, counts));
        }

        for &locale in Locale::ALL {
            if locale == Locale::En {
                continue;
            }
            let fields = catalog(locale).iter_fields();
            assert_eq!(en_parsed.len(), fields.len());
            for ((en_name, en_val, expected), (loc_name, loc_val)) in
                en_parsed.iter().zip(fields.iter())
            {
                assert_eq!(en_name, loc_name);
                let actual = parse_placeholders_strict(loc_val).unwrap_or_else(|e| {
                    panic!("locale {locale} field {loc_name} failed brace check: {e}")
                });
                assert_eq!(
                    *expected, actual,
                    "placeholder mismatch in locale {locale} field {loc_name}: en={en_val:?}, loc={loc_val:?}"
                );
            }
        }
    }

    #[test]
    fn options_registry_english_metadata_matches_en_catalog() {
        let en_entries = &catalog(Locale::En).options.entries;
        for desc in OPTIONS_REGISTRY {
            let entry = en_entries.get(desc.id);
            assert_eq!(
                desc.human_title, entry.title,
                "OPTIONS_REGISTRY human_title drifted from en.rs for {:?}",
                desc.id
            );
            assert_eq!(
                desc.description, entry.desc,
                "OPTIONS_REGISTRY description drifted from en.rs for {:?}",
                desc.id
            );
        }
    }

    #[test]
    fn cjk_catalogs_avoid_east_asian_ambiguous_punctuation() {
        // Shared UI chrome symbols also present in English (e.g. ●, ○, ─, │, →, ←, ↑, ↓, ▶, █)
        // are tolerated only when the corresponding English field uses the same glyph.
        const SHARED_CHROME: &[char] = &['●', '○', '─', '│', '→', '←', '↑', '↓', '▶', '█'];
        let en_fields = catalog(Locale::En).iter_fields();
        for locale in [Locale::ZhCn, Locale::ZhTw, Locale::Ja] {
            let loc_fields = catalog(locale).iter_fields();
            for ((name, en_val), (_, loc_val)) in en_fields.iter().zip(loc_fields.iter()) {
                let filtered: String = loc_val
                    .chars()
                    .filter(|ch| !(SHARED_CHROME.contains(ch) && en_val.contains(*ch)))
                    .collect();
                assert_eq!(
                    UnicodeWidthStr::width(filtered.as_str()),
                    UnicodeWidthStr::width_cjk(filtered.as_str()),
                    "locale {locale} field {name} contains East Asian Ambiguous glyph(s): {loc_val:?}"
                );
            }
        }
    }

    #[test]
    fn column_budgets_hold_across_all_locales() {
        for &locale in Locale::ALL {
            let cat = catalog(locale);

            // Every OptionId title must fit <= 24 cols and every description <= 78 cols.
            for desc in OPTIONS_REGISTRY {
                let id = desc.id;
                let entry = cat.options.entries.get(id);
                let title_w = UnicodeWidthStr::width(entry.title);
                assert!(
                    title_w <= 24,
                    "locale {locale} option {id:?} title {:?} width {title_w} > 24",
                    entry.title
                );
                let desc_w = UnicodeWidthStr::width(entry.desc);
                assert!(
                    desc_w <= 78,
                    "locale {locale} option {id:?} desc {:?} width {desc_w} > 78",
                    entry.desc
                );
            }

            // Special menu entries also respect title <= 24 and desc <= 78.
            assert!(
                UnicodeWidthStr::width(cat.options.diff_context_title) <= 24,
                "locale {locale} diff_context_title exceeds 24 cols"
            );
            assert!(
                UnicodeWidthStr::width(cat.options.diff_context_desc) <= 78,
                "locale {locale} diff_context_desc exceeds 78 cols"
            );
            assert!(
                UnicodeWidthStr::width(cat.options.reset_all_title) <= 24,
                "locale {locale} reset_all_title exceeds 24 cols"
            );
            assert!(
                UnicodeWidthStr::width(cat.options.confirm_reset_all) <= 78,
                "locale {locale} confirm_reset_all exceeds 78 cols"
            );

            // Language display value ("Auto (<native>)" / "<native>") fits comfortably at 80 cols.
            for &lang in Language::ALL {
                match lang {
                    Language::Auto => {
                        for &sys_loc in Locale::ALL {
                            let label =
                                fmt::fmt1(cat.options.lang_auto_label, sys_loc.native_name());
                            let w = UnicodeWidthStr::width(label.as_str());
                            assert!(
                                w <= 30,
                                "locale {locale} Auto({sys_loc}) label {label:?} width {w} > 30"
                            );
                        }
                    }
                    other => {
                        let label = other.resolve(Locale::En).native_name();
                        let w = UnicodeWidthStr::width(label);
                        assert!(
                            w <= 30,
                            "locale {locale} language label {label:?} width {w} > 30"
                        );
                    }
                }
            }

            // MainView uncommitted author cell fits in 15 cols for all non-English locales.
            if locale != Locale::En {
                let w = UnicodeWidthStr::width(cat.views.main_not_committed_yet);
                assert!(
                    w <= 15,
                    "locale {locale} main_not_committed_yet {:?} width {w} > 15",
                    cat.views.main_not_committed_yet
                );
            }

            // BlameView loading author cell fits in 12 cols across all locales.
            let blame_w = UnicodeWidthStr::width(cat.views.blame_loading_author);
            assert!(
                blame_w <= 12,
                "locale {locale} blame_loading_author {:?} width {blame_w} > 12",
                cat.views.blame_loading_author
            );

            // OptionMenu header (panel_title + unsaved badge) fits <= 78 cols.
            let title_w = UnicodeWidthStr::width(cat.options.panel_title);
            let unsaved_badge = format!(" ● {} ", fmt::fmt1(cat.options.badge_unsaved, "45"));
            let badge_w = UnicodeWidthStr::width(unsaved_badge.as_str());
            assert!(
                title_w + badge_w <= 78,
                "locale {locale} OptionMenu header {} + {} = {} > 78",
                title_w,
                badge_w,
                title_w + badge_w
            );

            // OptionMenu numbered tab strip fits <= 78 cols.
            let mut tabs_w = 0usize;
            for (i, cat_tab) in [
                Some(OptionCategory::Appearance),
                Some(OptionCategory::Diff),
                Some(OptionCategory::History),
                Some(OptionCategory::Files),
                None,
            ]
            .iter()
            .enumerate()
            {
                let label = cat_tab.map_or(cat.options.cat_all, |c| cat.options.category_label(c));
                let tab = format!(" {} {} ", i + 1, label);
                tabs_w += UnicodeWidthStr::width(tab.as_str());
            }
            assert!(
                tabs_w <= 78,
                "locale {locale} OptionMenu tab strip width {tabs_w} > 78"
            );

            // OptionMenu browse and search key lines fit <= 78 cols in both UTF-8 and ASCII modes.
            for graphics in [
                tigrs_core::LineGraphics::Utf8,
                tigrs_core::LineGraphics::Ascii,
            ] {
                let glyphs = crate::options::menu::PanelGlyphs::for_graphics(graphics);
                let browse =
                    crate::options::OptionMenuState::format_browse_key_line(cat, &glyphs, 78);
                let browse_w = UnicodeWidthStr::width(browse.as_str());
                assert!(
                    browse_w <= 78 && browse.contains(cat.options.hint_reset),
                    "locale {locale} ({graphics:?}) full browse key line {browse:?} width {browse_w} > 78"
                );
                let search =
                    crate::options::OptionMenuState::format_search_key_line(cat, &glyphs, 78);
                let search_w = UnicodeWidthStr::width(search.as_str());
                assert!(
                    search_w <= 78,
                    "locale {locale} ({graphics:?}) search key line {search:?} width {search_w} > 78"
                );
            }

            // Combined Language description notice (session override + pending restart) fits at 80 cols.
            for source in [tigrs_core::LocaleSource::Cli, tigrs_core::LocaleSource::Env] {
                let pending_lang = if locale == Locale::En {
                    Language::Es
                } else {
                    Language::En
                };
                let ctx = tigrs_core::LocaleContext {
                    system: locale,
                    active: locale,
                    source,
                    startup_config: locale,
                };
                let opts = crate::options::ViewOptions {
                    language: pending_lang,
                    ..crate::options::ViewOptions::default()
                }
                .with_locale_context(ctx);
                let notice = crate::options::OptionMenuState::language_notice(&opts, cat)
                    .expect("override + pending change must produce combined language notice");
                let notice_w = UnicodeWidthStr::width(notice.as_str());
                assert!(
                    notice_w <= 78,
                    "locale {locale} ({source:?}) combined language_notice {notice:?} width {notice_w} > 78"
                );
            }
        }
    }

    #[test]
    fn format_diffstat_summary_handles_zeros_and_plurals() {
        assert_eq!(
            format_diffstat_summary(Locale::En, 1, 1, 0, false),
            " 1 file changed, 1 insertion(+)"
        );
        assert_eq!(
            format_diffstat_summary(Locale::En, 1, 1, 0, true),
            " 1 file changed, 1 insertion(+), 0 deletions(-)"
        );
        assert_eq!(
            format_diffstat_summary(Locale::Fr, 1, 0, 1, true),
            " 1 fichier modifié, 0 insertion(+), 1 suppression(-)"
        );
        assert_eq!(
            format_diffstat_summary(Locale::ZhCn, 2, 0, 0, false),
            " 2 个文件变更"
        );
    }
}
