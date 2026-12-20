// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Localized relative timestamp formatting with zero-allocation buffer reuse.

use super::Locale;
use std::fmt::Write as _;

struct RelativeDateFormat {
    col_width: usize,
    future: &'static str,
    prefix: &'static str,
    sec: &'static str,
    min: &'static str,
    hour: &'static str,
    day: &'static str,
    month_singular: &'static str,
    month_plural: &'static str,
    year: &'static str,
}

const FMT_EN: RelativeDateFormat = RelativeDateFormat {
    col_width: 10,
    future: "in the future",
    prefix: "",
    sec: "s ago",
    min: "m ago",
    hour: "h ago",
    day: "d ago",
    month_singular: "mo ago",
    month_plural: "mo ago",
    year: "y ago",
};

const FMT_ZH_CN: RelativeDateFormat = RelativeDateFormat {
    col_width: 10,
    future: "未来",
    prefix: "",
    sec: "秒前",
    min: "分钟前",
    hour: "小时前",
    day: "天前",
    month_singular: "个月前",
    month_plural: "个月前",
    year: "年前",
};

const FMT_ZH_TW: RelativeDateFormat = RelativeDateFormat {
    col_width: 10,
    future: "未來",
    prefix: "",
    sec: "秒前",
    min: "分鐘前",
    hour: "小時前",
    day: "天前",
    month_singular: "個月前",
    month_plural: "個月前",
    year: "年前",
};

const FMT_ES: RelativeDateFormat = RelativeDateFormat {
    col_width: 13,
    future: "futuro",
    prefix: "hace ",
    sec: "s",
    min: "m",
    hour: "h",
    day: "d",
    month_singular: " mes",
    month_plural: " meses",
    year: "a",
};

const FMT_JA: RelativeDateFormat = RelativeDateFormat {
    col_width: 10,
    future: "未来",
    prefix: "",
    sec: "秒前",
    min: "分前",
    hour: "時間前",
    day: "日前",
    month_singular: "ヶ月前",
    month_plural: "ヶ月前",
    year: "年前",
};

const FMT_FR: RelativeDateFormat = RelativeDateFormat {
    col_width: 14,
    future: "futur",
    prefix: "il y a ",
    sec: "s",
    min: "m",
    hour: "h",
    day: "j",
    month_singular: " mois",
    month_plural: " mois",
    year: "a",
};

const FMT_DE: RelativeDateFormat = RelativeDateFormat {
    col_width: 10,
    future: "Zukunft",
    prefix: "vor ",
    sec: " Sek",
    min: " Min",
    hour: " Std",
    day: " T",
    month_singular: " Mon",
    month_plural: " Mon",
    year: " J",
};

const FMT_PT_BR: RelativeDateFormat = RelativeDateFormat {
    col_width: 11,
    future: "no futuro",
    prefix: "há ",
    sec: "s",
    min: "min",
    hour: "h",
    day: "d",
    month_singular: " mês",
    month_plural: " meses",
    year: "a",
};

#[inline]
const fn date_format(locale: Locale) -> &'static RelativeDateFormat {
    match locale {
        Locale::En => &FMT_EN,
        Locale::ZhCn => &FMT_ZH_CN,
        Locale::ZhTw => &FMT_ZH_TW,
        Locale::Es => &FMT_ES,
        Locale::Ja => &FMT_JA,
        Locale::Fr => &FMT_FR,
        Locale::De => &FMT_DE,
        Locale::PtBr => &FMT_PT_BR,
    }
}

/// Returns the display-column width co-located with `locale`'s relative date format table.
#[inline]
pub(super) const fn relative_date_col_width(locale: Locale) -> usize {
    date_format(locale).col_width
}

/// Formats `time_secs` relative to `now_secs` into `buf` (clearing `buf` first)
/// without allocating when `buf` already has capacity.
pub fn format_relative_date_into(buf: &mut String, time_secs: i64, now_secs: i64, locale: Locale) {
    buf.clear();
    let spec = date_format(locale);
    let diff = now_secs.saturating_sub(time_secs);
    if diff < 0 {
        buf.push_str(spec.future);
        return;
    }
    if diff < 60 {
        let _ = write!(buf, "{}{diff}{}", spec.prefix, spec.sec);
        return;
    }
    let minutes = diff / 60;
    if minutes < 60 {
        let _ = write!(buf, "{}{minutes}{}", spec.prefix, spec.min);
        return;
    }
    let hours = minutes / 60;
    if hours < 24 {
        let _ = write!(buf, "{}{hours}{}", spec.prefix, spec.hour);
        return;
    }
    let days = hours / 24;
    if days < 30 {
        let _ = write!(buf, "{}{days}{}", spec.prefix, spec.day);
        return;
    }
    if days < 365 {
        let months = (days / 30).min(11);
        let unit = if months == 1 {
            spec.month_singular
        } else {
            spec.month_plural
        };
        let _ = write!(buf, "{}{months}{unit}", spec.prefix);
        return;
    }
    let years = days / 365;
    let _ = write!(buf, "{}{years}{}", spec.prefix, spec.year);
}

/// Formats `time_secs` relative to `now_secs` as a localized human-readable age string.
#[must_use]
pub fn format_relative_date_localized(time_secs: i64, now_secs: i64, locale: Locale) -> String {
    let mut buf = String::with_capacity(16);
    format_relative_date_into(&mut buf, time_secs, now_secs, locale);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_width::UnicodeWidthStr;

    #[test]
    fn test_english_exact_backwards_compatibility() {
        let now = 1_000_000;
        assert_eq!(
            format_relative_date_localized(now - 15, now, Locale::En),
            "15s ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 180, now, Locale::En),
            "3m ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 7200, now, Locale::En),
            "2h ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 3, now, Locale::En),
            "3d ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 65, now, Locale::En),
            "2mo ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 400, now, Locale::En),
            "1y ago"
        );
        assert_eq!(
            format_relative_date_localized(now + 10, now, Locale::En),
            "in the future"
        );
        // Overflow safety matching `saturating_sub`
        let _ = format_relative_date_localized(i64::MIN + 1, 100, Locale::En);
        assert_eq!(
            format_relative_date_localized(i64::MAX, now, Locale::En),
            "in the future"
        );
        // Boundary transitions including the 360..=364-day year cliff (no "0y ago")
        assert_eq!(
            format_relative_date_localized(now, now, Locale::En),
            "0s ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 59, now, Locale::En),
            "59s ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 60, now, Locale::En),
            "1m ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 3599, now, Locale::En),
            "59m ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 3600, now, Locale::En),
            "1h ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 86399, now, Locale::En),
            "23h ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400, now, Locale::En),
            "1d ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 29, now, Locale::En),
            "29d ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 30, now, Locale::En),
            "1mo ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 359, now, Locale::En),
            "11mo ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 360, now, Locale::En),
            "11mo ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 364, now, Locale::En),
            "11mo ago"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 365, now, Locale::En),
            "1y ago"
        );
    }

    #[test]
    fn test_all_locales_exact_units_and_buffer_reuse() {
        struct ExpectedUnits {
            loc: Locale,
            sec0: &'static str,
            min5: &'static str,
            hr3: &'static str,
            day4: &'static str,
            mo1: &'static str,
            yr2: &'static str,
            fut: &'static str,
        }
        let now = 100_000_000;
        let expected = [
            ExpectedUnits {
                loc: Locale::ZhCn,
                sec0: "0秒前",
                min5: "5分钟前",
                hr3: "3小时前",
                day4: "4天前",
                mo1: "1个月前",
                yr2: "2年前",
                fut: "未来",
            },
            ExpectedUnits {
                loc: Locale::ZhTw,
                sec0: "0秒前",
                min5: "5分鐘前",
                hr3: "3小時前",
                day4: "4天前",
                mo1: "1個月前",
                yr2: "2年前",
                fut: "未來",
            },
            ExpectedUnits {
                loc: Locale::Es,
                sec0: "hace 0s",
                min5: "hace 5m",
                hr3: "hace 3h",
                day4: "hace 4d",
                mo1: "hace 1 mes",
                yr2: "hace 2a",
                fut: "futuro",
            },
            ExpectedUnits {
                loc: Locale::Ja,
                sec0: "0秒前",
                min5: "5分前",
                hr3: "3時間前",
                day4: "4日前",
                mo1: "1ヶ月前",
                yr2: "2年前",
                fut: "未来",
            },
            ExpectedUnits {
                loc: Locale::Fr,
                sec0: "il y a 0s",
                min5: "il y a 5m",
                hr3: "il y a 3h",
                day4: "il y a 4j",
                mo1: "il y a 1 mois",
                yr2: "il y a 2a",
                fut: "futur",
            },
            ExpectedUnits {
                loc: Locale::De,
                sec0: "vor 0 Sek",
                min5: "vor 5 Min",
                hr3: "vor 3 Std",
                day4: "vor 4 T",
                mo1: "vor 1 Mon",
                yr2: "vor 2 J",
                fut: "Zukunft",
            },
            ExpectedUnits {
                loc: Locale::PtBr,
                sec0: "há 0s",
                min5: "há 5min",
                hr3: "há 3h",
                day4: "há 4d",
                mo1: "há 1 mês",
                yr2: "há 2a",
                fut: "no futuro",
            },
        ];
        let mut buf = String::with_capacity(32);
        let initial_cap = buf.capacity();
        for case in expected {
            let loc = case.loc;
            format_relative_date_into(&mut buf, now, now, loc);
            assert_eq!(buf, case.sec0);
            format_relative_date_into(&mut buf, now - 5 * 60, now, loc);
            assert_eq!(buf, case.min5);
            format_relative_date_into(&mut buf, now - 3 * 3600, now, loc);
            assert_eq!(buf, case.hr3);
            format_relative_date_into(&mut buf, now - 4 * 86400, now, loc);
            assert_eq!(buf, case.day4);
            format_relative_date_into(&mut buf, now - 35 * 86400, now, loc);
            assert_eq!(buf, case.mo1);
            format_relative_date_into(&mut buf, now - 364 * 86400, now, loc);
            assert!(
                !buf.contains("0y")
                    && !buf.contains("0年")
                    && !buf.contains("0a")
                    && !buf.contains("0 J"),
                "364d cliff in {loc:?} produced {buf:?}"
            );
            format_relative_date_into(&mut buf, now - 730 * 86400, now, loc);
            assert_eq!(buf, case.yr2);
            format_relative_date_into(&mut buf, now + 60, now, loc);
            assert_eq!(buf, case.fut);
        }
        assert_eq!(
            buf.capacity(),
            initial_cap,
            "format_relative_date_into should reuse capacity without reallocating"
        );
    }

    #[test]
    fn test_localized_grammar_and_column_widths() {
        let now = 10_000_000;
        assert_eq!(
            format_relative_date_localized(now - 86400 * 35, now, Locale::Es),
            "hace 1 mes"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 330, now, Locale::Es),
            "hace 11 meses"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 35, now, Locale::PtBr),
            "há 1 mês"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 330, now, Locale::PtBr),
            "há 11 meses"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 330, now, Locale::Fr),
            "il y a 11 mois"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 330, now, Locale::ZhCn),
            "11个月前"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 330, now, Locale::ZhTw),
            "11個月前"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 330, now, Locale::Ja),
            "11ヶ月前"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 330, now, Locale::De),
            "vor 11 Mon"
        );

        // Worst-case normal ages fit strictly within each locale's column width.
        let worst_past_ages = [
            59,
            59 * 60,
            23 * 3600,
            29 * 86400,
            35 * 86400,
            330 * 86400,
            99 * 365 * 86400,
        ];
        let mut buf = String::new();
        for &locale in Locale::ALL {
            let max_w = locale.relative_date_col_width();
            for &age in &worst_past_ages {
                format_relative_date_into(&mut buf, now - age, now, locale);
                let w = UnicodeWidthStr::width(buf.as_str());
                assert!(
                    w <= max_w,
                    "locale {locale:?} age {age}s formatted as {buf:?} (width {w}) exceeds column width {max_w}"
                );
            }
            if locale != Locale::En {
                format_relative_date_into(&mut buf, now + 60, now, locale);
                let w = UnicodeWidthStr::width(buf.as_str());
                assert!(
                    w <= max_w,
                    "locale {locale:?} future formatted as {buf:?} (width {w}) exceeds column width {max_w}"
                );
            }
        }
    }

    #[test]
    fn test_format_relative_date_into_clears_dirty_buffer_and_handles_extreme_timestamps() {
        let mut buf = String::from("stale_previous_contents");
        let now = 10_000_000;
        format_relative_date_into(&mut buf, now - 45, now, Locale::En);
        assert_eq!(buf, "45s ago");

        // Extreme i64::MIN / i64::MAX must never overflow or panic
        format_relative_date_into(&mut buf, i64::MAX, i64::MIN, Locale::En);
        assert_eq!(buf, "in the future");
        format_relative_date_into(&mut buf, i64::MIN, i64::MAX, Locale::En);
        assert!(buf.ends_with("y ago"), "got {buf:?}");

        // Singular (1mo) vs plural (2mo) across locales that inflect months
        assert_eq!(
            format_relative_date_localized(now - 86400 * 30, now, Locale::Es),
            "hace 1 mes"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 60, now, Locale::Es),
            "hace 2 meses"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 30, now, Locale::PtBr),
            "há 1 mês"
        );
        assert_eq!(
            format_relative_date_localized(now - 86400 * 60, now, Locale::PtBr),
            "há 2 meses"
        );
    }
}
