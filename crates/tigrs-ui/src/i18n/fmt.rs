// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Single-pass positional template formatting and plural selection helpers.
//!
//! Templates use single-digit positional placeholders (`{0}`..`{9}`) so
//! translations can freely reorder interpolated arguments to match target
//! language grammar without per-locale Rust code.

use tigrs_core::Locale;

/// Formats `template` by replacing positional placeholders `{0}`..`{9}` in a
/// single pass with the corresponding elements of `args`.
///
/// Any literal `{` that is not part of a valid `{N}` placeholder (`0 <= N < args.len()`)
/// is copied verbatim.
#[must_use]
pub(crate) fn format_template(template: &str, args: &[&str]) -> String {
    let extra: usize = args.iter().map(|a| a.len()).sum();
    let mut out = String::with_capacity(template.len().saturating_add(extra));
    let bytes = template.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut chunk_start = 0usize;

    while i + 2 < len {
        if bytes[i] == b'{' && bytes[i + 1].is_ascii_digit() && bytes[i + 2] == b'}' {
            let idx = (bytes[i + 1] - b'0') as usize;
            if let Some(&arg) = args.get(idx) {
                out.push_str(&template[chunk_start..i]);
                out.push_str(arg);
                i += 3;
                chunk_start = i;
                continue;
            }
        }
        i += 1;
    }

    out.push_str(&template[chunk_start..]);
    out
}

/// Convenience wrapper for a 1-argument positional template.
#[inline]
#[must_use]
pub(crate) fn fmt1(template: &str, a0: &str) -> String {
    format_template(template, &[a0])
}

/// Convenience wrapper for a 2-argument positional template.
#[inline]
#[must_use]
pub(crate) fn fmt2(template: &str, a0: &str, a1: &str) -> String {
    format_template(template, &[a0, a1])
}

/// Convenience wrapper for a 3-argument positional template.
#[inline]
#[must_use]
pub(crate) fn fmt3(template: &str, a0: &str, a1: &str, a2: &str) -> String {
    format_template(template, &[a0, a1, a2])
}

/// Convenience wrapper for a 4-argument positional template.
#[inline]
#[must_use]
pub(crate) fn fmt4(template: &str, a0: &str, a1: &str, a2: &str, a3: &str) -> String {
    format_template(template, &[a0, a1, a2, a3])
}

/// Convenience wrapper for a 5-argument positional template.
#[inline]
#[must_use]
pub(crate) fn fmt5(template: &str, a0: &str, a1: &str, a2: &str, a3: &str, a4: &str) -> String {
    format_template(template, &[a0, a1, a2, a3, a4])
}

/// Convenience wrapper for a 6-argument positional template.
#[inline]
#[must_use]
pub(crate) fn fmt6(
    template: &str,
    a0: &str,
    a1: &str,
    a2: &str,
    a3: &str,
    a4: &str,
    a5: &str,
) -> String {
    format_template(template, &[a0, a1, a2, a3, a4, a5])
}

/// Selects the singular or plural template according to `locale`'s plural rule.
#[inline]
#[must_use]
pub(crate) const fn pick_plural(
    locale: Locale,
    count: usize,
    singular: &'static str,
    plural: &'static str,
) -> &'static str {
    if locale.is_singular(count) {
        singular
    } else {
        plural
    }
}

/// Formats a single-argument pluralized template (`{0}` = `count`) for `locale`.
#[inline]
#[must_use]
pub(crate) fn fmt_plural1(
    locale: Locale,
    count: usize,
    singular: &'static str,
    plural: &'static str,
) -> String {
    let tpl = pick_plural(locale, count, singular, plural);
    fmt1(tpl, &count.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_template_reorders_and_preserves_braces() {
        assert_eq!(format_template("Hello {0}!", &["world"]), "Hello world!");
        assert_eq!(
            format_template("{1} before {0} ({2}%)", &["a", "b", "42"]),
            "b before a (42%)"
        );
        assert_eq!(
            format_template("literal {x} and {9} and {0}", &["ok"]),
            "literal {x} and {9} and ok"
        );
        assert_eq!(format_template("stash@{{0}}", &["0"]), "stash@{0}");
        assert_eq!(format_template("no placeholders", &[]), "no placeholders");

        // Repeated placeholders, empty args, malformed/unclosed braces, and {9}
        assert_eq!(format_template("{0}-{0}", &["x"]), "x-x");
        assert_eq!(format_template("[{0}]", &[""]), "[]");
        for malformed in ["{", "}", "{}", "{0", "{10}", "{-1}"] {
            assert_eq!(format_template(malformed, &["a"]), malformed);
        }
        assert_eq!(format_template("{0}}", &["a"]), "a}");
        let ten = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "nine"];
        assert_eq!(format_template("last={9}", &ten), "last=nine");
        assert_eq!(format_template("oob={9}", &["only"]), "oob={9}");
    }

    #[test]
    fn test_fmt_arity_wrappers_and_plural1() {
        assert_eq!(fmt1("{0}", "a"), "a");
        assert_eq!(fmt2("{0}:{1}", "a", "b"), "a:b");
        assert_eq!(fmt3("{0}:{1}:{2}", "a", "b", "c"), "a:b:c");
        assert_eq!(fmt4("{0}:{1}:{2}:{3}", "a", "b", "c", "d"), "a:b:c:d");
        assert_eq!(
            fmt5("{0}:{1}:{2}:{3}:{4}", "a", "b", "c", "d", "e"),
            "a:b:c:d:e"
        );
        assert_eq!(
            fmt6("{0}:{1}:{2}:{3}:{4}:{5}", "a", "b", "c", "d", "e", "f"),
            "a:b:c:d:e:f"
        );

        assert_eq!(
            fmt_plural1(Locale::En, 1, "{0} item", "{0} items"),
            "1 item"
        );
        assert_eq!(
            fmt_plural1(Locale::En, 0, "{0} item", "{0} items"),
            "0 items"
        );
        assert_eq!(
            fmt_plural1(Locale::Fr, 0, "{0} élément", "{0} éléments"),
            "0 élément"
        );
    }

    #[test]
    fn test_pick_plural_across_all_8_locales() {
        for &loc in Locale::ALL {
            let exp0 = matches!(loc, Locale::Fr | Locale::PtBr);
            let exp1 = matches!(
                loc,
                Locale::En | Locale::Es | Locale::De | Locale::Fr | Locale::PtBr
            );
            assert_eq!(
                pick_plural(loc, 0, "one", "many"),
                if exp0 { "one" } else { "many" },
                "locale {loc:?} count=0"
            );
            assert_eq!(
                pick_plural(loc, 1, "one", "many"),
                if exp1 { "one" } else { "many" },
                "locale {loc:?} count=1"
            );
            assert_eq!(
                pick_plural(loc, 2, "one", "many"),
                "many",
                "locale {loc:?} count=2"
            );
        }
    }
}
