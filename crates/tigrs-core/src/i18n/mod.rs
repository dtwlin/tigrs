// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Core internationalization primitives: supported locales, configuration language
//! selection, charset-gated POSIX/GNU environment detection, and localized relative dates.

use crate::config_enums::ParseConfigEnumError;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;
use std::str::FromStr;

pub mod time;

pub use time::{format_relative_date_into, format_relative_date_localized};

/// Resolved runtime UI locale for one of the 8 supported languages.
///
/// Resolved once at startup and kept immutable for the session so view caches
/// never duplicate entries across languages.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Locale {
    /// English (canonical default and fallback).
    #[default]
    En = 0,
    /// Simplified Chinese (`zh-CN`).
    ZhCn = 1,
    /// Traditional Chinese (`zh-TW`).
    ZhTw = 2,
    /// Spanish (`es`).
    Es = 3,
    /// Japanese (`ja`).
    Ja = 4,
    /// French (`fr`).
    Fr = 5,
    /// German (`de`).
    De = 6,
    /// Brazilian Portuguese (`pt-BR`).
    PtBr = 7,
}

impl Locale {
    /// All 8 supported runtime locales in canonical display order.
    pub const ALL: &'static [Self] = &[
        Self::En,
        Self::ZhCn,
        Self::ZhTw,
        Self::Es,
        Self::Ja,
        Self::Fr,
        Self::De,
        Self::PtBr,
    ];

    /// Returns the canonical BCP-47 language code (e.g. `"en"`, `"zh-CN"`, `"pt-BR"`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::ZhCn => "zh-CN",
            Self::ZhTw => "zh-TW",
            Self::Es => "es",
            Self::Ja => "ja",
            Self::Fr => "fr",
            Self::De => "de",
            Self::PtBr => "pt-BR",
        }
    }

    /// Returns the language's native endonym (e.g. `"简体中文"`, `"Español"`, `"日本語"`).
    #[must_use]
    pub const fn native_name(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::ZhCn => "简体中文",
            Self::ZhTw => "繁體中文",
            Self::Es => "Español",
            Self::Ja => "日本語",
            Self::Fr => "Français",
            Self::De => "Deutsch",
            Self::PtBr => "Português",
        }
    }

    /// Returns the canonical English name of the language.
    #[must_use]
    pub const fn english_name(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::ZhCn => "Simplified Chinese",
            Self::ZhTw => "Traditional Chinese",
            Self::Es => "Spanish",
            Self::Ja => "Japanese",
            Self::Fr => "French",
            Self::De => "German",
            Self::PtBr => "Portuguese (Brazil)",
        }
    }

    /// Returns `true` when `count` uses the singular grammatical form in this locale.
    ///
    /// Follows CLDR and GNU gettext rules:
    /// - French and Brazilian Portuguese use singular for `0` and `1` (`n <= 1`).
    /// - English, Spanish, and German use singular for `1` (`n == 1`).
    /// - Chinese and Japanese do not inflect nouns by number (`false`).
    #[must_use]
    pub const fn is_singular(self, count: usize) -> bool {
        match self {
            Self::Fr | Self::PtBr => count <= 1,
            Self::En | Self::Es | Self::De => count == 1,
            Self::ZhCn | Self::ZhTw | Self::Ja => false,
        }
    }

    /// Returns `true` if this locale uses CJK wide characters.
    #[must_use]
    pub const fn is_cjk(self) -> bool {
        matches!(self, Self::ZhCn | Self::ZhTw | Self::Ja)
    }

    /// Returns the display-column width allocated to relative commit dates in `MainView`.
    ///
    /// Keeps English at its historical 10 columns while giving Spanish, French,
    /// and Portuguese enough space for full grammatically pluralized month ages.
    #[must_use]
    pub const fn relative_date_col_width(self) -> usize {
        time::relative_date_col_width(self)
    }

    /// Parses a POSIX or BCP-47 locale specifier (such as `"zh_CN.UTF-8"`,
    /// `"zh-Hant-TW"`, `"es_MX@euro"`, `"C"`, or `"POSIX"`) into a supported [`Locale`].
    ///
    /// Returns `None` for empty or unrecognized tags.
    #[must_use]
    pub fn from_posix_spec(raw: &str) -> Option<Self> {
        let normalized = normalize_locale_tag(raw)?;
        parse_normalized_locale_tag(&normalized)
    }

    /// Detects the preferred system [`Locale`] from the process environment.
    #[must_use]
    pub fn detect_from_env() -> Self {
        Self::detect_from_env_with(|key| std::env::var(key).ok())
    }

    /// Detects the preferred system [`Locale`] using an injectable environment lookup.
    ///
    /// Applies two safety and standards rules:
    /// 1. **UTF-8 terminal gate**: Checks the first non-empty of `LC_ALL`, `LC_CTYPE`,
    ///    and `LANG` (matching `TerminalCapabilities` in `tigrs-ui`). If it does not
    ///    declare a UTF-8 charset (for example `ja_JP.eucJP`, `zh_TW.Big5`, bare `zh_CN`,
    ///    `de_DE@euro`, or `LC_CTYPE=C`), falls back to [`Locale::En`] to avoid writing
    ///    UTF-8 to a non-UTF-8 terminal.
    /// 2. **POSIX + GNU gettext precedence**: Determines the base POSIX locale from the
    ///    first non-empty of `LC_ALL`, `LC_MESSAGES`, and `LANG`. If that value is `C`
    ///    or `POSIX` (ignoring `.encoding`), returns [`Locale::En`] immediately without
    ///    consulting `LANGUAGE`. Otherwise checks `LANGUAGE` (colon-separated fallback
    ///    list) first, then the base POSIX locale.
    /// 3. **Console CJK guard**: When `TERM` identifies a raw Linux VT, BSD console, or
    ///    serial VT terminal (`linux`, `linux-*`, `vt<digits>*`, `vt-61`, `vtnt`, `cons*`,
    ///    `wsvt*`, case-insensitive — excluding VTE GUI emulators like `vte-256color`),
    ///    CJK entries are skipped in `LANGUAGE` and CJK base locales fall back to [`Locale::En`].
    #[must_use]
    pub fn detect_from_env_with<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty = |key: &str| -> Option<String> {
            lookup(key).and_then(|v| {
                let t = v.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            })
        };

        // 1. UTF-8 charset gate: require an explicit UTF-8 charset on the effective
        //    `LC_ALL` -> `LC_CTYPE` -> `LANG` chain (POSIX defaults unset `LC_CTYPE`
        //    to ASCII `"C"`, so missing/non-UTF-8 vars fail closed to English).
        //    Inspect only the pre-`@` portion so a `@utf8` modifier cannot spoof UTF-8.
        let is_utf8 = ["LC_ALL", "LC_CTYPE", "LANG"]
            .into_iter()
            .find_map(&non_empty)
            .is_some_and(|val| {
                let before_mod = val.split('@').next().unwrap_or(&val);
                let lower = before_mod.to_ascii_lowercase();
                lower.contains("utf-8") || lower.contains("utf8")
            });
        if !is_utf8 {
            return Self::En;
        }

        // 2. Base POSIX locale (`LC_ALL` -> `LC_MESSAGES` -> `LANG`).
        //    When unset or `C`/`POSIX`, GNU gettext suppresses `LANGUAGE` and uses English.
        let Some(base_posix) = non_empty("LC_ALL")
            .or_else(|| non_empty("LC_MESSAGES"))
            .or_else(|| non_empty("LANG"))
        else {
            return Self::En;
        };

        let Some(base_norm) = normalize_locale_tag(&base_posix) else {
            return Self::En;
        };
        if base_norm == "c" || base_norm == "posix" {
            return Self::En;
        }

        // Console guard for CJK on raw Linux VT, BSD cons/wsvt, and serial VT terminals
        // (while allowing VTE GUI emulators such as `vte`, `vte-256color`, `vte-direct`, `vt-utf8`).
        let is_vt_console = non_empty("TERM").is_some_and(|t| is_vt_console_term(&t));

        // 3. GNU `LANGUAGE` colon-separated fallback list (only when base locale is non-C/POSIX).
        //    Skip CJK entries on raw VT consoles so a subsequent Latin fallback can still match.
        let mut detected = None;
        if let Some(lang_list) = non_empty("LANGUAGE") {
            for entry in lang_list.split(':') {
                let trimmed = entry.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Some(norm) = normalize_locale_tag(trimmed) else {
                    continue;
                };
                if norm == "c" || norm == "posix" {
                    detected = Some(Self::En);
                    break;
                }
                if let Some(loc) = parse_normalized_locale_tag(&norm) {
                    if is_vt_console && loc.is_cjk() {
                        continue;
                    }
                    detected = Some(loc);
                    break;
                }
            }
        }

        let resolved = detected
            .or_else(|| Self::from_posix_spec(&base_posix))
            .unwrap_or(Self::En);

        if is_vt_console && resolved.is_cjk() {
            return Self::En;
        }

        resolved
    }
}

impl fmt::Display for Locale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Source that determined the running session's frozen [`Locale`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LocaleSource {
    /// Derived from `config.toml` (`[general].language`, including `"auto"`).
    #[default]
    Config = 0,
    /// Overridden for this session via the CLI `--lang` flag.
    Cli = 1,
    /// Overridden for this session via the `TIGRS_LANG` environment variable.
    Env = 2,
}

/// Startup-frozen locale metadata threaded from `tigrs-cli` into `tigrs-ui`.
///
/// Groups the four startup locale facts into a single value type so callers
/// never pass four parallel `Locale`/`LocaleSource` parameters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LocaleContext {
    /// System locale detected from the environment (`LC_ALL`/`LC_MESSAGES`/`LANGUAGE`/`LANG`).
    pub system: Locale,
    /// Concrete UI locale frozen for the lifetime of this session.
    pub active: Locale,
    /// Source that chose [`Self::active`] (`Config`, `Cli`, or `Env`).
    pub source: LocaleSource,
    /// Locale that `[general].language` in `config.toml` resolved to at startup.
    pub startup_config: Locale,
}

impl LocaleContext {
    /// Builds a config-sourced context where system, active, and startup-config
    /// locales all equal `locale`.
    #[must_use]
    pub const fn uniform(locale: Locale) -> Self {
        Self {
            system: locale,
            active: locale,
            source: LocaleSource::Config,
            startup_config: locale,
        }
    }
}

/// User-configurable UI language setting stored in `config.toml` (`[general].language`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Language {
    /// Detect from the system locale environment (`LC_ALL`, `LC_MESSAGES`, `LANGUAGE`, `LANG`).
    #[default]
    Auto = 0,
    /// English (`en`).
    En = 1,
    /// Simplified Chinese (`zh-CN`).
    ZhCn = 2,
    /// Traditional Chinese (`zh-TW`).
    ZhTw = 3,
    /// Spanish (`es`).
    Es = 4,
    /// Japanese (`ja`).
    Ja = 5,
    /// French (`fr`).
    Fr = 6,
    /// German (`de`).
    De = 7,
    /// Brazilian Portuguese (`pt-BR`).
    PtBr = 8,
}

impl Language {
    /// All 9 configurable language options in Options Panel cycle order.
    pub const ALL: &'static [Self] = &[
        Self::Auto,
        Self::En,
        Self::ZhCn,
        Self::ZhTw,
        Self::Es,
        Self::Ja,
        Self::Fr,
        Self::De,
        Self::PtBr,
    ];

    /// Canonical string representations accepted and emitted by `config.toml` and `:set language`.
    pub const EXPECTED: &'static [&'static str] = &[
        "auto", "en", "zh-CN", "zh-TW", "es", "ja", "fr", "de", "pt-BR",
    ];

    /// Returns the canonical string spelling (`"auto"`, `"en"`, `"zh-CN"`, …).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::En => "en",
            Self::ZhCn => "zh-CN",
            Self::ZhTw => "zh-TW",
            Self::Es => "es",
            Self::Ja => "ja",
            Self::Fr => "fr",
            Self::De => "de",
            Self::PtBr => "pt-BR",
        }
    }

    /// Returns the 1-based position of this option inside [`Self::ALL`].
    #[must_use]
    pub const fn position(self) -> usize {
        self as usize + 1
    }

    /// Returns the next language option in cycle order, wrapping around.
    #[must_use]
    pub fn next(self) -> Self {
        let idx = self as usize;
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    /// Returns the previous language option in cycle order, wrapping around.
    #[must_use]
    pub fn prev(self) -> Self {
        let idx = self as usize;
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }

    /// Resolves this setting to a concrete [`Locale`], using `system` when `self` is [`Self::Auto`].
    #[must_use]
    pub const fn resolve(self, system: Locale) -> Locale {
        match self {
            Self::Auto => system,
            Self::En => Locale::En,
            Self::ZhCn => Locale::ZhCn,
            Self::ZhTw => Locale::ZhTw,
            Self::Es => Locale::Es,
            Self::Ja => Locale::Ja,
            Self::Fr => Locale::Fr,
            Self::De => Locale::De,
            Self::PtBr => Locale::PtBr,
        }
    }

    /// Converts an explicit [`Locale`] to its corresponding [`Language`] variant.
    #[must_use]
    pub const fn from_locale(locale: Locale) -> Self {
        match locale {
            Locale::En => Self::En,
            Locale::ZhCn => Self::ZhCn,
            Locale::ZhTw => Self::ZhTw,
            Locale::Es => Self::Es,
            Locale::Ja => Self::Ja,
            Locale::Fr => Self::Fr,
            Locale::De => Self::De,
            Locale::PtBr => Self::PtBr,
        }
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Language {
    type Err = ParseConfigEnumError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let trimmed = s.trim();
        let lower = trimmed.to_lowercase();
        if lower == "auto" || lower == "default" {
            return Ok(Self::Auto);
        }
        if let Some(locale) = Locale::from_posix_spec(trimmed) {
            return Ok(Self::from_locale(locale));
        }
        match lower.as_str() {
            "english" => Ok(Self::En),
            "chinese" | "simplified chinese" | "simplified-chinese" | "simplified_chinese"
            | "简体中文" => Ok(Self::ZhCn),
            "traditional chinese" | "traditional-chinese" | "traditional_chinese" | "繁體中文" => {
                Ok(Self::ZhTw)
            }
            "spanish" | "español" | "espanol" => Ok(Self::Es),
            "jp" | "japanese" | "日本語" => Ok(Self::Ja),
            "french" | "français" | "francais" => Ok(Self::Fr),
            "german" | "deutsch" => Ok(Self::De),
            "portuguese"
            | "português"
            | "portugues"
            | "portuguese (brazil)"
            | "brazilian portuguese"
            | "português (brasil)"
            | "portugues (brasil)" => Ok(Self::PtBr),
            _ => Err(ParseConfigEnumError {
                type_name: "Language",
                value: trimmed.to_string(),
                expected: Self::EXPECTED,
            }),
        }
    }
}

impl Serialize for Language {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Language {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = Language;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "one of: {}", Language::EXPECTED.join(", "))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                v.parse().map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_str(Visitor)
    }
}

/// Returns `true` if `raw` names a raw Linux/BSD/serial VT console that cannot reliably
/// render CJK glyphs (explicitly excluding VTE GUI terminals like `vte-256color` and `vt-utf8`).
fn is_vt_console_term(raw: &str) -> bool {
    let term = raw.to_ascii_lowercase();
    term == "linux"
        || term.starts_with("linux-")
        || term.starts_with("cons")
        || term.starts_with("wsvt")
        || matches!(term.as_str(), "vt-61" | "vtnt")
        || term
            .strip_prefix("vt")
            .is_some_and(|rest| rest.as_bytes().first().is_some_and(u8::is_ascii_digit))
}

/// Returns `true` if `s` is a valid non-empty POSIX `.codeset` token.
fn is_valid_posix_codeset(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Returns `true` if `s` is a valid non-empty POSIX/ICU `@modifier` token
/// (supporting simple modifiers like `@euro` and ICU `@key=value;key2=value2` tags).
fn is_valid_posix_modifier(s: &str) -> bool {
    !s.is_empty()
        && s.split(';').all(|part| {
            if let Some((k, v)) = part.split_once('=') {
                is_valid_posix_codeset(k) && is_valid_posix_codeset(v)
            } else {
                is_valid_posix_codeset(part)
            }
        })
}

/// Validates and strips optional `.encoding` and `@modifier` suffixes, lowercases ASCII,
/// and replaces `_` with `-`. Returns `None` on empty/malformed suffixes or internal whitespace.
fn normalize_locale_tag(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_mod = if let Some((head, modifier)) = trimmed.split_once('@') {
        if !is_valid_posix_modifier(modifier) {
            return None;
        }
        head
    } else {
        trimmed
    };
    let without_enc = if let Some((head, encoding)) = without_mod.split_once('.') {
        if !is_valid_posix_codeset(encoding) {
            return None;
        }
        head
    } else {
        without_mod
    };
    if without_enc.is_empty() {
        return None;
    }
    Some(
        without_enc
            .chars()
            .map(|c| {
                if c == '_' {
                    '-'
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect(),
    )
}

/// Maps a normalized lowercase hyphenated tag (e.g. `"zh-tw"`, `"pt-br"`, `"c"`) to a [`Locale`].
///
/// Validates that every subtag is non-empty ASCII alphanumeric (rejecting malformed
/// inputs such as `"en-"`, `"en--US"`, or `"es-!@#"`) and honors BCP-47 Chinese script
/// precedence (`Hans` / `Hant` override region subtags such as `TW` / `HK` / `MO`)
/// while ignoring subtags after 1-character extension/private-use singletons (`-x-`, `-u-`).
fn parse_normalized_locale_tag(norm: &str) -> Option<Locale> {
    if norm.is_empty() {
        return None;
    }
    let mut parts = norm.split('-');
    let primary = parts.next()?;
    if primary.is_empty() || !primary.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }

    // Validate all remaining subtags strictly; inspect Chinese script/region before any extension.
    let mut zh_script_hant: Option<bool> = None;
    let mut zh_region_trad = false;
    let mut has_subtags = false;
    let mut in_extension = false;
    for subtag in parts {
        if subtag.is_empty() || !subtag.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        has_subtags = true;
        if subtag.len() == 1 {
            in_extension = true;
            continue;
        }
        if primary == "zh" && !in_extension {
            match subtag {
                "hant" => zh_script_hant = Some(true),
                "hans" => zh_script_hant = Some(false),
                "tw" | "hk" | "mo" => zh_region_trad = true,
                _ => {}
            }
        }
    }

    match primary {
        "c" | "posix" if !has_subtags => Some(Locale::En),
        "en" => Some(Locale::En),
        "zh" => {
            let is_traditional = zh_script_hant.unwrap_or(zh_region_trad);
            Some(if is_traditional {
                Locale::ZhTw
            } else {
                Locale::ZhCn
            })
        }
        "es" => Some(Locale::Es),
        "ja" => Some(Locale::Ja),
        "fr" => Some(Locale::Fr),
        "de" => Some(Locale::De),
        "pt" => Some(Locale::PtBr),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_map<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_string())
        }
    }

    #[test]
    fn test_posix_spec_parsing() {
        assert_eq!(Locale::from_posix_spec("en_US.UTF-8"), Some(Locale::En));
        assert_eq!(Locale::from_posix_spec("C"), Some(Locale::En));
        assert_eq!(Locale::from_posix_spec("POSIX"), Some(Locale::En));
        assert_eq!(Locale::from_posix_spec("C.UTF-8"), Some(Locale::En));
        assert_eq!(Locale::from_posix_spec("zh_CN.UTF-8"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_posix_spec("zh_SG.UTF-8"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_posix_spec("zh-Hans"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_posix_spec("zh_TW.UTF-8"), Some(Locale::ZhTw));
        assert_eq!(Locale::from_posix_spec("zh_HK.UTF-8"), Some(Locale::ZhTw));
        assert_eq!(Locale::from_posix_spec("zh_MO.UTF-8"), Some(Locale::ZhTw));
        assert_eq!(Locale::from_posix_spec("zh-Hant-TW"), Some(Locale::ZhTw));
        // BCP-47 explicit script subtag overrides region subtag, and extensions (-x-/-u-) do not bleed
        assert_eq!(Locale::from_posix_spec("zh-Hans-TW"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_posix_spec("zh-Hans-HK"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_posix_spec("zh-Hans-MO"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_posix_spec("zh-Hant-CN"), Some(Locale::ZhTw));
        assert_eq!(
            Locale::from_posix_spec("zh-Hant-x-hans"),
            Some(Locale::ZhTw)
        );
        assert_eq!(Locale::from_posix_spec("zh-CN-x-tw"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_posix_spec("ZH_tw.utf8"), Some(Locale::ZhTw));
        assert_eq!(Locale::from_posix_spec("  de_DE@euro  "), Some(Locale::De));
        assert_eq!(Locale::from_posix_spec("es_MX.UTF-8"), Some(Locale::Es));
        assert_eq!(Locale::from_posix_spec("ja_JP.UTF-8"), Some(Locale::Ja));
        assert_eq!(Locale::from_posix_spec("fr_CA.UTF-8"), Some(Locale::Fr));
        assert_eq!(
            Locale::from_posix_spec("de_DE.UTF-8@euro"),
            Some(Locale::De)
        );
        assert_eq!(
            Locale::from_posix_spec("ja_JP.UTF-8@calendar=japanese"),
            Some(Locale::Ja)
        );
        assert_eq!(
            Locale::from_posix_spec("zh_CN.UTF-8@calendar=chinese;collation=pinyin"),
            Some(Locale::ZhCn)
        );
        assert_eq!(
            Locale::from_posix_spec("en_US.UTF-8@rg=gbzzzz"),
            Some(Locale::En)
        );
        assert_eq!(Locale::from_posix_spec("pt_BR.UTF-8"), Some(Locale::PtBr));
        assert_eq!(Locale::from_posix_spec("pt_PT.UTF-8"), Some(Locale::PtBr));
        assert_eq!(Locale::from_posix_spec("ko_KR.UTF-8"), None);
        assert_eq!(Locale::from_posix_spec(""), None);
        // Malformed tags and malformed .encoding / @modifier suffixes rejected
        for bad in [
            "en-",
            "zh_",
            "en--US",
            "es-!@#",
            "en-foo bar",
            ".UTF-8",
            "c-foo",
            "en.",
            "zh-CN@",
            "en..UTF-8",
            "en@foo@bar",
            "es@!@#",
            "en@\x1b[31m",
            "en .UTF-8",
            "en\n@foo",
        ] {
            assert_eq!(
                Locale::from_posix_spec(bad),
                None,
                "malformed tag {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn test_locale_metadata_helpers() {
        for &loc in Locale::ALL {
            assert!(!loc.code().is_empty());
            assert!(!loc.native_name().is_empty());
            assert!(!loc.english_name().is_empty());
            assert_eq!(loc.to_string(), loc.code());
            assert_eq!(
                loc.is_cjk(),
                matches!(loc, Locale::ZhCn | Locale::ZhTw | Locale::Ja)
            );
        }
        let ctx = LocaleContext::uniform(Locale::Ja);
        assert_eq!(ctx.system, Locale::Ja);
        assert_eq!(ctx.active, Locale::Ja);
        assert_eq!(ctx.source, LocaleSource::Config);
        assert_eq!(ctx.startup_config, Locale::Ja);
    }

    #[test]
    fn test_env_detection_precedence_and_utf8_gate() {
        // Basic UTF-8 LANG detection
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[("LANG", "zh_CN.UTF-8")])),
            Locale::ZhCn
        );
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[("LANG", "es_ES.UTF-8")])),
            Locale::Es
        );

        // LC_ALL overrides LC_MESSAGES and LANG
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[
                ("LC_ALL", "ja_JP.UTF-8"),
                ("LC_MESSAGES", "fr_FR.UTF-8"),
                ("LANG", "zh_CN.UTF-8"),
            ])),
            Locale::Ja
        );

        // LC_ALL=C suppresses LANGUAGE and LANG (per GNU gettext)
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[
                ("LC_ALL", "C.UTF-8"),
                ("LANGUAGE", "zh_TW:zh_CN:es"),
                ("LANG", "zh_CN.UTF-8"),
            ])),
            Locale::En
        );

        // GNU LANGUAGE fallback list when base locale is UTF-8 and non-C
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[
                ("LANG", "en_US.UTF-8"),
                ("LANGUAGE", "ko_KR:zh_TW:zh_CN:en"),
            ])),
            Locale::ZhTw
        );
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[
                ("LANG", "zh_CN.UTF-8"),
                ("LANGUAGE", "C:fr_FR"),
            ])),
            Locale::En
        );

        // Charset gate: non-UTF-8 or unset LC_ALL/LC_CTYPE/LANG fall back to English
        for non_utf8 in [
            &[][..],
            &[("LC_ALL", ""), ("LANG", "   ")][..],
            &[("LANG", "ja_JP.eucJP")][..],
            &[("LANG", "zh_TW.Big5")][..],
            &[("LANG", "zh_CN")][..],
            &[("LANG", "de_DE@euro")][..],
            &[("LC_MESSAGES", "ja_JP.eucJP")][..],
            &[("LC_MESSAGES", "zh_CN")][..],
            &[("LANGUAGE", "zh_CN")][..],
            // POSIX C cutoff: unset LC_ALL/LC_MESSAGES/LANG defaults LC_MESSAGES to C
            &[("LC_CTYPE", "C.UTF-8"), ("LANGUAGE", "zh_CN")][..],
            &[("LC_CTYPE", "UTF-8"), ("LANGUAGE", "fr_FR")][..],
            &[
                ("LC_MESSAGES", "C"),
                ("LANG", "zh_CN.UTF-8"),
                ("LANGUAGE", "fr_FR"),
            ][..],
            &[("LANG", "POSIX.UTF-8"), ("LANGUAGE", "es_ES")][..],
            &[("LC_MESSAGES", "zh_CN.UTF-8"), ("LC_CTYPE", "C")][..],
            // `@utf8` modifier must not bypass the pre-`@` UTF-8 charset check
            &[("LANG", "de_DE.ISO-8859-1@utf8")][..],
        ] {
            assert_eq!(
                Locale::detect_from_env_with(env_map(non_utf8)),
                Locale::En,
                "non-UTF-8 or C-base env {non_utf8:?} must fall back to En"
            );
        }

        // macOS LC_CTYPE=UTF-8 + LANG=zh_CN.UTF-8 succeeds
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[
                ("LC_CTYPE", "UTF-8"),
                ("LANG", "zh_CN.UTF-8"),
            ])),
            Locale::ZhCn
        );

        // LANGUAGE empty entries and unsupported-only fallback to base_posix
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[
                ("LANG", "fr_FR.UTF-8"),
                ("LANGUAGE", "::zh_CN:"),
            ])),
            Locale::ZhCn
        );
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[
                ("LANG", "fr_FR.UTF-8"),
                ("LANGUAGE", "ko_KR:ru_RU"),
            ])),
            Locale::Fr
        );

        // TERM=linux / vt* / cons* / wsvt* (case-insensitive) guards CJK while permitting UTF-8 Latin
        for vt_term in [
            "linux",
            "LINUX",
            "linux-16color",
            "vt100",
            "vt220",
            "VT52",
            "cons25",
            "wsvt25",
        ] {
            assert_eq!(
                Locale::detect_from_env_with(env_map(&[
                    ("LANG", "zh_CN.UTF-8"),
                    ("TERM", vt_term)
                ])),
                Locale::En,
                "TERM={vt_term} must block CJK"
            );
            assert_eq!(
                Locale::detect_from_env_with(env_map(&[
                    ("LANG", "fr_FR.UTF-8"),
                    ("TERM", vt_term)
                ])),
                Locale::Fr,
                "TERM={vt_term} must still allow Latin UTF-8"
            );
        }
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[("LANG", "zh_TW.UTF-8"), ("TERM", "linux")])),
            Locale::En
        );
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[("LANG", "ja_JP.UTF-8"), ("TERM", "vt220")])),
            Locale::En
        );
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[
                ("LANG", "en_US.UTF-8"),
                ("LANGUAGE", "zh_CN:fr_FR:en"),
                ("TERM", "linux"),
            ])),
            Locale::Fr
        );
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[
                ("LANG", "zh_CN.UTF-8"),
                ("TERM", "xterm-256color"),
            ])),
            Locale::ZhCn
        );
        // VTE GUI terminals (`vte`, `vte-256color`, `vte-direct`, `vt-utf8`) must NOT be blocked
        for vte_term in ["vte", "vte-256color", "vte-direct", "vte-2022", "vt-utf8"] {
            assert_eq!(
                Locale::detect_from_env_with(env_map(&[
                    ("LANG", "zh_CN.UTF-8"),
                    ("TERM", vte_term),
                ])),
                Locale::ZhCn,
                "GUI terminal TERM={vte_term} must allow CJK"
            );
        }
        // macOS/ICU `@key=value` modifiers preserve UTF-8 detection and locale matching
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[("LANG", "ja_JP.UTF-8@calendar=japanese")])),
            Locale::Ja
        );
    }

    #[test]
    fn test_plural_rules() {
        // French and Brazilian Portuguese: 0 and 1 are singular
        for loc in [Locale::Fr, Locale::PtBr] {
            assert!(loc.is_singular(0), "{loc:?} 0 must be singular");
            assert!(loc.is_singular(1), "{loc:?} 1 must be singular");
            assert!(!loc.is_singular(2), "{loc:?} 2 must be plural");
        }
        // English, Spanish, German: only 1 is singular
        for loc in [Locale::En, Locale::Es, Locale::De] {
            assert!(!loc.is_singular(0), "{loc:?} 0 must be plural");
            assert!(loc.is_singular(1), "{loc:?} 1 must be singular");
            assert!(!loc.is_singular(2), "{loc:?} 2 must be plural");
        }
        // CJK: invariant
        for loc in [Locale::ZhCn, Locale::ZhTw, Locale::Ja] {
            assert!(!loc.is_singular(0));
            assert!(!loc.is_singular(1));
            assert!(!loc.is_singular(2));
        }
    }

    #[test]
    fn test_language_parse_cycle_and_resolve() {
        assert_eq!("auto".parse::<Language>().unwrap(), Language::Auto);
        assert_eq!("default".parse::<Language>().unwrap(), Language::Auto);
        assert_eq!("C".parse::<Language>().unwrap(), Language::En);
        assert_eq!("POSIX".parse::<Language>().unwrap(), Language::En);
        assert_eq!("zh_CN.UTF-8".parse::<Language>().unwrap(), Language::ZhCn);
        assert_eq!("zh-Hans-TW".parse::<Language>().unwrap(), Language::ZhCn);
        assert_eq!("zh-Hant-TW".parse::<Language>().unwrap(), Language::ZhTw);
        assert_eq!(
            "simplified chinese".parse::<Language>().unwrap(),
            Language::ZhCn
        );
        assert_eq!(
            "traditional chinese".parse::<Language>().unwrap(),
            Language::ZhTw
        );
        assert_eq!("简体中文".parse::<Language>().unwrap(), Language::ZhCn);
        assert_eq!("繁體中文".parse::<Language>().unwrap(), Language::ZhTw);
        assert_eq!("spanish".parse::<Language>().unwrap(), Language::Es);
        assert_eq!("jp".parse::<Language>().unwrap(), Language::Ja);
        assert_eq!("日本語".parse::<Language>().unwrap(), Language::Ja);
        assert_eq!("FRANÇAIS".parse::<Language>().unwrap(), Language::Fr);
        assert_eq!("deutsch".parse::<Language>().unwrap(), Language::De);
        assert_eq!("pt_PT".parse::<Language>().unwrap(), Language::PtBr);
        assert_eq!("português".parse::<Language>().unwrap(), Language::PtBr);
        assert_eq!(
            "Brazilian Portuguese".parse::<Language>().unwrap(),
            Language::PtBr
        );
        for &loc in Locale::ALL {
            assert_eq!(
                loc.english_name().parse::<Language>().unwrap(),
                Language::from_locale(loc),
                "english_name {:?} must round-trip via Language::from_str",
                loc.english_name()
            );
            assert_eq!(
                loc.native_name().parse::<Language>().unwrap(),
                Language::from_locale(loc),
                "native_name {:?} must round-trip via Language::from_str",
                loc.native_name()
            );
        }
        for bad in [
            "klingon",
            "auto.garbage",
            "auto@foo",
            "en-",
            "en--US",
            "es-!@#",
            "en.",
            "zh-CN@",
            "en..UTF-8",
            "es@!@#",
            "en .UTF-8",
            "",
        ] {
            assert!(
                bad.parse::<Language>().is_err(),
                "invalid language {bad:?} must fail parsing"
            );
        }

        // Full cycle round-trip
        let mut cur = Language::Auto;
        for &expected in &Language::ALL[1..] {
            cur = cur.next();
            assert_eq!(cur, expected);
            assert_eq!(cur.as_str().parse::<Language>().unwrap(), cur);
        }
        assert_eq!(cur.next(), Language::Auto);
        assert_eq!(Language::Auto.prev(), Language::PtBr);

        // Resolve
        assert_eq!(Language::Auto.resolve(Locale::ZhCn), Locale::ZhCn);
        assert_eq!(Language::Es.resolve(Locale::ZhCn), Locale::Es);
    }

    #[test]
    fn test_language_position_display_serde_and_env_edge_cases() {
        // Position (1..=9), Display, and TOML serde roundtrip for every Language variant
        #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
        struct LangWrap {
            language: Language,
        }
        for (idx, &lang) in Language::ALL.iter().enumerate() {
            assert_eq!(lang.position(), idx + 1);
            assert_eq!(lang.to_string(), lang.as_str());
            let encoded = toml::to_string(&LangWrap { language: lang }).unwrap();
            let decoded: LangWrap = toml::from_str(&encoded).unwrap();
            assert_eq!(decoded.language, lang);
        }
        // Non-string TOML values must be rejected by Language::deserialize
        assert!(toml::from_str::<LangWrap>("language = 123\n").is_err());
        assert!(toml::from_str::<LangWrap>("language = true\n").is_err());

        // Additional VT console names explicitly guarded (`vt-61`, `vtnt`)
        for vt_term in ["vt-61", "VT-61", "vtnt", "VTNT"] {
            assert_eq!(
                Locale::detect_from_env_with(env_map(&[
                    ("LANG", "ja_JP.UTF-8"),
                    ("TERM", vt_term),
                ])),
                Locale::En,
                "TERM={vt_term} must block CJK"
            );
        }

        // LC_MESSAGES overrides LANG when LC_ALL is unset; LC_CTYPE UTF-8 + LC_MESSAGES works without LANG
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[
                ("LC_MESSAGES", "de_DE.UTF-8"),
                ("LANG", "fr_FR.UTF-8"),
            ])),
            Locale::De
        );
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[
                ("LC_CTYPE", "en_US.UTF-8"),
                ("LC_MESSAGES", "es_ES.UTF-8"),
            ])),
            Locale::Es
        );

        // Malformed LANGUAGE entry skipped in favor of next valid entry; POSIX halts LANGUAGE
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[
                ("LANG", "en_US.UTF-8"),
                ("LANGUAGE", "en--US:fr_FR:de_DE"),
            ])),
            Locale::Fr
        );
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[
                ("LANG", "zh_CN.UTF-8"),
                ("LANGUAGE", "POSIX:fr_FR"),
            ])),
            Locale::En
        );
        // Malformed base POSIX tag falls back to En
        assert_eq!(
            Locale::detect_from_env_with(env_map(&[("LC_ALL", "en--US.UTF-8")])),
            Locale::En
        );

        // Bare `zh`, BCP-47 `-u-` extension isolation, and `posix-foo` rejection
        assert_eq!(Locale::from_posix_spec("zh"), Some(Locale::ZhCn));
        assert_eq!(
            Locale::from_posix_spec("zh-u-ca-chinese-tw"),
            Some(Locale::ZhCn)
        );
        assert_eq!(Locale::from_posix_spec("posix-foo"), None);

        // Host detect_from_env returns one of the supported locales without panicking
        let host_loc = Locale::detect_from_env();
        assert!(Locale::ALL.contains(&host_loc));
    }
}
