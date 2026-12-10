// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Shell quoting and POSIX shell safety verification.
//!
//! Provides safe quoting for external shell command execution, completely
//! neutralizing command injection vulnerabilities in untrusted inputs
//! such as branch names, commit hashes, filenames, and commit messages.

use crate::error::{Result, TigError};

/// Tracks the inner subshell quoting state inside a backtick command substitution (`` `...` ``).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum InnerQuote {
    /// Outside any inner quotes within the backtick subshell.
    #[default]
    Unquoted,
    /// Inside single quotes `'...'` within the backtick subshell.
    SingleQuoted,
    /// Inside double quotes `"..."` within the backtick subshell.
    DoubleQuoted,
}

impl InnerQuote {
    const fn toggle_single(self) -> Self {
        match self {
            Self::Unquoted => Self::SingleQuoted,
            Self::SingleQuoted => Self::Unquoted,
            Self::DoubleQuoted => Self::DoubleQuoted,
        }
    }

    const fn toggle_double(self) -> Self {
        match self {
            Self::Unquoted => Self::DoubleQuoted,
            Self::DoubleQuoted => Self::Unquoted,
            Self::SingleQuoted => Self::SingleQuoted,
        }
    }
}

/// Tracks the POSIX shell quoting state at a given position in a command template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QuoteState {
    /// Outside any quotes.
    Unquoted,
    /// Outside any quotes, immediately after an unescaped `$`.
    UnquotedDollar,
    /// Inside single quotes `'...'`.
    SingleQuoted,
    /// Inside double quotes `"..."`.
    DoubleQuoted,
    /// Inside double quotes `"..."`, immediately after an unescaped `$`.
    DoubleQuotedDollar,
    /// Inside a `$(...)` command substitution (either unquoted or inside double quotes),
    /// where POSIX shell resets the quoting context independently of any outer `"..."`.
    CommandSub {
        /// Whether the outermost `$(...)` was opened inside `"..."`.
        outer_double_quoted: bool,
        /// Current parenthesis nesting depth (`>= 1`).
        depth: u32,
        /// Bitmask stack of enclosing `InnerQuote` states (`1` = `DoubleQuoted`, `0` = `Unquoted`)
        /// for each nested `(` / `$(` level so closing `)` restores the exact enclosing quote state.
        parent_double_mask: u64,
        /// Inner quote state if the cursor is currently inside a backtick `` `...` `` within the subshell.
        in_backtick: Option<InnerQuote>,
        /// Active quote state inside the current `$(...)` subshell level (outside any backtick).
        inner: InnerQuote,
        /// Whether the immediately preceding character inside the subshell was an unescaped `$`.
        inner_dollar: bool,
    },
    /// Inside unquoted backtick command substitution `` `...` `` with inner subshell quote state.
    Backtick(InnerQuote),
    /// Inside backtick command substitution within double quotes `` "`...`" `` with inner subshell quote state.
    DoubleQuotedBacktick(InnerQuote),
}

/// Output emitted by a single transition of [`ShellLexer`].
enum LexOutput {
    /// No output yet (pending backslash escape or `$` lookahead).
    Deferred,
    /// Single outer-level character.
    Outer(char),
    /// Two outer-level characters (e.g. flushed `$` + char, or `\` + escaped char).
    OuterTwo(char, char),
    /// Entered a top-level `$(...)` command substitution.
    SubshellStart,
    /// Ordinary character inside a top-level `$(...)` subshell.
    SubshellChar(char),
    /// Backslash-escaped character inside a top-level `$(...)` subshell.
    SubshellEscaped(char),
    /// Closed a top-level `$(...)` command substitution.
    SubshellEnd,
    /// Entered a top-level `` `...` `` backtick substitution.
    BacktickStart,
    /// Flushed a pending `$` to outer output and entered a top-level `` `...` `` substitution.
    DollarThenBacktickStart,
    /// Ordinary character inside a top-level backtick substitution.
    BacktickChar(char),
    /// Escaped character inside an unquoted backtick substitution.
    BacktickUnquotedEscaped(char),
    /// Escaped character inside a double-quoted backtick substitution.
    BacktickDoubleQuotedEscaped(char),
    /// Closed a top-level backtick substitution.
    BacktickEnd { double_quoted: bool },
    /// Unescaped `"` encountered inside a double-quoted backtick substitution.
    UnescapedDoubleQuoteInBacktick,
}

/// Single-pass POSIX shell lexer shared by macro template expansion and [`verify_shell_safety`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ShellLexer {
    state: QuoteState,
    escaped: bool,
}

impl ShellLexer {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            state: QuoteState::Unquoted,
            escaped: false,
        }
    }

    #[must_use]
    pub(crate) const fn state(&self) -> QuoteState {
        self.state
    }

    /// Advances the lexer across a template substring prefix prior to macro interpolation.
    pub(crate) fn advance(&mut self, s: &str) {
        self.escaped = false;
        for ch in s.chars() {
            let _ = self.step(ch);
        }
        // Any trailing odd backslash before an interpolated macro is neutralized by
        // `append_quoted_in_context`, leaving escape state clean for the next slice.
        self.escaped = false;
    }

    fn step(&mut self, ch: char) -> LexOutput {
        if self.escaped {
            self.escaped = false;
            return match self.state {
                QuoteState::Unquoted | QuoteState::DoubleQuoted => LexOutput::OuterTwo('\\', ch),
                QuoteState::UnquotedDollar => {
                    self.state = QuoteState::Unquoted;
                    LexOutput::OuterTwo('\\', ch)
                }
                QuoteState::DoubleQuotedDollar => {
                    self.state = QuoteState::DoubleQuoted;
                    LexOutput::OuterTwo('\\', ch)
                }
                QuoteState::CommandSub {
                    outer_double_quoted,
                    depth,
                    parent_double_mask,
                    in_backtick,
                    inner,
                    ..
                } => {
                    let next_bt = match in_backtick {
                        Some(bt_inner) if inner == InnerQuote::DoubleQuoted && ch == '"' => {
                            Some(bt_inner.toggle_double())
                        }
                        other => other,
                    };
                    self.state = QuoteState::CommandSub {
                        outer_double_quoted,
                        depth,
                        parent_double_mask,
                        in_backtick: next_bt,
                        inner,
                        inner_dollar: false,
                    };
                    LexOutput::SubshellEscaped(ch)
                }
                QuoteState::Backtick(_) => LexOutput::BacktickUnquotedEscaped(ch),
                QuoteState::DoubleQuotedBacktick(inner) => {
                    if ch == '"' {
                        // Inside `"`...`"`, `\"` escapes `"` for the outer double quote and
                        // delivers a literal `"` to the inner backtick subshell.
                        self.state = QuoteState::DoubleQuotedBacktick(inner.toggle_double());
                    }
                    LexOutput::BacktickDoubleQuotedEscaped(ch)
                }
                QuoteState::SingleQuoted => unreachable!("single quotes cannot enter escape state"),
            };
        }

        match self.state {
            QuoteState::Unquoted => match ch {
                '\\' => {
                    self.escaped = true;
                    LexOutput::Deferred
                }
                '\'' => {
                    self.state = QuoteState::SingleQuoted;
                    LexOutput::Outer(ch)
                }
                '"' => {
                    self.state = QuoteState::DoubleQuoted;
                    LexOutput::Outer(ch)
                }
                '$' => {
                    self.state = QuoteState::UnquotedDollar;
                    LexOutput::Deferred
                }
                '`' => {
                    self.state = QuoteState::Backtick(InnerQuote::Unquoted);
                    LexOutput::BacktickStart
                }
                _ => LexOutput::Outer(ch),
            },
            QuoteState::UnquotedDollar => match ch {
                '(' => {
                    self.state = QuoteState::CommandSub {
                        outer_double_quoted: false,
                        depth: 1,
                        parent_double_mask: 0,
                        in_backtick: None,
                        inner: InnerQuote::Unquoted,
                        inner_dollar: false,
                    };
                    LexOutput::SubshellStart
                }
                '\\' => {
                    self.state = QuoteState::Unquoted;
                    self.escaped = true;
                    LexOutput::Outer('$')
                }
                '\'' => {
                    self.state = QuoteState::SingleQuoted;
                    LexOutput::OuterTwo('$', ch)
                }
                '"' => {
                    self.state = QuoteState::DoubleQuoted;
                    LexOutput::OuterTwo('$', ch)
                }
                '$' => LexOutput::Outer('$'),
                '`' => {
                    self.state = QuoteState::Backtick(InnerQuote::Unquoted);
                    LexOutput::DollarThenBacktickStart
                }
                _ => {
                    self.state = QuoteState::Unquoted;
                    LexOutput::OuterTwo('$', ch)
                }
            },
            QuoteState::SingleQuoted => {
                if ch == '\'' {
                    self.state = QuoteState::Unquoted;
                }
                LexOutput::Outer(ch)
            }
            QuoteState::DoubleQuoted => match ch {
                '\\' => {
                    self.escaped = true;
                    LexOutput::Deferred
                }
                '"' => {
                    self.state = QuoteState::Unquoted;
                    LexOutput::Outer(ch)
                }
                '$' => {
                    self.state = QuoteState::DoubleQuotedDollar;
                    LexOutput::Deferred
                }
                '`' => {
                    self.state = QuoteState::DoubleQuotedBacktick(InnerQuote::Unquoted);
                    LexOutput::BacktickStart
                }
                _ => LexOutput::Outer(ch),
            },
            QuoteState::DoubleQuotedDollar => match ch {
                '(' => {
                    self.state = QuoteState::CommandSub {
                        outer_double_quoted: true,
                        depth: 1,
                        parent_double_mask: 0,
                        in_backtick: None,
                        inner: InnerQuote::Unquoted,
                        inner_dollar: false,
                    };
                    LexOutput::SubshellStart
                }
                '\\' => {
                    self.state = QuoteState::DoubleQuoted;
                    self.escaped = true;
                    LexOutput::Outer('$')
                }
                '"' => {
                    self.state = QuoteState::Unquoted;
                    LexOutput::OuterTwo('$', ch)
                }
                '$' => LexOutput::Outer('$'),
                '`' => {
                    self.state = QuoteState::DoubleQuotedBacktick(InnerQuote::Unquoted);
                    LexOutput::DollarThenBacktickStart
                }
                _ => {
                    self.state = QuoteState::DoubleQuoted;
                    LexOutput::OuterTwo('$', ch)
                }
            },
            QuoteState::CommandSub {
                outer_double_quoted,
                depth,
                parent_double_mask,
                in_backtick,
                inner,
                inner_dollar,
            } => {
                if in_backtick.is_none() && inner == InnerQuote::Unquoted && ch == ')' && depth <= 1
                {
                    self.state = if outer_double_quoted {
                        QuoteState::DoubleQuoted
                    } else {
                        QuoteState::Unquoted
                    };
                    return LexOutput::SubshellEnd;
                }

                if let Some(bt_inner) = in_backtick {
                    return match ch {
                        '\\' => {
                            self.escaped = true;
                            LexOutput::Deferred
                        }
                        '`' => {
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth,
                                parent_double_mask,
                                in_backtick: None,
                                inner,
                                inner_dollar: false,
                            };
                            LexOutput::SubshellChar(ch)
                        }
                        '\'' => {
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth,
                                parent_double_mask,
                                in_backtick: Some(bt_inner.toggle_single()),
                                inner,
                                inner_dollar: false,
                            };
                            LexOutput::SubshellChar(ch)
                        }
                        '"' => {
                            self.state = if inner == InnerQuote::DoubleQuoted {
                                QuoteState::CommandSub {
                                    outer_double_quoted,
                                    depth,
                                    parent_double_mask,
                                    in_backtick: None,
                                    inner: InnerQuote::Unquoted,
                                    inner_dollar: false,
                                }
                            } else {
                                QuoteState::CommandSub {
                                    outer_double_quoted,
                                    depth,
                                    parent_double_mask,
                                    in_backtick: Some(bt_inner.toggle_double()),
                                    inner,
                                    inner_dollar: false,
                                }
                            };
                            LexOutput::SubshellChar(ch)
                        }
                        _ => LexOutput::SubshellChar(ch),
                    };
                }

                if inner_dollar && ch == '(' && inner != InnerQuote::SingleQuoted {
                    let parent_bit = u64::from(inner == InnerQuote::DoubleQuoted);
                    self.state = QuoteState::CommandSub {
                        outer_double_quoted,
                        depth: depth.saturating_add(1),
                        parent_double_mask: (parent_double_mask << 1) | parent_bit,
                        in_backtick: None,
                        inner: InnerQuote::Unquoted,
                        inner_dollar: false,
                    };
                    return LexOutput::SubshellChar(ch);
                }

                match inner {
                    InnerQuote::Unquoted => match ch {
                        '\\' => {
                            self.escaped = true;
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth,
                                parent_double_mask,
                                in_backtick: None,
                                inner,
                                inner_dollar: false,
                            };
                            LexOutput::Deferred
                        }
                        '`' => {
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth,
                                parent_double_mask,
                                in_backtick: Some(InnerQuote::Unquoted),
                                inner,
                                inner_dollar: false,
                            };
                            LexOutput::SubshellChar(ch)
                        }
                        '\'' => {
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth,
                                parent_double_mask,
                                in_backtick: None,
                                inner: InnerQuote::SingleQuoted,
                                inner_dollar: false,
                            };
                            LexOutput::SubshellChar(ch)
                        }
                        '"' => {
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth,
                                parent_double_mask,
                                in_backtick: None,
                                inner: InnerQuote::DoubleQuoted,
                                inner_dollar: false,
                            };
                            LexOutput::SubshellChar(ch)
                        }
                        '$' => {
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth,
                                parent_double_mask,
                                in_backtick: None,
                                inner,
                                inner_dollar: true,
                            };
                            LexOutput::SubshellChar(ch)
                        }
                        '(' => {
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth: depth.saturating_add(1),
                                parent_double_mask: parent_double_mask << 1,
                                in_backtick: None,
                                inner,
                                inner_dollar: false,
                            };
                            LexOutput::SubshellChar(ch)
                        }
                        ')' => {
                            let restored_inner = if (parent_double_mask & 1) != 0 {
                                InnerQuote::DoubleQuoted
                            } else {
                                InnerQuote::Unquoted
                            };
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth: depth - 1,
                                parent_double_mask: parent_double_mask >> 1,
                                in_backtick: None,
                                inner: restored_inner,
                                inner_dollar: false,
                            };
                            LexOutput::SubshellChar(ch)
                        }
                        _ => {
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth,
                                parent_double_mask,
                                in_backtick: None,
                                inner,
                                inner_dollar: false,
                            };
                            LexOutput::SubshellChar(ch)
                        }
                    },
                    InnerQuote::SingleQuoted => {
                        if ch == '\'' {
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth,
                                parent_double_mask,
                                in_backtick: None,
                                inner: InnerQuote::Unquoted,
                                inner_dollar: false,
                            };
                        }
                        LexOutput::SubshellChar(ch)
                    }
                    InnerQuote::DoubleQuoted => match ch {
                        '\\' => {
                            self.escaped = true;
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth,
                                parent_double_mask,
                                in_backtick: None,
                                inner,
                                inner_dollar: false,
                            };
                            LexOutput::Deferred
                        }
                        '`' => {
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth,
                                parent_double_mask,
                                in_backtick: Some(InnerQuote::Unquoted),
                                inner,
                                inner_dollar: false,
                            };
                            LexOutput::SubshellChar(ch)
                        }
                        '"' => {
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth,
                                parent_double_mask,
                                in_backtick: None,
                                inner: InnerQuote::Unquoted,
                                inner_dollar: false,
                            };
                            LexOutput::SubshellChar(ch)
                        }
                        '$' => {
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth,
                                parent_double_mask,
                                in_backtick: None,
                                inner,
                                inner_dollar: true,
                            };
                            LexOutput::SubshellChar(ch)
                        }
                        _ => {
                            self.state = QuoteState::CommandSub {
                                outer_double_quoted,
                                depth,
                                parent_double_mask,
                                in_backtick: None,
                                inner,
                                inner_dollar: false,
                            };
                            LexOutput::SubshellChar(ch)
                        }
                    },
                }
            }
            QuoteState::Backtick(inner) => match ch {
                '\\' => {
                    self.escaped = true;
                    LexOutput::Deferred
                }
                '`' => {
                    self.state = QuoteState::Unquoted;
                    LexOutput::BacktickEnd {
                        double_quoted: false,
                    }
                }
                '\'' => {
                    self.state = QuoteState::Backtick(inner.toggle_single());
                    LexOutput::BacktickChar(ch)
                }
                '"' => {
                    self.state = QuoteState::Backtick(inner.toggle_double());
                    LexOutput::BacktickChar(ch)
                }
                _ => LexOutput::BacktickChar(ch),
            },
            QuoteState::DoubleQuotedBacktick(inner) => match ch {
                '\\' => {
                    self.escaped = true;
                    LexOutput::Deferred
                }
                '`' => {
                    self.state = QuoteState::DoubleQuoted;
                    LexOutput::BacktickEnd {
                        double_quoted: true,
                    }
                }
                '"' => {
                    self.state = QuoteState::Unquoted;
                    LexOutput::UnescapedDoubleQuoteInBacktick
                }
                '\'' => {
                    self.state = QuoteState::DoubleQuotedBacktick(inner.toggle_single());
                    LexOutput::BacktickChar(ch)
                }
                _ => LexOutput::BacktickChar(ch),
            },
        }
    }
}

fn push_backtick_escaped(
    result: &mut String,
    quoted: &str,
    inner: InnerQuote,
    outer_double_quoted: bool,
) {
    let subshell_fragment = match inner {
        InnerQuote::Unquoted => quoted.to_string(),
        InnerQuote::SingleQuoted => format!("'{quoted}'"),
        InnerQuote::DoubleQuoted => format!("\"{quoted}\""),
    };
    for ch in subshell_fragment.chars() {
        if matches!(ch, '\\' | '$' | '`') || (outer_double_quoted && ch == '"') {
            result.push('\\');
        }
        result.push(ch);
    }
}

fn neutralize_trailing_backslashes(result: &mut String) {
    let trailing_backslashes = result.chars().rev().take_while(|&c| c == '\\').count();
    if trailing_backslashes % 2 == 1 {
        result.push('\\');
    }
}

/// Appends a shell-quoted value into `result`, safely adapting to the active [`QuoteState`]
/// so that single quotes are never interpreted literally inside double quotes (`"..."`),
/// never prematurely terminate single-quoted templates (`'...'`), never have their opening
/// quote escaped by a trailing backslash (`\`) from the preceding template prefix, and never
/// break out of `$()` or backtick command substitutions (`` `...` ``), including nested quotes
/// inside subshells.
pub(crate) fn append_quoted_in_context(result: &mut String, val: &str, quote_state: QuoteState) {
    let quoted = shell_quote(val);
    match quote_state {
        QuoteState::Unquoted => {
            neutralize_trailing_backslashes(result);
            result.push_str(&quoted);
        }
        QuoteState::UnquotedDollar => {
            // Separate trailing `$` from `'...'` with `""` so `$` + `'...'` cannot form
            // an ANSI-C `$'...'` string literal in shells that interpret `\'` inside `$'...'`.
            neutralize_trailing_backslashes(result);
            result.push_str("\"\"");
            result.push_str(&quoted);
        }
        QuoteState::DoubleQuoted | QuoteState::DoubleQuotedDollar => {
            // Ensure an odd number of trailing backslashes in `result` does not escape our closing `"`
            neutralize_trailing_backslashes(result);
            result.push('"');
            result.push_str(&quoted);
            result.push('"');
        }
        QuoteState::SingleQuoted => {
            result.push('\'');
            result.push_str(&quoted);
            result.push('\'');
        }
        QuoteState::CommandSub {
            in_backtick,
            inner,
            inner_dollar,
            ..
        } => {
            if let Some(bt_inner) = in_backtick {
                if bt_inner != InnerQuote::SingleQuoted {
                    neutralize_trailing_backslashes(result);
                }
                push_backtick_escaped(result, &quoted, bt_inner, inner == InnerQuote::DoubleQuoted);
            } else {
                match inner {
                    InnerQuote::Unquoted => {
                        // Inside `$(...)` (even when `$(...)` is enclosed in outer double quotes),
                        // POSIX shells start a fresh unquoted command parser context where `'...'`
                        // single-quotes literally and emitting `"` would open a new inner double quote.
                        neutralize_trailing_backslashes(result);
                        if inner_dollar {
                            result.push_str("\"\"");
                        }
                        result.push_str(&quoted);
                    }
                    InnerQuote::SingleQuoted => {
                        result.push('\'');
                        result.push_str(&quoted);
                        result.push('\'');
                    }
                    InnerQuote::DoubleQuoted => {
                        neutralize_trailing_backslashes(result);
                        result.push('"');
                        result.push_str(&quoted);
                        result.push('"');
                    }
                }
            }
        }
        QuoteState::Backtick(inner) => {
            if inner != InnerQuote::SingleQuoted {
                neutralize_trailing_backslashes(result);
            }
            push_backtick_escaped(result, &quoted, inner, false);
        }
        QuoteState::DoubleQuotedBacktick(inner) => {
            if inner != InnerQuote::SingleQuoted {
                neutralize_trailing_backslashes(result);
            }
            push_backtick_escaped(result, &quoted, inner, true);
        }
    }
}

/// Finds the matching closing parenthesis index for an opened `%(`, accounting for nested parentheses.
#[must_use]
pub(crate) fn find_matching_close_paren(s: &str) -> Option<usize> {
    let mut depth = 1usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

/// Escapes and quotes a string for safe usage in POSIX shell commands.
///
/// Wraps the input in single quotes `'...'` and escapes any internal single quotes
/// as `'\''`, which terminates the quoted string, inserts a literal escaped single quote,
/// and reopens the single-quoted string.
///
/// In POSIX shells (bash, sh, dash, zsh), single quotes disable all parameter expansion,
/// command substitution, arithmetic expansion, and process substitution.
///
/// # Examples
///
/// ```
/// use tigrs_core::quote::shell_quote;
///
/// assert_eq!(shell_quote(""), "''");
/// assert_eq!(shell_quote("main"), "'main'");
/// assert_eq!(shell_quote("feature/branch-1"), "'feature/branch-1'");
/// assert_eq!(shell_quote("it's dangerous"), "'it'\\''s dangerous'");
/// assert_eq!(shell_quote("; rm -rf ~"), "'; rm -rf ~'");
/// assert_eq!(shell_quote("$(reboot)"), "'$(reboot)'");
/// ```
#[must_use]
pub fn shell_quote(input: &str) -> String {
    let clean = crate::ansi::strip_control_chars(input);
    if clean.is_empty() {
        return "''".to_string();
    }

    let cap = clean
        .len()
        .saturating_add(2)
        .saturating_add(clean.matches('\'').count().saturating_mul(3));
    let mut quoted = String::with_capacity(cap);
    quoted.push('\'');
    for ch in clean.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

fn verify_no_control_chars(cmd: &str) -> Result<()> {
    for &b in cmd.as_bytes() {
        if (b < 0x20 && b != b'\t' && b != b'\n') || b == 0x7f {
            return Err(TigError::Command(format!(
                "Command contains forbidden control character (byte 0x{b:02x})"
            )));
        }
    }
    for ch in cmd.chars() {
        if crate::ansi::is_dangerous_unicode_char(ch) {
            return Err(TigError::Command(format!(
                "Command contains forbidden Unicode control/BiDi character (U+{:04X})",
                ch as u32
            )));
        }
    }
    Ok(())
}

/// Verifies that a full command string is syntactically well-formed for POSIX shell execution.
///
/// Checks that:
/// - There are no unescaped control characters (`\0`, `\r`, `\x1b`, etc.).
/// - Single-quoted strings are properly closed.
/// - Double-quoted strings are properly closed.
/// - Command substitutions (`$(...)` and `` `...` ``) are properly closed and their
///   subshell commands are themselves syntactically valid.
/// - Trailing backslashes are not left dangling.
pub fn verify_shell_safety(cmd: &str) -> Result<()> {
    verify_no_control_chars(cmd)?;
    if !cmd.contains('`') && !cmd.contains("$(") {
        if shlex::split(cmd).is_none() {
            return Err(TigError::Command(
                "Command contains unbalanced quotes or trailing backslash".to_string(),
            ));
        }
        return Ok(());
    }

    let mut outer_normalized = String::with_capacity(cmd.len());
    let mut subshell_buf = String::new();
    let mut lexer = ShellLexer::new();

    for ch in cmd.chars() {
        match lexer.step(ch) {
            LexOutput::Deferred => {}
            LexOutput::Outer(c) => outer_normalized.push(c),
            LexOutput::OuterTwo(c1, c2) => {
                outer_normalized.push(c1);
                outer_normalized.push(c2);
            }
            LexOutput::SubshellStart => {
                subshell_buf.clear();
                outer_normalized.push_str("__cs__");
            }
            LexOutput::SubshellChar(c) | LexOutput::BacktickChar(c) => subshell_buf.push(c),
            LexOutput::SubshellEscaped(c) => {
                subshell_buf.push('\\');
                subshell_buf.push(c);
            }
            LexOutput::SubshellEnd => {
                if subshell_buf.contains("\"'$(") || subshell_buf.contains("\"'`") {
                    return Err(TigError::Command(
                        "Subshell contains unsafe double-quoted command substitution".to_string(),
                    ));
                }
                verify_shell_safety(&subshell_buf)?;
            }
            LexOutput::BacktickStart => {
                subshell_buf.clear();
                outer_normalized.push_str("__bt__");
            }
            LexOutput::DollarThenBacktickStart => {
                outer_normalized.push('$');
                subshell_buf.clear();
                outer_normalized.push_str("__bt__");
            }
            LexOutput::BacktickUnquotedEscaped(c) => {
                if !matches!(c, '\\' | '$' | '`') {
                    subshell_buf.push('\\');
                }
                subshell_buf.push(c);
            }
            LexOutput::BacktickDoubleQuotedEscaped(c) => {
                if !matches!(c, '\\' | '$' | '`' | '"') {
                    subshell_buf.push('\\');
                }
                subshell_buf.push(c);
            }
            LexOutput::BacktickEnd { double_quoted } => {
                if shlex::split(&subshell_buf).is_none() {
                    let msg = if double_quoted {
                        "Double-quoted backtick subshell contains unbalanced quotes or trailing backslash"
                    } else {
                        "Backtick subshell contains unbalanced quotes or trailing backslash"
                    };
                    return Err(TigError::Command(msg.to_string()));
                }
            }
            LexOutput::UnescapedDoubleQuoteInBacktick => {
                return Err(TigError::Command(
                    "Unescaped double quote inside double-quoted backtick subshell".to_string(),
                ));
            }
        }
    }

    if lexer.state == QuoteState::UnquotedDollar {
        outer_normalized.push('$');
        lexer.state = QuoteState::Unquoted;
    }

    if lexer.escaped
        || lexer.state != QuoteState::Unquoted
        || shlex::split(&outer_normalized).is_none()
    {
        return Err(TigError::Command(
            "Command contains unbalanced quotes, unclosed subshell, or trailing backslash"
                .to_string(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MacroContext;

    #[test]
    fn test_shell_quote_empty() {
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn test_shell_quote_alphanumeric() {
        assert_eq!(shell_quote("master"), "'master'");
        assert_eq!(shell_quote("HEAD~1"), "'HEAD~1'");
        assert_eq!(shell_quote("abc1234567890"), "'abc1234567890'");
    }

    #[test]
    fn test_quote_state_machine_and_subshell_backtick_execution() {
        let payload = "a'b\"c$(id)`id`$VAR\\end";
        let ctx = MacroContext {
            branch: Some(payload.to_string()),
            ..Default::default()
        };

        let templates = [
            "printf '%s' %(branch)",
            "printf '%s' $%(branch)",
            "printf '%s' \"%(branch)\"",
            "printf '%s' \"$%(branch)\"",
            "printf '%s' '%(branch)'",
            "printf '%s' $(printf '%s' %(branch))",
            "printf '%s' $(printf '%s' $%(branch))",
            "printf '%s' $(printf '%s' '%(branch)')",
            "printf '%s' $(printf '%s' \"%(branch)\")",
            "printf '%s' \"$(printf '%s' \"$(printf '%s' %(branch))\")\"",
            "printf '%s' `printf '%s' %(branch)`",
            "printf '%s' `printf '%s' '%(branch)'`",
            "printf '%s' `printf '%s' \"%(branch)\"`",
            "printf '%s' \"`printf '%s' %(branch)`\"",
            "printf '%s' \"`printf '%s' '%(branch)'`\"",
            "printf '%s' \"`printf '%s' \\\"%(branch)\\\"`\"",
            "printf '%s' $(printf '%s' `printf '%s' %(branch)`)",
            "printf '%s' $(printf '%s' \"`printf '%s' %(branch)`\")",
            "printf '%s' $(printf '%s' \"`printf '%s' '%(branch)'`\")",
            "printf '%s' $(printf '%s' \"`printf '%s' \\\"%(branch)\\\"`\")",
        ];

        for tmpl in templates {
            let expanded = ctx
                .expand(tmpl, |_| None)
                .unwrap_or_else(|e| panic!("expand failed for {tmpl}: {e}"));
            assert!(
                verify_shell_safety(&expanded).is_ok(),
                "verify_shell_safety rejected `{tmpl}` -> `{expanded}`"
            );
            let out = std::process::Command::new("sh")
                .args(["-c", &expanded])
                .output()
                .expect("sh execution");
            assert!(
                out.status.success(),
                "sh failed for template `{tmpl}` -> `{expanded}`: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.ends_with(payload),
                "command injection or quote corruption in `{tmpl}` -> `{expanded}`: got `{stdout}`, expected literal suffix `{payload}`"
            );
        }
    }

    #[test]
    fn test_quote_state_edge_transitions_and_verify_shell_safety_errors() {
        let mut lexer = ShellLexer::new();
        lexer.advance("$\\a$'x'$\"y\"$$$`echo hi`$( (echo a) )");
        assert_eq!(lexer.state(), QuoteState::Unquoted);

        let mut lexer_dq = ShellLexer::new();
        lexer_dq.advance("\"$\\a$\"\"$$\"\"$`echo hi`\"");
        assert_eq!(lexer_dq.state(), QuoteState::Unquoted);

        // Trailing backslash neutralization
        let mut buf = String::from("echo \\");
        append_quoted_in_context(&mut buf, "val", QuoteState::Unquoted);
        assert_eq!(buf, "echo \\\\'val'");

        // Error branches in verify_shell_safety
        assert!(verify_shell_safety("echo `unclosed 'quote`").is_err());
        assert!(verify_shell_safety("echo \"`unclosed 'quote`\"").is_err());
        assert!(verify_shell_safety("echo \"`unescaped \" quote`\"").is_err());
        assert!(verify_shell_safety("echo $(echo \"'$(id)\")").is_err());
        assert!(verify_shell_safety("echo $(echo unclosed").is_err());
        assert!(verify_shell_safety("echo $").is_ok());
    }

    #[test]
    fn test_shell_quote_spaces_and_tabs() {
        assert_eq!(shell_quote("feature branch"), "'feature branch'");
        assert_eq!(
            shell_quote("with\ttabs\tand\nnewlines"),
            "'with\ttabs\tand\nnewlines'"
        );
    }

    #[test]
    fn test_shell_quote_single_quotes() {
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote("'"), "''\\'''");
        assert_eq!(shell_quote("''"), "''\\'''\\'''");
        assert_eq!(shell_quote("foo 'bar' baz"), "'foo '\\''bar'\\'' baz'");
    }

    #[test]
    fn test_shell_quote_injection_attacks() {
        assert_eq!(shell_quote("; rm -rf ~"), "'; rm -rf ~'");
        assert_eq!(shell_quote("$(echo pwned)"), "'$(echo pwned)'");
        assert_eq!(shell_quote("`id`"), "'`id`'");
        assert_eq!(shell_quote("$HOME"), "'$HOME'");
        assert_eq!(
            shell_quote("| cat /etc/passwd > /tmp/pwn"),
            "'| cat /etc/passwd > /tmp/pwn'"
        );
        assert_eq!(shell_quote("& disown"), "'& disown'");
        assert_eq!(
            shell_quote("test && shutdown -h now"),
            "'test && shutdown -h now'"
        );
    }

    #[test]
    fn test_verify_shell_safety() {
        assert!(verify_shell_safety("git log 'main'").is_ok());
        assert!(verify_shell_safety("git checkout -b \"feature-x\"").is_ok());
        assert!(verify_shell_safety("echo 'it'\\''s fine'").is_ok());
        assert!(verify_shell_safety("git log --grep=\"foo \\\"bar\\\"\"").is_ok());

        // Unclosed quotes
        assert!(verify_shell_safety("git log 'unclosed").is_err());
        assert!(verify_shell_safety("git log \"unclosed").is_err());

        // Dangling backslash
        assert!(verify_shell_safety("git log \\").is_err());

        // Control characters
        assert!(verify_shell_safety("git log \0payload").is_err());
        assert!(verify_shell_safety("git log \r\n").is_err());
        assert!(verify_shell_safety("git log \x1b[2J").is_err());
    }

    #[test]
    fn test_macro_expand_quoted_context_prevents_injection() {
        let ctx = MacroContext {
            branch: Some("$(echo INJECTED)".to_string()),
            ..Default::default()
        };

        // 1. Macro inside double quotes
        let double_quoted_cmd = ctx
            .expand("printf '%s' \"Branch: %(branch)!\"", |_| None)
            .unwrap();
        assert_eq!(
            double_quoted_cmd,
            "printf '%s' \"Branch: \"'$(echo INJECTED)'\"!\""
        );
        let output = std::process::Command::new("sh")
            .args(["-c", &double_quoted_cmd])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "Branch: $(echo INJECTED)!"
        );

        // 2. Macro inside single quotes
        let single_quoted_cmd = ctx
            .expand("printf '%s' 'Prompt: %(prompt)!'", |_| {
                Some("foo; echo INJECTED; 'bar'".to_string())
            })
            .unwrap();
        let output_sq = std::process::Command::new("sh")
            .args(["-c", &single_quoted_cmd])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output_sq.stdout),
            "Prompt: foo; echo INJECTED; 'bar'!"
        );
    }

    #[test]
    fn test_verify_shell_safety_preserves_backslash_escape_inside_command_sub() {
        // An escaped `\)` inside `$(...)` must not prematurely terminate the command substitution.
        assert!(
            verify_shell_safety(r"echo $(printf '%s' \))").is_ok(),
            "escaped `\\)` inside `$(...)` must not fail safety check"
        );
        // An escaped `\"` inside `$(...)` must not open an unclosed double-quoted string.
        assert!(
            verify_shell_safety(r#"echo $(printf '%s' \")"#).is_ok(),
            "escaped `\\\"` inside `$(...)` must not open an unclosed quote"
        );
        // An escaped `\'` inside `$(...)` must not open an unclosed single-quoted string.
        assert!(
            verify_shell_safety(r"echo $(printf '%s' \')").is_ok(),
            "escaped `\\'` inside `$(...)` must not open an unclosed quote"
        );
    }
}
