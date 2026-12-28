// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Shell quoting and POSIX shell safety verification.
//!
//! Provides safe quoting for external shell command execution, completely
//! neutralizing command injection vulnerabilities in untrusted inputs
//! such as branch names, commit hashes, filenames, and commit messages.

use crate::error::{Result, TigError};

/// Maximum supported nesting depth for `$(...)`, `${...}`, `( ... )`, and nested backticks.
const MAX_LEXER_DEPTH: usize = 64;

/// Safe quoting contexts where a `%(...)` macro value can be interpolated without ambiguity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MacroQuoteContext {
    /// Outside any quotes and not immediately following an unescaped `$`.
    Unquoted,
    /// Outside any quotes, immediately following an unescaped `$`.
    UnquotedAfterDollar,
    /// Inside single quotes `'...'`.
    SingleQuoted,
    /// Inside double quotes `"..."`.
    DoubleQuoted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameKind {
    /// Top-level command string.
    Root,
    /// `$(...)` command substitution.
    CommandSub {
        /// Number of open unquoted `(` subshells/groups inside this `$(...)`.
        paren_depth: usize,
        /// `true` immediately after opening `$(` (preserved across `\<newline>`),
        /// so an immediately following `(` transitions into `$((...))`.
        just_opened: bool,
    },
    /// `$((...))` POSIX arithmetic expansion.
    ArithExpansion {
        /// Number of open nested `(` groups inside this `$((...))`.
        paren_depth: usize,
        /// `true` immediately after the first closing `)` at `paren_depth == 0`,
        /// expecting the second `)` of `))`.
        closing_first_paren: bool,
    },
    /// `${...}` parameter expansion.
    ParamExpansion {
        /// Whether this parameter expansion was opened inside a double-quoted context
        /// (`"..."`, another double-quoted `"${...}"`, or `$((...))`).
        double_quoted: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmdPrefix {
    None,
    Time,
    FunctionName,
    Coproc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameQuote {
    Unquoted {
        /// Whether the next `#` begins a shell comment (start of command/word).
        word_start: bool,
        /// Whether the next unquoted word is in command position (can introduce `case`).
        cmd_pos: bool,
        /// Immediately after an unescaped `$`.
        dollar: bool,
        /// Count of consecutive unquoted `<` characters (clamped to 4) in `Root` or `CommandSub`,
        /// used to detect POSIX here-documents (`<<` / `<<-`) while allowing `<` and Bash `<<<`.
        lt_run: u8,
        /// `true` immediately after an unquoted `(` in `Root` or `CommandSub` (preserved across
        /// `\<newline>`), so an immediately following `(` pushes `ArithExpansion` for bare `((...))`.
        after_open_paren: bool,
    },
    SingleQuoted,
    AnsiCQuoted,
    DoubleQuoted {
        /// Immediately after an unescaped `$` inside `"..."`.
        dollar: bool,
        /// Immediately after `$$` (PID special parameter) inside `"..."`; a following `(`, `{`,
        /// or `[` triggers cross-shell parser divergence between Bash and Dash.
        after_double_dollar: bool,
        /// Immediately after a literal `'` inside `"..."` (detects `"'$(` or double-quoted `'` + backtick).
        prev_single_quote: bool,
    },
    Backtick {
        /// Whether backtick backslash-reduction follows double-quoted rules.
        double_quoted: bool,
        /// Whether closing `` ` `` returns this frame to `DoubleQuoted` (`true`) or `Unquoted` (`false`).
        return_to_double_quoted: bool,
    },
    Comment,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LexFrame {
    kind: FrameKind,
    quote: FrameQuote,
    escaped: bool,
    /// Small buffer for tracking unquoted ASCII keywords (`case`, `if`, `then`, `elif`, `else`,
    /// `while`, `until`, `do`, `{`, `}`, `fi`, `done`, `esac`, `]]`, `!`, `time`, `function`,
    /// `for`, `select`, `coproc`, `-p`, `--`).
    word_buf: [u8; 8],
    word_len: usize,
    word_overflow: bool,
    word_started_at_cmd_pos: bool,
    cmd_prefix: CmdPrefix,
}

impl LexFrame {
    const fn new(kind: FrameKind) -> Self {
        Self {
            kind,
            quote: FrameQuote::Unquoted {
                word_start: true,
                cmd_pos: true,
                dollar: false,
                lt_run: 0,
                after_open_paren: false,
            },
            escaped: false,
            word_buf: [0; 8],
            word_len: 0,
            word_overflow: false,
            word_started_at_cmd_pos: true,
            cmd_prefix: CmdPrefix::None,
        }
    }

    fn push_word_char(&mut self, ch: char, cmd_pos: bool) {
        if self.word_len == 0 && !self.word_overflow {
            self.word_started_at_cmd_pos = cmd_pos;
        }
        if ch.is_ascii() && self.word_len < self.word_buf.len() {
            self.word_buf[self.word_len] = ch as u8;
            self.word_len += 1;
        } else {
            self.word_overflow = true;
        }
    }

    fn mark_non_keyword_word(&mut self, cmd_pos: bool) {
        if self.word_len == 0 && !self.word_overflow {
            self.word_started_at_cmd_pos = cmd_pos;
        }
        self.word_overflow = true;
    }

    /// Finalizes the current unquoted word at `delimiter`.
    ///
    /// Returns `(next_cmd_pos, saw_case_in_cmdsub)` where `saw_case_in_cmdsub` is `true`
    /// when the reserved keyword `case` appeared in command position inside `$(...)`.
    fn finish_word(&mut self, delimiter: char) -> (bool, bool) {
        let had_word = self.word_len > 0 || self.word_overflow;
        let word = if !self.word_overflow && self.word_len > 0 {
            Some(&self.word_buf[..self.word_len])
        } else {
            None
        };

        let saw_case_in_cmdsub = matches!(self.kind, FrameKind::CommandSub { .. })
            && word == Some(b"case")
            && self.word_started_at_cmd_pos
            && matches!(delimiter, ' ' | '\t' | '\n');

        let next_cmd_pos = match delimiter {
            ';' | '&' | '|' | '\n' | '(' | ')' => {
                self.cmd_prefix = CmdPrefix::None;
                true
            }
            ' ' | '\t' => {
                if !had_word {
                    match self.quote {
                        FrameQuote::Unquoted { cmd_pos, .. } => cmd_pos,
                        _ => false,
                    }
                } else if self.cmd_prefix == CmdPrefix::FunctionName {
                    // Consume `<name>` / `<var>` (of any length) after `function`/`for`/`select`;
                    // the following token (`{`, `(`, `do`, `case`, `if`, ...) is in command position.
                    self.cmd_prefix = CmdPrefix::None;
                    true
                } else if self.cmd_prefix == CmdPrefix::Time && word == Some(b"-p") {
                    true
                } else if self.cmd_prefix == CmdPrefix::Time && word == Some(b"--") {
                    self.cmd_prefix = CmdPrefix::None;
                    true
                } else if word == Some(b"]]") {
                    // Bash `[[ ... ]]` can precede `then`/`do`/`else`/`elif`/`}`/`fi`/`done`
                    // without `;` even though `[[ ...` cleared `word_started_at_cmd_pos`.
                    self.cmd_prefix = CmdPrefix::None;
                    true
                } else if self.word_started_at_cmd_pos {
                    let was_coproc = self.cmd_prefix == CmdPrefix::Coproc;
                    match word {
                        Some(b"time") => {
                            self.cmd_prefix = CmdPrefix::Time;
                            true
                        }
                        Some(b"function" | b"for" | b"select") => {
                            self.cmd_prefix = CmdPrefix::FunctionName;
                            false
                        }
                        Some(b"coproc") => {
                            self.cmd_prefix = CmdPrefix::Coproc;
                            true
                        }
                        Some(
                            b"if" | b"then" | b"elif" | b"else" | b"while" | b"until" | b"do"
                            | b"{" | b"}" | b"fi" | b"done" | b"esac" | b"!",
                        ) => {
                            self.cmd_prefix = CmdPrefix::None;
                            true
                        }
                        _ if was_coproc => {
                            // Optional custom coproc name (`coproc MYCOPROCSLUG { case ... }`)
                            // of any length: consume the name and leave command position open.
                            self.cmd_prefix = CmdPrefix::None;
                            true
                        }
                        _ => {
                            self.cmd_prefix = CmdPrefix::None;
                            false
                        }
                    }
                } else {
                    self.cmd_prefix = CmdPrefix::None;
                    false
                }
            }
            _ => {
                self.cmd_prefix = CmdPrefix::None;
                false
            }
        };

        self.word_len = 0;
        self.word_overflow = false;
        self.word_started_at_cmd_pos = next_cmd_pos;
        (next_cmd_pos, saw_case_in_cmdsub)
    }
}

/// Sticky fault flags recorded during a [`ShellLexer`] scan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LexerFlags(u16);

impl LexerFlags {
    const DEPTH_EXCEEDED: u16 = 1 << 0;
    const UNESCAPED_DQ_IN_BACKTICK: u16 = 1 << 1;
    const UNSAFE_DQ_SUBSHELL: u16 = 1 << 2;
    /// Set when a `case` keyword in command position appears inside `$(...)`.
    ///
    /// Unbalanced `pat)` patterns inside `$(...)` are parsed incompatibly across POSIX shells:
    /// macOS `/bin/sh` (Bash 3.2) terminates `$(...)` early at the first unbalanced `)`, whereas
    /// `dash` and Bash 4+ keep `$(...)` open until `esac)`. Nested `(case ... esac)` inside
    /// `$(...)` also desynchronizes paren depth from the enclosing subshell. Failing closed for
    /// the remainder of the command eliminates cross-shell parser-differential RCEs.
    const CASE_IN_CMDSUB: u16 = 1 << 3;
    /// Set when `$$(` or `$${` appears inside double quotes (`"$$(...)"`), where Bash and Dash
    /// disagree on how inner double quotes terminate the enclosing quoted string.
    const AMBIGUOUS_DQ_DOUBLE_DOLLAR: u16 = 1 << 4;
    /// Set when an arithmetic expansion `$((...))` contains quotes (`'`, `"`, `$'`, `$"`)
    /// or malformed closing syntax (`$((cmd); cmd)`) that can trigger cross-shell parser divergence.
    const UNSAFE_ARITH_EXPANSION: u16 = 1 << 5;
    /// Set when an unquoted here-document operator (`<<` / `<<-`) is encountered.
    const HEREDOC: u16 = 1 << 6;
    /// Set when an unescaped `'` or `$'` appears inside a double-quoted parameter expansion
    /// (`"${...}"`), where POSIX shells (`dash`, `bash --posix`) treat `'` literally while
    /// non-POSIX Bash treats it as a quote delimiter.
    const AMBIGUOUS_DQ_PARAM_EXP: u16 = 1 << 7;
    /// Set when an escaped single quote (`\'`) appears inside ANSI-C quoting (`$'...'`),
    /// which flips single-quote parity on `/bin/sh` implementations (`dash`/`ash`) lacking `$'...'`.
    const AMBIGUOUS_ANSI_C_ESCAPED_QUOTE: u16 = 1 << 8;

    fn set(&mut self, bit: u16) {
        self.0 |= bit;
    }

    const fn contains(self, bit: u16) -> bool {
        (self.0 & bit) != 0
    }
}

/// Single-pass stack-based POSIX shell lexer shared by macro template expansion
/// and [`verify_shell_safety`].
#[derive(Clone, Debug)]
pub(crate) struct ShellLexer {
    frames: Vec<LexFrame>,
    /// Active POSIX-unescaped buffer for the currently open backtick substitution (if any).
    active_backtick: Option<String>,
    /// Completed backtick subshells extracted during scanning, for recursive verification.
    completed_backticks: Vec<(String, bool)>,
    flags: LexerFlags,
}

impl ShellLexer {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            frames: vec![LexFrame::new(FrameKind::Root)],
            active_backtick: None,
            completed_backticks: Vec::new(),
            flags: LexerFlags::default(),
        }
    }

    fn top(&self) -> &LexFrame {
        self.frames
            .last()
            .expect("ShellLexer always maintains at least the Root frame")
    }

    fn top_mut(&mut self) -> &mut LexFrame {
        self.frames
            .last_mut()
            .expect("ShellLexer always maintains at least the Root frame")
    }

    /// Advances the lexer across a literal template slice before macro interpolation.
    pub(crate) fn advance(&mut self, s: &str) {
        self.top_mut().escaped = false;
        for ch in s.chars() {
            self.step(ch);
        }
    }

    /// Notifies the lexer that a shell-quoted macro value was just emitted at the current position,
    /// clearing any transient `$` lookahead or pending backslash escape so subsequent template
    /// characters (such as `(` or `#`) are lexed accurately.
    pub(crate) fn after_macro_value(&mut self) {
        let mut saw_heredoc = false;
        let frame = self.top_mut();
        frame.escaped = false;
        match &mut frame.kind {
            FrameKind::CommandSub { just_opened, .. } => {
                *just_opened = false;
            }
            FrameKind::ArithExpansion {
                closing_first_paren,
                ..
            } => {
                *closing_first_paren = false;
            }
            FrameKind::Root | FrameKind::ParamExpansion { .. } => {}
        }
        match &mut frame.quote {
            FrameQuote::Unquoted {
                word_start,
                cmd_pos,
                dollar,
                lt_run,
                after_open_paren,
            } => {
                let cur_cmd_pos = *cmd_pos;
                if *lt_run == 2 {
                    saw_heredoc = true;
                }
                *word_start = false;
                *dollar = false;
                *lt_run = 0;
                *after_open_paren = false;
                frame.mark_non_keyword_word(cur_cmd_pos);
            }
            FrameQuote::DoubleQuoted {
                dollar,
                after_double_dollar,
                prev_single_quote,
            } => {
                *dollar = false;
                *after_double_dollar = false;
                *prev_single_quote = false;
            }
            FrameQuote::SingleQuoted
            | FrameQuote::AnsiCQuoted
            | FrameQuote::Backtick { .. }
            | FrameQuote::Comment => {}
        }
        if saw_heredoc {
            self.flags.set(LexerFlags::HEREDOC);
        }
    }

    /// Validates that the current lexer position is a safe POSIX context for macro interpolation
    /// and returns the corresponding [`MacroQuoteContext`].
    pub(crate) fn macro_context(&self) -> Result<MacroQuoteContext> {
        if self.flags.contains(LexerFlags::DEPTH_EXCEEDED) {
            return Err(TigError::Command(format!(
                "Command nesting depth exceeds maximum limit ({MAX_LEXER_DEPTH})"
            )));
        }
        if self.flags.contains(LexerFlags::UNESCAPED_DQ_IN_BACKTICK) {
            return Err(TigError::Command(
                "Unescaped double quote inside double-quoted backtick subshell".to_string(),
            ));
        }
        if self.flags.contains(LexerFlags::CASE_IN_CMDSUB) {
            return Err(TigError::Command(
                "Macro expansion is not supported with shell 'case' statements inside command substitutions ($(...)); move 'case' outside $(...)"
                    .to_string(),
            ));
        }
        if self.flags.contains(LexerFlags::AMBIGUOUS_DQ_DOUBLE_DOLLAR) {
            return Err(TigError::Command(
                "Macro expansion is not supported inside double-quoted '$$(...)' or '$${...}' due to shell parser ambiguity"
                    .to_string(),
            ));
        }
        if self.flags.contains(LexerFlags::UNSAFE_ARITH_EXPANSION) {
            return Err(TigError::Command(
                "Macro expansion is not supported with unsafe or ambiguous arithmetic expansion ($((...)))"
                    .to_string(),
            ));
        }
        if self.flags.contains(LexerFlags::HEREDOC)
            || matches!(self.top().quote, FrameQuote::Unquoted { lt_run: 2, .. })
        {
            return Err(TigError::Command(
                "Macro expansion is not supported with shell here-documents (<< / <<-)".to_string(),
            ));
        }
        if self.flags.contains(LexerFlags::AMBIGUOUS_DQ_PARAM_EXP) {
            return Err(TigError::Command(
                "Macro expansion is not supported with single quotes inside double-quoted parameter expansion (\"${...}\") due to shell parser ambiguity"
                    .to_string(),
            ));
        }
        if self
            .flags
            .contains(LexerFlags::AMBIGUOUS_ANSI_C_ESCAPED_QUOTE)
        {
            return Err(TigError::Command(
                "Macro expansion is not supported with escaped single quotes (\\') inside ANSI-C quoting ($'...') due to shell parser ambiguity"
                    .to_string(),
            ));
        }

        for frame in &self.frames {
            if matches!(frame.kind, FrameKind::ArithExpansion { .. }) {
                return Err(TigError::Command(
                    "Macro expansion is not supported inside arithmetic expansion ($((...))); move the macro outside $((...))"
                        .to_string(),
                ));
            }
            if matches!(frame.kind, FrameKind::ParamExpansion { .. }) {
                return Err(TigError::Command(
                    "Macro expansion is not supported inside parameter expansion (${...}); move the macro outside ${...}"
                        .to_string(),
                ));
            }
            if matches!(frame.quote, FrameQuote::Backtick { .. }) {
                return Err(TigError::Command(
                    "Macro expansion is not supported inside backticks (`...`); use $(...) instead"
                        .to_string(),
                ));
            }
        }

        match self.top().quote {
            FrameQuote::Unquoted { dollar: false, .. } => Ok(MacroQuoteContext::Unquoted),
            FrameQuote::Unquoted { dollar: true, .. } => Ok(MacroQuoteContext::UnquotedAfterDollar),
            FrameQuote::SingleQuoted => Ok(MacroQuoteContext::SingleQuoted),
            FrameQuote::DoubleQuoted { .. } => Ok(MacroQuoteContext::DoubleQuoted),
            FrameQuote::AnsiCQuoted => Err(TigError::Command(
                "Macro expansion is not supported inside ANSI-C quoting ($'...')".to_string(),
            )),
            FrameQuote::Backtick { .. } => Err(TigError::Command(
                "Macro expansion is not supported inside backticks (`...`); use $(...) instead"
                    .to_string(),
            )),
            FrameQuote::Comment => Err(TigError::Command(
                "Macro expansion is not supported inside shell comments".to_string(),
            )),
        }
    }

    fn push_frame(&mut self, kind: FrameKind) {
        if self.frames.len() >= MAX_LEXER_DEPTH {
            self.flags.set(LexerFlags::DEPTH_EXCEEDED);
            return;
        }
        self.frames.push(LexFrame::new(kind));
    }

    fn step(&mut self, ch: char) {
        if self.top().escaped {
            self.top_mut().escaped = false;
            match self.top().quote {
                FrameQuote::Unquoted {
                    cmd_pos, lt_run, ..
                } => {
                    if ch == '\n' {
                        // POSIX line continuation: `\<newline>` is deleted before tokenization,
                        // preserving pending `$`, word_start, cmd_pos, lt_run, CommandSub
                        // `just_opened`, ArithExpansion `closing_first_paren`, and in-progress
                        // keywords.
                        return;
                    }
                    if lt_run == 2 {
                        self.flags.set(LexerFlags::HEREDOC);
                    }
                    let mut unsafe_arith = false;
                    let frame = self.top_mut();
                    match &mut frame.kind {
                        FrameKind::CommandSub { just_opened, .. } => {
                            *just_opened = false;
                        }
                        FrameKind::ArithExpansion {
                            closing_first_paren,
                            ..
                        } => {
                            if *closing_first_paren || matches!(ch, '\'' | '"') {
                                unsafe_arith = true;
                            }
                            *closing_first_paren = false;
                        }
                        FrameKind::Root | FrameKind::ParamExpansion { .. } => {}
                    }
                    frame.quote = FrameQuote::Unquoted {
                        word_start: false,
                        cmd_pos,
                        dollar: false,
                        lt_run: 0,
                        after_open_paren: false,
                    };
                    frame.mark_non_keyword_word(cmd_pos);
                    if unsafe_arith {
                        self.flags.set(LexerFlags::UNSAFE_ARITH_EXPANSION);
                    }
                }
                FrameQuote::DoubleQuoted { .. } => {
                    if ch == '\n' {
                        // POSIX line continuation inside double quotes: `\<newline>` is deleted
                        // before tokenization, preserving pending `$`, `$$`, and `prev_single_quote`.
                        return;
                    }
                    self.top_mut().quote = FrameQuote::DoubleQuoted {
                        dollar: false,
                        after_double_dollar: false,
                        prev_single_quote: ch == '\'',
                    };
                }
                FrameQuote::AnsiCQuoted => {
                    if ch == '\'' {
                        self.flags.set(LexerFlags::AMBIGUOUS_ANSI_C_ESCAPED_QUOTE);
                    }
                }
                FrameQuote::Backtick { double_quoted, .. } => {
                    if let Some(buf) = self.active_backtick.as_mut() {
                        let strip_bs = if double_quoted {
                            matches!(ch, '\\' | '$' | '`' | '"')
                        } else {
                            matches!(ch, '\\' | '$' | '`')
                        };
                        if !strip_bs {
                            buf.push('\\');
                        }
                        buf.push(ch);
                    }
                }
                FrameQuote::SingleQuoted | FrameQuote::Comment => {
                    unreachable!("single quotes and comments never set escaped = true")
                }
            }
            return;
        }

        let top_kind = self.top().kind;
        let top_quote = self.top().quote;

        match top_quote {
            FrameQuote::Comment => {
                if ch == '\n' {
                    let frame = self.top_mut();
                    frame.quote = FrameQuote::Unquoted {
                        word_start: true,
                        cmd_pos: true,
                        dollar: false,
                        lt_run: 0,
                        after_open_paren: false,
                    };
                    frame.word_len = 0;
                    frame.word_overflow = false;
                    frame.word_started_at_cmd_pos = true;
                    frame.cmd_prefix = CmdPrefix::None;
                }
            }
            FrameQuote::SingleQuoted => {
                if ch == '\'' {
                    let frame = self.top_mut();
                    frame.quote = FrameQuote::Unquoted {
                        word_start: false,
                        cmd_pos: frame.word_started_at_cmd_pos,
                        dollar: false,
                        lt_run: 0,
                        after_open_paren: false,
                    };
                }
            }
            FrameQuote::AnsiCQuoted => match ch {
                '\\' => self.top_mut().escaped = true,
                '\'' => {
                    let frame = self.top_mut();
                    frame.quote = FrameQuote::Unquoted {
                        word_start: false,
                        cmd_pos: frame.word_started_at_cmd_pos,
                        dollar: false,
                        lt_run: 0,
                        after_open_paren: false,
                    };
                }
                _ => {}
            },
            FrameQuote::Backtick {
                double_quoted,
                return_to_double_quoted,
            } => match ch {
                '\\' => self.top_mut().escaped = true,
                '`' => {
                    if let Some(buf) = self.active_backtick.take() {
                        self.completed_backticks.push((buf, double_quoted));
                    }
                    let frame = self.top_mut();
                    frame.quote = if return_to_double_quoted {
                        FrameQuote::DoubleQuoted {
                            dollar: false,
                            after_double_dollar: false,
                            prev_single_quote: false,
                        }
                    } else {
                        FrameQuote::Unquoted {
                            word_start: false,
                            cmd_pos: frame.word_started_at_cmd_pos,
                            dollar: false,
                            lt_run: 0,
                            after_open_paren: false,
                        }
                    };
                }
                '"' if double_quoted => {
                    self.flags.set(LexerFlags::UNESCAPED_DQ_IN_BACKTICK);
                    let _ = self.active_backtick.take();
                    self.top_mut().quote = FrameQuote::Unquoted {
                        word_start: false,
                        cmd_pos: false,
                        dollar: false,
                        lt_run: 0,
                        after_open_paren: false,
                    };
                }
                _ => {
                    if let Some(buf) = self.active_backtick.as_mut() {
                        buf.push(ch);
                    }
                }
            },
            FrameQuote::DoubleQuoted {
                dollar,
                after_double_dollar,
                prev_single_quote,
            } => {
                if dollar {
                    match ch {
                        '(' => {
                            if prev_single_quote {
                                self.flags.set(LexerFlags::UNSAFE_DQ_SUBSHELL);
                            }
                            self.top_mut().quote = FrameQuote::DoubleQuoted {
                                dollar: false,
                                after_double_dollar: false,
                                prev_single_quote: false,
                            };
                            self.push_frame(FrameKind::CommandSub {
                                paren_depth: 0,
                                just_opened: true,
                            });
                            return;
                        }
                        '{' => {
                            self.top_mut().quote = FrameQuote::DoubleQuoted {
                                dollar: false,
                                after_double_dollar: false,
                                prev_single_quote: false,
                            };
                            self.push_frame(FrameKind::ParamExpansion {
                                double_quoted: true,
                            });
                            return;
                        }
                        '[' => {
                            // Legacy Bash `$[...]` arithmetic expansion inside `"..."`.
                            self.top_mut().quote = FrameQuote::DoubleQuoted {
                                dollar: false,
                                after_double_dollar: false,
                                prev_single_quote: false,
                            };
                            self.flags.set(LexerFlags::UNSAFE_ARITH_EXPANSION);
                            return;
                        }
                        '\\' => {
                            // Preserve `dollar`/`prev_single_quote` in case `\n` follows (POSIX line continuation).
                            self.top_mut().escaped = true;
                            return;
                        }
                        '"' => {
                            let frame = self.top_mut();
                            frame.quote = FrameQuote::Unquoted {
                                word_start: false,
                                cmd_pos: frame.word_started_at_cmd_pos,
                                dollar: false,
                                lt_run: 0,
                                after_open_paren: false,
                            };
                            return;
                        }
                        '$' => {
                            // `$$` completes the POSIX PID special parameter.
                            self.top_mut().quote = FrameQuote::DoubleQuoted {
                                dollar: false,
                                after_double_dollar: true,
                                prev_single_quote: false,
                            };
                            return;
                        }
                        '`' => {
                            if prev_single_quote {
                                self.flags.set(LexerFlags::UNSAFE_DQ_SUBSHELL);
                            }
                            self.top_mut().quote = FrameQuote::Backtick {
                                double_quoted: true,
                                return_to_double_quoted: true,
                            };
                            self.active_backtick = Some(String::new());
                            return;
                        }
                        _ => {
                            self.top_mut().quote = FrameQuote::DoubleQuoted {
                                dollar: false,
                                after_double_dollar: false,
                                prev_single_quote: ch == '\'',
                            };
                            return;
                        }
                    }
                }

                if after_double_dollar && matches!(ch, '(' | '{' | '[') {
                    self.flags.set(LexerFlags::AMBIGUOUS_DQ_DOUBLE_DOLLAR);
                }

                match ch {
                    '\\' => {
                        // Preserve `after_double_dollar`/`prev_single_quote` in case `\n` follows.
                        self.top_mut().escaped = true;
                    }
                    '"' => {
                        let frame = self.top_mut();
                        frame.quote = FrameQuote::Unquoted {
                            word_start: false,
                            cmd_pos: frame.word_started_at_cmd_pos,
                            dollar: false,
                            lt_run: 0,
                            after_open_paren: false,
                        };
                    }
                    '$' => {
                        self.top_mut().quote = FrameQuote::DoubleQuoted {
                            dollar: true,
                            after_double_dollar: false,
                            prev_single_quote,
                        };
                    }
                    '`' => {
                        if prev_single_quote {
                            self.flags.set(LexerFlags::UNSAFE_DQ_SUBSHELL);
                        }
                        self.top_mut().quote = FrameQuote::Backtick {
                            double_quoted: true,
                            return_to_double_quoted: true,
                        };
                        self.active_backtick = Some(String::new());
                    }
                    '\'' => {
                        self.top_mut().quote = FrameQuote::DoubleQuoted {
                            dollar: false,
                            after_double_dollar: false,
                            prev_single_quote: true,
                        };
                    }
                    _ => {
                        self.top_mut().quote = FrameQuote::DoubleQuoted {
                            dollar: false,
                            after_double_dollar: false,
                            prev_single_quote: false,
                        };
                    }
                }
            }
            FrameQuote::Unquoted {
                word_start,
                cmd_pos,
                dollar,
                lt_run,
                after_open_paren,
            } => {
                if dollar {
                    match ch {
                        '(' => {
                            let frame = self.top_mut();
                            frame.quote = FrameQuote::Unquoted {
                                word_start: false,
                                cmd_pos,
                                dollar: false,
                                lt_run: 0,
                                after_open_paren: false,
                            };
                            frame.mark_non_keyword_word(cmd_pos);
                            self.push_frame(FrameKind::CommandSub {
                                paren_depth: 0,
                                just_opened: true,
                            });
                            return;
                        }
                        '{' => {
                            let frame = self.top_mut();
                            frame.quote = FrameQuote::Unquoted {
                                word_start: false,
                                cmd_pos,
                                dollar: false,
                                lt_run: 0,
                                after_open_paren: false,
                            };
                            frame.mark_non_keyword_word(cmd_pos);
                            let double_quoted = matches!(
                                top_kind,
                                FrameKind::ParamExpansion {
                                    double_quoted: true
                                } | FrameKind::ArithExpansion { .. }
                            );
                            self.push_frame(FrameKind::ParamExpansion { double_quoted });
                            return;
                        }
                        '[' => {
                            // Legacy Bash `$[...]` arithmetic expansion.
                            let frame = self.top_mut();
                            frame.mark_non_keyword_word(cmd_pos);
                            frame.quote = FrameQuote::Unquoted {
                                word_start: false,
                                cmd_pos,
                                dollar: false,
                                lt_run: 0,
                                after_open_paren: false,
                            };
                            self.flags.set(LexerFlags::UNSAFE_ARITH_EXPANSION);
                            return;
                        }
                        '\'' => {
                            let frame = self.top_mut();
                            frame.mark_non_keyword_word(cmd_pos);
                            match top_kind {
                                FrameKind::ArithExpansion { .. } => {
                                    frame.quote = FrameQuote::Unquoted {
                                        word_start: false,
                                        cmd_pos,
                                        dollar: false,
                                        lt_run: 0,
                                        after_open_paren: false,
                                    };
                                    self.flags.set(LexerFlags::UNSAFE_ARITH_EXPANSION);
                                }
                                FrameKind::ParamExpansion {
                                    double_quoted: true,
                                } => {
                                    frame.quote = FrameQuote::Unquoted {
                                        word_start: false,
                                        cmd_pos,
                                        dollar: false,
                                        lt_run: 0,
                                        after_open_paren: false,
                                    };
                                    self.flags.set(LexerFlags::AMBIGUOUS_DQ_PARAM_EXP);
                                }
                                _ => {
                                    frame.quote = FrameQuote::AnsiCQuoted;
                                }
                            }
                            return;
                        }
                        '"' => {
                            let frame = self.top_mut();
                            frame.mark_non_keyword_word(cmd_pos);
                            if matches!(top_kind, FrameKind::ArithExpansion { .. }) {
                                frame.quote = FrameQuote::Unquoted {
                                    word_start: false,
                                    cmd_pos,
                                    dollar: false,
                                    lt_run: 0,
                                    after_open_paren: false,
                                };
                                self.flags.set(LexerFlags::UNSAFE_ARITH_EXPANSION);
                            } else {
                                frame.quote = FrameQuote::DoubleQuoted {
                                    dollar: false,
                                    after_double_dollar: false,
                                    prev_single_quote: false,
                                };
                            }
                            return;
                        }
                        '\\' => {
                            // Preserve `dollar` in case `\n` follows (`$\<newline>(...)` line continuation).
                            self.top_mut().escaped = true;
                            return;
                        }
                        '$' => {
                            // `$$` completes the POSIX PID special parameter.
                            let frame = self.top_mut();
                            frame.mark_non_keyword_word(cmd_pos);
                            frame.quote = FrameQuote::Unquoted {
                                word_start: false,
                                cmd_pos,
                                dollar: false,
                                lt_run: 0,
                                after_open_paren: false,
                            };
                            return;
                        }
                        '`' => {
                            let frame = self.top_mut();
                            frame.mark_non_keyword_word(cmd_pos);
                            let double_quoted = matches!(
                                top_kind,
                                FrameKind::ArithExpansion { .. }
                                    | FrameKind::ParamExpansion {
                                        double_quoted: true
                                    }
                            );
                            frame.quote = FrameQuote::Backtick {
                                double_quoted,
                                return_to_double_quoted: false,
                            };
                            self.active_backtick = Some(String::new());
                            return;
                        }
                        _ => {
                            let frame = self.top_mut();
                            frame.mark_non_keyword_word(cmd_pos);
                            frame.quote = FrameQuote::Unquoted {
                                word_start: false,
                                cmd_pos,
                                dollar: false,
                                lt_run: 0,
                                after_open_paren: false,
                            };
                            // Fall through to handle `ch` (e.g., whitespace, `)`, `}`, `<` after `$`).
                        }
                    }
                }

                // Re-read after clearing `dollar` if we fell through.
                let (cur_word_start, cur_cmd_pos, cur_lt_run, cur_after_open_paren) =
                    match self.top().quote {
                        FrameQuote::Unquoted {
                            word_start,
                            cmd_pos,
                            lt_run,
                            after_open_paren,
                            ..
                        } => (word_start, cmd_pos, lt_run, after_open_paren),
                        _ => (word_start, cmd_pos, lt_run, after_open_paren),
                    };

                // Immediately after `$(`, a second `(` transitions into arithmetic expansion `$((...))`.
                if let FrameKind::CommandSub {
                    just_opened: true, ..
                } = top_kind
                {
                    match ch {
                        '\\' => {
                            // Preserve `just_opened` in case `\n` follows (`$(\<newline>(...))`).
                            self.top_mut().escaped = true;
                            return;
                        }
                        '(' => {
                            let frame = self.top_mut();
                            frame.kind = FrameKind::ArithExpansion {
                                paren_depth: 0,
                                closing_first_paren: false,
                            };
                            frame.quote = FrameQuote::Unquoted {
                                word_start: true,
                                cmd_pos: false,
                                dollar: false,
                                lt_run: 0,
                                after_open_paren: false,
                            };
                            return;
                        }
                        _ => {
                            if let FrameKind::CommandSub { just_opened, .. } =
                                &mut self.top_mut().kind
                            {
                                *just_opened = false;
                            }
                        }
                    }
                }

                // Immediately after the first closing `)` of `$((...))`, expect the second `)`.
                if let FrameKind::ArithExpansion {
                    closing_first_paren: true,
                    ..
                } = top_kind
                {
                    match ch {
                        '\\' => {
                            // Preserve `closing_first_paren` in case `\n` follows (`$((1)\<newline>)`).
                            self.top_mut().escaped = true;
                            return;
                        }
                        ')' => {
                            self.frames.pop();
                            return;
                        }
                        _ => {
                            // Any non-`)` after the first `)` at depth 0 triggers cross-shell
                            // arithmetic-to-subshell fallback ambiguity (e.g. `$((cmd); cmd)`).
                            self.flags.set(LexerFlags::UNSAFE_ARITH_EXPANSION);
                            if let FrameKind::ArithExpansion {
                                closing_first_paren,
                                ..
                            } = &mut self.top_mut().kind
                            {
                                *closing_first_paren = false;
                            }
                        }
                    }
                }

                if ch == '\\' {
                    // Preserve `word_buf`/`word_start`/`cmd_pos`/`lt_run`/`after_open_paren`
                    // in case `\n` follows (POSIX line continuation).
                    self.top_mut().escaped = true;
                    return;
                }

                // Track consecutive `<` operators in `Root` and `CommandSub` to detect here-documents
                // (`<<` / `<<-`) while permitting single `<` redirections and Bash `<<<` here-strings.
                let track_heredoc =
                    matches!(top_kind, FrameKind::Root | FrameKind::CommandSub { .. });
                if track_heredoc && ch == '<' {
                    let (next_cmd_pos, saw_case) = self.top_mut().finish_word('<');
                    if saw_case {
                        self.flags.set(LexerFlags::CASE_IN_CMDSUB);
                    }
                    let next_lt_run = cur_lt_run.saturating_add(1).min(4);
                    if next_lt_run >= 4 {
                        self.flags.set(LexerFlags::HEREDOC);
                    }
                    self.top_mut().quote = FrameQuote::Unquoted {
                        word_start: true,
                        cmd_pos: next_cmd_pos,
                        dollar: false,
                        lt_run: next_lt_run,
                        after_open_paren: false,
                    };
                    return;
                }
                if cur_lt_run == 2 {
                    self.flags.set(LexerFlags::HEREDOC);
                }
                if cur_lt_run != 0
                    && let FrameQuote::Unquoted { lt_run, .. } = &mut self.top_mut().quote
                {
                    *lt_run = 0;
                }

                // Parameter expansion closes on the first unquoted `}`.
                if matches!(top_kind, FrameKind::ParamExpansion { .. }) && ch == '}' {
                    self.frames.pop();
                    return;
                }

                // Comments start on `#` at word start in `Root` and `CommandSub`; inside
                // arithmetic expansion/commands, `#` at word start triggers cross-shell comment
                // vs. arithmetic-syntax divergence (while base-N `16#ff` has `cur_word_start == false`).
                if ch == '#' && cur_word_start {
                    match top_kind {
                        FrameKind::Root | FrameKind::CommandSub { .. } => {
                            self.top_mut().quote = FrameQuote::Comment;
                            return;
                        }
                        FrameKind::ArithExpansion { .. } => {
                            self.flags.set(LexerFlags::UNSAFE_ARITH_EXPANSION);
                            return;
                        }
                        FrameKind::ParamExpansion { .. } => {}
                    }
                }

                match ch {
                    '\'' => {
                        let frame = self.top_mut();
                        frame.mark_non_keyword_word(cur_cmd_pos);
                        match top_kind {
                            FrameKind::ArithExpansion { .. } => {
                                frame.quote = FrameQuote::Unquoted {
                                    word_start: false,
                                    cmd_pos: cur_cmd_pos,
                                    dollar: false,
                                    lt_run: 0,
                                    after_open_paren: false,
                                };
                                self.flags.set(LexerFlags::UNSAFE_ARITH_EXPANSION);
                            }
                            FrameKind::ParamExpansion {
                                double_quoted: true,
                            } => {
                                frame.quote = FrameQuote::Unquoted {
                                    word_start: false,
                                    cmd_pos: cur_cmd_pos,
                                    dollar: false,
                                    lt_run: 0,
                                    after_open_paren: false,
                                };
                                self.flags.set(LexerFlags::AMBIGUOUS_DQ_PARAM_EXP);
                            }
                            _ => {
                                frame.quote = FrameQuote::SingleQuoted;
                            }
                        }
                    }
                    '"' => {
                        let frame = self.top_mut();
                        frame.mark_non_keyword_word(cur_cmd_pos);
                        if matches!(top_kind, FrameKind::ArithExpansion { .. }) {
                            frame.quote = FrameQuote::Unquoted {
                                word_start: false,
                                cmd_pos: cur_cmd_pos,
                                dollar: false,
                                lt_run: 0,
                                after_open_paren: false,
                            };
                            self.flags.set(LexerFlags::UNSAFE_ARITH_EXPANSION);
                        } else {
                            frame.quote = FrameQuote::DoubleQuoted {
                                dollar: false,
                                after_double_dollar: false,
                                prev_single_quote: false,
                            };
                        }
                    }
                    '$' => {
                        let frame = self.top_mut();
                        frame.mark_non_keyword_word(cur_cmd_pos);
                        frame.quote = FrameQuote::Unquoted {
                            word_start: false,
                            cmd_pos: cur_cmd_pos,
                            dollar: true,
                            lt_run: 0,
                            after_open_paren: false,
                        };
                    }
                    '`' => {
                        let frame = self.top_mut();
                        frame.mark_non_keyword_word(cur_cmd_pos);
                        let double_quoted = matches!(
                            top_kind,
                            FrameKind::ArithExpansion { .. }
                                | FrameKind::ParamExpansion {
                                    double_quoted: true
                                }
                        );
                        frame.quote = FrameQuote::Backtick {
                            double_quoted,
                            return_to_double_quoted: false,
                        };
                        self.active_backtick = Some(String::new());
                    }
                    '(' => {
                        if cur_after_open_paren
                            && matches!(top_kind, FrameKind::Root | FrameKind::CommandSub { .. })
                        {
                            if let FrameKind::CommandSub { paren_depth, .. } =
                                &mut self.top_mut().kind
                            {
                                *paren_depth = paren_depth.saturating_sub(1);
                            }
                            self.top_mut().quote = FrameQuote::Unquoted {
                                word_start: true,
                                cmd_pos: true,
                                dollar: false,
                                lt_run: 0,
                                after_open_paren: false,
                            };
                            self.push_frame(FrameKind::ArithExpansion {
                                paren_depth: 0,
                                closing_first_paren: false,
                            });
                            return;
                        }
                        let (next_cmd_pos, saw_case) = self.top_mut().finish_word('(');
                        if saw_case {
                            self.flags.set(LexerFlags::CASE_IN_CMDSUB);
                        }
                        match &mut self.top_mut().kind {
                            FrameKind::CommandSub { paren_depth, .. }
                            | FrameKind::ArithExpansion { paren_depth, .. } => {
                                if *paren_depth >= MAX_LEXER_DEPTH {
                                    self.flags.set(LexerFlags::DEPTH_EXCEEDED);
                                } else {
                                    *paren_depth += 1;
                                }
                            }
                            FrameKind::Root | FrameKind::ParamExpansion { .. } => {}
                        }
                        self.top_mut().quote = FrameQuote::Unquoted {
                            word_start: true,
                            cmd_pos: next_cmd_pos,
                            dollar: false,
                            lt_run: 0,
                            after_open_paren: matches!(
                                top_kind,
                                FrameKind::Root | FrameKind::CommandSub { .. }
                            ),
                        };
                    }
                    ')' => {
                        let (next_cmd_pos, saw_case) = self.top_mut().finish_word(')');
                        if saw_case {
                            self.flags.set(LexerFlags::CASE_IN_CMDSUB);
                        }
                        match self.top().kind {
                            FrameKind::CommandSub { paren_depth, .. } => {
                                if paren_depth > 0 {
                                    if let FrameKind::CommandSub {
                                        paren_depth: pd, ..
                                    } = &mut self.top_mut().kind
                                    {
                                        *pd -= 1;
                                    }
                                    self.top_mut().quote = FrameQuote::Unquoted {
                                        word_start: true,
                                        cmd_pos: next_cmd_pos,
                                        dollar: false,
                                        lt_run: 0,
                                        after_open_paren: false,
                                    };
                                } else {
                                    self.frames.pop();
                                }
                            }
                            FrameKind::ArithExpansion { paren_depth, .. } => {
                                if paren_depth > 0 {
                                    if let FrameKind::ArithExpansion {
                                        paren_depth: pd, ..
                                    } = &mut self.top_mut().kind
                                    {
                                        *pd -= 1;
                                    }
                                } else if let FrameKind::ArithExpansion {
                                    closing_first_paren,
                                    ..
                                } = &mut self.top_mut().kind
                                {
                                    *closing_first_paren = true;
                                }
                                self.top_mut().quote = FrameQuote::Unquoted {
                                    word_start: true,
                                    cmd_pos: next_cmd_pos,
                                    dollar: false,
                                    lt_run: 0,
                                    after_open_paren: false,
                                };
                            }
                            FrameKind::Root | FrameKind::ParamExpansion { .. } => {
                                self.top_mut().quote = FrameQuote::Unquoted {
                                    word_start: true,
                                    cmd_pos: next_cmd_pos,
                                    dollar: false,
                                    lt_run: 0,
                                    after_open_paren: false,
                                };
                            }
                        }
                    }
                    ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' => {
                        let (next_cmd_pos, saw_case) = self.top_mut().finish_word(ch);
                        if saw_case {
                            self.flags.set(LexerFlags::CASE_IN_CMDSUB);
                        }
                        self.top_mut().quote = FrameQuote::Unquoted {
                            word_start: true,
                            cmd_pos: next_cmd_pos,
                            dollar: false,
                            lt_run: 0,
                            after_open_paren: false,
                        };
                    }
                    _ => {
                        let frame = self.top_mut();
                        frame.push_word_char(ch, cur_cmd_pos);
                        frame.quote = FrameQuote::Unquoted {
                            word_start: false,
                            cmd_pos: cur_cmd_pos,
                            dollar: false,
                            lt_run: 0,
                            after_open_paren: false,
                        };
                    }
                }
            }
        }
    }
}

fn neutralize_trailing_backslashes(result: &mut String) {
    let trailing_backslashes = result.chars().rev().take_while(|&c| c == '\\').count();
    if trailing_backslashes % 2 == 1 {
        result.push('\\');
    }
}

/// Appends a shell-quoted value into `result`, safely adapting to the active [`MacroQuoteContext`]
/// so that single quotes are never interpreted literally inside double quotes (`"..."`),
/// never prematurely terminate single-quoted templates (`'...'`), never form ANSI-C `$'...'`
/// strings after `$`, and never have their opening quote escaped by a trailing backslash (`\`).
pub(crate) fn append_quoted_in_context(result: &mut String, val: &str, ctx: MacroQuoteContext) {
    let quoted = shell_quote(val);
    match ctx {
        MacroQuoteContext::Unquoted => {
            neutralize_trailing_backslashes(result);
            result.push_str(&quoted);
        }
        MacroQuoteContext::UnquotedAfterDollar => {
            // Escape the trailing literal `$` as `\$` (stripping any trailing `\<newline>`
            // continuations between `$` and the macro) so neither ANSI-C `$'...'` nor
            // Bash locale-translation `$""` is formed, preserving the literal `$` across
            // both Bash and Dash.
            while result.ends_with("\\\n") {
                result.truncate(result.len() - 2);
            }
            if result.ends_with('$') {
                result.pop();
                result.push_str("\\$");
            } else {
                neutralize_trailing_backslashes(result);
            }
            result.push_str(&quoted);
        }
        MacroQuoteContext::DoubleQuoted => {
            // Ensure an odd number of trailing backslashes in `result` does not escape our closing `"`
            neutralize_trailing_backslashes(result);
            result.push('"');
            result.push_str(&quoted);
            result.push('"');
        }
        MacroQuoteContext::SingleQuoted => {
            result.push('\'');
            result.push_str(&quoted);
            result.push('\'');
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
/// - Single-quoted, double-quoted, and ANSI-C (`$'...'`) strings are properly closed.
/// - Command substitutions (`$(...)` and `` `...` ``) and parameter expansions (`${...}`)
///   are properly closed, bounded in nesting depth, and recursively valid.
/// - Trailing backslashes are not left dangling.
pub fn verify_shell_safety(cmd: &str) -> Result<()> {
    verify_shell_safety_depth(cmd, 0)
}

fn verify_shell_safety_depth(cmd: &str, depth: usize) -> Result<()> {
    if depth > MAX_LEXER_DEPTH {
        return Err(TigError::Command(format!(
            "Command nesting depth exceeds maximum limit ({MAX_LEXER_DEPTH})"
        )));
    }
    verify_no_control_chars(cmd)?;

    let mut lexer = ShellLexer::new();
    for ch in cmd.chars() {
        lexer.step(ch);
    }

    if lexer.flags.contains(LexerFlags::DEPTH_EXCEEDED) {
        return Err(TigError::Command(format!(
            "Command nesting depth exceeds maximum limit ({MAX_LEXER_DEPTH})"
        )));
    }
    if lexer.flags.contains(LexerFlags::UNESCAPED_DQ_IN_BACKTICK) {
        return Err(TigError::Command(
            "Unescaped double quote inside double-quoted backtick subshell".to_string(),
        ));
    }
    if lexer.flags.contains(LexerFlags::UNSAFE_DQ_SUBSHELL) {
        return Err(TigError::Command(
            "Subshell contains unsafe double-quoted command substitution".to_string(),
        ));
    }
    if lexer.flags.contains(LexerFlags::CASE_IN_CMDSUB) {
        return Err(TigError::Command(
            "Shell 'case' statements inside command substitutions ($(...)) are not portable across POSIX shells; move 'case' outside $(...)"
                .to_string(),
        ));
    }
    if lexer.flags.contains(LexerFlags::AMBIGUOUS_DQ_DOUBLE_DOLLAR) {
        return Err(TigError::Command(
            "Double-quoted '$$(...)', '$${...}', or '$$[...]' is ambiguous across POSIX shells"
                .to_string(),
        ));
    }
    if lexer.flags.contains(LexerFlags::UNSAFE_ARITH_EXPANSION) {
        return Err(TigError::Command(
            "Arithmetic expansion ($((...))) contains unsafe quotes or ambiguous closing syntax"
                .to_string(),
        ));
    }
    if lexer.flags.contains(LexerFlags::HEREDOC)
        || matches!(lexer.top().quote, FrameQuote::Unquoted { lt_run: 2, .. })
    {
        return Err(TigError::Command(
            "Shell here-documents (<< / <<-) are not supported in verified shell commands"
                .to_string(),
        ));
    }
    if lexer.flags.contains(LexerFlags::AMBIGUOUS_DQ_PARAM_EXP) {
        return Err(TigError::Command(
            "Single quotes inside double-quoted parameter expansion (\"${...}\") are not portable across POSIX shells"
                .to_string(),
        ));
    }
    if lexer
        .flags
        .contains(LexerFlags::AMBIGUOUS_ANSI_C_ESCAPED_QUOTE)
    {
        return Err(TigError::Command(
            "Escaped single quotes (\\') inside ANSI-C quoting ($'...') are not portable across POSIX shells"
                .to_string(),
        ));
    }

    let top = lexer.top();
    let valid_end_quote = matches!(top.quote, FrameQuote::Unquoted { .. } | FrameQuote::Comment);
    if lexer.frames.len() != 1 || top.escaped || !valid_end_quote {
        return Err(TigError::Command(
            "Command contains unbalanced quotes, unclosed subshell, or trailing backslash"
                .to_string(),
        ));
    }

    for (bt_cmd, double_quoted) in lexer.completed_backticks {
        if verify_shell_safety_depth(&bt_cmd, depth + 1).is_err() {
            let msg = if double_quoted {
                "Double-quoted backtick subshell contains unbalanced quotes, unclosed subshell, or trailing backslash"
            } else {
                "Backtick subshell contains unbalanced quotes, unclosed subshell, or trailing backslash"
            };
            return Err(TigError::Command(msg.to_string()));
        }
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
    fn test_quote_state_machine_and_subshell_execution() {
        let payloads = ["a'b\"c$(id)`id`$VAR\\end", "$(id)", "`id`"];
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
            "printf '%s' \"$(printf '%s' \"%(branch)\")\"",
            "# don't break quoting\nprintf '%s' %(branch)",
        ];

        for payload in payloads {
            let ctx = MacroContext {
                branch: Some(payload.to_string()),
                ..Default::default()
            };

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
    }

    #[test]
    fn test_stale_dollar_state_cleared_across_macro_interpolation() {
        let ctx = MacroContext {
            branch: Some("x".to_string()),
            file: Some("$(echo INJECTED_RCE)".to_string()),
            ..Default::default()
        };

        for tmpl in [
            "printf '%s' \"$%(branch)(%(file))\"",
            "printf '%s' \"$(printf '%s' \"$%(branch)(%(file))\")\"",
        ] {
            let expanded = ctx.expand(tmpl, |_| None).expect("expand must succeed");
            assert!(
                verify_shell_safety(&expanded).is_ok(),
                "verify_shell_safety rejected `{expanded}`"
            );
            let out = std::process::Command::new("sh")
                .args(["-c", &expanded])
                .output()
                .expect("sh execution");
            assert!(out.status.success());
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert_eq!(stdout, "$x($(echo INJECTED_RCE))");
        }
    }

    #[test]
    fn test_exotic_posix_contexts_fail_closed_for_macros() {
        let ctx = MacroContext {
            branch: Some("$(echo INJECTED_RCE)'".to_string()),
            ..Default::default()
        };

        let rejected_templates = [
            // Legacy backticks (all inner quote & backslash-reduction variants)
            "echo `printf '%s' %(branch)`",
            "echo `echo foo\\%(branch)`",
            "echo `echo \\\\' %(branch) \\\\'`",
            "echo `echo 'foo\\' %(branch) 'end'`",
            "echo \"`printf '%s' %(branch)`\"",
            "echo $(printf '%s' `printf '%s' %(branch)`)",
            // Parameter expansion `${...}` (both double-quoted and unquoted)
            "printf '%s' \"${X:-%(branch)}\"",
            "printf '%s' ${X:-%(branch)}",
            "printf '%s' \"${X:-$(echo %(branch))}\"",
            // ANSI-C `$'...'` quoting
            "printf '%s' $'a\\' %(branch) \\''",
            "printf '%s' $'%(branch)'",
            // Shell `#` comment (newline in macro value could escape comment)
            "# comment %(branch)",
            "echo ok # comment %(branch)",
            // `case` statements inside `$(...)` — including post-`esac`, post-`$(...)` quote desync,
            // nested subshells (Linux `dash`/Bash 5 desync), command-position keywords, and line continuations.
            "echo \"$(case a in a) printf '%s' \"%(branch)\";; esac)\"",
            "echo \"$(if true; then case a in a) echo %(branch);; esac; fi)\"",
            "printf '%s' \"$(case a in a) printf x;; esac; printf '%s' %(branch))\"",
            "printf '%s' \"$(case a in (a) printf x;; esac; printf '%s' %(branch))\"",
            "echo \"$(case a in a) printf '\"';; esac)\" %(branch)",
            "printf '%s' \"$( (case a in a) printf x;; esac) ; printf '%s' %(branch) )\"",
            "echo \"$(if case a in a) true;; esac; then printf '%s' %(branch); fi)\"",
            "echo \"$(while case a in a) false;; esac; do printf '%s' %(branch); done)\"",
            "echo \"$(until case a in a) true;; esac; do printf '%s' %(branch); done)\"",
            "echo \"$(f() case a in a) printf x;; esac; printf '%s' %(branch))\"",
            "echo \"$(ca\\\nse a in a) printf x;; esac; printf '%s' %(branch))\"",
            "echo \"$\\\n(case a in a) printf x;; esac; printf '%s' %(branch))\"",
        ];

        for tmpl in rejected_templates {
            let err = ctx.expand(tmpl, |_| None).expect_err(&format!(
                "template `{tmpl}` MUST fail closed during macro expansion"
            ));
            assert!(
                matches!(err, TigError::Command(_)),
                "expected TigError::Command for `{tmpl}`, got {err:?}"
            );
        }

        // Meanwhile, `echo case` (not in command position) inside `$(...)` still works cleanly.
        let safe_expanded = ctx
            .expand("printf '%s' \"$(printf '%s' case %(branch))\"", |_| None)
            .expect("non-keyword 'case' argument must remain allowed");
        assert!(verify_shell_safety(&safe_expanded).is_ok());

        // Escaped `\'` inside `$'...'` flips single-quote parity on `/bin/sh` (`dash`) and MUST
        // fail closed, while portable ANSI-C literals without `\'` remain allowed.
        let ansi_c_err = ctx
            .expand("printf '%s' $'a\\'' %(branch)", |_| None)
            .expect_err("escaped single quote inside ANSI-C string must fail closed");
        assert!(matches!(ansi_c_err, TigError::Command(_)));
        for portable_ansi_c in [
            "printf '%s' $'a\\n' %(branch)",
            "printf '%s' $'a\\\\' %(branch)",
        ] {
            let expanded = ctx
                .expand(portable_ansi_c, |_| None)
                .expect("macro after portable ANSI-C string must succeed");
            assert!(verify_shell_safety(&expanded).is_ok());
        }
    }

    #[test]
    fn test_quote_state_edge_transitions_and_verify_shell_safety_errors() {
        let mut lexer = ShellLexer::new();
        lexer.advance("$\\a$'x\\n'$\"y\"$$$`echo hi`$( (echo a) )${#VAR}");
        assert_eq!(lexer.macro_context().unwrap(), MacroQuoteContext::Unquoted);

        let mut lexer_ansi_c_esc = ShellLexer::new();
        lexer_ansi_c_esc.advance("$'x\\''");
        assert!(matches!(
            lexer_ansi_c_esc.macro_context(),
            Err(TigError::Command(_))
        ));

        let mut lexer_dq = ShellLexer::new();
        lexer_dq.advance("\"$\\a$\"\"$$\"\"$`echo hi`\"\"${X:-\"nested\"}\"");
        assert_eq!(
            lexer_dq.macro_context().unwrap(),
            MacroQuoteContext::Unquoted
        );

        // Trailing backslash neutralization
        let mut buf = String::from("echo \\");
        append_quoted_in_context(&mut buf, "val", MacroQuoteContext::Unquoted);
        assert_eq!(buf, "echo \\\\'val'");

        // Error branches in verify_shell_safety
        assert!(verify_shell_safety("echo `unclosed 'quote`").is_err());
        assert!(verify_shell_safety("echo `echo $(unclosed`").is_err());
        assert!(verify_shell_safety("echo \"`unclosed 'quote`\"").is_err());
        assert!(verify_shell_safety("echo \"`unescaped \" quote`\"").is_err());
        assert!(verify_shell_safety("echo $(echo \"'$(id)\")").is_err());
        assert!(verify_shell_safety("echo $(echo \"'`id`\")").is_err());
        assert!(verify_shell_safety("echo $(echo unclosed").is_err());
        assert!(verify_shell_safety("echo ${unclosed").is_err());
        assert!(verify_shell_safety("echo $'unclosed\\'").is_err());
        assert!(verify_shell_safety("echo $(echo hi # comment)").is_err());
        assert!(verify_shell_safety("echo $(echo hi # comment\n)").is_ok());
        assert!(verify_shell_safety("echo hi # don't").is_ok());
        assert!(verify_shell_safety("echo $'a\\''").is_err());
        assert!(verify_shell_safety("echo $'a\\n'").is_ok());
        assert!(verify_shell_safety("echo $'a\\\\'").is_ok());
        assert!(verify_shell_safety("echo \"${X:-\"nested\"}\"").is_ok());
        // `case` inside `$(...)` is rejected as non-portable across POSIX shells (macOS /bin/sh Bash 3.2);
        // top-level `case` outside `$(...)` remains allowed.
        assert!(verify_shell_safety("echo \"$(case a in a) echo ok;; esac)\"").is_err());
        assert!(verify_shell_safety("echo \"$(case a in (a) echo ok;; esac)\"").is_err());
        assert!(verify_shell_safety("case a in a) echo ok;; esac").is_ok());
        assert!(verify_shell_safety("echo \"it's $(date)\"").is_ok());
        assert!(verify_shell_safety("echo $").is_ok());

        // Nesting depth limit (> 64) fails closed without overflow or stack exhaustion
        let deep = format!("{}echo hi{}", "$(".repeat(70), ")".repeat(70));
        assert!(verify_shell_safety(&deep).is_err());
        let ctx = MacroContext {
            branch: Some("main".to_string()),
            ..Default::default()
        };
        let deep_macro = format!("{}echo %(branch){}", "$(".repeat(70), ")".repeat(70));
        assert!(ctx.expand(&deep_macro, |_| None).is_err());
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

    /// Runs `cmd` under `sh` plus any additionally available POSIX shells (`dash`, `bash --posix`)
    /// so cross-shell parser-differential regressions are caught locally on Linux as well as macOS.
    fn assert_posix_shells_output(cmd: &str, expected: &str) {
        let mut shells: Vec<(&str, Vec<&str>)> = vec![("sh", vec!["-c", cmd])];
        for (bin, prefix) in [("dash", vec!["-c"]), ("bash", vec!["--posix", "-c"])] {
            if std::process::Command::new(bin)
                .arg("-c")
                .arg("true")
                .status()
                .is_ok_and(|s| s.success())
            {
                let mut args = prefix;
                args.push(cmd);
                shells.push((bin, args));
            }
        }
        for (bin, args) in shells {
            let out = std::process::Command::new(bin)
                .args(&args)
                .output()
                .unwrap_or_else(|e| panic!("failed to invoke {bin}: {e}"));
            assert!(
                out.status.success(),
                "{bin} failed for `{cmd}`: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                expected,
                "{bin} output mismatch (possible quote/parser desync) for `{cmd}`"
            );
        }
    }

    #[test]
    fn test_quote_unicode_control_rejection_paren_depth_and_case_safety() {
        // DEL (0x7F), C1 (U+009B), and BiDi overrides (U+202E, U+2066) are rejected by verify_shell_safety
        for bad in [
            "echo hi\x7f",
            "echo hi\u{009B}2J",
            "echo \u{202E}evil",
            "echo \u{2066}iso\u{2069}",
        ] {
            let err = verify_shell_safety(bad).unwrap_err();
            assert!(
                matches!(err, TigError::Command(_)),
                "expected error for {bad:?}"
            );
        }

        // Excessive parenthesized subshell depth inside $(...) fails closed
        let deep_parens = format!("echo $({}echo hi{})", "(".repeat(70), ")".repeat(70));
        assert!(verify_shell_safety(&deep_parens).is_err());

        // `find_matching_close_paren` handles balanced nested parens and rejects unclosed ones
        assert_eq!(
            find_matching_close_paren("prompt (opt (1)): ) rest"),
            Some(18)
        );
        assert_eq!(find_matching_close_paren("unclosed (nested)"), None);

        // Regression guard for macOS `/bin/sh` (Bash 3.2) & Linux `dash`/Bash 5 parser-differential RCEs:
        // Any `case` keyword in command position inside `$(...)` must permanently fail closed in both
        // `MacroContext::expand` and `verify_shell_safety` (including after `esac`, after closing `)`,
        // inside nested `(case ...)`, after `if`/`while`/`until`/`f()`, and across `\<newline>`).
        let ctx = MacroContext {
            branch: Some("safe$(id)".to_string()),
            ..Default::default()
        };
        for dangerous_case_cmd in [
            "printf '%s' \"$(case a in a) printf x;; esac; printf '%s' %(branch))\"",
            "printf '%s' \"$(case a in (a) printf x;; esac; printf '%s' %(branch))\"",
            "echo \"$(case a in a) printf '\"';; esac)\" %(branch)",
            "printf '%s' \"$( (case a in a) printf x;; esac) ; printf '%s' %(branch) )\"",
            "printf '%s' \"$(if case a in a) true;; esac; then printf '%s' %(branch); fi)\"",
            "printf '%s' \"$(while case a in a) false;; esac; do printf '%s' %(branch); done)\"",
            "printf '%s' \"$(until case a in a) true;; esac; do printf '%s' %(branch); done)\"",
            "printf '%s' \"$(f() case a in a) printf x;; esac; f; printf '%s' %(branch))\"",
            "printf '%s' \"$(ca\\\nse a in a) printf x;; esac; printf '%s' %(branch))\"",
            "printf '%s' \"$\\\n(case a in a) printf x;; esac; printf '%s' %(branch))\"",
            "printf '%s' \"$(case\ta in a) printf x;; esac; printf '%s' %(branch))\"",
        ] {
            let expand_err = ctx.expand(dangerous_case_cmd, |_| None).unwrap_err();
            assert!(
                matches!(expand_err, TigError::Command(_)),
                "expand must fail closed for `{dangerous_case_cmd}`, got {expand_err:?}"
            );
            let manual = dangerous_case_cmd.replace("%(branch)", "'safe$(id)'");
            let verify_err = verify_shell_safety(&manual).unwrap_err();
            assert!(
                matches!(verify_err, TigError::Command(_)),
                "verify_shell_safety must fail closed for `{manual}`, got {verify_err:?}"
            );
        }

        // Top-level `case ... esac` outside `$(...)` and non-keyword `case` arguments inside `$(...)`
        // must remain safe and produce identical literal output across all available POSIX shells.
        for (tmpl, expected_out) in [
            ("case a in a) printf '%s' %(branch);; esac", "safe$(id)"),
            (
                "printf '%s' \"$(printf '%s' case %(branch))\"",
                "casesafe$(id)",
            ),
            ("printf '%s' \"$\\\n(printf '%s' %(branch))\"", "safe$(id)"),
            ("printf '%s' $\\\n(printf '%s' %(branch))", "safe$(id)"),
            ("printf '%s' \"a\\%(branch)\"", "a\\safe$(id)"),
            ("printf '%s' \"a\\\\%(branch)\"", "a\\safe$(id)"),
            ("printf '%s' a\\%(branch)", "a\\safe$(id)"),
            ("printf '%s' \"$\\\\%(branch)\"", "$\\safe$(id)"),
            ("printf '%s' $\\%(branch)", "$\\safe$(id)"),
            ("printf '%s' $\\\\%(branch)", "$\\safe$(id)"),
        ] {
            let expanded = ctx.expand(tmpl, |_| None).expect("expand safe template");
            assert!(
                verify_shell_safety(&expanded).is_ok(),
                "verify_shell_safety rejected {expanded}"
            );
            assert_posix_shells_output(&expanded, expected_out);
        }

        // Backtick backslash-reduction keeps non-special escapes (`\a`) and honors `\"` in double-quoted backticks
        assert!(verify_shell_safety(r#"echo "`printf '%s' \"ok\"`""#).is_ok());
        assert!(verify_shell_safety(r"echo `printf '%s' \a`").is_ok());

        // Macro expansion after unescaped `"` inside double-quoted backtick fails closed
        let dq_bt_err = ctx
            .expand("echo \"`foo \" %(branch)", |_| None)
            .unwrap_err();
        assert!(
            dq_bt_err
                .to_string()
                .contains("Unescaped double quote inside double-quoted backtick"),
            "{dq_bt_err}"
        );

        // Lexer edge transitions: `$` followed by `)` / `}`, root subshell `( ... )`,
        // `$'` followed by `$(` inside double quotes, and `'\<newline>$(id)` inside double quotes.
        assert!(verify_shell_safety("echo $(echo $)").is_ok());
        assert!(verify_shell_safety("echo ${X:-$}").is_ok());
        assert!(verify_shell_safety("(echo hi)").is_ok());
        assert!(verify_shell_safety("echo \"$'$(id)\"").is_err());
        assert!(verify_shell_safety("echo \"'\\\n$(id)\"").is_err());
        assert!(verify_shell_safety("echo \"\\'$(id)\"").is_err());

        // Regression: `$%(branch)` and `$\<newline>%(branch)` preserve the literal leading `$`
        // across both Bash and Dash (never emitting `$""` locale quoting).
        for (tmpl, expected_out) in [
            ("printf '%s' $%(branch)", "$safe$(id)"),
            ("printf '%s' $\\\n%(branch)", "$safe$(id)"),
        ] {
            let expanded = ctx.expand(tmpl, |_| None).expect("expand $ macro");
            assert!(verify_shell_safety(&expanded).is_ok(), "{expanded}");
            assert_posix_shells_output(&expanded, expected_out);
        }

        // Regression: `$$` completes the PID parameter cleanly outside and inside double quotes,
        // while ambiguous `"$$(...)"` / `"$${...}"` fail closed.
        for tmpl in ["printf '%s' $$%(branch)", "printf '%s' \"$$%(branch)\""] {
            let expanded = ctx.expand(tmpl, |_| None).expect("expand $$ macro");
            assert!(verify_shell_safety(&expanded).is_ok(), "{expanded}");
            for shell in ["sh", "bash", "dash"] {
                if let Ok(out) = std::process::Command::new(shell)
                    .arg("-c")
                    .arg(&expanded)
                    .output()
                {
                    assert!(out.status.success(), "{shell} failed on {expanded}");
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    assert!(
                        stdout.ends_with("safe$(id)")
                            && !stdout.contains("'safe")
                            && stdout[..stdout.len() - "safe$(id)".len()]
                                .chars()
                                .all(|c| c.is_ascii_digit()),
                        "{shell} produced unexpected output {stdout:?} for {expanded}"
                    );
                }
            }
        }
        for bad in [
            "printf '%s' \"$$(%(branch))\"",
            "printf '%s' \"$${%(branch)}\"",
            "printf '%s' \"$$\\\n(%(branch))\"",
        ] {
            assert!(
                ctx.expand(bad, |_| None).is_err(),
                "ambiguous double-quoted $$ template must fail closed: {bad}"
            );
        }
    }

    #[test]
    fn test_arith_heredoc_dq_param_and_ansi_c_edge_cases() {
        // BUG-01: arithmetic closing_first_paren escaped non-`\n`, quotes, base-N `#`, `<<`,
        // nested parens, line continuation, backticks, and `after_macro_value` clearing `just_opened`.
        for bad in [
            r"echo $((1)\))",
            r"echo $((1)\x)",
            r"echo $((1)\)))",
            "echo $((1) )",
            "echo $((1); echo 2)",
            "echo $(( \"a\" ))",
            "echo $(( $'a' ))",
            "echo $(( $\"a\" ))",
            r"echo $(( \'$(id)\' ))",
            "echo $(( ${X:-'a'} ))",
            "echo $((`echo \"hi\"`))",
            &format!("echo $(({}1{}))", "(".repeat(70), ")".repeat(70)),
        ] {
            assert!(
                matches!(verify_shell_safety(bad), Err(TigError::Command(_))),
                "expected Err for unsafe arithmetic `{bad}`"
            );
        }
        for ok in [
            "echo $(( (1 + 2) * 3 ))",
            "echo $((16#ff + 1))",
            "echo $((1 << 2))",
            "echo $((1 + (2)))",
            "echo $((1 + 2)\\\n)",
            "echo $(( `echo 1` + 2 ))",
            "echo $(( ${X:-1} + 2 ))",
            "echo $(( $((1 + 2)) + 3 ))",
        ] {
            assert!(
                verify_shell_safety(ok).is_ok(),
                "expected Ok for benign arithmetic `{ok}`"
            );
        }

        // `after_macro_value` clears `just_opened`, so `$(%(branch)(echo hi))` is NOT `$((...))`.
        let mut lexer = ShellLexer::new();
        lexer.advance("$(");
        assert_eq!(lexer.macro_context().unwrap(), MacroQuoteContext::Unquoted);
        lexer.after_macro_value();
        lexer.advance("(echo hi))");
        assert_eq!(lexer.macro_context().unwrap(), MacroQuoteContext::Unquoted);

        // BUG-02: heredoc variants (`<<\EOF`, `<<<<EOF`, `$(cat <<EOF...)`, `<<#`, trailing `<<\`)
        // fail closed while `<`, `<\<`, `<<<`, and `${X:-<<}` remain allowed.
        for bad in [
            r"cat <<\EOF",
            "cat <<<<EOF",
            "cat <<#",
            "cat <<''",
            "cat <<\"\"",
            "echo $(cat <<EOF\nhi\nEOF)",
            "echo $(cat <<)",
            "echo `cat <<EOF\nhi\nEOF`",
            "cat <<\\\nEOF",
        ] {
            assert!(
                matches!(verify_shell_safety(bad), Err(TigError::Command(_))),
                "expected Err for heredoc `{bad}`"
            );
        }
        for ok in [
            r"cat <\<file",
            "cat <<<'hello'",
            "cat <<<\"hello\"",
            "echo ${X:-<<}",
            "echo \"<<\"",
            "echo '<<'",
        ] {
            assert!(
                verify_shell_safety(ok).is_ok(),
                "expected Ok for non-heredoc `{ok}`"
            );
        }

        // BUG-03: escaped `\'` inside double-quoted `"${...}"` and unquoted `${...}` inside `$(...)`
        // remain valid, while nested `"${X:-${Y:-$'}'}}"` and `${X:-"${Y:-'a'}"}` fail closed.
        assert!(verify_shell_safety(r#"echo "${X:-\'}""#).is_ok());
        assert!(verify_shell_safety(r#"echo "${X:-$(echo ${Y:-'ok'})}""#).is_ok());
        assert!(verify_shell_safety(r#"echo "${X:-${Y:-$'}'}}""#).is_err());
        assert!(verify_shell_safety(r#"echo ${X:-"${Y:-'a'}"}"#).is_err());

        // BUG-04: even backslash counts before closing `'` remain valid; odd counts fail closed.
        assert!(verify_shell_safety(r"echo $'a\\\\'").is_ok());
        assert!(verify_shell_safety(r"echo $'a\\\\\''").is_err());
        assert!(verify_shell_safety(r"echo `echo $'a\''`").is_err());

        // BUG-40/41/42: `#` at word start in `$((...))` / `((...))`, `$[...]` / `"$$[..."`,
        // bare `((...))` edge transitions, and `function`/`coproc`/`time` multi-token prefixes.
        for bad in [
            "echo $((# ))",
            "(( true # ))\necho ok",
            "echo \"$\\\n[ 1 ]\"",
            "echo $(( (1) )) $(( # ))",
            "echo $( ((1); echo 2) )",
            "echo $(time -p -p case x in x) echo ok;; esac)",
            "echo $(time ! case x in x) echo ok;; esac)",
            "echo $(function \"f\" { case x in x) echo ok;; esac; })",
            "echo $(func\\\ntion f { case x in x) echo ok;; esac; })",
            "echo $(until { false; } do case x in x) echo ok;; esac; done)",
            "echo $(if false; then { true; } else case x in x) echo ok;; esac; fi)",
            "echo $(if false; then { true; } elif case x in x) echo ok;; esac; then :; fi)",
            "echo $(if { [[ 1 ]] } then case x in x) echo ok;; esac; fi)",
            "echo $(for (( i=0; i<1; i++ )) do case x in x) echo ok;; esac; done)",
            "echo $(if (( 1 )) then case x in x) echo ok;; esac; fi)",
        ] {
            assert!(
                matches!(verify_shell_safety(bad), Err(TigError::Command(_))),
                "expected Err for `{bad}`"
            );
        }
        let ctx = MacroContext {
            branch: Some("safe$(id)".to_string()),
            ..Default::default()
        };
        assert!(ctx.expand("echo \"$$[%(branch)]\"", |_| None).is_err());
        assert!(
            ctx.expand(
                "echo $(function %(branch) { case x in x) echo %(branch);; esac; })",
                |_| None
            )
            .is_err()
        );
        for ok in [
            "echo $(((1)))",
            r"echo (\((echo hi))",
            "echo $( (( 1 + 2 )); echo ok )",
            "echo $(for (( i=0; i<3; i++ )); do echo ok; done)",
            "echo $(echo time -p case)",
            "echo $(echo function f case)",
            "echo $(echo coproc P case)",
            "echo $(echo fi case)",
            "echo $(echo } case)",
        ] {
            assert!(verify_shell_safety(ok).is_ok(), "expected Ok for `{ok}`");
        }

        // `after_macro_value` clears `after_open_paren` so `(%(branch)(echo hi))` is not `((...))`.
        let mut paren_lexer = ShellLexer::new();
        paren_lexer.advance("(");
        assert_eq!(
            paren_lexer.macro_context().unwrap(),
            MacroQuoteContext::Unquoted
        );
        paren_lexer.after_macro_value();
        paren_lexer.advance("(echo hi))");
        assert_eq!(
            paren_lexer.macro_context().unwrap(),
            MacroQuoteContext::Unquoted
        );
    }

    #[test]
    fn test_ambiguous_dq_double_dollar_and_remaining_lexer_boundaries() {
        // `verify_shell_safety` must enforce `AMBIGUOUS_DQ_DOUBLE_DOLLAR` matching
        // `macro_context()` (Bash and Dash disagree on inner `"` inside `"$$(...)"`).
        for bad in [
            "printf '%s' \"$$(\"'x'\")\"",
            "printf '%s' \"$$(foo)\"",
            "printf '%s' \"$${foo}\"",
            "printf '%s' \"$$[1]\"",
            "printf '%s' \"$$\\\n(foo)\"",
            "echo \"'$`echo hi`\"",
            "echo $(time -- case x in x) ;; esac)",
            "echo $(coproc { case x in x) ;; esac; })",
            "echo $(coproc VERY_LONG_COPROC_NAME { case x in x) ;; esac; })",
            "echo $(select item in a; do case $item in a) ;; esac; done)",
            "echo $(case a in a) ;; esac case b in b) ;; esac)",
            &format!(
                "echo {}hi{}",
                "$(".repeat(MAX_LEXER_DEPTH),
                ")".repeat(MAX_LEXER_DEPTH)
            ),
            &format!(
                "echo {}hi{}",
                "${X:-".repeat(MAX_LEXER_DEPTH),
                "}".repeat(MAX_LEXER_DEPTH)
            ),
        ] {
            assert!(
                matches!(verify_shell_safety(bad), Err(TigError::Command(_))),
                "expected verify_shell_safety Err for `{bad}`"
            );
        }

        // Benign compound-closer word in argument position and `$$` followed by quote stay valid.
        assert!(verify_shell_safety("echo \"$$\"").is_ok());
        assert!(verify_shell_safety("printf '%s' \"$$\"'ok'").is_ok());

        // `verify_shell_safety_depth` rejects explicit recursion depth above `MAX_LEXER_DEPTH`.
        assert!(matches!(
            verify_shell_safety_depth("echo hi", MAX_LEXER_DEPTH + 1),
            Err(TigError::Command(_))
        ));

        // `after_macro_value` clears `closing_first_paren` on `ArithExpansion` and records
        // `HEREDOC` when invoked directly after `<<`.
        let mut arith_lexer = ShellLexer::new();
        arith_lexer.advance("$((1)");
        assert!(arith_lexer.macro_context().is_err());
        arith_lexer.after_macro_value();
        assert!(arith_lexer.macro_context().is_err());

        let mut heredoc_lexer = ShellLexer::new();
        heredoc_lexer.advance("cat <<");
        heredoc_lexer.after_macro_value();
        let hd_err = heredoc_lexer.macro_context().unwrap_err();
        assert!(hd_err.to_string().contains("here-documents"), "{hd_err}");

        // `append_quoted_in_context` with `UnquotedAfterDollar` neutralizes a trailing odd
        // backslash (`$\`) and strips stacked `\<newline>` continuations before escaping `$`.
        let mut buf_bs = String::from("echo $\\");
        append_quoted_in_context(&mut buf_bs, "val", MacroQuoteContext::UnquotedAfterDollar);
        assert_eq!(buf_bs, "echo $\\\\'val'");

        let mut buf_cont = String::from("echo $\\\n\\\n");
        append_quoted_in_context(&mut buf_cont, "val", MacroQuoteContext::UnquotedAfterDollar);
        assert_eq!(buf_cont, "echo \\$'val'");
    }
}
