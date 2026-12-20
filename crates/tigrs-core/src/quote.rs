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
        /// Number of open `case ... esac` blocks inside this `$(...)`.
        case_depth: usize,
    },
    /// `${...}` parameter expansion.
    ParamExpansion,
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
    },
    SingleQuoted,
    AnsiCQuoted,
    DoubleQuoted {
        /// Immediately after an unescaped `$` inside `"..."`.
        dollar: bool,
        /// Immediately after a literal `'` inside `"..."` (detects `"'$(` or double-quoted `'` + backtick).
        prev_single_quote: bool,
    },
    Backtick {
        /// Whether this backtick substitution was opened inside `"..."`.
        double_quoted: bool,
    },
    Comment,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LexFrame {
    kind: FrameKind,
    quote: FrameQuote,
    escaped: bool,
    /// Small buffer for tracking unquoted ASCII keywords (`case`, `esac`, `then`, `do`, `else`, `elif`, `{`, `!`, `time`).
    word_buf: [u8; 5],
    word_len: usize,
    word_overflow: bool,
    word_started_at_cmd_pos: bool,
}

impl LexFrame {
    const fn new(kind: FrameKind) -> Self {
        Self {
            kind,
            quote: FrameQuote::Unquoted {
                word_start: true,
                cmd_pos: true,
                dollar: false,
            },
            escaped: false,
            word_buf: [0; 5],
            word_len: 0,
            word_overflow: false,
            word_started_at_cmd_pos: true,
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

    fn finish_word(&mut self, delimiter: char) -> bool {
        let had_word = self.word_len > 0 || self.word_overflow;
        let word = if !self.word_overflow && self.word_len > 0 {
            Some(&self.word_buf[..self.word_len])
        } else {
            None
        };

        if let FrameKind::CommandSub { case_depth, .. } = &mut self.kind {
            if word == Some(b"case")
                && self.word_started_at_cmd_pos
                && matches!(delimiter, ' ' | '\t' | '\n')
            {
                *case_depth = case_depth.saturating_add(1);
            } else if word == Some(b"esac") && *case_depth > 0 {
                *case_depth -= 1;
            }
        }

        let in_case =
            matches!(self.kind, FrameKind::CommandSub { case_depth, .. } if case_depth > 0);
        let next_cmd_pos = match delimiter {
            ';' | '&' | '|' | '\n' | '(' => true,
            ')' => in_case,
            ' ' | '\t' => {
                if !had_word {
                    match self.quote {
                        FrameQuote::Unquoted { cmd_pos, .. } => cmd_pos,
                        _ => false,
                    }
                } else if self.word_started_at_cmd_pos {
                    matches!(
                        word,
                        Some(b"then" | b"do" | b"else" | b"elif" | b"{" | b"!" | b"time")
                    )
                } else {
                    false
                }
            }
            _ => false,
        };

        self.word_len = 0;
        self.word_overflow = false;
        self.word_started_at_cmd_pos = next_cmd_pos;
        next_cmd_pos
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
    depth_exceeded: bool,
    unescaped_dq_in_backtick: bool,
    unsafe_dq_subshell: bool,
}

impl ShellLexer {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            frames: vec![LexFrame::new(FrameKind::Root)],
            active_backtick: None,
            completed_backticks: Vec::new(),
            depth_exceeded: false,
            unescaped_dq_in_backtick: false,
            unsafe_dq_subshell: false,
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
        let frame = self.top_mut();
        frame.escaped = false;
        match &mut frame.quote {
            FrameQuote::Unquoted {
                word_start,
                cmd_pos,
                dollar,
            } => {
                let cur_cmd_pos = *cmd_pos;
                *word_start = false;
                *dollar = false;
                frame.mark_non_keyword_word(cur_cmd_pos);
            }
            FrameQuote::DoubleQuoted {
                dollar,
                prev_single_quote,
            } => {
                *dollar = false;
                *prev_single_quote = false;
            }
            FrameQuote::SingleQuoted
            | FrameQuote::AnsiCQuoted
            | FrameQuote::Backtick { .. }
            | FrameQuote::Comment => {}
        }
    }

    /// Validates that the current lexer position is a safe POSIX context for macro interpolation
    /// and returns the corresponding [`MacroQuoteContext`].
    pub(crate) fn macro_context(&self) -> Result<MacroQuoteContext> {
        if self.depth_exceeded {
            return Err(TigError::Command(format!(
                "Command nesting depth exceeds maximum limit ({MAX_LEXER_DEPTH})"
            )));
        }
        if self.unescaped_dq_in_backtick {
            return Err(TigError::Command(
                "Unescaped double quote inside double-quoted backtick subshell".to_string(),
            ));
        }

        for frame in &self.frames {
            if matches!(frame.kind, FrameKind::ParamExpansion) {
                return Err(TigError::Command(
                    "Macro expansion is not supported inside parameter expansion (${...}); move the macro outside ${...}"
                        .to_string(),
                ));
            }
            if matches!(frame.kind, FrameKind::CommandSub { case_depth, .. } if case_depth > 0) {
                return Err(TigError::Command(
                    "Macro expansion is not supported inside shell 'case' statements within command substitutions"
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
            self.depth_exceeded = true;
            return;
        }
        self.frames.push(LexFrame::new(kind));
    }

    fn step(&mut self, ch: char) {
        if self.top().escaped {
            self.top_mut().escaped = false;
            match self.top().quote {
                FrameQuote::Unquoted { cmd_pos, .. } => {
                    let frame = self.top_mut();
                    frame.quote = FrameQuote::Unquoted {
                        word_start: false,
                        cmd_pos,
                        dollar: false,
                    };
                    frame.mark_non_keyword_word(cmd_pos);
                }
                FrameQuote::DoubleQuoted { .. } => {
                    self.top_mut().quote = FrameQuote::DoubleQuoted {
                        dollar: false,
                        prev_single_quote: false,
                    };
                }
                FrameQuote::AnsiCQuoted => {}
                FrameQuote::Backtick { double_quoted } => {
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
                    };
                    frame.word_len = 0;
                    frame.word_overflow = false;
                    frame.word_started_at_cmd_pos = true;
                }
            }
            FrameQuote::SingleQuoted => {
                if ch == '\'' {
                    let frame = self.top_mut();
                    frame.quote = FrameQuote::Unquoted {
                        word_start: false,
                        cmd_pos: frame.word_started_at_cmd_pos,
                        dollar: false,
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
                    };
                }
                _ => {}
            },
            FrameQuote::Backtick { double_quoted } => match ch {
                '\\' => self.top_mut().escaped = true,
                '`' => {
                    if let Some(buf) = self.active_backtick.take() {
                        self.completed_backticks.push((buf, double_quoted));
                    }
                    let frame = self.top_mut();
                    frame.quote = if double_quoted {
                        FrameQuote::DoubleQuoted {
                            dollar: false,
                            prev_single_quote: false,
                        }
                    } else {
                        FrameQuote::Unquoted {
                            word_start: false,
                            cmd_pos: frame.word_started_at_cmd_pos,
                            dollar: false,
                        }
                    };
                }
                '"' if double_quoted => {
                    self.unescaped_dq_in_backtick = true;
                    let _ = self.active_backtick.take();
                    self.top_mut().quote = FrameQuote::Unquoted {
                        word_start: false,
                        cmd_pos: false,
                        dollar: false,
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
                prev_single_quote,
            } => {
                if dollar {
                    match ch {
                        '(' => {
                            if prev_single_quote {
                                self.unsafe_dq_subshell = true;
                            }
                            self.top_mut().quote = FrameQuote::DoubleQuoted {
                                dollar: false,
                                prev_single_quote: false,
                            };
                            self.push_frame(FrameKind::CommandSub {
                                paren_depth: 0,
                                case_depth: 0,
                            });
                            return;
                        }
                        '{' => {
                            self.top_mut().quote = FrameQuote::DoubleQuoted {
                                dollar: false,
                                prev_single_quote: false,
                            };
                            self.push_frame(FrameKind::ParamExpansion);
                            return;
                        }
                        '\\' => {
                            let frame = self.top_mut();
                            frame.quote = FrameQuote::DoubleQuoted {
                                dollar: false,
                                prev_single_quote: false,
                            };
                            frame.escaped = true;
                            return;
                        }
                        '"' => {
                            let frame = self.top_mut();
                            frame.quote = FrameQuote::Unquoted {
                                word_start: false,
                                cmd_pos: frame.word_started_at_cmd_pos,
                                dollar: false,
                            };
                            return;
                        }
                        '$' => {
                            self.top_mut().quote = FrameQuote::DoubleQuoted {
                                dollar: true,
                                prev_single_quote: false,
                            };
                            return;
                        }
                        '`' => {
                            if prev_single_quote {
                                self.unsafe_dq_subshell = true;
                            }
                            self.top_mut().quote = FrameQuote::Backtick {
                                double_quoted: true,
                            };
                            self.active_backtick = Some(String::new());
                            return;
                        }
                        _ => {
                            self.top_mut().quote = FrameQuote::DoubleQuoted {
                                dollar: false,
                                prev_single_quote: ch == '\'',
                            };
                            return;
                        }
                    }
                }

                match ch {
                    '\\' => {
                        let frame = self.top_mut();
                        frame.escaped = true;
                        frame.quote = FrameQuote::DoubleQuoted {
                            dollar: false,
                            prev_single_quote: false,
                        };
                    }
                    '"' => {
                        let frame = self.top_mut();
                        frame.quote = FrameQuote::Unquoted {
                            word_start: false,
                            cmd_pos: frame.word_started_at_cmd_pos,
                            dollar: false,
                        };
                    }
                    '$' => {
                        self.top_mut().quote = FrameQuote::DoubleQuoted {
                            dollar: true,
                            prev_single_quote,
                        };
                    }
                    '`' => {
                        if prev_single_quote {
                            self.unsafe_dq_subshell = true;
                        }
                        self.top_mut().quote = FrameQuote::Backtick {
                            double_quoted: true,
                        };
                        self.active_backtick = Some(String::new());
                    }
                    '\'' => {
                        self.top_mut().quote = FrameQuote::DoubleQuoted {
                            dollar: false,
                            prev_single_quote: true,
                        };
                    }
                    _ => {
                        self.top_mut().quote = FrameQuote::DoubleQuoted {
                            dollar: false,
                            prev_single_quote: false,
                        };
                    }
                }
            }
            FrameQuote::Unquoted {
                word_start,
                cmd_pos,
                dollar,
            } => {
                if dollar {
                    match ch {
                        '(' => {
                            let frame = self.top_mut();
                            frame.quote = FrameQuote::Unquoted {
                                word_start: false,
                                cmd_pos,
                                dollar: false,
                            };
                            frame.mark_non_keyword_word(cmd_pos);
                            self.push_frame(FrameKind::CommandSub {
                                paren_depth: 0,
                                case_depth: 0,
                            });
                            return;
                        }
                        '{' => {
                            let frame = self.top_mut();
                            frame.quote = FrameQuote::Unquoted {
                                word_start: false,
                                cmd_pos,
                                dollar: false,
                            };
                            frame.mark_non_keyword_word(cmd_pos);
                            self.push_frame(FrameKind::ParamExpansion);
                            return;
                        }
                        '\'' => {
                            let frame = self.top_mut();
                            frame.mark_non_keyword_word(cmd_pos);
                            frame.quote = FrameQuote::AnsiCQuoted;
                            return;
                        }
                        '"' => {
                            let frame = self.top_mut();
                            frame.mark_non_keyword_word(cmd_pos);
                            frame.quote = FrameQuote::DoubleQuoted {
                                dollar: false,
                                prev_single_quote: false,
                            };
                            return;
                        }
                        '\\' => {
                            let frame = self.top_mut();
                            frame.mark_non_keyword_word(cmd_pos);
                            frame.quote = FrameQuote::Unquoted {
                                word_start: false,
                                cmd_pos,
                                dollar: false,
                            };
                            frame.escaped = true;
                            return;
                        }
                        '$' => {
                            let frame = self.top_mut();
                            frame.mark_non_keyword_word(cmd_pos);
                            return;
                        }
                        '`' => {
                            let frame = self.top_mut();
                            frame.mark_non_keyword_word(cmd_pos);
                            frame.quote = FrameQuote::Backtick {
                                double_quoted: false,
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
                            };
                            // Fall through to handle `ch` (e.g., whitespace, `)`, `}` after `$`).
                        }
                    }
                }

                // Re-read after clearing `dollar` if we fell through.
                let (cur_word_start, cur_cmd_pos) = match self.top().quote {
                    FrameQuote::Unquoted {
                        word_start,
                        cmd_pos,
                        ..
                    } => (word_start, cmd_pos),
                    _ => (word_start, cmd_pos),
                };

                // Parameter expansion closes on the first unquoted `}`.
                if top_kind == FrameKind::ParamExpansion && ch == '}' {
                    self.frames.pop();
                    return;
                }

                // Comments start on `#` at word start outside `${...}`.
                if ch == '#'
                    && cur_word_start
                    && matches!(top_kind, FrameKind::Root | FrameKind::CommandSub { .. })
                {
                    self.top_mut().quote = FrameQuote::Comment;
                    return;
                }

                match ch {
                    '\\' => {
                        let frame = self.top_mut();
                        frame.mark_non_keyword_word(cur_cmd_pos);
                        frame.quote = FrameQuote::Unquoted {
                            word_start: false,
                            cmd_pos: cur_cmd_pos,
                            dollar: false,
                        };
                        frame.escaped = true;
                    }
                    '\'' => {
                        let frame = self.top_mut();
                        frame.mark_non_keyword_word(cur_cmd_pos);
                        frame.quote = FrameQuote::SingleQuoted;
                    }
                    '"' => {
                        let frame = self.top_mut();
                        frame.mark_non_keyword_word(cur_cmd_pos);
                        frame.quote = FrameQuote::DoubleQuoted {
                            dollar: false,
                            prev_single_quote: false,
                        };
                    }
                    '$' => {
                        let frame = self.top_mut();
                        frame.mark_non_keyword_word(cur_cmd_pos);
                        frame.quote = FrameQuote::Unquoted {
                            word_start: false,
                            cmd_pos: cur_cmd_pos,
                            dollar: true,
                        };
                    }
                    '`' => {
                        let frame = self.top_mut();
                        frame.mark_non_keyword_word(cur_cmd_pos);
                        frame.quote = FrameQuote::Backtick {
                            double_quoted: false,
                        };
                        self.active_backtick = Some(String::new());
                    }
                    '(' => {
                        let next_cmd_pos = self.top_mut().finish_word('(');
                        if let FrameKind::CommandSub { paren_depth, .. } = &mut self.top_mut().kind
                        {
                            if *paren_depth >= MAX_LEXER_DEPTH {
                                self.depth_exceeded = true;
                            } else {
                                *paren_depth += 1;
                            }
                        }
                        self.top_mut().quote = FrameQuote::Unquoted {
                            word_start: true,
                            cmd_pos: next_cmd_pos,
                            dollar: false,
                        };
                    }
                    ')' => {
                        let next_cmd_pos = self.top_mut().finish_word(')');
                        if let FrameKind::CommandSub {
                            paren_depth,
                            case_depth,
                        } = self.top().kind
                        {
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
                                };
                            } else if case_depth == 0 {
                                self.frames.pop();
                            } else {
                                // Case pattern terminator `pat)` inside `case ... esac`.
                                self.top_mut().quote = FrameQuote::Unquoted {
                                    word_start: true,
                                    cmd_pos: true,
                                    dollar: false,
                                };
                            }
                        } else {
                            self.top_mut().quote = FrameQuote::Unquoted {
                                word_start: true,
                                cmd_pos: next_cmd_pos,
                                dollar: false,
                            };
                        }
                    }
                    ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' => {
                        let next_cmd_pos = self.top_mut().finish_word(ch);
                        self.top_mut().quote = FrameQuote::Unquoted {
                            word_start: true,
                            cmd_pos: next_cmd_pos,
                            dollar: false,
                        };
                    }
                    _ => {
                        let frame = self.top_mut();
                        frame.push_word_char(ch, cur_cmd_pos);
                        frame.quote = FrameQuote::Unquoted {
                            word_start: false,
                            cmd_pos: cur_cmd_pos,
                            dollar: false,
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
            // Separate trailing `$` from `'...'` with `""` so `$` + `'...'` cannot form
            // an ANSI-C `$'...'` string literal in shells that interpret `\'` inside `$'...'`.
            neutralize_trailing_backslashes(result);
            result.push_str("\"\"");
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

    if lexer.depth_exceeded {
        return Err(TigError::Command(format!(
            "Command nesting depth exceeds maximum limit ({MAX_LEXER_DEPTH})"
        )));
    }
    if lexer.unescaped_dq_in_backtick {
        return Err(TigError::Command(
            "Unescaped double quote inside double-quoted backtick subshell".to_string(),
        ));
    }
    if lexer.unsafe_dq_subshell {
        return Err(TigError::Command(
            "Subshell contains unsafe double-quoted command substitution".to_string(),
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
            // `case` statements inside `$(...)`
            "echo \"$(case a in a) printf '%s' \"%(branch)\";; esac)\"",
            "echo \"$(if true; then case a in a) echo %(branch);; esac; fi)\"",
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

        // And a macro AFTER a closed `$'a\''` ANSI-C literal still works cleanly.
        let after_ansi_c = ctx
            .expand("printf '%s' $'a\\'' %(branch)", |_| None)
            .expect("macro after closed ANSI-C string must succeed");
        assert!(verify_shell_safety(&after_ansi_c).is_ok());
    }

    #[test]
    fn test_quote_state_edge_transitions_and_verify_shell_safety_errors() {
        let mut lexer = ShellLexer::new();
        lexer.advance("$\\a$'x\\''$\"y\"$$$`echo hi`$( (echo a) )${#VAR}");
        assert_eq!(lexer.macro_context().unwrap(), MacroQuoteContext::Unquoted);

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
        assert!(verify_shell_safety("echo $'a\\''").is_ok());
        assert!(verify_shell_safety("echo \"${X:-\"nested\"}\"").is_ok());
        assert!(verify_shell_safety("echo \"$(case a in a) echo ok;; esac)\"").is_ok());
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

    #[test]
    fn test_quote_unicode_control_rejection_paren_depth_and_case_recovery() {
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

        // Closed `case ... esac` inside `$(...)` decrements case_depth back to 0 so a following macro succeeds
        let ctx = MacroContext {
            branch: Some("safe$(id)".to_string()),
            ..Default::default()
        };
        let after_case = ctx
            .expand(
                "printf '%s' \"$(case a in a) printf x;; esac; printf '%s' %(branch))\"",
                |_| None,
            )
            .expect("macro after closed case..esac must succeed");
        assert!(verify_shell_safety(&after_case).is_ok());
        let out = std::process::Command::new("sh")
            .args(["-c", &after_case])
            .output()
            .expect("sh execution");
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "xsafe$(id)");

        // Odd vs even trailing backslashes before a macro inside double quotes and unquoted
        for (tmpl, expected_out) in [
            ("printf '%s' \"a\\%(branch)\"", "a\\safe$(id)"),
            ("printf '%s' \"a\\\\%(branch)\"", "a\\safe$(id)"),
            ("printf '%s' a\\%(branch)", "a\\safe$(id)"),
        ] {
            let expanded = ctx.expand(tmpl, |_| None).expect("expand trailing bs");
            assert!(
                verify_shell_safety(&expanded).is_ok(),
                "verify_shell_safety rejected {expanded}"
            );
            let res = std::process::Command::new("sh")
                .args(["-c", &expanded])
                .output()
                .expect("sh execution");
            assert!(res.status.success(), "sh failed for {expanded}");
            assert_eq!(String::from_utf8_lossy(&res.stdout), expected_out);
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
        // and `$'` followed by `$(` inside double quotes.
        assert!(verify_shell_safety("echo $(echo $)").is_ok());
        assert!(verify_shell_safety("echo ${X:-$}").is_ok());
        assert!(verify_shell_safety("(echo hi)").is_ok());
        assert!(verify_shell_safety("echo \"$'$(id)\"").is_err());
    }
}
