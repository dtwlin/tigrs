// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Differential and Property Fuzzing Harness.
//!
//! Enforces:
//! - Shell quoting safety invariant: `shell_quote` output MUST ALWAYS satisfy `verify_shell_safety`.
//! - ANSI policy enforcement: `filter_sgr_only` strictly rejects OSC/CSI cursor-manipulation payloads.
//! - Truncation invariant: `visible_width(&truncate_visible_width(s, w)) <= w`.
//! - `Config::parse_toml` resilience: arbitrary malformed TOML inputs never panic or loop.

use std::fmt::Write as _;
use tigrs_core::ansi::{
    filter_sgr_only, strip_control_chars, truncate_visible_width, visible_width,
};
use tigrs_core::quote::{shell_quote, verify_shell_safety};
use tigrs_core::{Config, MacroContext};

/// Fast deterministic pseudo-random number generator (Xorshift64).
struct SimpleRng {
    state: u64,
}

impl SimpleRng {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0xdead_beef_cafe_babe
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn next_range(&mut self, min: usize, max: usize) -> usize {
        if min >= max {
            return min;
        }
        let span = max - min;
        min + ((self.next_u64() as usize) % span)
    }

    /// Generates a randomized string containing printable characters, control chars,
    /// ANSI sequences, quotes, and newlines.
    fn random_string(&mut self, max_len: usize) -> String {
        let len = self.next_range(0, max_len);
        let mut s = String::with_capacity(len);
        let candidates = [
            'a', 'b', 'c', '1', '2', ' ', '-', '_', '/', '.', '\\', '\'', '"', '`', '$', '%', '#',
            '{', '}', ';', '&', '|', '<', '>', '(', ')', '\n', '\r', '\t', '\x1b', '[', ']', 'm',
            '0', '7', '?', 'P', '^', 'X', '\0', '\x7f', '\u{009b}', '\u{202e}', '\u{2066}', '─',
            '©',
        ];
        for _ in 0..len {
            let idx = (self.next_u64() as usize) % candidates.len();
            s.push(candidates[idx]);
        }
        s
    }
}

/// Independent Bash 3.2 (`parse_matched_pair`) paren-balancing oracle for `$(...)`.
///
/// macOS ships Bash 3.2 as `/bin/sh`, whose `parse_matched_pair` scanner counts balanced
/// `(` and `)` inside `$(...)` without understanding `case ... esac` pattern terminators.
/// Any command accepted by `verify_shell_safety` MUST also balance cleanly under this
/// strict Bash 3.2 model (no unbalanced `)` inside `$(...)` and no quote desynchronization).
fn bash32_cmdsub_balanced(cmd: &str) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Frame {
        Root,
        CmdSub(usize), // inner `(` count
        Param,
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Q {
        Unquoted { word_start: bool, dollar: bool },
        Single,
        AnsiC,
        Double { dollar: bool },
        Backtick { dq: bool },
        Comment,
    }

    let mut frames: Vec<(Frame, Q, bool)> = vec![(
        Frame::Root,
        Q::Unquoted {
            word_start: true,
            dollar: false,
        },
        false,
    )];

    for ch in cmd.chars() {
        let Some((frame, q, escaped)) = frames.last_mut() else {
            return false;
        };

        if *escaped {
            *escaped = false;
            match q {
                Q::Unquoted { word_start, dollar } => {
                    if ch != '\n' {
                        *word_start = false;
                        *dollar = false;
                    }
                }
                Q::Double { dollar } => {
                    if ch != '\n' {
                        *dollar = false;
                    }
                }
                Q::AnsiC | Q::Backtick { .. } | Q::Single | Q::Comment => {}
            }
            continue;
        }

        let cur_frame = *frame;
        match *q {
            Q::Comment => {
                if ch == '\n' {
                    *q = Q::Unquoted {
                        word_start: true,
                        dollar: false,
                    };
                }
            }
            Q::Single => {
                if ch == '\'' {
                    *q = Q::Unquoted {
                        word_start: false,
                        dollar: false,
                    };
                }
            }
            Q::AnsiC => match ch {
                '\\' => *escaped = true,
                '\'' => {
                    *q = Q::Unquoted {
                        word_start: false,
                        dollar: false,
                    };
                }
                _ => {}
            },
            Q::Backtick { dq } => match ch {
                '\\' => *escaped = true,
                '`' => {
                    *q = if dq {
                        Q::Double { dollar: false }
                    } else {
                        Q::Unquoted {
                            word_start: false,
                            dollar: false,
                        }
                    };
                }
                '"' if dq => return false,
                _ => {}
            },
            Q::Double { dollar } => {
                if dollar {
                    match ch {
                        '(' => {
                            *q = Q::Double { dollar: false };
                            frames.push((
                                Frame::CmdSub(0),
                                Q::Unquoted {
                                    word_start: true,
                                    dollar: false,
                                },
                                false,
                            ));
                            continue;
                        }
                        '{' => {
                            *q = Q::Double { dollar: false };
                            frames.push((
                                Frame::Param,
                                Q::Unquoted {
                                    word_start: true,
                                    dollar: false,
                                },
                                false,
                            ));
                            continue;
                        }
                        '\\' => {
                            *escaped = true;
                            continue;
                        }
                        '"' => {
                            *q = Q::Unquoted {
                                word_start: false,
                                dollar: false,
                            };
                            continue;
                        }
                        '$' => continue,
                        '`' => {
                            *q = Q::Backtick { dq: true };
                            continue;
                        }
                        _ => {
                            *q = Q::Double { dollar: false };
                            continue;
                        }
                    }
                }
                match ch {
                    '\\' => *escaped = true,
                    '"' => {
                        *q = Q::Unquoted {
                            word_start: false,
                            dollar: false,
                        };
                    }
                    '$' => *q = Q::Double { dollar: true },
                    '`' => *q = Q::Backtick { dq: true },
                    _ => {}
                }
            }
            Q::Unquoted { dollar, .. } => {
                if dollar {
                    match ch {
                        '(' => {
                            *q = Q::Unquoted {
                                word_start: false,
                                dollar: false,
                            };
                            frames.push((
                                Frame::CmdSub(0),
                                Q::Unquoted {
                                    word_start: true,
                                    dollar: false,
                                },
                                false,
                            ));
                            continue;
                        }
                        '{' => {
                            *q = Q::Unquoted {
                                word_start: false,
                                dollar: false,
                            };
                            frames.push((
                                Frame::Param,
                                Q::Unquoted {
                                    word_start: true,
                                    dollar: false,
                                },
                                false,
                            ));
                            continue;
                        }
                        '\'' => {
                            *q = Q::AnsiC;
                            continue;
                        }
                        '"' => {
                            *q = Q::Double { dollar: false };
                            continue;
                        }
                        '\\' => {
                            *escaped = true;
                            continue;
                        }
                        '$' => continue,
                        '`' => {
                            *q = Q::Backtick { dq: false };
                            continue;
                        }
                        _ => {
                            *q = Q::Unquoted {
                                word_start: false,
                                dollar: false,
                            };
                        }
                    }
                }

                let cur_ws = matches!(
                    *q,
                    Q::Unquoted {
                        word_start: true,
                        ..
                    }
                );
                if cur_frame == Frame::Param && ch == '}' {
                    frames.pop();
                    continue;
                }
                if ch == '#' && cur_ws && cur_frame != Frame::Param {
                    *q = Q::Comment;
                    continue;
                }
                match ch {
                    '\\' => *escaped = true,
                    '\'' => *q = Q::Single,
                    '"' => *q = Q::Double { dollar: false },
                    '$' => {
                        *q = Q::Unquoted {
                            word_start: false,
                            dollar: true,
                        };
                    }
                    '`' => *q = Q::Backtick { dq: false },
                    '(' => {
                        if let Frame::CmdSub(d) = frame {
                            *d += 1;
                        }
                        *q = Q::Unquoted {
                            word_start: true,
                            dollar: false,
                        };
                    }
                    ')' => {
                        if let Frame::CmdSub(d) = frame {
                            if *d > 0 {
                                *d -= 1;
                                *q = Q::Unquoted {
                                    word_start: true,
                                    dollar: false,
                                };
                            } else {
                                frames.pop();
                            }
                        } else {
                            *q = Q::Unquoted {
                                word_start: true,
                                dollar: false,
                            };
                        }
                    }
                    ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' => {
                        *q = Q::Unquoted {
                            word_start: true,
                            dollar: false,
                        };
                    }
                    _ => {
                        *q = Q::Unquoted {
                            word_start: false,
                            dollar: false,
                        };
                    }
                }
            }
        }
    }

    frames.len() == 1 && !frames[0].2 && matches!(frames[0].1, Q::Unquoted { .. } | Q::Comment)
}

#[test]
fn test_fuzz_shell_quoting_and_safety_invariant() {
    let mut rng = SimpleRng::new(0x1337_c0de);

    // Targeted cross-shell parity check: unbalanced/nested `case` inside `$(...)` must never
    // be accepted by `verify_shell_safety`.
    for cmd in [
        "printf '%s' \"$(case a in a) printf x;; esac; printf '%s' 'safe$(id)')\"",
        "printf '%s' \"$( (case a in a) printf x;; esac) ; printf '%s' 'safe$(id)' )\"",
        "echo \"$(case a in a) printf '\"';; esac)\" 'safe$(id)'",
    ] {
        assert!(
            verify_shell_safety(cmd).is_err(),
            "cross-shell ambiguous command must fail closed: {cmd}"
        );
    }

    for _ in 0..10_000 {
        let raw = rng.random_string(64);

        // Invariant 1: verify_shell_safety never panics on arbitrary input, and anything
        // it accepts must also stay balanced under Bash 3.2's strict `parse_matched_pair` model.
        if verify_shell_safety(&raw).is_ok() {
            assert!(
                bash32_cmdsub_balanced(&raw),
                "verify_shell_safety accepted command that desynchronizes Bash 3.2: {raw:?}"
            );
        }

        // Invariant 2: ANY string quoted by shell_quote MUST pass verify_shell_safety!
        let quoted = shell_quote(&raw);
        assert!(
            verify_shell_safety(&quoted).is_ok(),
            "shell_quote output failed verify_shell_safety: raw={raw:?}, quoted={quoted:?}"
        );
        assert!(
            bash32_cmdsub_balanced(&quoted),
            "shell_quote output failed Bash 3.2 balance oracle: raw={raw:?}, quoted={quoted:?}"
        );

        // Invariant 3: MacroContext::expand never panics on arbitrary templates, and
        // structured valid templates expanded with arbitrary payloads ALWAYS pass verify_shell_safety
        // and the Bash 3.2 balance oracle.
        let ctx = MacroContext {
            commit: Some(raw.clone()),
            branch: Some(raw.clone()),
            file: Some(raw.clone()),
            ..Default::default()
        };
        let _ = ctx.expand(&raw, |_| Some(raw.clone()));
        for tmpl in [
            "echo %(branch)",
            "echo \"%(branch)\"",
            "echo '%(branch)'",
            "echo \"$%(branch)(%(file))\"",
            "echo $(printf '%s' \"%(branch)\")",
            "echo $(printf '%s' '%(commit)')",
            "case a in a) printf '%s' %(branch);; esac",
        ] {
            let expanded = ctx
                .expand(tmpl, |_| None)
                .unwrap_or_else(|e| panic!("expand failed for `{tmpl}` with raw={raw:?}: {e}"));
            assert!(
                verify_shell_safety(&expanded).is_ok(),
                "expanded `{tmpl}` failed verify_shell_safety: raw={raw:?}, expanded={expanded:?}"
            );
            assert!(
                bash32_cmdsub_balanced(&expanded),
                "expanded `{tmpl}` failed Bash 3.2 balance oracle: raw={raw:?}, expanded={expanded:?}"
            );
        }
    }
}

#[test]
fn test_fuzz_ansi_sanitization_and_width_invariants() {
    let mut rng = SimpleRng::new(0xcafe_babe);

    for _ in 0..10_000 {
        let raw = rng.random_string(80);

        // Invariant 1: strip_control_chars never panics and eliminates control characters
        let stripped = strip_control_chars(&raw);
        for c in stripped.chars() {
            if c != '\t' && c != '\n' {
                assert!(!c.is_control(), "Found unstripped control character {c:?}");
            }
        }

        // Invariant 2: filter_sgr_only never panics and permits only SGR sequences
        let filtered = filter_sgr_only(&raw);
        assert!(
            !filtered.contains("\x1b]"),
            "OSC sequence leaked into filtered output"
        );
        assert!(
            !filtered.contains("\x1bP"),
            "DCS sequence leaked into filtered output"
        );
        assert!(
            !filtered.contains("\x1b_"),
            "APC sequence leaked into filtered output"
        );
        assert!(
            !filtered.contains("\x1b^"),
            "PM sequence leaked into filtered output"
        );

        // Invariant 3: visible_width never panics
        let w = visible_width(&raw);
        let max_target = rng.next_range(0, w + 10);

        // Invariant 4: truncate_visible_width never exceeds target width
        let truncated = truncate_visible_width(&raw, max_target);
        let trunc_w = visible_width(&truncated);
        assert!(
            trunc_w <= max_target,
            "truncate_visible_width exceeded max_target: trunc_w={trunc_w}, max_target={max_target}"
        );
    }
}

#[test]
fn test_fuzz_config_toml_parser_resilience() {
    let mut rng = SimpleRng::new(0xdead_f00d);

    for _ in 0..2_000 {
        let num_lines = rng.next_range(1, 8);
        let mut file_content = String::new();

        for _ in 0..num_lines {
            let cmd_type = rng.next_range(0, 4);
            match cmd_type {
                0 => {
                    let var_name = rng.random_string(10);
                    let val_content = rng.random_string(20);
                    let _ = writeln!(file_content, "[general]\n{var_name} = {val_content:?}");
                }
                1 => {
                    let km = rng.random_string(8);
                    let key = rng.random_string(5);
                    let act = rng.random_string(15);
                    let _ = writeln!(file_content, "[keybindings.{km}]\n{key:?} = {act:?}");
                }
                2 => {
                    let area = rng.random_string(10);
                    let spec = rng.random_string(15);
                    let _ = writeln!(file_content, "[colors]\n{area:?} = {spec:?}");
                }
                _ => {
                    let garbage = rng.random_string(30);
                    let _ = writeln!(file_content, "{garbage}");
                }
            }
        }

        // Invariant: parser never panics on arbitrary randomized TOML syntax
        let _ = Config::parse_toml(&file_content);
    }
}
