// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! CLI argument definitions and parsing.

use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// Canonical names of all user-facing CLI subcommands.
#[cfg(test)]
pub const ALL_SUBCOMMANDS: &[&str] = &[
    "main",
    "log",
    "status",
    "show",
    "blame",
    "tree",
    "blob",
    "refs",
    "stash",
    "reflog",
    "grep",
    "completions",
    "man",
    "version",
];

const PIPED_MODE_HELP: &str = "\
Piped Mode:
  git diff | tigrs                 Read piped diff or log output from stdin in the interactive pager";

/// Parses an optional `+N` (1-based initial line jump) argument for subcommands
/// that accept only a line jump (e.g. `tigrs status +10`).
fn parse_plus_line_arg(raw: &str) -> Result<usize, String> {
    let Some(num_str) = raw.strip_prefix('+') else {
        return Err(format!(
            "expected '+<line>' jump argument (e.g. '+10'), got '{raw}'"
        ));
    };
    if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid line jump '{raw}': expected '+<number>' (e.g. '+10')"
        ));
    }
    num_str
        .parse::<usize>()
        .map_err(|_| format!("line jump '{raw}' is out of range"))
}

/// Fast, memory-safe text-mode interface for Git written in pure Rust.
#[derive(Parser, Debug)]
#[command(
    name = "tigrs",
    version = tigrs_core::APP_VERSION,
    disable_version_flag = true,
    about = "Fast, memory-safe text-mode interface for Git written in pure Rust",
    after_help = PIPED_MODE_HELP
)]
#[allow(clippy::struct_excessive_bools)]
pub struct CliArgs {
    /// Print version information (`tigrs 0.3.0`).
    #[arg(
        short = 'v',
        short_alias = 'V',
        long = "version",
        action = clap::ArgAction::Version,
        help = "Print version"
    )]
    pub version: (),

    /// Run as if tigrs was started in `<directory>` instead of the current working directory.
    #[arg(short = 'C', long = "directory")]
    pub directory: Option<PathBuf>,

    /// Optional configuration file path (defaults to ~/.config/tigrs/config.toml).
    #[arg(short = 'c', long = "config")]
    pub config: Option<PathBuf>,

    /// Launch in read-only mode (disables staging, reverting, editor, and shell mutations).
    #[arg(
        long = "read-only",
        alias = "ro",
        conflicts_with = "update_mode",
        help = "Launch in read-only mode (disables staging, reverting, editor, and shell mutations)"
    )]
    pub read_only: bool,

    /// Launch with repository update mode enabled (default; overrides `general.read_only = true` in `config.toml`).
    #[arg(
        long = "update-mode",
        conflicts_with = "read_only",
        help = "Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)"
    )]
    pub update_mode: bool,

    /// Enable mouse support for this session (default; overrides `general.mouse = false` in `config.toml`).
    #[arg(
        long = "mouse",
        conflicts_with = "no_mouse",
        help = "Enable mouse support for this session (default; overrides general.mouse = false in config.toml)"
    )]
    pub mouse: bool,

    /// Disable mouse support for this session (overrides `general.mouse = true` in `config.toml`).
    #[arg(
        long = "no-mouse",
        conflicts_with = "mouse",
        help = "Disable mouse support for this session (overrides general.mouse = true in config.toml)"
    )]
    pub no_mouse: bool,

    /// Override UI display language for this session (auto, en, zh-CN, zh-TW, es, ja, fr, de, pt-BR).
    #[arg(
        long = "lang",
        value_name = "LANG",
        value_hint = clap::ValueHint::Other,
        help = "Override UI display language for this session (auto, en, zh-CN, zh-TW, es, ja, fr, de, pt-BR)"
    )]
    pub lang: Option<String>,

    /// Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows).
    #[arg(long = "debug-frame-stats", hide = true)]
    pub debug_frame_stats: bool,

    /// Explicit view/utility subcommand, or bare Git revision/`+line` fallback arguments.
    #[command(subcommand)]
    pub command: Option<CliCommand>,
}

impl CliArgs {
    /// Parses CLI arguments from [`std::env::args_os`], preserving a leading top-level
    /// `-- <path>...` separator (e.g. `tigrs -- deleted_file.txt`) that Clap would
    /// otherwise strip before forwarding to the external bare-rev fallback.
    pub fn parse_cli() -> Self {
        match Self::try_parse_cli_from(std::env::args_os()) {
            Ok(args) => args,
            Err(err) => err.exit(),
        }
    }

    /// Fallible variant of [`Self::parse_cli`] for unit tests and programmatic parsing.
    pub fn try_parse_cli_from<I, T>(itr: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let raw: Vec<std::ffi::OsString> = itr.into_iter().map(Into::into).collect();
        let normalized = normalize_top_level_double_dash(raw);
        Self::try_parse_from(normalized)
    }
}

/// Translates a top-level `-- <path>...` separator or `-..` / `-...` previous-branch range
/// token (before any subcommand or bare rev arg) into `main ...` so Clap preserves `--` instead of
/// stripping it and does not mistake `-..HEAD` for a short flag cluster.
fn normalize_top_level_double_dash(raw: Vec<std::ffi::OsString>) -> Vec<std::ffi::OsString> {
    let mut i = 1usize;
    while i < raw.len() {
        let tok = raw[i].as_os_str();
        if tok == "--" {
            if i + 1 < raw.len() {
                let mut out = Vec::with_capacity(raw.len() + 1);
                out.extend_from_slice(&raw[..i]);
                out.push(std::ffi::OsString::from("main"));
                out.extend_from_slice(&raw[i..]);
                return out;
            }
            return raw;
        }
        if tok == "-C"
            || tok == "--directory"
            || tok == "-c"
            || tok == "--config"
            || tok == "--lang"
        {
            // Skip this option and its value argument (even if the value is literally `"--"`).
            i += 2;
            continue;
        }
        if tok.as_encoded_bytes().starts_with(b"-..") {
            let mut out = Vec::with_capacity(raw.len() + 1);
            out.extend_from_slice(&raw[..i]);
            out.push(std::ffi::OsString::from("main"));
            out.extend_from_slice(&raw[i..]);
            return out;
        }
        if tok.as_encoded_bytes().starts_with(b"-") && tok != "-" {
            i += 1;
            continue;
        }
        // First non-option token is a subcommand or bare rev arg; let Clap handle it directly.
        break;
    }
    raw
}

/// Top-level `tigrs` subcommands.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Browse commit history with DAG graph and split diff pane (default)
    Main {
        /// Git revision, branch, commit range, or `+line` arguments
        #[arg(allow_hyphen_values = true, value_name = "REV")]
        rev_args: Vec<String>,
        /// Pathspecs after `--` (e.g. `tigrs main -- src/main.rs`)
        #[arg(last = true, value_name = "PATH")]
        pathspecs: Vec<String>,
    },
    /// Browse commit log with full messages and diffstats
    Log {
        /// Git revision, branch, commit range, or `+line` arguments
        #[arg(allow_hyphen_values = true, value_name = "REV")]
        rev_args: Vec<String>,
        /// Pathspecs after `--` (e.g. `tigrs log -- src/main.rs`)
        #[arg(last = true, value_name = "PATH")]
        pathspecs: Vec<String>,
    },
    /// Inspect working tree status; stage, unstage, or discard changes
    Status {
        /// Optional initial `+line` jump argument
        #[arg(value_name = "+LINE", value_parser = parse_plus_line_arg)]
        line: Option<usize>,
    },
    /// Display commit header, diffstat, and patch (defaults to HEAD)
    Show {
        /// Optional revision and/or `+line` jump argument (defaults to HEAD)
        #[arg(num_args = 0..=2, value_name = "REV")]
        args: Vec<String>,
        /// Literal revision after `--` (not interpreted as `+line`)
        #[arg(last = true, num_args = 0..=1, value_name = "REV")]
        literal_rev: Option<String>,
    },
    /// Annotate file lines with originating commit, author, and date
    Blame {
        /// `[rev] <path>` (or `<rev>:<path>`) and optional `+line` arguments
        #[arg(num_args = 0..=3, value_name = "ARGS")]
        args: Vec<String>,
        /// Literal file path after `--` (e.g. `tigrs blame HEAD -- +10`)
        #[arg(last = true, num_args = 0..=1, value_name = "PATH")]
        literal_path: Option<String>,
    },
    /// Browse repository directory tree at a revision (defaults to HEAD)
    Tree {
        /// Optional `[rev] [path]` (or `<rev>:<path>`) and `+line` arguments
        #[arg(num_args = 0..=3, value_name = "ARGS")]
        args: Vec<String>,
        /// Literal directory path after `--` (e.g. `tigrs tree HEAD -- +10`)
        #[arg(last = true, num_args = 0..=1, value_name = "PATH")]
        literal_path: Option<String>,
    },
    /// View syntax-highlighted file contents at a revision
    Blob {
        /// `[rev] <path>` (or `<rev>:<path>`) and optional `+line` arguments
        #[arg(num_args = 0..=3, value_name = "ARGS")]
        args: Vec<String>,
        /// Literal file path after `--` (e.g. `tigrs blob HEAD -- +10`)
        #[arg(last = true, num_args = 0..=1, value_name = "PATH")]
        literal_path: Option<String>,
    },
    /// Browse branches, remote-tracking refs, and tags
    Refs {
        /// Optional initial `+line` jump argument
        #[arg(value_name = "+LINE", value_parser = parse_plus_line_arg)]
        line: Option<usize>,
    },
    /// Browse and inspect Git stash entries
    Stash {
        /// Optional initial `+line` jump argument
        #[arg(value_name = "+LINE", value_parser = parse_plus_line_arg)]
        line: Option<usize>,
    },
    /// Browse reference log entries (defaults to HEAD)
    Reflog {
        /// Optional reference name and/or `+line` jump argument (defaults to HEAD)
        #[arg(num_args = 0..=2, value_name = "REF")]
        args: Vec<String>,
        /// Literal reference name after `--` (not interpreted as `+line`)
        #[arg(last = true, num_args = 0..=1, value_name = "REF")]
        literal_ref: Option<String>,
    },
    /// Search tracked files in the working tree for a pattern
    Grep {
        /// Search pattern and optional `+line` jump argument
        #[arg(allow_hyphen_values = true, value_name = "PATTERN")]
        args: Vec<String>,
        /// Literal search pattern after `--` (not interpreted as flags or `+line`)
        #[arg(last = true, num_args = 0..=1, value_name = "PATTERN")]
        literal_pattern: Option<String>,
    },
    /// Generate shell completions (bash, zsh, fish, elvish, powershell)
    Completions {
        /// Target shell (bash, zsh, fish, elvish, powershell)
        #[arg(short = 's', long = "shell", conflicts_with = "positional_shell")]
        shell: Option<String>,
        /// Target shell as a positional argument (bash, zsh, fish, elvish, powershell)
        #[arg(value_name = "SHELL")]
        positional_shell: Option<String>,
    },
    /// Generate the UNIX manual page (tigrs.1) in roff format to stdout
    Man,
    /// Print version information
    Version,
    /// Bare Git revision, branch, `+line`, or commit range fallback (opens main view).
    #[command(external_subcommand)]
    BareRevArgs(Vec<String>),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_cli_args() {
        let args = CliArgs::try_parse_cli_from(["tigrs"]).expect("default parse");
        assert_eq!(args.command, None);
        assert_eq!(args.directory, None);
        assert_eq!(args.config, None);
        assert!(!args.read_only);
        assert!(!args.update_mode);
    }

    #[test]
    fn test_subcommands_and_views() {
        let status = CliArgs::try_parse_from(["tigrs", "status"]).expect("status");
        assert_eq!(status.command, Some(CliCommand::Status { line: None }));

        let status_line = CliArgs::try_parse_from(["tigrs", "status", "+12"]).expect("status +12");
        assert_eq!(
            status_line.command,
            Some(CliCommand::Status { line: Some(12) })
        );

        let blame = CliArgs::try_parse_from(["tigrs", "blame", "src/main.rs"]).expect("blame");
        assert_eq!(
            blame.command,
            Some(CliCommand::Blame {
                args: vec!["src/main.rs".to_string()],
                literal_path: None,
            })
        );

        let tree = CliArgs::try_parse_from(["tigrs", "tree", "HEAD:src"]).expect("tree");
        assert_eq!(
            tree.command,
            Some(CliCommand::Tree {
                args: vec!["HEAD:src".to_string()],
                literal_path: None,
            })
        );

        let blob = CliArgs::try_parse_from(["tigrs", "blob", "HEAD:README.md"]).expect("blob");
        assert_eq!(
            blob.command,
            Some(CliCommand::Blob {
                args: vec!["HEAD:README.md".to_string()],
                literal_path: None,
            })
        );

        let show = CliArgs::try_parse_from(["tigrs", "show", "HEAD~1"]).expect("show");
        assert_eq!(
            show.command,
            Some(CliCommand::Show {
                args: vec!["HEAD~1".to_string()],
                literal_rev: None,
            })
        );

        let refs = CliArgs::try_parse_from(["tigrs", "refs"]).expect("refs");
        assert_eq!(refs.command, Some(CliCommand::Refs { line: None }));

        let stash = CliArgs::try_parse_from(["tigrs", "stash"]).expect("stash");
        assert_eq!(stash.command, Some(CliCommand::Stash { line: None }));

        let reflog = CliArgs::try_parse_from(["tigrs", "reflog"]).expect("reflog");
        assert_eq!(
            reflog.command,
            Some(CliCommand::Reflog {
                args: vec![],
                literal_ref: None,
            })
        );

        let grep = CliArgs::try_parse_from(["tigrs", "grep", "pattern"]).expect("grep");
        assert_eq!(
            grep.command,
            Some(CliCommand::Grep {
                args: vec!["pattern".to_string()],
                literal_pattern: None,
            })
        );

        let log = CliArgs::try_parse_from(["tigrs", "log", "origin/main..HEAD"]).expect("log");
        assert_eq!(
            log.command,
            Some(CliCommand::Log {
                rev_args: vec!["origin/main..HEAD".to_string()],
                pathspecs: vec![],
            })
        );

        let main = CliArgs::try_parse_from(["tigrs", "main"]).expect("main");
        assert_eq!(
            main.command,
            Some(CliCommand::Main {
                rev_args: vec![],
                pathspecs: vec![],
            })
        );

        let comp = CliArgs::try_parse_from(["tigrs", "completions", "zsh"]).expect("completions");
        assert_eq!(
            comp.command,
            Some(CliCommand::Completions {
                shell: None,
                positional_shell: Some("zsh".to_string()),
            })
        );

        let manual = CliArgs::try_parse_from(["tigrs", "man"]).expect("man");
        assert_eq!(manual.command, Some(CliCommand::Man));

        let ver = CliArgs::try_parse_from(["tigrs", "version"]).expect("version");
        assert_eq!(ver.command, Some(CliCommand::Version));
    }

    #[test]
    fn test_flags_and_options() {
        let args = CliArgs::try_parse_from([
            "tigrs",
            "-C",
            "/path/to/repo",
            "-c",
            "/path/to/config.toml",
            "status",
        ])
        .expect("flags parse");

        assert_eq!(args.directory, Some(PathBuf::from("/path/to/repo")));
        assert_eq!(args.config, Some(PathBuf::from("/path/to/config.toml")));
        assert_eq!(args.command, Some(CliCommand::Status { line: None }));
    }

    #[test]
    fn test_completions_shell_flag_scoped_to_completions() {
        let args = CliArgs::try_parse_from(["tigrs", "completions", "-s", "fish"])
            .expect("completions flag");
        assert_eq!(
            args.command,
            Some(CliCommand::Completions {
                shell: Some("fish".to_string()),
                positional_shell: None,
            })
        );

        // `-s` / `--shell` must NOT be accepted at top-level or on unrelated subcommands.
        assert!(CliArgs::try_parse_from(["tigrs", "-s", "fish"]).is_err());
        assert!(CliArgs::try_parse_from(["tigrs", "-s", "fish", "status"]).is_err());
        assert!(CliArgs::try_parse_from(["tigrs", "status", "--shell", "fish"]).is_err());
    }

    #[test]
    fn test_trailing_rev_arguments_and_pathspecs() {
        let args = CliArgs::try_parse_from([
            "tigrs",
            "log",
            "main..feature",
            "--",
            "crates/tigrs-ui",
            "crates/tigrs-git",
        ])
        .expect("trailing rev args");

        assert_eq!(
            args.command,
            Some(CliCommand::Log {
                rev_args: vec![
                    "main..feature".to_string(),
                    "--".to_string(),
                    "crates/tigrs-ui".to_string(),
                    "crates/tigrs-git".to_string(),
                ],
                pathspecs: vec![],
            })
        );
    }

    #[test]
    fn test_unknown_flags_return_error() {
        assert!(CliArgs::try_parse_from(["tigrs", "--nonexistent-flag"]).is_err());
        assert!(CliArgs::try_parse_from(["tigrs", "-Z"]).is_err());
    }

    #[test]
    fn test_help_and_version_flags() {
        for flag in ["-h", "--help"] {
            let help = CliArgs::try_parse_from(["tigrs", flag]);
            assert!(help.is_err());
            let err_str = help.unwrap_err().to_string();
            assert!(err_str.contains("Usage:") && err_str.contains("Options:"));
            assert!(err_str.contains("Commands:"));
            for expected in ALL_SUBCOMMANDS {
                assert!(
                    err_str.contains(expected),
                    "Missing '{expected}' in {flag} output:\n{err_str}"
                );
            }
        }

        // Utility subcommands must not inherit top-level repo/runtime flags.
        for utility in ["version", "man", "completions"] {
            let err_str = CliArgs::try_parse_from(["tigrs", utility, "--help"])
                .unwrap_err()
                .to_string();
            assert!(
                !err_str.contains("--read-only")
                    && !err_str.contains("--directory")
                    && !err_str.contains("--lang"),
                "Utility subcommand '{utility}' should not advertise top-level flags:\n{err_str}"
            );
        }

        // Subcommand `--help` still works even when `allow_hyphen_values` is enabled.
        for sub in ["main", "log", "grep"] {
            let err = CliArgs::try_parse_from(["tigrs", sub, "--help"]).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        }

        let version = CliArgs::try_parse_from(["tigrs", "--version"]);
        assert!(version.is_err());
        let ver_str = version.unwrap_err().to_string();
        assert!(ver_str.contains("tigrs"));
    }

    #[test]
    fn test_combined_directory_and_subcommand_arguments() {
        let args = CliArgs::try_parse_from([
            "tigrs",
            "-C",
            "/tmp/custom_repo",
            "blame",
            "src/lib.rs",
            "HEAD~2",
        ])
        .expect("parse combined args");

        assert_eq!(args.directory, Some(PathBuf::from("/tmp/custom_repo")));
        assert_eq!(
            args.command,
            Some(CliCommand::Blame {
                args: vec!["src/lib.rs".to_string(), "HEAD~2".to_string()],
                literal_path: None,
            })
        );
        assert!(!args.update_mode);
    }

    #[test]
    fn test_read_only_and_update_mode_flags_and_conflict() {
        let default_args = CliArgs::try_parse_from(["tigrs", "status"]).expect("default status");
        assert!(!default_args.read_only);
        assert!(!default_args.update_mode);

        let ro_args =
            CliArgs::try_parse_from(["tigrs", "--read-only", "status"]).expect("read-only");
        assert!(ro_args.read_only);
        assert!(!ro_args.update_mode);
        assert_eq!(ro_args.command, Some(CliCommand::Status { line: None }));

        let update_args =
            CliArgs::try_parse_from(["tigrs", "--update-mode", "status"]).expect("update-mode");
        assert!(update_args.update_mode);
        assert!(!update_args.read_only);
        assert_eq!(update_args.command, Some(CliCommand::Status { line: None }));

        // Mutually exclusive flags must error cleanly.
        let conflict = CliArgs::try_parse_from(["tigrs", "--read-only", "--update-mode", "status"]);
        assert!(conflict.is_err());
        assert_eq!(
            conflict.unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );

        // Top-level flags placed after subcommands must NOT be silently ignored or bypass conflict checks.
        assert!(
            CliArgs::try_parse_from(["tigrs", "--read-only", "status", "--update-mode"]).is_err()
        );
        assert!(
            CliArgs::try_parse_from(["tigrs", "--update-mode", "status", "--read-only"]).is_err()
        );
        assert!(CliArgs::try_parse_from(["tigrs", "show", "HEAD", "--read-only"]).is_err());
        assert!(CliArgs::try_parse_from(["tigrs", "status", "+1", "--read-only"]).is_err());
        assert!(CliArgs::try_parse_from(["tigrs", "status", "unexpected"]).is_err());
        assert!(CliArgs::try_parse_from(["tigrs", "refs", "+1", "--read-only"]).is_err());
        assert!(CliArgs::try_parse_from(["tigrs", "stash", "+1", "--read-only"]).is_err());
        assert!(
            CliArgs::try_parse_from(["tigrs", "blame", "HEAD", "README.md", "--read-only"])
                .is_err()
        );
        assert!(
            CliArgs::try_parse_from(["tigrs", "blob", "HEAD", "README.md", "--read-only"]).is_err()
        );
        assert!(
            CliArgs::try_parse_from(["tigrs", "tree", "HEAD", "crates", "--read-only"]).is_err()
        );
        assert!(CliArgs::try_parse_from(["tigrs", "reflog", "HEAD", "--read-only"]).is_err());
    }

    #[test]
    fn test_cli_grammar_characterization_and_double_dash_preservation() {
        // Bare revision range and +line fallback land in `CliCommand::BareRevArgs`
        // so `run_repository_mode` routes them to MainView.
        let bare_rev = CliArgs::try_parse_from(["tigrs", "HEAD~5..HEAD"]).expect("bare rev");
        assert_eq!(
            bare_rev.command,
            Some(CliCommand::BareRevArgs(vec!["HEAD~5..HEAD".to_string()]))
        );

        let bare_plus = CliArgs::try_parse_from(["tigrs", "+42"]).expect("bare +line");
        assert_eq!(
            bare_plus.command,
            Some(CliCommand::BareRevArgs(vec!["+42".to_string()]))
        );

        // Bare `-- <path>` preserves pathspec separation on the top-level command.
        let bare_dash_path =
            CliArgs::try_parse_cli_from(["tigrs", "--", "deleted_file.txt"]).expect("bare -- path");
        assert_eq!(
            bare_dash_path.command,
            Some(CliCommand::Main {
                rev_args: vec![],
                pathspecs: vec!["deleted_file.txt".to_string()],
            })
        );

        let bare_dash_subcmd_name =
            CliArgs::try_parse_cli_from(["tigrs", "--", "status"]).expect("bare -- status");
        assert_eq!(
            bare_dash_subcmd_name.command,
            Some(CliCommand::Main {
                rev_args: vec![],
                pathspecs: vec!["status".to_string()],
            })
        );

        let bare_dash_plus =
            CliArgs::try_parse_cli_from(["tigrs", "--", "+10"]).expect("bare -- +10");
        assert_eq!(
            bare_dash_plus.command,
            Some(CliCommand::Main {
                rev_args: vec![],
                pathspecs: vec!["+10".to_string()],
            })
        );

        let dir_then_bare_dash =
            CliArgs::try_parse_cli_from(["tigrs", "-C", "/tmp/repo", "--", "deleted_file.txt"])
                .expect("-C dir -- path");
        assert_eq!(
            dir_then_bare_dash.directory,
            Some(PathBuf::from("/tmp/repo"))
        );
        assert_eq!(
            dir_then_bare_dash.command,
            Some(CliCommand::Main {
                rev_args: vec![],
                pathspecs: vec!["deleted_file.txt".to_string()],
            })
        );

        // `-C -- status` must not rewrite `--` into `main --`; Clap rejects the missing `-C` value.
        assert!(CliArgs::try_parse_cli_from(["tigrs", "-C", "--", "status"]).is_err());

        // Bare `-` resolves to BareRevArgs(["-"]) (previous branch `@{-1}`).
        let bare_dash_branch = CliArgs::try_parse_cli_from(["tigrs", "-"]).expect("bare -");
        assert_eq!(
            bare_dash_branch.command,
            Some(CliCommand::BareRevArgs(vec!["-".to_string()]))
        );

        // `grep +5 -- +10` preserves `--` so `+5` is the line jump and `+10` is the literal pattern.
        let grep_line_and_plus = CliArgs::try_parse_cli_from(["tigrs", "grep", "+5", "--", "+10"])
            .expect("grep +5 -- +10");
        assert_eq!(
            grep_line_and_plus.command,
            Some(CliCommand::Grep {
                args: vec!["+5".to_string(), "--".to_string(), "+10".to_string()],
                literal_pattern: None,
            })
        );

        // `show +10 -- +20` and `blob +10 HEAD -- +20` keep post-`--` tokens literal.
        let show_line_and_lit = CliArgs::try_parse_cli_from(["tigrs", "show", "+10", "--", "+20"])
            .expect("show +10 -- +20");
        assert_eq!(
            show_line_and_lit.command,
            Some(CliCommand::Show {
                args: vec!["+10".to_string()],
                literal_rev: Some("+20".to_string()),
            })
        );
        let blob_line_and_lit =
            CliArgs::try_parse_cli_from(["tigrs", "blob", "+10", "HEAD", "--", "+20"])
                .expect("blob +10 HEAD -- +20");
        assert_eq!(
            blob_line_and_lit.command,
            Some(CliCommand::Blob {
                args: vec!["+10".to_string(), "HEAD".to_string()],
                literal_path: Some("+20".to_string()),
            })
        );

        // Bare revision followed by a pathspec or word matching a subcommand stays in BareRevArgs.
        let bare_range_path =
            CliArgs::try_parse_from(["tigrs", "HEAD~5..HEAD", "--", "status"]).expect("bare path");
        assert_eq!(
            bare_range_path.command,
            Some(CliCommand::BareRevArgs(vec![
                "HEAD~5..HEAD".to_string(),
                "--".to_string(),
                "status".to_string(),
            ]))
        );

        // `-C log` treats `log` as the directory value, leaving `command == None`
        let dir_named_log = CliArgs::try_parse_from(["tigrs", "-C", "log"]).expect("-C log");
        assert_eq!(dir_named_log.directory, Some(PathBuf::from("log")));
        assert_eq!(dir_named_log.command, None);

        let dir_named_log_with_subcmd =
            CliArgs::try_parse_from(["tigrs", "-C", "log", "log"]).expect("-C log log");
        assert_eq!(
            dir_named_log_with_subcmd.directory,
            Some(PathBuf::from("log"))
        );
        assert_eq!(
            dir_named_log_with_subcmd.command,
            Some(CliCommand::Log {
                rev_args: vec![],
                pathspecs: vec![],
            })
        );

        // Short aliases and hidden debug flag
        let ro_alias = CliArgs::try_parse_from(["tigrs", "--ro", "status"]).expect("--ro alias");
        assert!(ro_alias.read_only);
        assert_eq!(ro_alias.command, Some(CliCommand::Status { line: None }));

        let frame_stats = CliArgs::try_parse_from(["tigrs", "--debug-frame-stats", "log"])
            .expect("--debug-frame-stats");
        assert!(frame_stats.debug_frame_stats);
        assert_eq!(
            frame_stats.command,
            Some(CliCommand::Log {
                rev_args: vec![],
                pathspecs: vec![],
            })
        );

        // Version short flags (-v and -V alias) trigger Clap Version error exit
        for flag in ["-v", "-V", "--version"] {
            let err = CliArgs::try_parse_from(["tigrs", flag]).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        }

        // `version` subcommand parses normally
        let ver_sub = CliArgs::try_parse_from(["tigrs", "version"]).expect("version subcommand");
        assert_eq!(ver_sub.command, Some(CliCommand::Version));

        // Previous-branch shorthand `-` and `-..HEAD` work on `main`/`log`/`show`.
        let main_prev = CliArgs::try_parse_from(["tigrs", "main", "-"]).expect("main -");
        assert_eq!(
            main_prev.command,
            Some(CliCommand::Main {
                rev_args: vec!["-".to_string()],
                pathspecs: vec![],
            })
        );
        let main_prev_range =
            CliArgs::try_parse_from(["tigrs", "main", "-..HEAD"]).expect("main -..HEAD");
        assert_eq!(
            main_prev_range.command,
            Some(CliCommand::Main {
                rev_args: vec!["-..HEAD".to_string()],
                pathspecs: vec![],
            })
        );
        let show_prev = CliArgs::try_parse_from(["tigrs", "show", "-"]).expect("show -");
        assert_eq!(
            show_prev.command,
            Some(CliCommand::Show {
                args: vec!["-".to_string()],
                literal_rev: None,
            })
        );

        // Leading `--` separates pathspecs on `main`/`log` and literal values on `grep`/`blob`/`blame`.
        let main_dash_path = CliArgs::try_parse_from(["tigrs", "main", "--", "deleted_file.txt"])
            .expect("main -- path");
        assert_eq!(
            main_dash_path.command,
            Some(CliCommand::Main {
                rev_args: vec![],
                pathspecs: vec!["deleted_file.txt".to_string()],
            })
        );

        let main_range_path =
            CliArgs::try_parse_from(["tigrs", "main", "HEAD~5..HEAD", "--", "crates/tigrs-cli"])
                .expect("main range -- path");
        assert_eq!(
            main_range_path.command,
            Some(CliCommand::Main {
                rev_args: vec![
                    "HEAD~5..HEAD".to_string(),
                    "--".to_string(),
                    "crates/tigrs-cli".to_string(),
                ],
                pathspecs: vec![],
            })
        );

        // Top-level flags must NOT hijack `grep` patterns like `--read-only`, `-c`, or `-v`.
        let grep_ro =
            CliArgs::try_parse_from(["tigrs", "grep", "--read-only"]).expect("grep --read-only");
        assert!(!grep_ro.read_only);
        assert_eq!(
            grep_ro.command,
            Some(CliCommand::Grep {
                args: vec!["--read-only".to_string()],
                literal_pattern: None,
            })
        );

        let grep_c = CliArgs::try_parse_from(["tigrs", "grep", "-c"]).expect("grep -c");
        assert_eq!(grep_c.config, None);
        assert_eq!(
            grep_c.command,
            Some(CliCommand::Grep {
                args: vec!["-c".to_string()],
                literal_pattern: None,
            })
        );

        let grep_literal_plus =
            CliArgs::try_parse_from(["tigrs", "grep", "--", "+10"]).expect("grep -- +10");
        assert_eq!(
            grep_literal_plus.command,
            Some(CliCommand::Grep {
                args: vec![],
                literal_pattern: Some("+10".to_string()),
            })
        );

        let blob_literal_plus =
            CliArgs::try_parse_from(["tigrs", "blob", "--", "+10"]).expect("blob -- +10");
        assert_eq!(
            blob_literal_plus.command,
            Some(CliCommand::Blob {
                args: vec![],
                literal_path: Some("+10".to_string()),
            })
        );

        let blame_literal_plus = CliArgs::try_parse_from(["tigrs", "blame", "HEAD", "--", "+10"])
            .expect("blame HEAD -- +10");
        assert_eq!(
            blame_literal_plus.command,
            Some(CliCommand::Blame {
                args: vec!["HEAD".to_string()],
                literal_path: Some("+10".to_string()),
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_normalize_top_level_double_dash_preserves_attached_non_utf8_dir_option() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let mut attached_dir = b"-C/tmp/repo_".to_vec();
        attached_dir.push(0xFF);
        let args = CliArgs::try_parse_cli_from([
            OsString::from("tigrs"),
            OsString::from_vec(attached_dir.clone()),
            OsString::from("--"),
            OsString::from("deleted_file.txt"),
        ])
        .expect("attached non-UTF-8 -C<path> -- <file>");
        assert_eq!(
            args.directory,
            Some(PathBuf::from(OsString::from_vec(
                attached_dir[2..].to_vec()
            )))
        );
        assert_eq!(
            args.command,
            Some(CliCommand::Main {
                rev_args: vec![],
                pathspecs: vec!["deleted_file.txt".to_string()],
            })
        );
    }

    #[test]
    fn test_lang_flag_non_global_and_double_dash_normalization() {
        // Top-level --lang before subcommand works.
        let top = CliArgs::try_parse_cli_from(["tigrs", "--lang", "zh-CN", "grep", "needle"])
            .expect("top-level --lang before subcommand");
        assert_eq!(top.lang.as_deref(), Some("zh-CN"));
        assert_eq!(
            top.command,
            Some(CliCommand::Grep {
                args: vec!["needle".to_string()],
                literal_pattern: None,
            })
        );

        // Non-global invariant: `tigrs grep --lang` searches for literal "--lang".
        let grep_pat = CliArgs::try_parse_cli_from(["tigrs", "grep", "--lang"])
            .expect("grep --lang must not be hijacked");
        assert_eq!(grep_pat.lang, None);
        assert_eq!(
            grep_pat.command,
            Some(CliCommand::Grep {
                args: vec!["--lang".to_string()],
                literal_pattern: None,
            })
        );

        // Double-dash normalization skips `--lang <VAL>` and `--lang=<VAL>`.
        let sep = CliArgs::try_parse_cli_from(["tigrs", "--lang", "zh-CN", "--", "deleted.txt"])
            .expect("--lang <VAL> -- <PATH>");
        assert_eq!(sep.lang.as_deref(), Some("zh-CN"));
        assert_eq!(
            sep.command,
            Some(CliCommand::Main {
                rev_args: vec![],
                pathspecs: vec!["deleted.txt".to_string()],
            })
        );

        let attached = CliArgs::try_parse_cli_from(["tigrs", "--lang=es", "--", "deleted.txt"])
            .expect("--lang=<VAL> -- <PATH>");
        assert_eq!(attached.lang.as_deref(), Some("es"));
        assert_eq!(
            attached.command,
            Some(CliCommand::Main {
                rev_args: vec![],
                pathspecs: vec!["deleted.txt".to_string()],
            })
        );

        // Attached `--lang=zh-CN` without `--` works as top-level option.
        let attached_plain =
            CliArgs::try_parse_cli_from(["tigrs", "--lang=zh-CN", "status"]).expect("--lang=zh-CN");
        assert_eq!(attached_plain.lang.as_deref(), Some("zh-CN"));
        assert_eq!(
            attached_plain.command,
            Some(CliCommand::Status { line: None })
        );

        // Empty `--lang=` parses as Some("") (rejected later by strict Language parser).
        let empty_val = CliArgs::try_parse_cli_from(["tigrs", "--lang="]).expect("--lang=");
        assert_eq!(empty_val.lang.as_deref(), Some(""));

        // Missing value after `--lang` is rejected by Clap.
        assert!(CliArgs::try_parse_cli_from(["tigrs", "--lang"]).is_err());

        // Non-global invariant: `tigrs status --lang zh-CN` is rejected.
        assert!(CliArgs::try_parse_cli_from(["tigrs", "status", "--lang", "zh-CN"]).is_err());

        // Non-global invariant: `tigrs grep --lang=zh-CN` searches for literal `--lang=zh-CN`.
        let grep_eq = CliArgs::try_parse_cli_from(["tigrs", "grep", "--lang=zh-CN"])
            .expect("grep --lang=zh-CN must be literal pattern");
        assert_eq!(grep_eq.lang, None);
        assert_eq!(
            grep_eq.command,
            Some(CliCommand::Grep {
                args: vec!["--lang=zh-CN".to_string()],
                literal_pattern: None,
            })
        );

        // Combined `-C <dir> --lang <VAL> -- <PATH>` preserves both options and pathspec.
        let combo = CliArgs::try_parse_cli_from([
            "tigrs",
            "-C",
            "/tmp/repo",
            "--lang",
            "zh-CN",
            "--",
            "src/lib.rs",
        ])
        .expect("-C dir --lang zh-CN -- path");
        assert_eq!(combo.directory, Some(PathBuf::from("/tmp/repo")));
        assert_eq!(combo.lang.as_deref(), Some("zh-CN"));
        assert_eq!(
            combo.command,
            Some(CliCommand::Main {
                rev_args: vec![],
                pathspecs: vec!["src/lib.rs".to_string()],
            })
        );
    }

    #[test]
    fn test_round23_p0_2_leading_dash_range_tokens_splice_main() {
        let two_dot = CliArgs::try_parse_cli_from(["tigrs", "-..HEAD"]).expect("tigrs -..HEAD");
        assert_eq!(
            two_dot.command,
            Some(CliCommand::Main {
                rev_args: vec!["-..HEAD".to_string()],
                pathspecs: vec![],
            })
        );

        let three_dot =
            CliArgs::try_parse_cli_from(["tigrs", "-...feature"]).expect("tigrs -...feature");
        assert_eq!(
            three_dot.command,
            Some(CliCommand::Main {
                rev_args: vec!["-...feature".to_string()],
                pathspecs: vec![],
            })
        );

        // After explicit `--`, `-..HEAD` must remain a literal pathspec rather than a range.
        let after_dd =
            CliArgs::try_parse_cli_from(["tigrs", "--", "-..HEAD"]).expect("tigrs -- -..HEAD");
        assert_eq!(
            after_dd.command,
            Some(CliCommand::Main {
                rev_args: vec![],
                pathspecs: vec!["-..HEAD".to_string()],
            })
        );
    }

    #[test]
    fn test_plus_line_parser_validation_and_subcommand_edge_cases() {
        // Valid +N jumps on status, refs, stash
        for (sub, line) in [("status", "+0"), ("refs", "+1"), ("stash", "+999")] {
            let parsed = CliArgs::try_parse_cli_from(["tigrs", sub, line]).unwrap();
            let expected = line[1..].parse::<usize>().unwrap();
            match parsed.command {
                Some(
                    CliCommand::Status { line: l }
                    | CliCommand::Refs { line: l }
                    | CliCommand::Stash { line: l },
                ) => assert_eq!(l, Some(expected)),
                other => panic!("unexpected command for {sub} {line}: {other:?}"),
            }
        }

        // Invalid +N tokens on status/refs/stash produce clear errors
        for bad in [
            "+",
            "+abc",
            "+-1",
            "+1a",
            "10",
            "+999999999999999999999999999999",
        ] {
            let err = CliArgs::try_parse_cli_from(["tigrs", "status", bad]).unwrap_err();
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ValueValidation,
                "expected ValueValidation for status {bad:?}, got {err}"
            );
        }

        // Completions: default (no shell), conflict between -s and positional
        let comp_default = CliArgs::try_parse_cli_from(["tigrs", "completions"]).unwrap();
        assert_eq!(
            comp_default.command,
            Some(CliCommand::Completions {
                shell: None,
                positional_shell: None,
            })
        );
        let comp_conflict =
            CliArgs::try_parse_cli_from(["tigrs", "completions", "-s", "bash", "zsh"]).unwrap_err();
        assert_eq!(
            comp_conflict.kind(),
            clap::error::ErrorKind::ArgumentConflict
        );

        // normalize_top_level_double_dash edge cases:
        // 1. Trailing bare `--` with nothing after leaves command as None
        let bare_dd = CliArgs::try_parse_cli_from(["tigrs", "--"]).unwrap();
        assert_eq!(bare_dd.command, None);

        // 2. Top-level flags (`-c`, `--config`, `--directory`, `--read-only`, `--update-mode`,
        //    `--debug-frame-stats`) before `-- <path>` or `-..HEAD`
        let cfg_dd = CliArgs::try_parse_cli_from([
            "tigrs",
            "-c",
            "/tmp/tigrs.toml",
            "--read-only",
            "--",
            "src/lib.rs",
        ])
        .unwrap();
        assert_eq!(cfg_dd.config, Some(PathBuf::from("/tmp/tigrs.toml")));
        assert!(cfg_dd.read_only);
        assert_eq!(
            cfg_dd.command,
            Some(CliCommand::Main {
                rev_args: vec![],
                pathspecs: vec!["src/lib.rs".to_string()],
            })
        );

        let attached_eq_dd = CliArgs::try_parse_cli_from([
            "tigrs",
            "--directory=/tmp/repo",
            "--config=/tmp/cfg.toml",
            "--",
            "file.txt",
        ])
        .unwrap();
        assert_eq!(attached_eq_dd.directory, Some(PathBuf::from("/tmp/repo")));
        assert_eq!(attached_eq_dd.config, Some(PathBuf::from("/tmp/cfg.toml")));
        assert_eq!(
            attached_eq_dd.command,
            Some(CliCommand::Main {
                rev_args: vec![],
                pathspecs: vec!["file.txt".to_string()],
            })
        );

        let dir_dash_range =
            CliArgs::try_parse_cli_from(["tigrs", "-C", "/tmp/repo", "-..HEAD"]).unwrap();
        assert_eq!(dir_dash_range.directory, Some(PathBuf::from("/tmp/repo")));
        assert_eq!(
            dir_dash_range.command,
            Some(CliCommand::Main {
                rev_args: vec!["-..HEAD".to_string()],
                pathspecs: vec![],
            })
        );

        // `-c -- status` and `--lang -- status` must not rewrite `--` into `main --`
        assert!(CliArgs::try_parse_cli_from(["tigrs", "-c", "--", "status"]).is_err());
        assert!(CliArgs::try_parse_cli_from(["tigrs", "--lang", "--", "status"]).is_err());

        // Reflog and Tree with `+line` and `-- <literal>`
        let reflog_lit =
            CliArgs::try_parse_cli_from(["tigrs", "reflog", "+5", "--", "+10"]).unwrap();
        assert_eq!(
            reflog_lit.command,
            Some(CliCommand::Reflog {
                args: vec!["+5".to_string()],
                literal_ref: Some("+10".to_string()),
            })
        );
        let tree_lit =
            CliArgs::try_parse_cli_from(["tigrs", "tree", "+3", "HEAD", "--", "+10"]).unwrap();
        assert_eq!(
            tree_lit.command,
            Some(CliCommand::Tree {
                args: vec!["+3".to_string(), "HEAD".to_string()],
                literal_path: Some("+10".to_string()),
            })
        );
    }

    #[test]
    fn test_mouse_and_no_mouse_flags_scope_conflict_and_passthrough() {
        let default_args = CliArgs::try_parse_cli_from(["tigrs"]).expect("default");
        assert!(!default_args.mouse);
        assert!(!default_args.no_mouse);

        let enable_args = CliArgs::try_parse_cli_from(["tigrs", "--mouse", "status"]).unwrap();
        assert!(enable_args.mouse);
        assert!(!enable_args.no_mouse);
        assert_eq!(enable_args.command, Some(CliCommand::Status { line: None }));

        let disable_args =
            CliArgs::try_parse_cli_from(["tigrs", "--no-mouse", "-C", "/tmp/repo", "+42"]).unwrap();
        assert!(disable_args.no_mouse);
        assert!(!disable_args.mouse);
        assert_eq!(disable_args.directory, Some(PathBuf::from("/tmp/repo")));
        assert_eq!(
            disable_args.command,
            Some(CliCommand::BareRevArgs(vec!["+42".to_string()]))
        );

        let dash_dash =
            CliArgs::try_parse_cli_from(["tigrs", "--no-mouse", "--", "README.md"]).unwrap();
        assert!(dash_dash.no_mouse);
        assert_eq!(
            dash_dash.command,
            Some(CliCommand::Main {
                rev_args: vec![],
                pathspecs: vec!["README.md".to_string()],
            })
        );

        // Mutual exclusion at top level.
        let conflict = CliArgs::try_parse_cli_from(["tigrs", "--mouse", "--no-mouse"]);
        assert!(conflict.is_err());
        assert_eq!(
            conflict.unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );

        // Non-global: `grep --no-mouse` / `grep --mouse` stays a positional grep argument!
        let grep_no_mouse = CliArgs::try_parse_cli_from(["tigrs", "grep", "--no-mouse"]).unwrap();
        assert!(!grep_no_mouse.no_mouse);
        assert_eq!(
            grep_no_mouse.command,
            Some(CliCommand::Grep {
                args: vec!["--no-mouse".to_string()],
                literal_pattern: None,
            })
        );

        // Non-global: rejected after non-pass-through subcommands.
        assert!(CliArgs::try_parse_cli_from(["tigrs", "status", "--no-mouse"]).is_err());
        assert!(CliArgs::try_parse_cli_from(["tigrs", "status", "--mouse"]).is_err());
        assert!(CliArgs::try_parse_cli_from(["tigrs", "show", "HEAD", "--no-mouse"]).is_err());

        // Utility subcommands must not advertise top-level mouse flags.
        for utility in ["version", "man", "completions"] {
            let err_str = CliArgs::try_parse_from(["tigrs", utility, "--help"])
                .unwrap_err()
                .to_string();
            assert!(
                !err_str.contains("--mouse") && !err_str.contains("--no-mouse"),
                "utility '{utility}' should not advertise top-level mouse flags:\n{err_str}"
            );
        }
    }
}
