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

/// Fast, memory-safe text-mode interface for Git written in pure Rust.
#[derive(Parser, Debug)]
#[command(
    name = "tigrs",
    version = tigrs_core::APP_VERSION,
    disable_version_flag = true,
    about = "Fast, memory-safe text-mode interface for Git written in pure Rust",
    after_help = PIPED_MODE_HELP
)]
pub struct CliArgs {
    /// Print version information (`tigrs 0.2.0`).
    #[arg(
        short = 'v',
        short_alias = 'V',
        long = "version",
        action = clap::ArgAction::Version,
        help = "Print version"
    )]
    pub version: (),

    /// Run as if tigrs was started in `<directory>` instead of the current working directory.
    #[arg(short = 'C', long = "directory", global = true)]
    pub directory: Option<PathBuf>,

    /// Optional configuration file path (defaults to ~/.config/tigrs/config.toml).
    #[arg(short = 'c', long = "config", global = true)]
    pub config: Option<PathBuf>,

    /// Launch in read-only mode (disables staging, reverting, editor, and shell mutations).
    #[arg(
        long = "read-only",
        alias = "ro",
        global = true,
        conflicts_with = "update_mode",
        help = "Launch in read-only mode (disables staging, reverting, editor, and shell mutations)"
    )]
    pub read_only: bool,

    /// Launch with repository update mode enabled (default; overrides `general.read_only = true` in `config.toml`).
    #[arg(
        long = "update-mode",
        global = true,
        conflicts_with = "read_only",
        help = "Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)"
    )]
    pub update_mode: bool,

    /// Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows).
    #[arg(long = "debug-frame-stats", global = true, hide = true)]
    pub debug_frame_stats: bool,

    /// Explicit view/utility subcommand, or bare Git revision/`+line` fallback arguments.
    #[command(subcommand)]
    pub command: Option<CliCommand>,
}

/// Top-level `tigrs` subcommands.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Browse commit history with DAG graph and split diff pane (default)
    Main {
        /// Git revision, range, flags, or `-- <path>...` arguments
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "REV_ARGS"
        )]
        rev_args: Vec<String>,
    },
    /// Browse commit log with full messages and diffstats
    Log {
        /// Git revision, range, flags, or `-- <path>...` arguments
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "REV_ARGS"
        )]
        rev_args: Vec<String>,
    },
    /// Inspect working tree status; stage, unstage, or discard changes
    Status {
        /// Optional initial `+line` jump argument
        #[arg(trailing_var_arg = true, value_name = "ARGS")]
        args: Vec<String>,
    },
    /// Display commit header, diffstat, and patch (defaults to HEAD)
    Show {
        /// Optional revision and/or `+line` argument (defaults to HEAD)
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "REV"
        )]
        args: Vec<String>,
    },
    /// Annotate file lines with originating commit, author, and date
    Blame {
        /// `[rev] <path>` (and optional `+line`) arguments
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "ARGS"
        )]
        args: Vec<String>,
    },
    /// Browse repository directory tree at a revision (defaults to HEAD)
    Tree {
        /// Optional `[rev] [path]` (and optional `+line`) arguments
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "ARGS"
        )]
        args: Vec<String>,
    },
    /// View syntax-highlighted file contents at a revision
    Blob {
        /// `[rev] <path>` (and optional `+line`) arguments
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "ARGS"
        )]
        args: Vec<String>,
    },
    /// Browse branches, remote-tracking refs, and tags
    Refs {
        /// Optional initial `+line` jump argument
        #[arg(trailing_var_arg = true, value_name = "ARGS")]
        args: Vec<String>,
    },
    /// Browse and inspect Git stash entries
    Stash {
        /// Optional initial `+line` jump argument
        #[arg(trailing_var_arg = true, value_name = "ARGS")]
        args: Vec<String>,
    },
    /// Browse reference log entries (defaults to HEAD)
    Reflog {
        /// Optional reference name and/or `+line` argument (defaults to HEAD)
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "REF"
        )]
        args: Vec<String>,
    },
    /// Search tracked files in the working tree for a pattern
    Grep {
        /// Search pattern (and optional `+line` argument)
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "PATTERN"
        )]
        args: Vec<String>,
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
        let args = CliArgs::try_parse_from(["tigrs"]).expect("default parse");
        assert_eq!(args.command, None);
        assert_eq!(args.directory, None);
        assert_eq!(args.config, None);
        assert!(!args.read_only);
        assert!(!args.update_mode);
    }

    #[test]
    fn test_subcommands_and_views() {
        let status = CliArgs::try_parse_from(["tigrs", "status"]).expect("status");
        assert_eq!(status.command, Some(CliCommand::Status { args: vec![] }));

        let blame = CliArgs::try_parse_from(["tigrs", "blame", "src/main.rs"]).expect("blame");
        assert_eq!(
            blame.command,
            Some(CliCommand::Blame {
                args: vec!["src/main.rs".to_string()]
            })
        );

        let tree = CliArgs::try_parse_from(["tigrs", "tree", "HEAD:src"]).expect("tree");
        assert_eq!(
            tree.command,
            Some(CliCommand::Tree {
                args: vec!["HEAD:src".to_string()]
            })
        );

        let blob = CliArgs::try_parse_from(["tigrs", "blob", "HEAD:README.md"]).expect("blob");
        assert_eq!(
            blob.command,
            Some(CliCommand::Blob {
                args: vec!["HEAD:README.md".to_string()]
            })
        );

        let show = CliArgs::try_parse_from(["tigrs", "show", "HEAD~1"]).expect("show");
        assert_eq!(
            show.command,
            Some(CliCommand::Show {
                args: vec!["HEAD~1".to_string()]
            })
        );

        let refs = CliArgs::try_parse_from(["tigrs", "refs"]).expect("refs");
        assert_eq!(refs.command, Some(CliCommand::Refs { args: vec![] }));

        let stash = CliArgs::try_parse_from(["tigrs", "stash"]).expect("stash");
        assert_eq!(stash.command, Some(CliCommand::Stash { args: vec![] }));

        let reflog = CliArgs::try_parse_from(["tigrs", "reflog"]).expect("reflog");
        assert_eq!(reflog.command, Some(CliCommand::Reflog { args: vec![] }));

        let grep = CliArgs::try_parse_from(["tigrs", "grep", "pattern"]).expect("grep");
        assert_eq!(
            grep.command,
            Some(CliCommand::Grep {
                args: vec!["pattern".to_string()]
            })
        );

        let log = CliArgs::try_parse_from(["tigrs", "log", "origin/main..HEAD"]).expect("log");
        assert_eq!(
            log.command,
            Some(CliCommand::Log {
                rev_args: vec!["origin/main..HEAD".to_string()]
            })
        );

        let main = CliArgs::try_parse_from(["tigrs", "main"]).expect("main");
        assert_eq!(main.command, Some(CliCommand::Main { rev_args: vec![] }));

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
        assert_eq!(args.command, Some(CliCommand::Status { args: vec![] }));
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
                ]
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
                args: vec!["src/lib.rs".to_string(), "HEAD~2".to_string()]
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
        assert_eq!(ro_args.command, Some(CliCommand::Status { args: vec![] }));

        let update_args =
            CliArgs::try_parse_from(["tigrs", "--update-mode", "status"]).expect("update-mode");
        assert!(update_args.update_mode);
        assert!(!update_args.read_only);
        assert_eq!(
            update_args.command,
            Some(CliCommand::Status { args: vec![] })
        );

        // Mutually exclusive flags must error cleanly.
        let conflict = CliArgs::try_parse_from(["tigrs", "--read-only", "--update-mode", "status"]);
        assert!(conflict.is_err());
        assert_eq!(
            conflict.unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn test_cli_grammar_characterization_and_hyphen_values() {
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
            Some(CliCommand::Log { rev_args: vec![] })
        );

        // Short aliases and hidden debug flag
        let ro_alias = CliArgs::try_parse_from(["tigrs", "--ro", "status"]).expect("--ro alias");
        assert!(ro_alias.read_only);
        assert_eq!(ro_alias.command, Some(CliCommand::Status { args: vec![] }));

        let frame_stats = CliArgs::try_parse_from(["tigrs", "--debug-frame-stats", "log"])
            .expect("--debug-frame-stats");
        assert!(frame_stats.debug_frame_stats);
        assert_eq!(
            frame_stats.command,
            Some(CliCommand::Log { rev_args: vec![] })
        );

        // Version short flags (-v and -V alias) trigger Clap Version error exit
        for flag in ["-v", "-V", "--version"] {
            let err = CliArgs::try_parse_from(["tigrs", flag]).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        }

        // `version` subcommand parses normally
        let ver_sub = CliArgs::try_parse_from(["tigrs", "version"]).expect("version subcommand");
        assert_eq!(ver_sub.command, Some(CliCommand::Version));

        // Direct hyphenated rev args work on `main` and `log` without `--`, as well as after `--`.
        let main_all = CliArgs::try_parse_from(["tigrs", "main", "--all"]).expect("main --all");
        assert_eq!(
            main_all.command,
            Some(CliCommand::Main {
                rev_args: vec!["--all".to_string()]
            })
        );

        let log_n = CliArgs::try_parse_from(["tigrs", "log", "-n", "10"]).expect("log -n 10");
        assert_eq!(
            log_n.command,
            Some(CliCommand::Log {
                rev_args: vec!["-n".to_string(), "10".to_string()]
            })
        );

        let main_dash_all =
            CliArgs::try_parse_from(["tigrs", "main", "--", "--all"]).expect("main -- --all");
        assert_eq!(
            main_dash_all.command,
            Some(CliCommand::Main {
                rev_args: vec!["--all".to_string()]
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
                ]
            })
        );
    }
}
