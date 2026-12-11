// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! tigrs CLI entry point.

#![forbid(unsafe_code)]

#[cfg(feature = "system-alloc")]
#[global_allocator]
static GLOBAL: std::alloc::System = std::alloc::System;

mod args;

use crate::args::{CliArgs, CliCommand};
#[cfg(test)]
use clap::Parser;
use crossbeam_channel::{SendTimeoutError, bounded};
use gix::ObjectId;
use rustix::termios::isatty;
use std::io::BufRead;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tigrs_core::ansi::filter_sgr_only;
use tigrs_core::cancel::{CancellationSource, CancellationToken};
use tigrs_core::error::TigError;
#[cfg(test)]
use tigrs_git::parse_git_grep_output;
use tigrs_git::{CommitSummary, GitEngine, RevwalkSpec};
#[cfg(test)]
use tigrs_git::{GrepMatch, run_git_grep};
use tigrs_ui::{
    AppLaunchSpec, BlameView, BlobView, DiffView, GrepView, InitialView, LogView, MainView,
    PagerView, ReflogView, RefsView, StashView, StatusView, TreeView, run_app,
};

#[cfg(test)]
fn run_cli_grep(
    pattern: &str,
    work_dir: Option<&std::path::Path>,
) -> Result<Vec<GrepMatch>, String> {
    run_git_grep(pattern, work_dir).map_err(|e| e.to_string())
}

/// Number of commit batches that may be in flight between the revwalk worker
/// and the render loop before the worker throttles itself.
const CHANNEL_DEPTH: usize = 64;

/// How long a blocked send waits before re-checking the cancellation flag.
const SEND_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Maximum time to wait for a cancelled background commit-count task to reap
/// its `git rev-list --count` child process group before `std::process::exit`.
const COUNT_TASK_JOIN_TIMEOUT: Duration = Duration::from_millis(250);

/// RAII guard that marks a background task done and notifies any waiter on drop.
struct NotifyOnDrop(Arc<(Mutex<bool>, Condvar)>);

impl Drop for NotifyOnDrop {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.0;
        if let Ok(mut done) = lock.lock() {
            *done = true;
            cvar.notify_all();
        }
    }
}

/// Background main-view revwalk handle joined and checked after `run_app` exits.
struct MainWalkHandle {
    walk_cancel_src: CancellationSource,
    worker: JoinHandle<()>,
    count_done: Arc<(Mutex<bool>, Condvar)>,
    walk_error: Arc<Mutex<Option<String>>>,
}

/// Prepared startup state handed to the unified [`tigrs_ui::run_app`] entry point.
struct PreparedLaunch {
    initial_view: InitialView,
    active_spec: Option<RevwalkSpec>,
    walk_handle: Option<MainWalkHandle>,
}

fn main() -> ! {
    // Install panic hook immediately so terminal raw mode and alternate screen
    // are cleanly restored on any unexpected panic or abort.
    tigrs_ui::install_panic_hook();

    let args = CliArgs::parse_cli();

    // Non-TUI utility subcommands
    match &args.command {
        Some(CliCommand::Version) => std::process::exit(run_version()),
        Some(CliCommand::Completions {
            shell,
            positional_shell,
        }) => {
            let shell_name = shell
                .as_deref()
                .or(positional_shell.as_deref())
                .unwrap_or("bash");
            std::process::exit(run_completions(shell_name));
        }
        Some(CliCommand::Man) => std::process::exit(run_man()),
        _ => {}
    }

    if args.debug_frame_stats {
        tigrs_ui::set_debug_frame_stats(true);
    }

    // Dual-Stream TTY: a non-terminal stdin with default arguments (and no
    // explicit subcommand like `tigrs log` or `-C <dir>`) means we were handed
    // piped data to page (e.g. `git diff | tigrs`) rather than a repository view.
    let code = if should_use_piped_mode(isatty(std::io::stdin()), &args) {
        run_piped_mode(&args)
    } else {
        run_repository_mode(&args)
    };

    // The terminal has already been restored by `TtyController`'s Drop impl at
    // this point. If the run loop exited cleanly due to a POSIX termination
    // signal (`SIGINT`/`SIGTERM`/`SIGHUP`), exit with `128 + signo` so shell
    // loops and test harnesses see the signal termination.
    if code == 0
        && let Some(sig) = tigrs_ui::take_last_exit_signal()
    {
        std::process::exit(128 + sig);
    }

    // Exiting directly skips tearing down the loaded history, which
    // can be hundreds of megabytes of individually-freed allocations on large
    // repositories; that teardown is pure latency the user would sit through
    // after they already pressed 'q'.
    std::process::exit(code);
}

/// Loads the user [`tigrs_core::Config`] from `-c` / `--config` (or default paths)
/// and applies `--read-only` / `--update-mode` CLI overrides.
fn load_cli_config(args: &CliArgs) -> tigrs_core::error::Result<tigrs_core::Config> {
    if args.read_only && args.update_mode {
        return Err(TigError::Argument(
            "cannot pass '--read-only' and '--update-mode' together".to_string(),
        ));
    }

    let mut config = if let Some(ref path) = args.config {
        tigrs_core::Config::load_from_file(path)?
    } else {
        tigrs_core::Config::load_default()
    };

    if args.read_only {
        config.general.read_only = true;
        config.cli_read_only_override = Some(true);
    } else if args.update_mode {
        config.general.read_only = false;
        config.cli_read_only_override = Some(false);
    }
    Ok(config)
}

/// Parses a single `+N` (1-based initial line jump) token.
fn parse_plus_line_token(arg: &str) -> Option<usize> {
    let num_str = arg.strip_prefix('+')?;
    if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    num_str.parse::<usize>().ok()
}

/// Extracts at most one optional `+N` (1-based initial line jump) argument from a slice
/// of CLI arguments (ignoring arguments after `--`), returning `(filtered_args, initial_line)`.
fn extract_plus_line_arg(
    args: &[String],
    view_name: &str,
) -> tigrs_core::error::Result<(Vec<String>, Option<usize>)> {
    let mut filtered = Vec::with_capacity(args.len());
    let mut initial_line = None;
    let mut after_double_dash = false;
    for arg in args {
        if arg == "--" {
            after_double_dash = true;
            filtered.push(arg.clone());
            continue;
        }
        if !after_double_dash && let Some(line_no) = parse_plus_line_token(arg) {
            if initial_line.is_some() {
                return Err(TigError::Argument(format!(
                    "unexpected extra line jump '{arg}' for {view_name} view"
                )));
            }
            initial_line = Some(line_no);
            continue;
        }
        filtered.push(arg.clone());
    }
    Ok((filtered, initial_line))
}

/// Combines pre-`--` revision arguments and post-`--` pathspecs while extracting
/// any `+N` line jump strictly from pre-`--` tokens.
fn combine_rev_args_and_pathspecs(
    raw_args: &[String],
    pathspecs: &[String],
    view_name: &str,
) -> tigrs_core::error::Result<(Vec<String>, Option<usize>)> {
    let (mut combined, initial_line) = extract_plus_line_arg(raw_args, view_name)?;
    if !pathspecs.is_empty() {
        if !combined.iter().any(|a| a == "--") {
            combined.push("--".to_string());
        }
        combined.extend(pathspecs.iter().cloned());
    }
    Ok((combined, initial_line))
}

/// Extracts at most one `+N` line jump (before any `--`) and returns all remaining
/// non-line tokens, rejecting duplicate `+N` tokens rather than silently ignoring them.
fn extract_strict_plus_line_and_args(
    args: &[String],
    view_name: &str,
) -> tigrs_core::error::Result<(Vec<String>, Option<usize>)> {
    let mut non_line = Vec::with_capacity(args.len());
    let mut initial_line = None;
    let mut after_double_dash = false;
    for arg in args {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && let Some(line_no) = parse_plus_line_token(arg) {
            if initial_line.is_some() {
                return Err(TigError::Argument(format!(
                    "unexpected extra line jump '{arg}' for {view_name} view"
                )));
            }
            initial_line = Some(line_no);
        } else {
            non_line.push(arg.clone());
        }
    }
    Ok((non_line, initial_line))
}

/// Extracts at most one optional target argument (plus optional `+N` jump) for
/// single-argument views (`show`, `reflog`, `grep`), treating `literal` (after `--`)
/// verbatim and rejecting any unexpected extra arguments.
fn extract_single_optional_arg(
    args: &[String],
    literal: Option<&str>,
    view_name: &str,
) -> tigrs_core::error::Result<(Option<String>, Option<usize>)> {
    let (mut targets, initial_line) = extract_strict_plus_line_and_args(args, view_name)?;
    if let Some(lit) = literal {
        targets.push(lit.to_string());
    }
    if targets.len() > 1 {
        return Err(TigError::Argument(format!(
            "unexpected extra argument '{}' for {view_name} view",
            targets[1]
        )));
    }
    Ok((targets.into_iter().next(), initial_line))
}

/// Splits `<rev>:<path>` at the first `:` outside `{...}` (e.g. `HEAD:README.md` or
/// `HEAD@{2026-01-01 12:00:00}:src/main.rs`), returning `None` if no non-empty rev precedes `:`.
fn split_rev_colon_path(spec: &str) -> Option<(&str, &str)> {
    let mut brace_depth = 0usize;
    for (idx, ch) in spec.char_indices() {
        match ch {
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            ':' if brace_depth == 0 => {
                let (rev, rest) = spec.split_at(idx);
                if rev.is_empty() {
                    return None;
                }
                return Some((rev, &rest[1..]));
            }
            _ => {}
        }
    }
    None
}

/// Returns `true` when `tigrs` should read piped stdin in pager mode rather
/// than opening a Git repository view.
fn should_use_piped_mode(stdin_is_tty: bool, args: &CliArgs) -> bool {
    !stdin_is_tty && args.command.is_none() && args.directory.is_none()
}

/// Prints version information to stdout, exiting cleanly on `BrokenPipe`.
fn run_version() -> i32 {
    use std::io::Write;
    let line = format!("tigrs {}\n", tigrs_core::APP_VERSION);
    if let Err(err) = std::io::stdout().write_all(line.as_bytes()) {
        if err.kind() == std::io::ErrorKind::BrokenPipe {
            return 0;
        }
        eprintln!("tigrs: failed to write version: {err}");
        return 1;
    }
    0
}

/// Opens `GitEngine` for `args.directory` and applies startup settings from `config`.
fn open_configured_engine(
    args: &CliArgs,
    config: &tigrs_core::Config,
) -> tigrs_core::error::Result<GitEngine> {
    let engine =
        GitEngine::open_with_profile(args.directory.as_deref(), config.performance.memory_profile)?;
    engine.set_read_only(config.general.read_only);
    Ok(engine)
}

/// Resolves `[rev] <path>`, `<rev>:<path>`, or `[rev] -- <path>` arguments for `blob` and `blame`.
fn extract_rev_and_required_path(
    engine: &GitEngine,
    args: &[String],
    literal_path: Option<&str>,
    view_name: &str,
) -> tigrs_core::error::Result<(String, String, Option<usize>)> {
    let (non_line, initial_line) = extract_strict_plus_line_and_args(args, view_name)?;
    if let Some(path) = literal_path {
        return match non_line.as_slice() {
            [] => Ok(("HEAD".to_string(), path.to_string(), initial_line)),
            [rev] => Ok((rev.clone(), path.to_string(), initial_line)),
            [_, extra, ..] => Err(TigError::Argument(format!(
                "unexpected extra argument '{extra}' for {view_name} view"
            ))),
        };
    }

    match non_line.as_slice() {
        [] => Err(TigError::Git(format!(
            "missing file path for {view_name} view"
        ))),
        [single] => {
            if let Some((rev, path)) = split_rev_colon_path(single)
                && !path.is_empty()
                && engine.resolve_revision(rev).is_ok()
            {
                return Ok((rev.to_string(), path.to_string(), initial_line));
            }
            Ok(("HEAD".to_string(), single.clone(), initial_line))
        }
        [rev, path] => Ok((rev.clone(), path.clone(), initial_line)),
        [_, _, extra, ..] => Err(TigError::Argument(format!(
            "unexpected extra argument '{extra}' for {view_name} view"
        ))),
    }
}

/// Resolves `[rev] [path]`, `<rev>:<path>`, or `[rev] -- <path>` arguments for `tree`.
fn extract_rev_and_optional_path(
    engine: &GitEngine,
    args: &[String],
    literal_path: Option<&str>,
) -> tigrs_core::error::Result<(String, String, Option<usize>)> {
    let (non_line, initial_line) = extract_strict_plus_line_and_args(args, "tree")?;
    if let Some(path) = literal_path {
        return match non_line.as_slice() {
            [] => Ok(("HEAD".to_string(), path.to_string(), initial_line)),
            [rev] => Ok((rev.clone(), path.to_string(), initial_line)),
            [_, extra, ..] => Err(TigError::Argument(format!(
                "unexpected extra argument '{extra}' for tree view"
            ))),
        };
    }

    match non_line.as_slice() {
        [] => Ok(("HEAD".to_string(), String::new(), initial_line)),
        [single] => {
            if let Some((rev, path)) = split_rev_colon_path(single)
                && engine.resolve_revision(rev).is_ok()
            {
                return Ok((rev.to_string(), path.to_string(), initial_line));
            }
            if engine.resolve_revision(single).is_ok() {
                Ok((single.clone(), String::new(), initial_line))
            } else {
                Ok(("HEAD".to_string(), single.clone(), initial_line))
            }
        }
        [rev, path] => Ok((rev.clone(), path.clone(), initial_line)),
        [_, _, extra, ..] => Err(TigError::Argument(format!(
            "unexpected extra argument '{extra}' for tree view"
        ))),
    }
}

/// Prepares the initial [`MainView`] and spawns its streaming revwalk worker and
/// cooperatively cancellable commit-count estimator on [`tigrs_core::global_compute_pool`].
fn prepare_main_launch(
    raw_args: &[String],
    pathspecs: &[String],
    config: &tigrs_core::Config,
    engine: &GitEngine,
) -> tigrs_core::error::Result<PreparedLaunch> {
    let (raw_args, initial_line) = combine_rev_args_and_pathspecs(raw_args, pathspecs, "main")?;

    let mut spec = engine.parse_rev_args(&raw_args)?;
    spec.order = config.view.commit_order;

    // Resolve the implicit HEAD tip before the TUI takes over the terminal, so a
    // repository whose HEAD cannot be read reports why instead of rendering an
    // empty log. A repository with no commits yet resolves to no tips and is
    // rendered as an empty history, matching `git log` on a fresh repository.
    let spec = engine.resolve_spec_tips(spec)?;

    let branch_name = spec.display_title.clone();

    let (walk_cancel_src, token) = CancellationToken::new();
    let (tx, rx) = bounded::<Vec<CommitSummary>>(CHANNEL_DEPTH);
    let mut view = MainView::new(branch_name);
    if let Some(line_no) = initial_line {
        view.set_initial_target_line(line_no.saturating_sub(1));
    }

    // Run the commit count estimator on the shared ComputePool with cooperative cancellation
    // so neither commit-graph mapping nor pack index sampling delays TTFF, and quitting or
    // reloading history immediately aborts any in-flight `git rev-list --count`.
    let count_done = Arc::new((Mutex::new(false), Condvar::new()));
    {
        let total_handle = view.total_commits_handle();
        let counting_engine = engine.clone();
        let counting_spec = spec.clone();
        let count_token = token.clone();
        let count_done_worker = Arc::clone(&count_done);
        tigrs_core::global_compute_pool().spawn(move || {
            let _notify_done = NotifyOnDrop(count_done_worker);
            if count_token.is_cancelled() {
                return;
            }
            if counting_spec.is_full_history()
                && let Some(est) = counting_engine.fast_commit_count_estimate()
            {
                total_handle.store(est, std::sync::atomic::Ordering::Relaxed);
                if est >= tigrs_ui::view::LARGE_HISTORY_THRESHOLD {
                    return;
                }
            }
            if let Ok(total) =
                counting_engine.count_commits_for_spec_cancellable(&counting_spec, &count_token)
                && !count_token.is_cancelled()
            {
                total_handle.store(total, std::sync::atomic::Ordering::Relaxed);
            }
        });
    }

    // The walker cannot draw on the terminal, so any failure is recorded here and
    // reported after the TUI has been torn down.
    let walk_error = Arc::new(Mutex::new(None::<String>));

    let spec_for_ui = spec.clone();
    let engine_worker = engine.clone();
    let worker_error = Arc::clone(&walk_error);
    let worker = thread::spawn(move || {
        let record = |err: TigError| {
            if let Ok(mut slot) = worker_error.lock() {
                *slot = Some(err.to_string());
            }
        };

        let stream = match engine_worker.stream_commits_spec(spec, None, token.clone()) {
            Ok(stream) => stream,
            Err(err) => {
                record(err);
                return;
            }
        };

        for batch in stream {
            let batch = match batch {
                Ok(batch) => batch,
                // Cancellation is the expected way this walk ends early.
                Err(TigError::Cancelled) => return,
                Err(err) => {
                    record(err);
                    return;
                }
            };

            // A bounded channel means a fast walker can outrun the renderer.
            // Re-check cancellation while parked so quitting stays responsive
            // instead of blocking until the renderer drains a full buffer.
            let mut pending = batch;
            loop {
                if token.is_cancelled() {
                    return;
                }
                match tx.send_timeout(pending, SEND_POLL_INTERVAL) {
                    Ok(()) => break,
                    Err(SendTimeoutError::Timeout(unsent)) => pending = unsent,
                    Err(SendTimeoutError::Disconnected(_)) => return,
                }
            }
        }
    });

    Ok(PreparedLaunch {
        initial_view: InitialView::Main {
            view,
            commit_rx: rx,
            walk_cancel: Some(walk_cancel_src.clone()),
        },
        active_spec: Some(spec_for_ui),
        walk_handle: Some(MainWalkHandle {
            walk_cancel_src,
            worker,
            count_done,
            walk_error,
        }),
    })
}

/// Prepares the initial [`LogView`] seeded with the first page of commits and diffstats.
fn prepare_log_launch(
    raw_args: &[String],
    pathspecs: &[String],
    config: &tigrs_core::Config,
    engine: &GitEngine,
) -> tigrs_core::error::Result<PreparedLaunch> {
    let (raw_args, initial_line) = combine_rev_args_and_pathspecs(raw_args, pathspecs, "log")?;

    let mut spec = engine.parse_rev_args(&raw_args)?;
    spec.order = config.view.commit_order;
    let spec = engine.resolve_spec_tips(spec)?;

    let branch_name = spec.display_title.clone();

    let (_cancel_src, token) = CancellationToken::new();
    let mut log_view = LogView::new(branch_name);

    let refs_list = engine.list_refs().ok().unwrap_or_default();
    let mut refs_by_commit: std::collections::HashMap<ObjectId, Vec<String>> =
        std::collections::HashMap::new();
    for r in refs_list {
        refs_by_commit.entry(r.commit_id).or_default().push(r.name);
    }

    let spec_for_log = spec.clone();
    let mut loaded = 0usize;
    if let Ok(stream) = engine.stream_commits_spec(spec, Some(20), token) {
        for batch in stream {
            let Ok(commits) = batch else { break };
            for c in commits {
                if loaded >= 20 {
                    break;
                }
                let ref_names = refs_by_commit.get(&c.id).map(Vec::as_slice);
                if let Ok(diff) = engine.compute_commit_diff(c.id) {
                    log_view.append_commit_diff(&diff, ref_names);
                } else {
                    log_view.append_commit_placeholder(c.id, ref_names);
                }
                loaded += 1;
            }
            if loaded >= 20 {
                break;
            }
        }
    }
    if let Some(line_no) = initial_line {
        log_view.set_cursor(line_no.saturating_sub(1), 24);
    }

    Ok(PreparedLaunch {
        initial_view: InitialView::Log(log_view),
        active_spec: Some(spec_for_log),
        walk_handle: None,
    })
}

/// Builds the initial view and optional background walker for any repository CLI invocation.
fn prepare_repository_launch(
    args: &CliArgs,
    config: &tigrs_core::Config,
    engine: &GitEngine,
) -> tigrs_core::error::Result<PreparedLaunch> {
    match &args.command {
        None => prepare_main_launch(&[], &[], config, engine),
        Some(CliCommand::Main {
            rev_args,
            pathspecs,
        }) => prepare_main_launch(rev_args, pathspecs, config, engine),
        Some(CliCommand::BareRevArgs(rev_args)) => {
            prepare_main_launch(rev_args, &[], config, engine)
        }
        Some(CliCommand::Log {
            rev_args,
            pathspecs,
        }) => prepare_log_launch(rev_args, pathspecs, config, engine),
        Some(CliCommand::Status { line: initial_line }) => {
            let (_cancel_src, token) = CancellationToken::new();
            let report = engine.load_status(&token)?;
            let mut view = StatusView::new(report);
            if let Some(line_no) = *initial_line {
                view.set_cursor(line_no.saturating_sub(1), 24);
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Status(view),
                active_spec: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Show {
            args: sub_args,
            literal_rev,
        }) => {
            let (rev_opt, initial_line) =
                extract_single_optional_arg(sub_args, literal_rev.as_deref(), "show")?;
            let rev_target = rev_opt.as_deref().unwrap_or("HEAD");
            let commit_id = engine.resolve_revision(rev_target)?;
            let diff = engine.compute_commit_diff(commit_id)?;
            let mut view = DiffView::new_deferred(diff);
            if let Some(line_no) = initial_line {
                view.set_initial_target_line(line_no.saturating_sub(1));
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Diff(view),
                active_spec: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Tree {
            args: sub_args,
            literal_path,
        }) => {
            let (rev_target, path_target, initial_line) =
                extract_rev_and_optional_path(engine, sub_args, literal_path.as_deref())?;
            let commit_id = engine.resolve_revision(&rev_target)?;
            let listing = engine.read_tree(commit_id, &path_target)?;
            let mut view = TreeView::new(listing);
            if let Some(line_no) = initial_line {
                view.set_cursor(line_no.saturating_sub(1), 24);
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Tree(view),
                active_spec: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Blob {
            args: sub_args,
            literal_path,
        }) => {
            let (rev_target, path_target, initial_line) =
                extract_rev_and_required_path(engine, sub_args, literal_path.as_deref(), "blob")?;
            let commit_id = engine.resolve_revision(&rev_target)?;
            let blob = engine.read_blob_at_commit_path(commit_id, &path_target)?;
            let mut opts = tigrs_ui::ViewOptions::default();
            opts.apply_config(config);
            let mut view = BlobView::new_with_options(commit_id, blob, &opts);
            if let Some(line_no) = initial_line {
                view.set_cursor(line_no.saturating_sub(1), 24);
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Blob(view),
                active_spec: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Blame {
            args: sub_args,
            literal_path,
        }) => {
            let (rev_target, path_target, initial_line) =
                extract_rev_and_required_path(engine, sub_args, literal_path.as_deref(), "blame")?;
            let commit_id = engine.resolve_revision(&rev_target)?;
            let blob = engine.read_blob_at_commit_path(commit_id, &path_target)?;
            let mut opts = tigrs_ui::ViewOptions::default();
            opts.apply_config(config);
            let mut view = BlameView::from_blob_with_options(commit_id, &blob, &opts);
            if let Some(line_no) = initial_line {
                view.set_cursor(line_no.saturating_sub(1), 24);
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Blame(view),
                active_spec: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Refs { line: initial_line }) => {
            let refs = engine.list_refs()?;
            let mut view = RefsView::new(refs);
            if let Some(line_no) = *initial_line {
                view.set_cursor(line_no.saturating_sub(1), 24);
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Refs(view),
                active_spec: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Stash { line: initial_line }) => {
            let stashes = engine.list_stashes()?;
            let mut view = StashView::new(stashes);
            if let Some(line_no) = *initial_line {
                view.set_cursor(line_no.saturating_sub(1), 24);
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Stash(view),
                active_spec: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Reflog {
            args: sub_args,
            literal_ref,
        }) => {
            let (ref_opt, initial_line) =
                extract_single_optional_arg(sub_args, literal_ref.as_deref(), "reflog")?;
            let target_ref = ref_opt.as_deref().unwrap_or("HEAD");
            let entries = engine.read_reflog(target_ref)?;
            let mut view = ReflogView::new(target_ref.to_string(), entries);
            if let Some(line_no) = initial_line {
                view.set_cursor(line_no.saturating_sub(1), 24);
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Reflog(view),
                active_spec: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Grep {
            args: sub_args,
            literal_pattern,
        }) => {
            let (pat_opt, initial_line) =
                extract_single_optional_arg(sub_args, literal_pattern.as_deref(), "grep")?;
            let pattern = pat_opt.unwrap_or_default();
            let matches = engine.grep(&pattern)?;
            let mut view = GrepView::new(pattern, matches);
            if let Some(line_no) = initial_line {
                view.set_cursor(line_no.saturating_sub(1), 24);
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Grep(view),
                active_spec: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Completions { .. } | CliCommand::Man | CliCommand::Version) => {
            unreachable!("utility subcommands exit before repository mode")
        }
    }
}

/// Browses a Git repository interactively via the unified [`tigrs_ui::run_app`] launch path.
fn run_repository_mode(args: &CliArgs) -> i32 {
    let config = match load_cli_config(args) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("tigrs: {err}");
            return 1;
        }
    };

    let engine = match open_configured_engine(args, &config) {
        Ok(engine) => engine,
        Err(err) => {
            eprintln!("tigrs: {err}");
            return 1;
        }
    };

    let prepared = match prepare_repository_launch(args, &config, &engine) {
        Ok(prepared) => prepared,
        Err(err) => {
            eprintln!("tigrs: {err}");
            return 1;
        }
    };

    let (cancel_src, _app_token) = CancellationToken::new();
    let result = run_app(AppLaunchSpec {
        initial_view: prepared.initial_view,
        cancel_source: &cancel_src,
        engine: Some(engine),
        config: Some(&config),
        active_spec: prepared.active_spec,
    });

    cancel_src.cancel();

    let had_walk_error = if let Some(handle) = prepared.walk_handle {
        // Cancel before joining so any still-running revwalk or commit-counter exits promptly
        // and reaps any in-flight `git rev-list --count` child process group before exit.
        handle.walk_cancel_src.cancel();
        let _ = handle.worker.join();
        let (lock, cvar) = &*handle.count_done;
        if let Ok(done) = lock.lock() {
            let _ = cvar.wait_timeout_while(done, COUNT_TASK_JOIN_TIMEOUT, |finished| !*finished);
        }
        if let Some(err) = handle
            .walk_error
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
        {
            eprintln!("tigrs: {err}");
            true
        } else {
            false
        }
    } else {
        false
    };

    match result {
        Ok(()) if !had_walk_error => 0,
        Ok(()) => 1,
        Err(err) => {
            eprintln!("tigrs: {err}");
            1
        }
    }
}

/// Maximum number of lines buffered in piped stdin mode to prevent OOM.
const MAX_PIPED_LINES: usize = 500_000;
/// Maximum byte length of a single line read in piped stdin mode (64 KiB).
const MAX_PIPED_LINE_BYTES: usize = 64 * 1024;

/// Reads lines from a buffered byte stream without failing on non-UTF-8 bytes
/// and without splitting oversized lines into phantom lines.
fn read_piped_lines<R: BufRead>(
    reader: &mut R,
    max_lines: usize,
    max_line_bytes: usize,
) -> Vec<String> {
    use std::io::Read as _;

    let mut lines = Vec::new();
    let mut raw = Vec::new();

    while lines.len() < max_lines {
        raw.clear();
        let read_limit = (max_line_bytes as u64).saturating_add(1);
        loop {
            let remaining = read_limit.saturating_sub(raw.len() as u64);
            if remaining == 0 {
                break;
            }
            match (&mut *reader).take(remaining).read_until(b'\n', &mut raw) {
                Ok(_) => break,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return lines,
            }
        }
        if raw.is_empty() {
            break;
        }

        let ended_with_newline = raw.last() == Some(&b'\n');
        if !ended_with_newline && raw.len() > max_line_bytes {
            raw.truncate(max_line_bytes);
            // Discard remaining bytes of this oversized line until the next '\n' or EOF.
            loop {
                match reader.fill_buf() {
                    Ok([]) => break,
                    Ok(buf) => {
                        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                            reader.consume(pos + 1);
                            break;
                        }
                        let len = buf.len();
                        reader.consume(len);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        } else if raw.len() > max_line_bytes {
            // Line had `max_line_bytes` content bytes plus the trailing '\n'.
            raw.truncate(max_line_bytes);
        }

        while matches!(raw.last(), Some(b'\n' | b'\r')) {
            raw.pop();
        }

        let text = String::from_utf8_lossy(&raw);
        lines.push(filter_sgr_only(&text).into_owned());
    }

    lines
}

/// Consumes piped input from `stdin` and displays it interactively in [`PagerView`].
fn run_piped_mode(args: &CliArgs) -> i32 {
    let config = match load_cli_config(args) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("tigrs: {err}");
            return 1;
        }
    };

    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let lines = read_piped_lines(&mut reader, MAX_PIPED_LINES, MAX_PIPED_LINE_BYTES);

    let view = PagerView::new("stdin".to_string(), lines);
    let (cancel_src, _token) = CancellationToken::new();

    if let Err(err) = run_app(AppLaunchSpec {
        initial_view: InitialView::Pager(view),
        cancel_source: &cancel_src,
        engine: None,
        config: Some(&config),
        active_spec: None,
    }) {
        eprintln!("tigrs: {err}");
        return 1;
    }

    0
}

fn generate_completions<W: std::io::Write>(shell: clap_complete::Shell, writer: &mut W) {
    use clap::CommandFactory;
    let mut cmd = CliArgs::command();
    clap_complete::generate(shell, &mut cmd, "tigrs", writer);
}

/// Generates shell completion scripts for supported shells (bash, zsh, fish, elvish, powershell).
fn run_completions(shell_name: &str) -> i32 {
    use clap_complete::Shell;
    use std::io::Write;
    use std::str::FromStr;

    let Ok(shell) = Shell::from_str(shell_name) else {
        eprintln!(
            "tigrs: unsupported shell '{shell_name}'. Supported shells: bash, zsh, fish, elvish, powershell"
        );
        return 1;
    };

    let mut buf = Vec::with_capacity(8192);
    generate_completions(shell, &mut buf);
    if let Err(err) = std::io::stdout().write_all(&buf) {
        if err.kind() == std::io::ErrorKind::BrokenPipe {
            return 0;
        }
        eprintln!("tigrs: failed to write completions: {err}");
        return 1;
    }
    0
}

fn generate_man_page<W: std::io::Write>(writer: &mut W) -> Result<(), std::io::Error> {
    use clap::CommandFactory;
    let cmd = CliArgs::command();
    let man = clap_mangen::Man::new(cmd);
    man.render(writer)
}

/// Generates the standard UNIX roff/troff man page for tigrs.
fn run_man() -> i32 {
    if let Err(err) = generate_man_page(&mut std::io::stdout()) {
        if err.kind() == std::io::ErrorKind::BrokenPipe {
            return 0;
        }
        eprintln!("tigrs: failed to render man page: {err}");
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::ALL_SUBCOMMANDS;
    use clap_complete::Shell;

    #[test]
    fn test_parse_git_grep_output() {
        let sample = "src/main.rs:10:fn main() {\nsrc/lib.rs:25:pub fn run() {\nempty:\ninvalid:line\npath/file.rs:5:foo:bar:baz\n";
        let matches = parse_git_grep_output(sample);
        assert_eq!(matches.len(), 3);

        assert_eq!(matches[0].path, "src/main.rs");
        assert_eq!(matches[0].line_num, 10);
        assert_eq!(matches[0].content, "fn main() {");

        assert_eq!(matches[1].path, "src/lib.rs");
        assert_eq!(matches[1].line_num, 25);
        assert_eq!(matches[1].content, "pub fn run() {");

        assert_eq!(matches[2].path, "path/file.rs");
        assert_eq!(matches[2].line_num, 5);
        assert_eq!(matches[2].content, "foo:bar:baz");
    }

    #[test]
    fn test_parse_git_grep_output_empty() {
        let matches = parse_git_grep_output("");
        assert!(matches.is_empty());
    }

    #[test]
    fn test_generate_completions_all_supported_shells_include_all_subcommands() {
        let shells = [
            Shell::Bash,
            Shell::Zsh,
            Shell::Fish,
            Shell::Elvish,
            Shell::PowerShell,
        ];

        for shell in shells {
            let mut buf = Vec::new();
            generate_completions(shell, &mut buf);
            assert!(
                !buf.is_empty(),
                "Completions for {shell:?} should not be empty"
            );
            let output = String::from_utf8_lossy(&buf);
            assert!(
                output.contains("tigrs"),
                "Completions for {shell:?} must reference tigrs"
            );
            for subcmd in ALL_SUBCOMMANDS {
                assert!(
                    output.contains(subcmd),
                    "Completions for {shell:?} must include subcommand '{subcmd}'"
                );
            }
        }
    }

    #[test]
    fn test_parse_git_grep_output_edge_cases() {
        let sample = "\
:12:empty path should be skipped
malformed_line_no_colons
file.rs:not_a_number:invalid line number
file.rs:100:let x: Option<usize> = Some(1); // multiple:colons:in:code
path/to/file.rs:42:
only/path/and/line.rs:99
\n   \n
";
        let matches = parse_git_grep_output(sample);
        assert_eq!(matches.len(), 3);

        assert_eq!(matches[0].path, "file.rs");
        assert_eq!(matches[0].line_num, 100);
        assert_eq!(
            matches[0].content,
            "let x: Option<usize> = Some(1); // multiple:colons:in:code"
        );

        assert_eq!(matches[1].path, "path/to/file.rs");
        assert_eq!(matches[1].line_num, 42);
        assert_eq!(matches[1].content, "");

        assert_eq!(matches[2].path, "only/path/and/line.rs");
        assert_eq!(matches[2].line_num, 99);
        assert_eq!(matches[2].content, "");
    }

    #[test]
    fn test_run_completions_cli() {
        let valid_args = CliArgs::try_parse_from(["tigrs", "completions", "-s", "zsh"]).unwrap();
        let Some(CliCommand::Completions {
            shell,
            positional_shell,
        }) = valid_args.command
        else {
            panic!("expected completions subcommand");
        };
        assert_eq!(
            run_completions(shell.as_deref().or(positional_shell.as_deref()).unwrap()),
            0
        );

        let positional_args = CliArgs::try_parse_from(["tigrs", "completions", "fish"]).unwrap();
        let Some(CliCommand::Completions {
            shell,
            positional_shell,
        }) = positional_args.command
        else {
            panic!("expected completions subcommand");
        };
        assert_eq!(
            run_completions(shell.as_deref().or(positional_shell.as_deref()).unwrap()),
            0
        );

        assert_eq!(run_completions("invalid_shell"), 1);
    }

    #[test]
    fn test_generate_man_page_includes_all_subcommands() {
        let mut buf = Vec::new();
        generate_man_page(&mut buf).expect("render man page");
        assert!(!buf.is_empty());
        let output = String::from_utf8_lossy(&buf);
        assert!(output.contains(".TH") || output.contains("tigrs"));
        assert!(output.contains("SYNOPSIS") || output.contains("DESCRIPTION"));
        assert!(output.contains("SUBCOMMANDS"));
        for subcmd in ALL_SUBCOMMANDS {
            assert!(
                output.contains(subcmd),
                "Generated man page must document subcommand '{subcmd}'"
            );
        }
    }

    #[test]
    fn test_committed_assets_match_clap_definition() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");

        let completion_assets = [
            (Shell::Bash, "assets/completions/tigrs.bash"),
            (Shell::Zsh, "assets/completions/_tigrs"),
            (Shell::Fish, "assets/completions/tigrs.fish"),
            (Shell::Elvish, "assets/completions/tigrs.elv"),
            (Shell::PowerShell, "assets/completions/_tigrs.ps1"),
        ];
        for (shell, rel_path) in completion_assets {
            let mut generated = Vec::new();
            generate_completions(shell, &mut generated);
            let committed = std::fs::read(root.join(rel_path))
                .unwrap_or_else(|e| panic!("failed to read {rel_path}: {e}"));
            assert_eq!(
                String::from_utf8_lossy(&committed),
                String::from_utf8_lossy(&generated),
                "Committed {rel_path} is out of sync with Clap definition"
            );
        }

        let mut generated_man = Vec::new();
        generate_man_page(&mut generated_man).expect("render man page");
        let committed_man = std::fs::read(root.join("assets/man/tigrs.1"))
            .expect("failed to read assets/man/tigrs.1");
        assert_eq!(
            String::from_utf8_lossy(&committed_man),
            String::from_utf8_lossy(&generated_man),
            "Committed assets/man/tigrs.1 is out of sync with Clap definition"
        );
    }

    #[test]
    fn test_run_man_execution() {
        assert_eq!(run_man(), 0);
    }

    #[test]
    fn test_cli_directory_and_config_handling() {
        let temp_dir = tempfile::tempdir().expect("tempdir");

        // Non-existent directory should return error on GitEngine::open
        let non_existent = temp_dir.path().join("not_a_repo");
        let err = GitEngine::open(Some(&non_existent));
        assert!(err.is_err());

        // Non-existent config file should fail
        let non_existent_cfg = temp_dir.path().join("no_config.toml");
        let cfg_err = tigrs_core::Config::load_from_file(&non_existent_cfg);
        assert!(cfg_err.is_err());

        // Valid config file should succeed
        let valid_cfg = temp_dir.path().join("valid_config.toml");
        std::fs::write(
            &valid_cfg,
            "[general]\ntab_size = 8\n\n[view]\nshow_changes = false\n",
        )
        .expect("write config");
        let loaded = tigrs_core::Config::load_from_file(&valid_cfg).expect("load valid config");
        assert_eq!(loaded.general.tab_size, 8);
        assert!(!loaded.view.show_changes);
    }

    #[test]
    fn test_run_cli_grep_in_temp_repo() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let repo_path = temp_dir.path();

        let init_res = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init"])
            .current_dir(repo_path)
            .output();

        if let Ok(output) = init_res
            && output.status.success()
        {
            let test_file = repo_path.join("search_target.txt");
            std::fs::write(
                &test_file,
                "first line\nneedle: found on line 2\nthird line\n",
            )
            .expect("write target");

            let _ = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(["add", "search_target.txt"])
                .current_dir(repo_path)
                .output();

            let matches = run_cli_grep("needle", Some(repo_path)).expect("run_cli_grep");
            assert_eq!(matches.len(), 1);
            assert_eq!(matches[0].path, "search_target.txt");
            assert_eq!(matches[0].line_num, 2);
            assert!(matches[0].content.contains("needle: found on line 2"));

            let no_matches =
                run_cli_grep("nonexistent_needle_token", Some(repo_path)).expect("grep no match");
            assert!(no_matches.is_empty());
        }
    }

    #[test]
    fn test_run_repository_mode_error_flows() {
        let temp_dir = tempfile::tempdir().expect("tempdir");

        // 1. Non-existent directory
        let bad_dir_args = CliArgs::try_parse_from([
            "tigrs",
            "-C",
            "/nonexistent/directory/that/does/not/exist",
            "status",
        ])
        .unwrap();
        assert_eq!(run_repository_mode(&bad_dir_args), 1);

        // 2. Non-existent config
        let bad_cfg_args =
            CliArgs::try_parse_from(["tigrs", "-c", "/nonexistent/config/file.toml", "status"])
                .unwrap();
        assert_eq!(run_repository_mode(&bad_cfg_args), 1);

        // 3. Valid repo with a seeded HEAD commit so subcommand error paths after HEAD resolution are exercised
        let repo_path = temp_dir.path();
        let run_git = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(repo_path)
                .status()
                .unwrap();
            assert!(st.success());
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.name", "Alice Developer"]);
        run_git(&["config", "user.email", "alice@example.com"]);
        std::fs::write(repo_path.join("README.md"), "# Seed\n").unwrap();
        run_git(&["add", "README.md"]);
        run_git(&["commit", "-m", "initial commit"]);

        // Also verify load_cli_config honors --config, --read-only, and --update-mode
        let custom_cfg = repo_path.join("custom_tigrs.toml");
        std::fs::write(&custom_cfg, "[general]\nread_only = true\n").unwrap();
        let readonly_cfg = load_cli_config(
            &CliArgs::try_parse_from(["tigrs", "-c", custom_cfg.to_str().unwrap()]).unwrap(),
        )
        .unwrap();
        assert!(readonly_cfg.general.read_only);
        let writable_cfg = load_cli_config(
            &CliArgs::try_parse_from([
                "tigrs",
                "-c",
                custom_cfg.to_str().unwrap(),
                "--update-mode",
            ])
            .unwrap(),
        )
        .unwrap();
        assert!(!writable_cfg.general.read_only);
        assert_eq!(writable_cfg.cli_read_only_override, Some(false));
        let cfg_force_ro =
            load_cli_config(&CliArgs::try_parse_from(["tigrs", "--read-only"]).unwrap()).unwrap();
        assert!(cfg_force_ro.general.read_only);
        assert_eq!(cfg_force_ro.cli_read_only_override, Some(true));

        let bad_show_args = CliArgs::try_parse_from([
            "tigrs",
            "-C",
            repo_path.to_str().unwrap(),
            "show",
            "nonexistent_rev_12345",
        ])
        .unwrap();
        assert_eq!(run_repository_mode(&bad_show_args), 1);

        let bad_tree_args = CliArgs::try_parse_from([
            "tigrs",
            "-C",
            repo_path.to_str().unwrap(),
            "tree",
            "nonexistent_rev_12345",
        ])
        .unwrap();
        assert_eq!(run_repository_mode(&bad_tree_args), 1);

        let bad_blob_args = CliArgs::try_parse_from([
            "tigrs",
            "-C",
            repo_path.to_str().unwrap(),
            "blob",
            "nonexistent_rev_12345",
        ])
        .unwrap();
        assert_eq!(run_repository_mode(&bad_blob_args), 1);

        let bad_blame_args = CliArgs::try_parse_from([
            "tigrs",
            "-C",
            repo_path.to_str().unwrap(),
            "blame",
            "nonexistent_file.rs",
        ])
        .unwrap();
        assert_eq!(run_repository_mode(&bad_blame_args), 1);

        let blob_missing_path =
            CliArgs::try_parse_from(["tigrs", "-C", repo_path.to_str().unwrap(), "blob", "HEAD"])
                .unwrap();
        assert_eq!(run_repository_mode(&blob_missing_path), 1);

        let blame_missing_path =
            CliArgs::try_parse_from(["tigrs", "-C", repo_path.to_str().unwrap(), "blame"]).unwrap();
        assert_eq!(run_repository_mode(&blame_missing_path), 1);

        let blame_bad_file_with_rev = CliArgs::try_parse_from([
            "tigrs",
            "-C",
            repo_path.to_str().unwrap(),
            "blame",
            "HEAD",
            "nonexistent_file_path.rs",
        ])
        .unwrap();
        assert_eq!(run_repository_mode(&blame_bad_file_with_rev), 1);

        let tree_bad_path = CliArgs::try_parse_from([
            "tigrs",
            "-C",
            repo_path.to_str().unwrap(),
            "tree",
            "HEAD",
            "nonexistent_subdir",
        ])
        .unwrap();
        assert_eq!(run_repository_mode(&tree_bad_path), 1);

        let log_bad_rev = CliArgs::try_parse_from([
            "tigrs",
            "-C",
            repo_path.to_str().unwrap(),
            "log",
            "nonexistent_branch_xyz",
        ])
        .unwrap();
        assert_eq!(run_repository_mode(&log_bad_rev), 1);
    }

    #[test]
    fn test_run_completions_and_man() {
        assert_eq!(run_completions("unknown_shell"), 1);
        assert_eq!(run_completions("bash"), 0);
        assert_eq!(run_completions("zsh"), 0);
        assert_eq!(run_man(), 0);
    }

    #[test]
    fn test_parse_git_grep_output_crlf_and_empty() {
        assert!(parse_git_grep_output("").is_empty());
        assert!(parse_git_grep_output("   \n\n\t\n").is_empty());

        let crlf_sample = "src/lib.rs:10:line with crlf\r\nsrc/lib.rs:20:second line\r\n";
        let matches = parse_git_grep_output(crlf_sample);
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].path, "src/lib.rs");
        assert_eq!(matches[0].line_num, 10);
        assert_eq!(matches[1].line_num, 20);
    }

    #[test]
    fn test_parse_git_grep_output_nul_delimited_with_newlines_and_escapes() {
        let nul_sample = "dir/file\nwith\nnewlines.rs\x0042\x00let x = \"\x1b[31minjected\";\nother.rs\x007\x00clean line\n";
        let matches = parse_git_grep_output(nul_sample);
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].path, "dir/file with newlines.rs");
        assert_eq!(matches[0].line_num, 42);
        assert_eq!(matches[0].content, "let x = \"injected\";");
        assert_eq!(matches[1].path, "other.rs");
        assert_eq!(matches[1].line_num, 7);
        assert_eq!(matches[1].content, "clean line");
    }

    #[test]
    fn test_should_use_piped_mode_respects_explicit_log() {
        let default_args = CliArgs::try_parse_from(["tigrs"]).unwrap();
        assert!(should_use_piped_mode(false, &default_args));
        assert!(!should_use_piped_mode(true, &default_args));

        let explicit_log = CliArgs::try_parse_from(["tigrs", "log"]).unwrap();
        assert!(!should_use_piped_mode(false, &explicit_log));

        let with_rev = CliArgs::try_parse_from(["tigrs", "HEAD"]).unwrap();
        assert!(!should_use_piped_mode(false, &with_rev));

        let with_dir = CliArgs::try_parse_from(["tigrs", "-C", "/tmp/repo"]).unwrap();
        assert!(
            !should_use_piped_mode(false, &with_dir),
            "explicit -C <dir> must open repository mode rather than piped stdin pager"
        );
    }

    #[test]
    fn test_read_piped_lines_bounds_line_budget_across_eintr() {
        struct EintrBufReader {
            chunks: std::collections::VecDeque<std::io::Result<Vec<u8>>>,
            current: Vec<u8>,
            pos: usize,
        }

        impl std::io::Read for EintrBufReader {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                let buf = self.fill_buf()?;
                let n = buf.len().min(out.len());
                out[..n].copy_from_slice(&buf[..n]);
                self.consume(n);
                Ok(n)
            }
        }

        impl std::io::BufRead for EintrBufReader {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                if self.pos >= self.current.len() {
                    match self.chunks.pop_front() {
                        Some(Ok(next)) => {
                            self.current = next;
                            self.pos = 0;
                        }
                        Some(Err(err)) => return Err(err),
                        None => return Ok(&[]),
                    }
                }
                Ok(&self.current[self.pos..])
            }

            fn consume(&mut self, amt: usize) {
                self.pos = (self.pos + amt).min(self.current.len());
            }
        }

        let mut reader = EintrBufReader {
            chunks: std::collections::VecDeque::from([
                Ok(b"01234567".to_vec()),
                Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "EINTR",
                )),
                Ok(b"89ABCDEFoverflow_ignored\n".to_vec()),
                Ok(b"tail".to_vec()),
                Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "EINTR",
                )),
            ]),
            current: Vec::new(),
            pos: 0,
        };
        let lines = read_piped_lines(&mut reader, 10, 16);
        assert_eq!(lines, vec!["0123456789ABCDEF", "tail"]);
    }

    #[test]
    fn test_read_piped_lines_handles_non_utf8_and_oversized_lines() {
        let mut input = Vec::new();
        input.extend_from_slice(b"hello\r\n");
        input.extend_from_slice(b"bad\xff\xfeutf8\n");
        input.extend_from_slice(b"0123456789ABCDEFoverflow_tail\n");
        input.extend_from_slice(b"after_overflow\n");

        let mut cursor = std::io::Cursor::new(input);
        let lines = read_piped_lines(&mut cursor, 10, 16);
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], "hello");
        assert_eq!(lines[1], "bad\u{FFFD}\u{FFFD}utf8");
        assert_eq!(lines[2], "0123456789ABCDEF");
        assert_eq!(lines[3], "after_overflow");
    }

    #[test]
    fn test_open_configured_engine_applies_memory_profile_and_read_only() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let repo_path = temp_dir.path();
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "-b", "main"])
            .current_dir(repo_path)
            .status()
            .unwrap();
        assert!(st.success());

        let args = CliArgs::try_parse_from(["tigrs", "-C", repo_path.to_str().unwrap()]).unwrap();
        let mut config = tigrs_core::Config::default();
        config.general.read_only = true;
        config.performance.memory_profile = tigrs_core::MemoryProfile::Lean;

        let engine = open_configured_engine(&args, &config).expect("open engine");
        assert!(engine.is_read_only());
        assert_eq!(engine.memory_profile(), tigrs_core::MemoryProfile::Lean);
    }

    #[test]
    fn test_phase6_double_dash_rev_colon_path_and_extra_arg_rejection() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let repo_path = temp_dir.path();
        let run_git = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(repo_path)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };

        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.name", "Alice Developer"]);
        run_git(&["config", "user.email", "alice@example.com"]);
        std::fs::create_dir_all(repo_path.join("subdir")).unwrap();
        std::fs::write(repo_path.join("README.md"), "# Seed\n--read-only\n+10\n").unwrap();
        std::fs::write(repo_path.join("subdir/nested.rs"), "fn nested() {}\n").unwrap();
        std::fs::write(repo_path.join("+10"), "literal plus filename\n").unwrap();
        std::fs::write(repo_path.join("deleted_file.txt"), "will be deleted\n").unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "initial commit"]);

        // Delete `deleted_file.txt` in a second commit so it no longer exists in the working tree.
        std::fs::remove_file(repo_path.join("deleted_file.txt")).unwrap();
        run_git(&["add", "-A"]);
        run_git(&["commit", "-m", "delete file"]);

        let config = tigrs_core::Config::default();
        let engine = GitEngine::open(Some(repo_path)).expect("open engine");

        // Helper to cleanly stop any spawned main walk handle after testing launch preparation.
        let stop_walk = |prepared: PreparedLaunch| {
            if let Some(handle) = prepared.walk_handle {
                handle.walk_cancel_src.cancel();
                let _ = handle.worker.join();
                let (lock, cvar) = &*handle.count_done;
                if let Ok(done) = lock.lock() {
                    let _ = cvar
                        .wait_timeout_while(done, COUNT_TASK_JOIN_TIMEOUT, |finished| !*finished);
                }
            }
        };

        // 1. Leading `--` pathspecs work on `tigrs main -- <deleted>`, `tigrs log -- main`, and `tigrs -- <deleted>`.
        let main_deleted = CliArgs::try_parse_from(["tigrs", "main", "--", "deleted_file.txt"])
            .expect("parse main -- deleted_file.txt");
        let prep_main = prepare_repository_launch(&main_deleted, &config, &engine)
            .expect("prepare main -- deleted_file.txt");
        assert_eq!(
            prep_main
                .active_spec
                .as_ref()
                .map(|s| s.pathspecs.as_slice()),
            Some(&["deleted_file.txt".to_string()][..])
        );
        stop_walk(prep_main);

        let bare_deleted = CliArgs::try_parse_cli_from(["tigrs", "--", "deleted_file.txt"])
            .expect("parse -- deleted_file.txt");
        assert!(!should_use_piped_mode(false, &bare_deleted));
        let prep_bare = prepare_repository_launch(&bare_deleted, &config, &engine)
            .expect("prepare -- deleted_file.txt");
        assert_eq!(
            prep_bare
                .active_spec
                .as_ref()
                .map(|s| s.pathspecs.as_slice()),
            Some(&["deleted_file.txt".to_string()][..])
        );
        assert_eq!(
            prep_bare
                .active_spec
                .as_ref()
                .map(|s| s.display_title.as_str()),
            Some("main -- deleted_file.txt")
        );
        stop_walk(prep_bare);

        let log_path_named_main =
            CliArgs::try_parse_from(["tigrs", "log", "--", "main"]).expect("parse log -- main");
        let prep_log = prepare_repository_launch(&log_path_named_main, &config, &engine)
            .expect("prepare log -- main");
        assert_eq!(
            prep_log
                .active_spec
                .as_ref()
                .map(|s| s.pathspecs.as_slice()),
            Some(&["main".to_string()][..])
        );

        // 2. `<rev>:<path>` works on both `blob` and `tree`.
        let blob_colon = CliArgs::try_parse_from(["tigrs", "blob", "HEAD:README.md"])
            .expect("parse blob HEAD:README.md");
        assert!(matches!(
            prepare_repository_launch(&blob_colon, &config, &engine)
                .expect("blob HEAD:README.md")
                .initial_view,
            InitialView::Blob(_)
        ));

        let tree_colon = CliArgs::try_parse_from(["tigrs", "tree", "HEAD:subdir"])
            .expect("parse tree HEAD:subdir");
        assert!(matches!(
            prepare_repository_launch(&tree_colon, &config, &engine)
                .expect("tree HEAD:subdir")
                .initial_view,
            InitialView::Tree(_)
        ));

        // 3. Literal `-- +10` works on `blob`, `blame`, and `grep` without consuming `+10` as a line jump.
        let blob_plus = CliArgs::try_parse_from(["tigrs", "blob", "--", "+10"]).unwrap();
        assert!(matches!(
            prepare_repository_launch(&blob_plus, &config, &engine)
                .expect("blob -- +10")
                .initial_view,
            InitialView::Blob(_)
        ));

        let blame_plus = CliArgs::try_parse_from(["tigrs", "blame", "--", "+10"]).unwrap();
        assert!(matches!(
            prepare_repository_launch(&blame_plus, &config, &engine)
                .expect("blame -- +10")
                .initial_view,
            InitialView::Blame(_)
        ));

        let grep_plus = CliArgs::try_parse_from(["tigrs", "grep", "--", "+10"]).unwrap();
        match prepare_repository_launch(&grep_plus, &config, &engine)
            .expect("grep -- +10")
            .initial_view
        {
            InitialView::Grep(view) => {
                assert_eq!(view.pattern(), "+10");
                assert!(view.line_count() > 0);
            }
            _ => panic!("expected GrepView"),
        }

        let grep_line_and_plus =
            CliArgs::try_parse_from(["tigrs", "grep", "+1", "--", "+10"]).unwrap();
        match prepare_repository_launch(&grep_line_and_plus, &config, &engine)
            .expect("grep +1 -- +10")
            .initial_view
        {
            InitialView::Grep(view) => {
                assert_eq!(view.pattern(), "+10");
                assert!(view.line_count() > 0);
            }
            _ => panic!("expected GrepView"),
        }

        // 4. `tigrs grep --read-only` searches for literal `--read-only` without hijacking top-level `--read-only`.
        let grep_ro = CliArgs::try_parse_from(["tigrs", "grep", "--read-only"]).unwrap();
        assert!(!grep_ro.read_only);
        match prepare_repository_launch(&grep_ro, &config, &engine)
            .expect("grep --read-only")
            .initial_view
        {
            InitialView::Grep(view) => {
                assert_eq!(view.pattern(), "--read-only");
                assert!(view.line_count() > 0);
            }
            _ => panic!("expected GrepView"),
        }

        // 5. Unexpected extra arguments are rejected instead of silently dropped.
        let grep_extra = CliArgs::try_parse_from(["tigrs", "grep", "-v", "pattern"]).unwrap();
        assert!(prepare_repository_launch(&grep_extra, &config, &engine).is_err());

        let grep_trailing_ro =
            CliArgs::try_parse_from(["tigrs", "grep", "README", "--read-only"]).unwrap();
        assert!(prepare_repository_launch(&grep_trailing_ro, &config, &engine).is_err());

        let show_extra = CliArgs::try_parse_from(["tigrs", "show", "HEAD", "extra"]).unwrap();
        assert!(prepare_repository_launch(&show_extra, &config, &engine).is_err());

        let tree_extra =
            CliArgs::try_parse_from(["tigrs", "tree", "HEAD", "subdir", "extra"]).unwrap();
        assert!(prepare_repository_launch(&tree_extra, &config, &engine).is_err());

        // 6. Duplicate `+N` jumps are rejected consistently on `main`, `log`, and `show`.
        let main_dup_line = CliArgs::try_parse_from(["tigrs", "main", "+1", "+2"]).unwrap();
        assert!(prepare_repository_launch(&main_dup_line, &config, &engine).is_err());

        let log_dup_line = CliArgs::try_parse_from(["tigrs", "log", "+1", "+2"]).unwrap();
        assert!(prepare_repository_launch(&log_dup_line, &config, &engine).is_err());

        // 7. `tigrs show +N` applies the deferred initial target line once the diff document is built.
        let show_jump = CliArgs::try_parse_from(["tigrs", "show", "+3", "HEAD"]).unwrap();
        match prepare_repository_launch(&show_jump, &config, &engine)
            .expect("show +3 HEAD")
            .initial_view
        {
            InitialView::Diff(mut diff_view) => {
                let mut opts = tigrs_ui::ViewOptions::default();
                opts.apply_config(&config);
                diff_view.refresh(&opts, None);
                assert_eq!(diff_view.cursor_index(), 2);
            }
            _ => panic!("expected DiffView"),
        }
    }
}
