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
use rustix::termios::{isatty, tcgetwinsize};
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

/// Number of chrome rows reserved by the view header and status bar (`VIEW_CHROME_ROWS` in `tigrs-ui`).
const INITIAL_VIEW_CHROME_ROWS: usize = 2;

/// Fallback visible content rows when stdout is not a terminal (80x24 minus header & status bar).
const DEFAULT_INITIAL_VISIBLE_HEIGHT: usize = 24 - INITIAL_VIEW_CHROME_ROWS;

/// Computes visible content rows for a startup `+N` line jump from a queried terminal height.
fn visible_height_for_rows(rows: Option<u16>) -> usize {
    match rows.filter(|&r| r > 0) {
        Some(r) => (r as usize).saturating_sub(INITIAL_VIEW_CHROME_ROWS).max(1),
        None => DEFAULT_INITIAL_VISIBLE_HEIGHT,
    }
}

/// Queries stdout's current terminal row count so startup `+N` line jumps place the cursor
/// inside the visible content viewport rather than off-screen on <=24-row terminals.
fn initial_visible_height() -> usize {
    let rows = tcgetwinsize(std::io::stdout()).ok().map(|ws| ws.ws_row);
    visible_height_for_rows(rows)
}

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
    active_rev_args: Option<tigrs_git::ParsedRevArgs>,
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

/// Loaded CLI configuration together with session-frozen locale metadata and startup warnings.
struct LoadedCliConfig {
    config: tigrs_core::Config,
    locale_ctx: tigrs_core::LocaleContext,
    startup_warnings: Vec<String>,
}

/// Strictly validates the optional CLI `--lang` override, returning a user-facing
/// `TigError::Argument` listing supported codes on invalid values.
fn parse_cli_lang_override(
    args: &CliArgs,
) -> tigrs_core::error::Result<Option<tigrs_core::Language>> {
    let Some(ref raw) = args.lang else {
        return Ok(None);
    };
    let parsed = raw.parse::<tigrs_core::Language>().map_err(|_| {
        TigError::Argument(format!(
            "invalid --lang value '{}' (expected one of: {})",
            tigrs_core::ansi::strip_control_chars(raw),
            tigrs_core::Language::EXPECTED.join(", ")
        ))
    })?;
    Ok(Some(parsed))
}

/// Resolves the session-frozen [`tigrs_core::LocaleContext`] via
/// `--lang` → `TIGRS_LANG` → `config.toml` → charset-gated POSIX/GNU environment → `en`.
///
/// When an explicit `--lang` CLI override is present, `TIGRS_LANG` is skipped so an
/// unused typo in the environment does not produce a misleading fallback warning.
fn resolve_session_locale_context<F>(
    cli_lang: Option<tigrs_core::Language>,
    config_lang: tigrs_core::Language,
    env: &F,
    startup_warnings: &mut Vec<String>,
) -> tigrs_core::LocaleContext
where
    F: Fn(&str) -> Option<String>,
{
    let system = tigrs_core::Locale::detect_from_env_with(env);
    let startup_config = config_lang.resolve(system);

    if let Some(lang) = cli_lang {
        return tigrs_core::LocaleContext {
            system,
            active: lang.resolve(system),
            source: tigrs_core::LocaleSource::Cli,
            startup_config,
        };
    }

    if let Some(raw) = env("TIGRS_LANG") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if let Ok(lang) = trimmed.parse::<tigrs_core::Language>() {
                return tigrs_core::LocaleContext {
                    system,
                    active: lang.resolve(system),
                    source: tigrs_core::LocaleSource::Env,
                    startup_config,
                };
            }
            startup_warnings.push(format!(
                "invalid TIGRS_LANG '{}' (expected one of: {}); falling back",
                tigrs_core::ansi::strip_control_chars(trimmed),
                tigrs_core::Language::EXPECTED.join(", ")
            ));
        }
    }

    tigrs_core::LocaleContext {
        system,
        active: startup_config,
        source: tigrs_core::LocaleSource::Config,
        startup_config,
    }
}

/// Loads the user [`tigrs_core::Config`] from `-c` / `--config` (or default paths),
/// applies `--read-only` / `--update-mode` overrides (preserving the on-disk value),
/// and resolves the session-frozen UI locale via `--lang` → `TIGRS_LANG` → `config.toml`
/// → charset-gated POSIX/GNU environment → `en`.
fn load_cli_config_with_env<F>(args: &CliArgs, env: F) -> tigrs_core::error::Result<LoadedCliConfig>
where
    F: Fn(&str) -> Option<String>,
{
    if args.read_only && args.update_mode {
        return Err(TigError::Argument(
            "cannot pass '--read-only' and '--update-mode' together".to_string(),
        ));
    }
    if args.mouse && args.no_mouse {
        return Err(TigError::Argument(
            "cannot pass '--mouse' and '--no-mouse' together".to_string(),
        ));
    }

    // Validate explicit `--lang` strictly before opening config or repository (exit 1 on invalid code).
    let cli_lang = parse_cli_lang_override(args)?;

    let mut config = if let Some(ref path) = args.config {
        tigrs_core::Config::load_from_file(path)?
    } else {
        tigrs_core::Config::load_default()
    };

    // Capture on-disk `general.read_only` and `general.mouse` before CLI overrides so Save
    // does not leak ephemeral flags.
    config.persisted_read_only = Some(config.general.read_only);
    if args.read_only {
        config.general.read_only = true;
        config.cli_read_only_override = Some(true);
    } else if args.update_mode {
        config.general.read_only = false;
        config.cli_read_only_override = Some(false);
    }

    config.persisted_mouse = Some(config.general.mouse);
    if args.mouse {
        config.general.mouse = true;
        config.cli_mouse_override = Some(true);
    } else if args.no_mouse {
        config.general.mouse = false;
        config.cli_mouse_override = Some(false);
    }

    let mut startup_warnings = Vec::new();
    let locale_ctx = resolve_session_locale_context(
        cli_lang,
        config.general.language,
        &env,
        &mut startup_warnings,
    );

    Ok(LoadedCliConfig {
        config,
        locale_ctx,
        startup_warnings,
    })
}

fn load_cli_config_full(args: &CliArgs) -> tigrs_core::error::Result<LoadedCliConfig> {
    load_cli_config_with_env(args, |k| std::env::var(k).ok())
}

#[cfg(test)]
fn load_cli_config(args: &CliArgs) -> tigrs_core::error::Result<tigrs_core::Config> {
    load_cli_config_full(args).map(|loaded| loaded.config)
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

/// Parsed argument form eligible for piped stdin pager mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PipedModeArgs {
    /// Plain `tigrs` with no initial line jump.
    NoJump,
    /// `tigrs +N` with a 1-based initial line jump.
    JumpTo(usize),
}

/// Returns `Some(PipedModeArgs)` when `args` is eligible for piped stdin pager mode
/// (either no subcommand/arguments or a single `+N` line-jump token).
fn piped_mode_args(args: &CliArgs) -> Option<PipedModeArgs> {
    match &args.command {
        None => Some(PipedModeArgs::NoJump),
        Some(CliCommand::BareRevArgs(tokens)) if tokens.len() == 1 => {
            parse_plus_line_token(&tokens[0]).map(PipedModeArgs::JumpTo)
        }
        _ => None,
    }
}

/// Returns `true` when `tigrs` should read piped stdin in pager mode rather
/// than opening a Git repository view.
fn should_use_piped_mode(stdin_is_tty: bool, args: &CliArgs) -> bool {
    !stdin_is_tty && args.directory.is_none() && piped_mode_args(args).is_some()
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

/// Resolves `<rev>:<path>` path semantics matching Git: `./` and `../` (or `.` / `..`)
/// resolve relative to the invocation subdirectory (`engine.info().prefix`), while plain
/// paths stay repository-root-relative.
fn resolve_colon_spec_path(
    engine: &GitEngine,
    raw_path: &str,
) -> tigrs_core::error::Result<String> {
    if raw_path == "."
        || raw_path == ".."
        || raw_path.starts_with("./")
        || raw_path.starts_with("../")
    {
        engine.resolve_cli_path(raw_path)
    } else {
        Ok(raw_path.to_string())
    }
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
        let resolved_path = engine.resolve_cli_path(path)?;
        return match non_line.as_slice() {
            [] => Ok(("HEAD".to_string(), resolved_path, initial_line)),
            [rev] => Ok((rev.clone(), resolved_path, initial_line)),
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
                let resolved_path = resolve_colon_spec_path(engine, path)?;
                return Ok((rev.to_string(), resolved_path, initial_line));
            }
            let resolved_path = engine.resolve_cli_path(single)?;
            Ok(("HEAD".to_string(), resolved_path, initial_line))
        }
        [rev, path] => {
            let resolved_path = engine.resolve_cli_path(path)?;
            Ok((rev.clone(), resolved_path, initial_line))
        }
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
        let resolved_path = engine.resolve_cli_path(path)?;
        return match non_line.as_slice() {
            [] => Ok(("HEAD".to_string(), resolved_path, initial_line)),
            [rev] => Ok((rev.clone(), resolved_path, initial_line)),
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
                let resolved_path = if path.is_empty() {
                    String::new()
                } else {
                    resolve_colon_spec_path(engine, path)?
                };
                return Ok((rev.to_string(), resolved_path, initial_line));
            }
            if engine.resolve_revision(single).is_ok() {
                Ok((single.clone(), String::new(), initial_line))
            } else {
                let resolved_path = engine.resolve_cli_path(single)?;
                Ok(("HEAD".to_string(), resolved_path, initial_line))
            }
        }
        [rev, path] => {
            let resolved_path = engine.resolve_cli_path(path)?;
            Ok((rev.clone(), resolved_path, initial_line))
        }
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

    let (mut spec, parsed_rev_args) = engine.parse_rev_args_detailed(&raw_args)?;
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
    let (user_name, user_email) = engine.configured_user_identity();
    if user_name.is_some() || user_email.is_some() {
        view.set_current_user(
            user_name.unwrap_or_default(),
            user_email.unwrap_or_default(),
        );
    }
    if let Some(line_no) = initial_line {
        view.set_initial_target_line_with_height(
            line_no.saturating_sub(1),
            initial_visible_height(),
        );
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
        active_rev_args: Some(parsed_rev_args),
        walk_handle: Some(MainWalkHandle {
            walk_cancel_src,
            worker,
            count_done,
            walk_error,
        }),
    })
}

/// Prepares the initial [`LogView`] seeded with the first page of diffstats and placeholders
/// up to the log window limit so `run_app` streams the remaining diffstats asynchronously.
fn prepare_log_launch(
    raw_args: &[String],
    pathspecs: &[String],
    config: &tigrs_core::Config,
    engine: &GitEngine,
    active_locale: tigrs_core::Locale,
) -> tigrs_core::error::Result<PreparedLaunch> {
    const MAX_LOG_VIEW_WINDOW: usize = 4096;
    const INITIAL_SYNC_COMMITS: usize = 5;
    const MAX_INITIAL_LINE_SYNC_COMMITS: usize = 200;

    let (raw_args, initial_line) = combine_rev_args_and_pathspecs(raw_args, pathspecs, "log")?;

    let (mut spec, parsed_rev_args) = engine.parse_rev_args_detailed(&raw_args)?;
    spec.order = config.view.commit_order;
    let spec = engine.resolve_spec_tips(spec)?;

    let branch_name = spec.display_title.clone();

    let (_cancel_src, token) = CancellationToken::new();
    let mut log_view = LogView::new_with_locale(branch_name, active_locale);

    let refs_list = engine.list_refs().ok().unwrap_or_default();
    let mut refs_by_commit: std::collections::HashMap<ObjectId, Vec<String>> =
        std::collections::HashMap::new();
    for r in refs_list {
        refs_by_commit.entry(r.commit_id).or_default().push(r.name);
    }

    let spec_for_log = spec.clone();
    let mut commit_ids = Vec::new();
    let stream = engine.stream_commits_spec(spec, Some(100), token)?;
    'walk: for batch in stream {
        let commits = match batch {
            Ok(commits) => commits,
            Err(TigError::Cancelled) => break 'walk,
            Err(err) => return Err(err),
        };
        for c in commits {
            commit_ids.push(c.id);
            if commit_ids.len() >= MAX_LOG_VIEW_WINDOW {
                break 'walk;
            }
        }
    }

    let target_line = initial_line.unwrap_or(0);
    for (idx, &cid) in commit_ids.iter().enumerate() {
        let ref_names = refs_by_commit.get(&cid).map(Vec::as_slice);
        let need_sync = idx < INITIAL_SYNC_COMMITS
            || (target_line > 0
                && log_view.line_count() < target_line
                && idx < MAX_INITIAL_LINE_SYNC_COMMITS);
        if need_sync {
            if let Ok(diff) = engine.compute_commit_diff(cid) {
                log_view.append_commit_diff(&diff, ref_names);
            } else {
                log_view.append_commit_placeholder(cid, ref_names);
            }
        } else {
            log_view.append_commit_placeholder(cid, ref_names);
        }
    }
    if let Some(line_no) = initial_line {
        log_view.set_cursor(line_no.saturating_sub(1), initial_visible_height());
    }

    Ok(PreparedLaunch {
        initial_view: InitialView::Log(log_view),
        active_spec: Some(spec_for_log),
        active_rev_args: Some(parsed_rev_args),
        walk_handle: None,
    })
}

/// Builds [`tigrs_ui::ViewOptions`] pre-populated with `config` and the active startup locale.
fn build_view_options(
    config: &tigrs_core::Config,
    active_locale: tigrs_core::Locale,
) -> tigrs_ui::ViewOptions {
    let mut opts = tigrs_ui::ViewOptions::default().with_active_locale(active_locale);
    opts.apply_config(config);
    opts
}

/// Builds the initial view and optional background walker for any repository CLI invocation.
fn prepare_repository_launch_with_locale(
    args: &CliArgs,
    config: &tigrs_core::Config,
    engine: &GitEngine,
    active_locale: tigrs_core::Locale,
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
        }) => prepare_log_launch(rev_args, pathspecs, config, engine, active_locale),
        Some(CliCommand::Status { line: initial_line }) => {
            let (_cancel_src, token) = CancellationToken::new();
            let report = engine.load_status(&token)?;
            let tracked_dirs = engine.tracked_ancestor_dirs(&report.untracked);
            let mut view = StatusView::new_with_options_and_tracked(
                report,
                config.view.show_untracked,
                config.view.status_show_untracked_dirs,
                tracked_dirs,
            );
            if let Some(line_no) = *initial_line {
                view.set_cursor(line_no.saturating_sub(1), initial_visible_height());
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Status(view),
                active_spec: None,
                active_rev_args: None,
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
            let commit_id = engine.resolve_commit(rev_target)?;
            let diff = engine.compute_commit_diff(commit_id)?;
            let mut view = DiffView::new_deferred(diff);
            if let Some(line_no) = initial_line {
                view.set_initial_target_line_with_height(
                    line_no.saturating_sub(1),
                    initial_visible_height(),
                );
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Diff(view),
                active_spec: None,
                active_rev_args: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Tree {
            args: sub_args,
            literal_path,
        }) => {
            let (rev_target, path_target, initial_line) =
                extract_rev_and_optional_path(engine, sub_args, literal_path.as_deref())?;
            let commit_id = engine.resolve_commit(&rev_target)?;
            let listing = engine.read_tree(commit_id, &path_target)?;
            let mut view = TreeView::new(listing);
            if let Some(line_no) = initial_line {
                view.set_cursor(line_no.saturating_sub(1), initial_visible_height());
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Tree(view),
                active_spec: None,
                active_rev_args: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Blob {
            args: sub_args,
            literal_path,
        }) => {
            let (rev_target, path_target, initial_line) =
                extract_rev_and_required_path(engine, sub_args, literal_path.as_deref(), "blob")?;
            let commit_id = engine.resolve_commit(&rev_target)?;
            let blob = engine.read_blob_at_commit_path(commit_id, &path_target)?;
            let opts = build_view_options(config, active_locale);
            let mut view = BlobView::new_with_options(commit_id, blob, &opts);
            if let Some(line_no) = initial_line {
                view.set_cursor(line_no.saturating_sub(1), initial_visible_height());
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Blob(view),
                active_spec: None,
                active_rev_args: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Blame {
            args: sub_args,
            literal_path,
        }) => {
            let (rev_target, path_target, initial_line) =
                extract_rev_and_required_path(engine, sub_args, literal_path.as_deref(), "blame")?;
            let commit_id = engine.resolve_commit(&rev_target)?;
            let blob = engine.read_blob_at_commit_path(commit_id, &path_target)?;
            let opts = build_view_options(config, active_locale);
            let mut view = BlameView::from_blob_with_options(commit_id, &blob, &opts);
            if let Some(line_no) = initial_line {
                view.set_cursor(line_no.saturating_sub(1), initial_visible_height());
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Blame(view),
                active_spec: None,
                active_rev_args: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Refs { line: initial_line }) => {
            let refs = engine.list_refs()?;
            let mut view = RefsView::new(refs);
            if let Some(line_no) = *initial_line {
                view.set_cursor(line_no.saturating_sub(1), initial_visible_height());
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Refs(view),
                active_spec: None,
                active_rev_args: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Stash { line: initial_line }) => {
            let stashes = engine.list_stashes()?;
            let mut view = StashView::new(stashes);
            if let Some(line_no) = *initial_line {
                view.set_cursor(line_no.saturating_sub(1), initial_visible_height());
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Stash(view),
                active_spec: None,
                active_rev_args: None,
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
                view.set_cursor(line_no.saturating_sub(1), initial_visible_height());
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Reflog(view),
                active_spec: None,
                active_rev_args: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Grep {
            args: sub_args,
            literal_pattern,
        }) => {
            let (pat_opt, initial_line) =
                extract_single_optional_arg(sub_args, literal_pattern.as_deref(), "grep")?;
            let Some(pattern) = pat_opt else {
                return Err(TigError::Argument(
                    "Missing required search pattern for 'grep' (usage: tigrs grep <pattern>)"
                        .to_string(),
                ));
            };
            let matches = engine.grep_in_prefix(&pattern)?;
            let mut view = GrepView::new(pattern, matches)
                .with_scope_to_prefix(!engine.info().prefix.as_os_str().is_empty());
            if let Some(line_no) = initial_line {
                view.set_cursor(line_no.saturating_sub(1), initial_visible_height());
            }
            Ok(PreparedLaunch {
                initial_view: InitialView::Grep(view),
                active_spec: None,
                active_rev_args: None,
                walk_handle: None,
            })
        }
        Some(CliCommand::Completions { .. } | CliCommand::Man | CliCommand::Version) => {
            unreachable!("utility subcommands exit before repository mode")
        }
    }
}

#[cfg(test)]
fn prepare_repository_launch(
    args: &CliArgs,
    config: &tigrs_core::Config,
    engine: &GitEngine,
) -> tigrs_core::error::Result<PreparedLaunch> {
    prepare_repository_launch_with_locale(args, config, engine, tigrs_core::Locale::En)
}

/// Browses a Git repository interactively via the unified [`tigrs_ui::run_app`] launch path.
fn run_repository_mode(args: &CliArgs) -> i32 {
    let loaded = match load_cli_config_full(args) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("tigrs: {err}");
            return 1;
        }
    };
    let config = &loaded.config;

    let engine = match open_configured_engine(args, config) {
        Ok(engine) => engine,
        Err(err) => {
            eprintln!("tigrs: {err}");
            return 1;
        }
    };

    let prepared = match prepare_repository_launch_with_locale(
        args,
        config,
        &engine,
        loaded.locale_ctx.active,
    ) {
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
        config: Some(config),
        active_spec: prepared.active_spec,
        active_rev_args: prepared.active_rev_args,
        locale_ctx: loaded.locale_ctx,
        startup_warnings: &loaded.startup_warnings,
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

    const MAX_WOULD_BLOCK_RETRIES: usize = 32;

    let mut lines = Vec::new();
    let mut raw = Vec::new();

    while lines.len() < max_lines {
        raw.clear();
        let read_limit = (max_line_bytes as u64).saturating_add(1);
        let mut would_block_retries = 0usize;
        loop {
            let remaining = read_limit.saturating_sub(raw.len() as u64);
            if remaining == 0 {
                break;
            }
            match (&mut *reader).take(remaining).read_until(b'\n', &mut raw) {
                Ok(_) => break,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        && would_block_retries < MAX_WOULD_BLOCK_RETRIES =>
                {
                    would_block_retries += 1;
                    std::thread::sleep(Duration::from_millis(1));
                }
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
            let mut skip_would_block_retries = 0usize;
            loop {
                match reader.fill_buf() {
                    Ok([]) => break,
                    Ok(buf) => {
                        skip_would_block_retries = 0;
                        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                            reader.consume(pos + 1);
                            break;
                        }
                        let len = buf.len();
                        reader.consume(len);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(err)
                        if err.kind() == std::io::ErrorKind::WouldBlock
                            && skip_would_block_retries < MAX_WOULD_BLOCK_RETRIES =>
                    {
                        skip_would_block_retries += 1;
                        std::thread::sleep(Duration::from_millis(1));
                    }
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

/// Validates upfront that an interactive TUI can start for piped stdin before draining stdin.
fn check_piped_tty_preconditions(
    stdout_is_tty: bool,
    stdin_is_tty: bool,
    term: Option<&str>,
    open_dev_tty: impl FnOnce() -> std::io::Result<()>,
) -> std::result::Result<(), String> {
    if !stdout_is_tty {
        return Err("Terminal error: Standard output is not a terminal".to_string());
    }
    if term == Some("dumb") {
        return Err("Terminal error: Interactive TUI is not supported on TERM=dumb".to_string());
    }
    if !stdin_is_tty && let Err(err) = open_dev_tty() {
        return Err(format!(
            "Terminal error: Failed to open controlling terminal (/dev/tty): {err}"
        ));
    }
    Ok(())
}

/// Consumes piped input from `stdin` and displays it interactively in [`PagerView`].
fn run_piped_mode(args: &CliArgs) -> i32 {
    let loaded = match load_cli_config_full(args) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("tigrs: {err}");
            return 1;
        }
    };

    let term = std::env::var("TERM").ok();
    if let Err(msg) = check_piped_tty_preconditions(
        std::io::IsTerminal::is_terminal(&std::io::stdout()),
        std::io::IsTerminal::is_terminal(&std::io::stdin()),
        term.as_deref(),
        || {
            #[cfg(unix)]
            {
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/dev/tty")
                    .map(|_| ())
            }
            #[cfg(not(unix))]
            {
                Ok(())
            }
        },
    ) {
        eprintln!("tigrs: {msg}");
        return 1;
    }

    // Clear any inherited O_NONBLOCK flag before blocking on piped stdin.
    tigrs_ui::tty::ensure_blocking_stdio();

    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let lines = read_piped_lines(&mut reader, MAX_PIPED_LINES, MAX_PIPED_LINE_BYTES);

    let mut view = PagerView::new("stdin".to_string(), lines);
    if let Some(PipedModeArgs::JumpTo(line_no)) = piped_mode_args(args) {
        view.set_cursor(line_no.saturating_sub(1), initial_visible_height());
    }
    let (cancel_src, _token) = CancellationToken::new();

    if let Err(err) = run_app(AppLaunchSpec {
        initial_view: InitialView::Pager(view),
        cancel_source: &cancel_src,
        engine: None,
        config: Some(&loaded.config),
        active_spec: None,
        active_rev_args: None,
        locale_ctx: loaded.locale_ctx,
        startup_warnings: &loaded.startup_warnings,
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

    #[test]
    fn test_load_cli_config_with_env_locale_precedence_and_isolation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("cfg.toml");
        std::fs::write(&cfg_path, "[general]\nlanguage = \"de\"\n").expect("write cfg");
        let cfg_str = cfg_path.to_str().unwrap();

        let env_of = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_string())
            }
        };

        // 1. CLI --lang beats TIGRS_LANG, config.toml, and POSIX env; config.general.language stays pristine.
        let cli_args =
            CliArgs::try_parse_cli_from(["tigrs", "-c", cfg_str, "--lang", "zh-CN"]).unwrap();
        let loaded = load_cli_config_with_env(
            &cli_args,
            env_of(&[("TIGRS_LANG", "es"), ("LANG", "ja_JP.UTF-8")]),
        )
        .expect("cli precedence");
        assert_eq!(loaded.locale_ctx.active, tigrs_core::Locale::ZhCn);
        assert_eq!(loaded.locale_ctx.source, tigrs_core::LocaleSource::Cli);
        assert_eq!(loaded.locale_ctx.system, tigrs_core::Locale::Ja);
        assert_eq!(loaded.locale_ctx.startup_config, tigrs_core::Locale::De);
        assert_eq!(loaded.config.general.language, tigrs_core::Language::De);

        // 1b. Explicit CLI --lang suppresses warnings from an invalid unused TIGRS_LANG.
        let loaded_cli_over_bad_env = load_cli_config_with_env(
            &cli_args,
            env_of(&[("TIGRS_LANG", "bogus_env_lang"), ("LANG", "en_US.UTF-8")]),
        )
        .expect("cli over bad env");
        assert_eq!(
            loaded_cli_over_bad_env.locale_ctx.active,
            tigrs_core::Locale::ZhCn
        );
        assert!(
            loaded_cli_over_bad_env.startup_warnings.is_empty(),
            "explicit --lang must not emit misleading TIGRS_LANG fallback warning: {:?}",
            loaded_cli_over_bad_env.startup_warnings
        );

        // 1c. `--lang auto` overrides non-auto config.toml (`de`) back to system locale (`ja`).
        let cli_auto_args =
            CliArgs::try_parse_cli_from(["tigrs", "-c", cfg_str, "--lang", "auto"]).unwrap();
        let loaded_cli_auto =
            load_cli_config_with_env(&cli_auto_args, env_of(&[("LANG", "ja_JP.UTF-8")]))
                .expect("--lang auto");
        assert_eq!(loaded_cli_auto.locale_ctx.active, tigrs_core::Locale::Ja);
        assert_eq!(
            loaded_cli_auto.locale_ctx.source,
            tigrs_core::LocaleSource::Cli
        );
        assert_eq!(
            loaded_cli_auto.locale_ctx.startup_config,
            tigrs_core::Locale::De
        );
        assert_eq!(
            loaded_cli_auto.config.general.language,
            tigrs_core::Language::De
        );

        // 2. TIGRS_LANG beats config.toml and POSIX env without mutating config.general.language.
        let env_args = CliArgs::try_parse_cli_from(["tigrs", "-c", cfg_str]).unwrap();
        let loaded_env = load_cli_config_with_env(
            &env_args,
            env_of(&[("TIGRS_LANG", "es"), ("LANG", "ja_JP.UTF-8")]),
        )
        .expect("env precedence");
        assert_eq!(loaded_env.locale_ctx.active, tigrs_core::Locale::Es);
        assert_eq!(loaded_env.locale_ctx.source, tigrs_core::LocaleSource::Env);
        assert_eq!(loaded_env.config.general.language, tigrs_core::Language::De);

        // 2b. `TIGRS_LANG=auto` overrides non-auto config.toml (`de`) back to system locale (`ja`).
        let loaded_env_auto = load_cli_config_with_env(
            &env_args,
            env_of(&[("TIGRS_LANG", "auto"), ("LANG", "ja_JP.UTF-8")]),
        )
        .expect("TIGRS_LANG=auto");
        assert_eq!(loaded_env_auto.locale_ctx.active, tigrs_core::Locale::Ja);
        assert_eq!(
            loaded_env_auto.locale_ctx.source,
            tigrs_core::LocaleSource::Env
        );
        assert_eq!(
            loaded_env_auto.config.general.language,
            tigrs_core::Language::De
        );

        // 2c. Empty / whitespace-only `TIGRS_LANG` falls through cleanly with 0 warnings.
        for pairs in [
            &[("TIGRS_LANG", ""), ("LANG", "ja_JP.UTF-8")][..],
            &[("TIGRS_LANG", "   \t "), ("LANG", "ja_JP.UTF-8")][..],
        ] {
            let loaded_empty =
                load_cli_config_with_env(&env_args, env_of(pairs)).expect("empty TIGRS_LANG");
            assert_eq!(loaded_empty.locale_ctx.active, tigrs_core::Locale::De);
            assert_eq!(
                loaded_empty.locale_ctx.source,
                tigrs_core::LocaleSource::Config
            );
            assert!(loaded_empty.startup_warnings.is_empty());
        }

        // 3. TIGRS_LANG=C maps cleanly to En.
        let loaded_c =
            load_cli_config_with_env(&env_args, env_of(&[("TIGRS_LANG", "C")])).expect("C env");
        assert_eq!(loaded_c.locale_ctx.active, tigrs_core::Locale::En);
        assert_eq!(loaded_c.locale_ctx.source, tigrs_core::LocaleSource::Env);
        assert!(loaded_c.startup_warnings.is_empty());

        // 4. Invalid TIGRS_LANG warns on status bar and falls back to config.toml (`de`).
        let loaded_bad_env =
            load_cli_config_with_env(&env_args, env_of(&[("TIGRS_LANG", "klingon")]))
                .expect("invalid TIGRS_LANG must not crash startup");
        assert_eq!(loaded_bad_env.locale_ctx.active, tigrs_core::Locale::De);
        assert_eq!(
            loaded_bad_env.locale_ctx.source,
            tigrs_core::LocaleSource::Config
        );
        assert_eq!(loaded_bad_env.startup_warnings.len(), 1);
        assert!(loaded_bad_env.startup_warnings[0].contains("TIGRS_LANG"));

        // 5. Invalid CLI --lang (including empty `--lang=`) fails fast with Argument error.
        let bad_cli = CliArgs::try_parse_cli_from(["tigrs", "--lang", "klingon"]).unwrap();
        assert!(load_cli_config_with_env(&bad_cli, env_of(&[])).is_err());
        let empty_cli = CliArgs::try_parse_cli_from(["tigrs", "--lang="]).unwrap();
        assert!(load_cli_config_with_env(&empty_cli, env_of(&[])).is_err());

        // 6. Auto config resolves from POSIX/GNU env with UTF-8 gate.
        let auto_cfg_path = dir.path().join("auto.toml");
        std::fs::write(&auto_cfg_path, "[general]\nlanguage = \"auto\"\n").expect("write auto");
        let auto_args =
            CliArgs::try_parse_cli_from(["tigrs", "-c", auto_cfg_path.to_str().unwrap()]).unwrap();
        let loaded_auto = load_cli_config_with_env(
            &auto_args,
            env_of(&[("LANG", "en_US.UTF-8"), ("LANGUAGE", "zh_TW:zh_CN:en")]),
        )
        .expect("auto GNU LANGUAGE");
        assert_eq!(loaded_auto.locale_ctx.active, tigrs_core::Locale::ZhTw);
        assert_eq!(
            loaded_auto.locale_ctx.source,
            tigrs_core::LocaleSource::Config
        );

        let loaded_euc =
            load_cli_config_with_env(&auto_args, env_of(&[("LANG", "ja_JP.eucJP")])).unwrap();
        assert_eq!(loaded_euc.locale_ctx.active, tigrs_core::Locale::En);

        // 7. persisted_read_only captures on-disk read_only under both --read-only and --update-mode.
        let ro_cfg_path = dir.path().join("ro.toml");
        std::fs::write(&ro_cfg_path, "[general]\nread_only = true\n").expect("write ro");
        let rw_override_args = CliArgs::try_parse_cli_from([
            "tigrs",
            "-c",
            ro_cfg_path.to_str().unwrap(),
            "--update-mode",
        ])
        .unwrap();
        let loaded_rw_over_ro =
            load_cli_config_with_env(&rw_override_args, env_of(&[])).expect("--update-mode");
        assert!(!loaded_rw_over_ro.config.general.read_only);
        assert_eq!(loaded_rw_over_ro.config.persisted_read_only, Some(true));
        assert_eq!(loaded_rw_over_ro.config.cli_read_only_override, Some(false));

        let ro_override_args =
            CliArgs::try_parse_cli_from(["tigrs", "-c", cfg_str, "--read-only"]).unwrap();
        let loaded_ro_over_rw =
            load_cli_config_with_env(&ro_override_args, env_of(&[])).expect("--read-only");
        assert!(loaded_ro_over_rw.config.general.read_only);
        assert_eq!(loaded_ro_over_rw.config.persisted_read_only, Some(false));
        assert_eq!(loaded_ro_over_rw.config.cli_read_only_override, Some(true));
    }

    #[test]
    fn test_round14_cli_annotated_tag_subdir_log_window_and_piped_jump() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let rp = dir.path();
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "Tester")
                .env("GIT_AUTHOR_EMAIL", "tester@example.com")
                .env("GIT_COMMITTER_NAME", "Tester")
                .env("GIT_COMMITTER_EMAIL", "tester@example.com")
                .current_dir(rp)
                .args(args)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run(&["init", "-b", "main"]);
        std::fs::create_dir_all(rp.join("sub/dir")).unwrap();
        std::fs::write(rp.join("README.md"), "ROOT_README\n").unwrap();
        std::fs::write(rp.join("other.txt"), "OTHER_FILE\n").unwrap();
        std::fs::write(rp.join("sub/README.md"), "SUB_README\n").unwrap();
        std::fs::write(rp.join("sub/dir/file.txt"), "SUB_DIR_FILE\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "commit 1"]);
        run(&["tag", "-a", "v1.0", "-m", "annotated v1.0"]);

        // Add 29 more commits so total is 30 (> old 20-commit cap).
        for idx in 2..=30 {
            std::fs::write(rp.join("other.txt"), format!("OTHER_FILE_{idx}\n")).unwrap();
            run(&["add", "other.txt"]);
            run(&["commit", "-m", &format!("commit {idx}")]);
        }

        let cfg = tigrs_core::Config::default();

        // 1. P0-2: Annotated tag `v1.0` peels to target commit OID across show/tree/blob/blame.
        let eng_root = GitEngine::open(Some(rp)).unwrap();
        let v1_commit = eng_root.resolve_commit("v1.0").unwrap();
        let v1_tag = eng_root.resolve_revision("v1.0").unwrap();
        assert_ne!(v1_commit, v1_tag);

        let blame_args =
            CliArgs::try_parse_cli_from(["tigrs", "blame", "v1.0", "README.md"]).unwrap();
        let prepared_blame = prepare_repository_launch(&blame_args, &cfg, &eng_root).unwrap();
        match prepared_blame.initial_view {
            InitialView::Blame(bv) => assert_eq!(bv.commit_oid(), v1_commit),
            _ => panic!("expected Blame view"),
        }

        let blob_args =
            CliArgs::try_parse_cli_from(["tigrs", "blob", "v1.0", "README.md"]).unwrap();
        let prepared_blob = prepare_repository_launch(&blob_args, &cfg, &eng_root).unwrap();
        match prepared_blob.initial_view {
            InitialView::Blob(bv) => assert_eq!(bv.commit_oid(), v1_commit),
            _ => panic!("expected Blob view"),
        }

        let tree_args = CliArgs::try_parse_cli_from(["tigrs", "tree", "v1.0"]).unwrap();
        let prepared_tree = prepare_repository_launch(&tree_args, &cfg, &eng_root).unwrap();
        match prepared_tree.initial_view {
            InitialView::Tree(tv) => assert_eq!(tv.commit_oid(), v1_commit),
            _ => panic!("expected Tree view"),
        }

        // 2. P0-3: Subdirectory invocation (`-C sub`) resolves relative paths against `sub/`.
        let eng_sub = GitEngine::open(Some(&rp.join("sub"))).unwrap();
        let sub_blob_args = CliArgs::try_parse_cli_from(["tigrs", "blob", "README.md"]).unwrap();
        match prepare_repository_launch(&sub_blob_args, &cfg, &eng_sub)
            .unwrap()
            .initial_view
        {
            InitialView::Blob(bv) => {
                assert_eq!(bv.path(), "sub/README.md");
                assert!(
                    bv.raw_lines()
                        .get(0)
                        .is_some_and(|l| l.contains("SUB_README"))
                );
            }
            _ => panic!("expected Blob view"),
        }

        let sub_parent_args =
            CliArgs::try_parse_cli_from(["tigrs", "blob", "../other.txt"]).unwrap();
        match prepare_repository_launch(&sub_parent_args, &cfg, &eng_sub)
            .unwrap()
            .initial_view
        {
            InitialView::Blob(bv) => assert_eq!(bv.path(), "other.txt"),
            _ => panic!("expected Blob view"),
        }

        let sub_colon_root =
            CliArgs::try_parse_cli_from(["tigrs", "blob", "HEAD:README.md"]).unwrap();
        match prepare_repository_launch(&sub_colon_root, &cfg, &eng_sub)
            .unwrap()
            .initial_view
        {
            InitialView::Blob(bv) => assert_eq!(bv.path(), "README.md"),
            _ => panic!("expected Blob view"),
        }

        let sub_colon_rel =
            CliArgs::try_parse_cli_from(["tigrs", "blob", "HEAD:./README.md"]).unwrap();
        match prepare_repository_launch(&sub_colon_rel, &cfg, &eng_sub)
            .unwrap()
            .initial_view
        {
            InitialView::Blob(bv) => assert_eq!(bv.path(), "sub/README.md"),
            _ => panic!("expected Blob view"),
        }

        let sub_tree_args = CliArgs::try_parse_cli_from(["tigrs", "tree", "dir"]).unwrap();
        match prepare_repository_launch(&sub_tree_args, &cfg, &eng_sub)
            .unwrap()
            .initial_view
        {
            InitialView::Tree(tv) => assert_eq!(tv.current_path(), "sub/dir"),
            _ => panic!("expected Tree view"),
        }

        // 3. P0-4: `tigrs log` loads all 30 commits (5 sync + 25 placeholders), NOT capped at 20.
        let log_args = CliArgs::try_parse_cli_from(["tigrs", "log"]).unwrap();
        let prepared_log = prepare_repository_launch(&log_args, &cfg, &eng_root).unwrap();
        match prepared_log.initial_view {
            InitialView::Log(lv) => {
                assert_eq!(lv.commit_indices().len(), 30);
                assert_eq!(lv.placeholder_commit_ids().len(), 25);
            }
            _ => panic!("expected Log view"),
        }

        // 4. P1-1: Piped pager mode accepts `+N` initial line jump.
        let piped_jump_args = CliArgs::try_parse_cli_from(["tigrs", "+50"]).unwrap();
        assert!(should_use_piped_mode(false, &piped_jump_args));
        assert_eq!(
            piped_mode_args(&piped_jump_args),
            Some(PipedModeArgs::JumpTo(50))
        );
        let non_piped_rev = CliArgs::try_parse_cli_from(["tigrs", "HEAD"]).unwrap();
        assert!(!should_use_piped_mode(false, &non_piped_rev));
    }

    #[test]
    fn test_round15_cli_gitdir_blob_parsed_rev_args_and_subdir_dotdot() {
        let dir = tempfile::TempDir::new().unwrap();
        let rp = dir.path();
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(rp)
                .output()
                .expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Tigrs Tester"]);
        run(&["config", "user.email", "tester@example.com"]);
        std::fs::create_dir_all(rp.join("sub/dir")).unwrap();
        std::fs::write(rp.join("README.md"), "ROOT_README\n").unwrap();
        std::fs::write(rp.join("sub/dir/file.txt"), "SUB_FILE\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "initial"]);

        let cfg = tigrs_core::Config::default();

        // 1. P0-2: `-C repo/.git blob README.md` works (prefix is empty, not `.git`).
        let eng_gitdir = GitEngine::open(Some(&rp.join(".git"))).unwrap();
        let blob_args = CliArgs::try_parse_cli_from(["tigrs", "blob", "README.md"]).unwrap();
        match prepare_repository_launch(&blob_args, &cfg, &eng_gitdir)
            .expect("blob inside .git must resolve README.md without `.git/` prefix")
            .initial_view
        {
            InitialView::Blob(bv) => assert_eq!(bv.path(), "README.md"),
            _ => panic!("expected Blob view"),
        }

        // 2. P0-1 & P1-5: Subdir `tigrs -C sub ..` and `tigrs -C sub log dir/file.txt` store
        //    pre-normalized ParsedRevArgs so reloads never double-prepend `sub/`.
        let eng_sub = GitEngine::open(Some(&rp.join("sub"))).unwrap();
        let dotdot_args = CliArgs::try_parse_cli_from(["tigrs", ".."]).unwrap();
        let prep_dotdot = prepare_repository_launch(&dotdot_args, &cfg, &eng_sub)
            .expect("subdir `tigrs ..` must succeed");
        assert_eq!(
            prep_dotdot.active_rev_args,
            Some(tigrs_git::ParsedRevArgs {
                rev_tokens: Vec::new(),
                pathspecs: vec![".".to_string()],
            })
        );
        if let Some(handle) = prep_dotdot.walk_handle {
            handle.walk_cancel_src.cancel();
            let _ = handle.worker.join();
        }

        let log_sub_args = CliArgs::try_parse_cli_from(["tigrs", "log", "dir/file.txt"]).unwrap();
        let prep_log = prepare_repository_launch(&log_sub_args, &cfg, &eng_sub)
            .expect("subdir `tigrs log dir/file.txt` must succeed");
        assert_eq!(
            prep_log.active_rev_args,
            Some(tigrs_git::ParsedRevArgs {
                rev_tokens: Vec::new(),
                pathspecs: vec!["sub/dir/file.txt".to_string()],
            })
        );

        // 3. Round 17 P1-3: `tigrs -C sub grep <pattern>` scopes matches to `sub/`.
        std::fs::write(rp.join("root_match.txt"), "CLI_GREP_NEEDLE\n").unwrap();
        std::fs::write(rp.join("sub/sub_match.txt"), "CLI_GREP_NEEDLE\n").unwrap();
        run(&["add", "root_match.txt", "sub/sub_match.txt"]);
        run(&["commit", "-m", "grep files"]);
        let grep_args = CliArgs::try_parse_cli_from(["tigrs", "grep", "CLI_GREP_NEEDLE"]).unwrap();
        match prepare_repository_launch(&grep_args, &cfg, &eng_sub)
            .expect("subdir grep launch must succeed")
            .initial_view
        {
            InitialView::Grep(gv) => {
                assert!(gv.is_scoped_to_prefix());
                assert_eq!(gv.line_count(), 1);
                assert_eq!(
                    gv.selected_match().map(|m| m.path.as_str()),
                    Some("sub/sub_match.txt")
                );
            }
            _ => panic!("expected Grep view"),
        }

        // 4. Round 20 CLI P1-1: `tigrs grep` without a search pattern must return
        //    `TigError::Argument` instead of running `git grep ""`.
        for argv in [
            vec!["tigrs", "grep"],
            vec!["tigrs", "grep", "+10"],
            vec!["tigrs", "grep", "--"],
        ] {
            let parsed = CliArgs::try_parse_cli_from(&argv).unwrap();
            let err = prepare_repository_launch(&parsed, &cfg, &eng_sub)
                .err()
                .expect("grep without pattern must error");
            assert!(
                matches!(err, tigrs_core::TigError::Argument(_)),
                "argv {argv:?} must fail with TigError::Argument, got: {err:?}"
            );
        }
    }

    #[test]
    fn test_round23_p0_3_piped_tty_preconditions_and_wouldblock_recovery() {
        use std::io::{BufRead, Read};

        struct FlakyReader {
            chunks: Vec<std::io::Result<&'static [u8]>>,
            idx: usize,
            pos: usize,
        }
        impl Read for FlakyReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let data = self.fill_buf()?;
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                self.consume(n);
                Ok(n)
            }
        }
        impl BufRead for FlakyReader {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                while self.idx < self.chunks.len() {
                    match &self.chunks[self.idx] {
                        Ok(slice) => {
                            if self.pos < slice.len() {
                                return Ok(&slice[self.pos..]);
                            }
                            self.idx += 1;
                            self.pos = 0;
                        }
                        Err(e) => {
                            let kind = e.kind();
                            self.idx += 1;
                            self.pos = 0;
                            return Err(std::io::Error::new(kind, "transient"));
                        }
                    }
                }
                Ok(&[])
            }
            fn consume(&mut self, amt: usize) {
                self.pos += amt;
            }
        }

        assert!(
            check_piped_tty_preconditions(false, false, Some("xterm-256color"), || Ok(()))
                .unwrap_err()
                .contains("not a terminal")
        );
        assert!(
            check_piped_tty_preconditions(true, false, Some("dumb"), || Ok(()))
                .unwrap_err()
                .contains("TERM=dumb")
        );
        assert!(
            check_piped_tty_preconditions(true, false, Some("xterm"), || {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no /dev/tty",
                ))
            })
            .unwrap_err()
            .contains("/dev/tty")
        );
        assert!(check_piped_tty_preconditions(true, false, Some("xterm"), || Ok(())).is_ok());

        let mut reader = FlakyReader {
            chunks: vec![
                Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
                Ok(b"first "),
                Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
                Ok(b"line\n"),
                Ok(b"0123456789ABCDEF"),
                Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
                Ok(b"TAIL\n"),
                Ok(b"third\n"),
            ],
            idx: 0,
            pos: 0,
        };
        let lines = read_piped_lines(&mut reader, 10, 12);
        assert_eq!(lines, vec!["first line", "0123456789AB", "third"]);
    }

    #[test]
    fn test_cli_arg_helpers_split_colon_plus_line_and_extractors() {
        // split_rev_colon_path with braces, nested braces, empty rev, empty path, and extra closing braces
        assert_eq!(
            split_rev_colon_path("HEAD:README.md"),
            Some(("HEAD", "README.md"))
        );
        assert_eq!(
            split_rev_colon_path("HEAD@{2026-01-01 12:00:00}:src/main.rs"),
            Some(("HEAD@{2026-01-01 12:00:00}", "src/main.rs"))
        );
        assert_eq!(
            split_rev_colon_path("stash@{0}:path/to/file.rs"),
            Some(("stash@{0}", "path/to/file.rs"))
        );
        assert_eq!(
            split_rev_colon_path("a{b{c:d}e:f}:tail"),
            Some(("a{b{c:d}e:f}", "tail"))
        );
        assert_eq!(split_rev_colon_path("a}:path"), Some(("a}", "path")));
        assert_eq!(split_rev_colon_path("HEAD:"), Some(("HEAD", "")));
        assert_eq!(split_rev_colon_path(":path"), None);
        assert_eq!(split_rev_colon_path("HEAD@{12:34}"), None);
        assert_eq!(split_rev_colon_path("no_colon"), None);

        // parse_plus_line_token edge cases
        assert_eq!(parse_plus_line_token("+0"), Some(0));
        assert_eq!(parse_plus_line_token("+42"), Some(42));
        assert_eq!(parse_plus_line_token("+"), None);
        assert_eq!(parse_plus_line_token("+abc"), None);
        assert_eq!(parse_plus_line_token("+-1"), None);
        assert_eq!(parse_plus_line_token("42"), None);
        assert_eq!(
            parse_plus_line_token("+999999999999999999999999999999"),
            None
        );

        // combine_rev_args_and_pathspecs keeps post-`--` `+N` literal and avoids duplicate `--`
        let (combined, jump) = combine_rev_args_and_pathspecs(
            &["+5".to_string(), "--".to_string(), "+10".to_string()],
            &["extra.rs".to_string()],
            "main",
        )
        .unwrap();
        assert_eq!(jump, Some(5));
        assert_eq!(combined, vec!["--", "+10", "extra.rs"]);
        assert_eq!(combined.iter().filter(|a| *a == "--").count(), 1);

        // extract_single_optional_arg rejects target + literal conflict and duplicate +N
        let conflict =
            extract_single_optional_arg(&["HEAD".to_string()], Some("+10"), "show").unwrap_err();
        assert!(matches!(conflict, TigError::Argument(_)));
        let dup_plus =
            extract_single_optional_arg(&["+1".to_string(), "+2".to_string()], None, "reflog")
                .unwrap_err();
        assert!(matches!(dup_plus, TigError::Argument(_)));
        assert_eq!(
            extract_single_optional_arg(&["+7".to_string()], Some("+20"), "show").unwrap(),
            (Some("+20".to_string()), Some(7))
        );
        assert_eq!(
            extract_single_optional_arg(&["--".to_string(), "+20".to_string()], None, "grep")
                .unwrap(),
            (Some("+20".to_string()), None)
        );

        // visible_height_for_rows subtracts header+status chrome and handles 0/tiny/None heights
        assert_eq!(visible_height_for_rows(None), 22);
        assert_eq!(visible_height_for_rows(Some(0)), 22);
        assert_eq!(visible_height_for_rows(Some(1)), 1);
        assert_eq!(visible_height_for_rows(Some(2)), 1);
        assert_eq!(visible_height_for_rows(Some(3)), 1);
        assert_eq!(visible_height_for_rows(Some(24)), 22);
        assert_eq!(visible_height_for_rows(Some(50)), 48);
    }

    #[test]
    fn test_read_piped_lines_limits_sgr_filtering_and_persistent_errors() {
        struct ErrAfterFirst {
            sent_first: bool,
        }
        impl std::io::Read for ErrAfterFirst {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let data = self.fill_buf()?;
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                self.consume(n);
                Ok(n)
            }
        }
        impl std::io::BufRead for ErrAfterFirst {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                if self.sent_first {
                    Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "eof"))
                } else {
                    Ok(b"ok_line\n")
                }
            }
            fn consume(&mut self, amt: usize) {
                if amt > 0 {
                    self.sent_first = true;
                }
            }
        }

        struct AlwaysWouldBlock;
        impl std::io::Read for AlwaysWouldBlock {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
            }
        }
        impl std::io::BufRead for AlwaysWouldBlock {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
            }
            fn consume(&mut self, _amt: usize) {}
        }

        // 1. max_lines = 0 and max_lines cap stop cleanly; SGR preserved while OSC/CSI stripped
        let sgr_payload = b"\x1b[31mred\x1b]0;evil\x07\x1b[2J\x1b[0m\r\r\nclean\n";
        let mut sgr_cursor = std::io::Cursor::new(&sgr_payload[..]);
        assert_eq!(
            read_piped_lines(&mut sgr_cursor, 5, 64),
            vec!["\x1b[31mred\x1b[0m", "clean"]
        );

        let payload = b"line1\r\r\nexact6\n123456\n789012\n";
        let mut cursor_zero = std::io::Cursor::new(&payload[..]);
        assert!(read_piped_lines(&mut cursor_zero, 0, 6).is_empty());

        let mut cursor = std::io::Cursor::new(&payload[..]);
        let lines = read_piped_lines(&mut cursor, 3, 6);
        assert_eq!(lines, vec!["line1", "exact6", "123456"]);

        // Exact max_line_bytes boundary without trailing newline
        let mut exact_eof = std::io::Cursor::new(b"123456");
        assert_eq!(read_piped_lines(&mut exact_eof, 5, 6), vec!["123456"]);

        // 2. Non-retryable error (BrokenPipe / Other) returns lines read so far without looping
        let mut err_reader = ErrAfterFirst { sent_first: false };
        assert_eq!(read_piped_lines(&mut err_reader, 10, 32), vec!["ok_line"]);

        // 3. Persistent WouldBlock exhausts retry budget cleanly without hanging
        let mut wb_reader = AlwaysWouldBlock;
        assert!(read_piped_lines(&mut wb_reader, 5, 16).is_empty());

        // 4. check_piped_tty_preconditions skips open_dev_tty when stdin is already a TTY
        let mut called = false;
        assert!(
            check_piped_tty_preconditions(true, true, Some("xterm-256color"), || {
                called = true;
                Err(std::io::Error::other("must not be called"))
            })
            .is_ok()
        );
        assert!(!called);

        // 5. should_use_piped_mode with multiple bare tokens, --read-only, and --lang
        let two_plus = CliArgs::try_parse_cli_from(["tigrs", "+1", "+2"]).unwrap();
        assert!(!should_use_piped_mode(false, &two_plus));
        let dir_plus = CliArgs::try_parse_cli_from(["tigrs", "-C", "/tmp", "+5"]).unwrap();
        assert!(!should_use_piped_mode(false, &dir_plus));
        let ro_piped = CliArgs::try_parse_cli_from(["tigrs", "--read-only"]).unwrap();
        assert!(should_use_piped_mode(false, &ro_piped));
        let lang_piped = CliArgs::try_parse_cli_from(["tigrs", "--lang", "fr"]).unwrap();
        assert!(should_use_piped_mode(false, &lang_piped));
    }

    #[test]
    fn test_cli_config_error_sanitization_and_utility_runners() {
        // Programmatic conflict between read_only and update_mode
        let mut conflicting = CliArgs::try_parse_cli_from(["tigrs"]).unwrap();
        conflicting.read_only = true;
        conflicting.update_mode = true;
        let err = load_cli_config_with_env(&conflicting, |_| None)
            .err()
            .expect("conflicting read_only + update_mode must error");
        assert!(matches!(err, TigError::Argument(_)));

        // Control chars in invalid --lang and invalid TIGRS_LANG are sanitized
        let bad_lang = CliArgs::try_parse_cli_from(["tigrs", "--lang", "bad\x1b[31m\x07"]).unwrap();
        let lang_err = parse_cli_lang_override(&bad_lang).unwrap_err();
        let lang_msg = lang_err.to_string();
        assert!(!lang_msg.contains('\x1b') && !lang_msg.contains('\x07'));

        let default_args = CliArgs::try_parse_cli_from(["tigrs"]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        std::fs::write(&cfg_path, "").unwrap();
        let cfg_args =
            CliArgs::try_parse_cli_from(["tigrs", "-c", cfg_path.to_str().unwrap()]).unwrap();
        let loaded = load_cli_config_with_env(&cfg_args, |k| {
            if k == "TIGRS_LANG" {
                Some("bad\x1b[2J\x07".to_string())
            } else {
                None
            }
        })
        .unwrap();
        assert_eq!(loaded.startup_warnings.len(), 1);
        assert!(
            !loaded.startup_warnings[0].contains('\x1b')
                && !loaded.startup_warnings[0].contains('\x07')
        );

        // run_piped_mode fails cleanly (exit 1) when --config or --lang is invalid
        let bad_piped_cfg =
            CliArgs::try_parse_cli_from(["tigrs", "-c", "/nonexistent/tigrs_cfg.toml"]).unwrap();
        assert_eq!(run_piped_mode(&bad_piped_cfg), 1);
        assert_eq!(run_piped_mode(&bad_lang), 1);

        // run_version and all 5 shells in run_completions return 0
        assert_eq!(run_version(), 0);
        for sh in ["bash", "zsh", "fish", "elvish", "powershell"] {
            assert_eq!(run_completions(sh), 0, "completions failed for {sh}");
        }
        let _ = default_args;
    }

    #[test]
    fn test_prepare_repository_launch_all_views_jumps_empty_repo_and_error_paths() {
        let dir = tempfile::TempDir::new().unwrap();
        let rp = dir.path();
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "Tigrs Tester")
                .env("GIT_AUTHOR_EMAIL", "tester@example.com")
                .env("GIT_COMMITTER_NAME", "Tigrs Tester")
                .env("GIT_COMMITTER_EMAIL", "tester@example.com")
                .args(args)
                .current_dir(rp)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run(&["init", "-b", "main"]);
        let cfg = tigrs_core::Config::default();

        // 1. Fresh empty repo (no commits yet): `main` and `log` both prepare cleanly with 0 commits
        let empty_engine = GitEngine::open(Some(rp)).unwrap();
        let empty_main = prepare_repository_launch(
            &CliArgs::try_parse_cli_from(["tigrs"]).unwrap(),
            &cfg,
            &empty_engine,
        )
        .expect("main on unborn repo must succeed");
        assert!(matches!(empty_main.initial_view, InitialView::Main { .. }));
        if let Some(handle) = empty_main.walk_handle {
            handle.walk_cancel_src.cancel();
            let _ = handle.worker.join();
        }
        let empty_log = prepare_repository_launch(
            &CliArgs::try_parse_cli_from(["tigrs", "log"]).unwrap(),
            &cfg,
            &empty_engine,
        )
        .expect("log on unborn repo must succeed");
        match empty_log.initial_view {
            InitialView::Log(lv) => assert_eq!(lv.commit_indices().len(), 0),
            _ => panic!("expected LogView"),
        }

        // 2. Seed commits, tag, branch, stash, untracked file, and subdirectory
        std::fs::create_dir_all(rp.join("sub")).unwrap();
        std::fs::write(rp.join("README.md"), "line1\nline2\nline3\nline4\nline5\n").unwrap();
        std::fs::write(rp.join("sub/file.txt"), "sub1\nsub2\nsub3\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "commit 1"]);
        run(&["tag", "v0.1"]);

        for i in 2..=8 {
            std::fs::write(
                rp.join("README.md"),
                format!("line1\nline2\nline3\nrev {i}\n"),
            )
            .unwrap();
            run(&["add", "README.md"]);
            run(&["commit", "-m", &format!("commit {i}")]);
        }
        run(&["branch", "topic"]);
        std::fs::write(rp.join("README.md"), "stash edit\n").unwrap();
        run(&["stash", "push", "-m", "saved wip"]);
        std::fs::write(rp.join("untracked_one.txt"), "u1\n").unwrap();
        std::fs::write(rp.join("untracked_two.txt"), "u2\n").unwrap();

        let eng = GitEngine::open(Some(rp)).unwrap();

        // Status with +line jump and show_untracked = false
        let status_jump = CliArgs::try_parse_cli_from(["tigrs", "status", "+2"]).unwrap();
        let mut cfg_no_untracked = cfg.clone();
        cfg_no_untracked.view.show_untracked = false;
        assert!(matches!(
            prepare_repository_launch(&status_jump, &cfg_no_untracked, &eng)
                .unwrap()
                .initial_view,
            InitialView::Status(_)
        ));

        // Refs, Stash, Reflog (default + explicit ref + jump)
        for argv in [
            vec!["tigrs", "refs", "+2"],
            vec!["tigrs", "stash", "+1"],
            vec!["tigrs", "reflog", "+2"],
            vec!["tigrs", "reflog", "main"],
        ] {
            let parsed = CliArgs::try_parse_cli_from(&argv).unwrap();
            let prep = prepare_repository_launch(&parsed, &cfg, &eng)
                .unwrap_or_else(|e| panic!("launch failed for {argv:?}: {e}"));
            assert!(matches!(
                prep.initial_view,
                InitialView::Refs(_) | InitialView::Stash(_) | InitialView::Reflog(_)
            ));
        }

        // Tree with `HEAD:` (empty path after colon) and subdirectory `HEAD:./` / `HEAD:.`
        let tree_empty_colon = CliArgs::try_parse_cli_from(["tigrs", "tree", "HEAD:"]).unwrap();
        match prepare_repository_launch(&tree_empty_colon, &cfg, &eng)
            .unwrap()
            .initial_view
        {
            InitialView::Tree(tv) => assert_eq!(tv.current_path(), ""),
            _ => panic!("expected TreeView"),
        }

        let eng_sub = GitEngine::open(Some(&rp.join("sub"))).unwrap();
        let tree_sub_dot = CliArgs::try_parse_cli_from(["tigrs", "tree", "HEAD:."]).unwrap();
        match prepare_repository_launch(&tree_sub_dot, &cfg, &eng_sub)
            .unwrap()
            .initial_view
        {
            InitialView::Tree(tv) => assert_eq!(tv.current_path(), "sub"),
            _ => panic!("expected TreeView"),
        }

        // Blob and Blame with +N line jump
        let blob_jump =
            CliArgs::try_parse_cli_from(["tigrs", "blob", "+3", "HEAD", "README.md"]).unwrap();
        assert!(matches!(
            prepare_repository_launch(&blob_jump, &cfg, &eng)
                .unwrap()
                .initial_view,
            InitialView::Blob(_)
        ));
        let blame_jump =
            CliArgs::try_parse_cli_from(["tigrs", "blame", "+3", "HEAD:README.md"]).unwrap();
        assert!(matches!(
            prepare_repository_launch(&blame_jump, &cfg, &eng)
                .unwrap()
                .initial_view,
            InitialView::Blame(_)
        ));

        // Log with +N jump past initial 5 commits triggers sync expansion beyond INITIAL_SYNC_COMMITS
        let log_deep_jump = CliArgs::try_parse_cli_from(["tigrs", "log", "+200"]).unwrap();
        match prepare_repository_launch(&log_deep_jump, &cfg, &eng)
            .unwrap()
            .initial_view
        {
            InitialView::Log(lv) => {
                assert_eq!(lv.commit_indices().len(), 8);
                // All 8 commits have < 200 lines total so sync expansion hydrates past INITIAL_SYNC_COMMITS (5)
                assert!(lv.placeholder_commit_ids().is_empty());
            }
            _ => panic!("expected LogView"),
        }

        // Extra arguments with literal `--` path are rejected cleanly on blob, blame, and tree
        for argv in [
            vec!["tigrs", "blob", "HEAD", "extra", "--", "README.md"],
            vec!["tigrs", "blame", "HEAD", "extra", "--", "README.md"],
            vec!["tigrs", "tree", "HEAD", "extra", "--", "sub"],
            vec!["tigrs", "blob", "HEAD", "README.md", "extra"],
            vec!["tigrs", "blame", "HEAD", "README.md", "extra"],
        ] {
            let parsed = CliArgs::try_parse_cli_from(&argv).unwrap();
            let err = prepare_repository_launch(&parsed, &cfg, &eng)
                .err()
                .unwrap_or_else(|| panic!("expected error for {argv:?}"));
            assert!(
                matches!(err, TigError::Argument(_)),
                "expected Argument error for {argv:?}, got {err:?}"
            );
        }

        // Literal `--` paths with explicit rev / default rev on blob and tree, plus default `show` and `tree +line`
        for argv in [
            vec!["tigrs", "blob", "HEAD", "--", "README.md"],
            vec!["tigrs", "tree", "--", "sub"],
            vec!["tigrs", "tree", "HEAD", "--", "sub"],
            vec!["tigrs", "tree", "+2", "HEAD"],
            vec!["tigrs", "show"],
        ] {
            let parsed = CliArgs::try_parse_cli_from(&argv).unwrap();
            let prep = prepare_repository_launch(&parsed, &cfg, &eng)
                .unwrap_or_else(|e| panic!("launch failed for {argv:?}: {e}"));
            assert!(matches!(
                prep.initial_view,
                InitialView::Blob(_) | InitialView::Tree(_) | InitialView::Diff(_)
            ));
        }

        // Main launch with `+line` jump streams commits, populates total_commits, and handles early rx drop
        let main_jump = CliArgs::try_parse_cli_from(["tigrs", "main", "+2"]).unwrap();
        let prep_main = prepare_repository_launch(&main_jump, &cfg, &eng).unwrap();
        let total_handle = match prep_main.initial_view {
            InitialView::Main {
                view, commit_rx, ..
            } => {
                let total_h = view.total_commits_handle();
                let mut seen = 0usize;
                while let Ok(batch) = commit_rx.recv_timeout(Duration::from_secs(5)) {
                    seen += batch.len();
                }
                assert_eq!(seen, 8);
                total_h
            }
            _ => panic!("expected MainView"),
        };
        if let Some(handle) = prep_main.walk_handle {
            let _ = handle.worker.join();
            let (lock, cvar) = &*handle.count_done;
            let done = lock.lock().unwrap();
            let _ = cvar.wait_timeout_while(done, Duration::from_secs(5), |finished| !*finished);
            assert!(handle.walk_error.lock().unwrap().is_none());
        }
        assert_eq!(total_handle.load(std::sync::atomic::Ordering::Relaxed), 8);

        // Bare `+2` launch (BareRevArgs) with immediate drop of commit_rx stops worker cleanly
        let bare_jump = CliArgs::try_parse_cli_from(["tigrs", "+2"]).unwrap();
        let prep_bare = prepare_repository_launch(&bare_jump, &cfg, &eng).unwrap();
        drop(prep_bare.initial_view);
        if let Some(handle) = prep_bare.walk_handle {
            handle.walk_cancel_src.cancel();
            let _ = handle.worker.join();
            let (lock, cvar) = &*handle.count_done;
            let done = lock.lock().unwrap();
            let _ = cvar.wait_timeout_while(done, Duration::from_secs(5), |finished| !*finished);
        }
    }

    #[test]
    fn test_load_cli_config_mouse_precedence_for_repo_and_piped_modes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let off_cfg_path = dir.path().join("mouse_off.toml");
        std::fs::write(
            &off_cfg_path,
            "[general]\nmouse = false\nmouse_scroll = 5\n",
        )
        .unwrap();
        let off_str = off_cfg_path.to_str().unwrap();

        let on_cfg_path = dir.path().join("mouse_on.toml");
        std::fs::write(&on_cfg_path, "[general]\ntab_size = 4\n").unwrap();
        let on_str = on_cfg_path.to_str().unwrap();

        let no_env = |_k: &str| -> Option<String> { None };

        // 1. Disk mouse = false wins when no CLI flag is passed.
        let args_disk_off = CliArgs::try_parse_cli_from(["tigrs", "-c", off_str]).unwrap();
        assert!(should_use_piped_mode(false, &args_disk_off));
        let loaded_disk_off = load_cli_config_with_env(&args_disk_off, no_env).unwrap();
        assert!(!loaded_disk_off.config.general.mouse);
        assert_eq!(loaded_disk_off.config.general.mouse_scroll, 5);
        assert_eq!(loaded_disk_off.config.persisted_mouse, Some(false));
        assert_eq!(loaded_disk_off.config.cli_mouse_override, None);

        // 2. CLI --mouse overrides disk mouse = false while preserving persisted_mouse = Some(false).
        let args_cli_on = CliArgs::try_parse_cli_from(["tigrs", "--mouse", "-c", off_str]).unwrap();
        assert!(should_use_piped_mode(false, &args_cli_on));
        let loaded_cli_on = load_cli_config_with_env(&args_cli_on, no_env).unwrap();
        assert!(loaded_cli_on.config.general.mouse);
        assert_eq!(loaded_cli_on.config.persisted_mouse, Some(false));
        assert_eq!(loaded_cli_on.config.cli_mouse_override, Some(true));

        // 3. CLI --no-mouse overrides default/disk mouse = true while preserving persisted_mouse = Some(true).
        let args_cli_off =
            CliArgs::try_parse_cli_from(["tigrs", "--no-mouse", "-c", on_str]).unwrap();
        assert!(should_use_piped_mode(false, &args_cli_off));
        let loaded_cli_off = load_cli_config_with_env(&args_cli_off, no_env).unwrap();
        assert!(!loaded_cli_off.config.general.mouse);
        assert_eq!(loaded_cli_off.config.persisted_mouse, Some(true));
        assert_eq!(loaded_cli_off.config.cli_mouse_override, Some(false));
    }

    #[test]
    fn test_cli_mouse_conflict_piped_skip_error_identity_and_launch_edges() {
        struct SkipErrReader {
            step: usize,
        }

        impl std::io::Read for SkipErrReader {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                let buf = self.fill_buf()?;
                let n = buf.len().min(out.len());
                out[..n].copy_from_slice(&buf[..n]);
                self.consume(n);
                Ok(n)
            }
        }

        impl BufRead for SkipErrReader {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                match self.step {
                    0 => Ok(b"0123456789"),
                    1 => {
                        self.step = 2;
                        Err(std::io::Error::other("skip boom"))
                    }
                    _ => Ok(&[]),
                }
            }

            fn consume(&mut self, amt: usize) {
                if self.step == 0 && amt > 0 {
                    self.step = 1;
                }
            }
        }

        // 1. Programmatic `--mouse` + `--no-mouse` conflict guard in `load_cli_config_with_env`.
        let mut mouse_conflict = CliArgs::try_parse_cli_from(["tigrs"]).unwrap();
        mouse_conflict.mouse = true;
        mouse_conflict.no_mouse = true;
        assert!(matches!(
            load_cli_config_with_env(&mouse_conflict, |_| None),
            Err(TigError::Argument(_))
        ));

        // 2. `run_piped_mode` returns 1 upfront on invalid `--lang` or missing `-c`.
        let bad_lang = CliArgs::try_parse_cli_from(["tigrs", "--lang", "xx-INVALID"]).unwrap();
        assert_eq!(run_piped_mode(&bad_lang), 1);
        let dir = tempfile::tempdir().unwrap();
        let missing_cfg = dir.path().join("does_not_exist.toml");
        let bad_cfg =
            CliArgs::try_parse_cli_from(["tigrs", "-c", missing_cfg.to_str().unwrap()]).unwrap();
        assert_eq!(run_piped_mode(&bad_cfg), 1);

        // 3. `read_piped_lines` handles non-EINTR/non-WouldBlock `fill_buf` error while skipping
        //    the remainder of an oversized line.
        let mut reader = SkipErrReader { step: 0 };
        assert_eq!(read_piped_lines(&mut reader, 4, 4), vec!["0123"]);

        // 4. Packed repo (`fast_commit_count_estimate`), partial identity, `log +40`, `grep` subdir.
        let root = dir.path().join("repo");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let run_in = |cwd: &std::path::Path, args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(cwd)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        run_in(&root, &["init", "-b", "main"]);
        run_in(&root, &["config", "user.name", "Alice Developer"]);
        run_in(&root, &["config", "user.email", "alice@example.com"]);
        std::fs::write(root.join("sub/hit.txt"), "needle\n").unwrap();
        run_in(&root, &["add", "sub/hit.txt"]);
        for i in 1..=7 {
            std::fs::write(root.join("seq.txt"), format!("line {i}\n")).unwrap();
            run_in(&root, &["add", "seq.txt"]);
            run_in(&root, &["commit", "-m", &format!("commit {i}")]);
        }
        run_in(&root, &["repack", "-ad"]);

        let cfg = tigrs_core::Config::default();
        let drain_main = |eng: &GitEngine| {
            let args = CliArgs::try_parse_cli_from(["tigrs"]).unwrap();
            let prep = prepare_repository_launch(&args, &cfg, eng).unwrap();
            if let InitialView::Main { commit_rx, .. } = prep.initial_view {
                while commit_rx.recv_timeout(Duration::from_secs(5)).is_ok() {}
            }
            if let Some(handle) = prep.walk_handle {
                let _ = handle.worker.join();
                let (lock, cvar) = &*handle.count_done;
                let done = lock.lock().unwrap();
                let _ =
                    cvar.wait_timeout_while(done, Duration::from_secs(5), |finished| !*finished);
                assert!(handle.walk_error.lock().unwrap().is_none());
            }
        };

        let eng_packed = GitEngine::open(Some(&root)).unwrap();
        drain_main(&eng_packed);

        // `user.name` only (unset `user.email`).
        run_in(&root, &["config", "--unset", "user.email"]);
        let eng_name_only = GitEngine::open(Some(&root)).unwrap();
        drain_main(&eng_name_only);

        // `user.email` only (unset `user.name`).
        run_in(&root, &["config", "--unset", "user.name"]);
        run_in(&root, &["config", "user.email", "alice@example.com"]);
        let eng_email_only = GitEngine::open(Some(&root)).unwrap();
        drain_main(&eng_email_only);

        // `log +40` forces synchronous diffstat hydration past `INITIAL_SYNC_COMMITS` (5).
        let log_args = CliArgs::try_parse_cli_from(["tigrs", "log", "+40"]).unwrap();
        let prep_log = prepare_repository_launch(&log_args, &cfg, &eng_packed).unwrap();
        match prep_log.initial_view {
            InitialView::Log(log_view) => assert!(log_view.line_count() >= 7),
            _ => panic!("expected LogView"),
        }

        // `grep` launched from a subdirectory scopes to prefix.
        let sub_eng = GitEngine::open(Some(&root.join("sub"))).unwrap();
        let grep_args = CliArgs::try_parse_cli_from(["tigrs", "grep", "needle"]).unwrap();
        let prep_grep = prepare_repository_launch(&grep_args, &cfg, &sub_eng).unwrap();
        assert!(matches!(prep_grep.initial_view, InitialView::Grep(_)));

        // 5. `prepare_log_launch` falls back to a placeholder when `compute_commit_diff` fails.
        let corrupt = dir.path().join("corrupt_log");
        std::fs::create_dir_all(&corrupt).unwrap();
        run_in(&corrupt, &["init", "-b", "main"]);
        run_in(&corrupt, &["config", "user.name", "Alice Developer"]);
        run_in(&corrupt, &["config", "user.email", "alice@example.com"]);
        std::fs::write(corrupt.join("x.txt"), "payload\n").unwrap();
        run_in(&corrupt, &["add", "x.txt"]);
        run_in(&corrupt, &["commit", "-m", "only commit"]);
        let tree_hex = run_in(&corrupt, &["rev-parse", "HEAD^{tree}"]);
        let corrupt_eng = GitEngine::open(Some(&corrupt)).unwrap();
        let tree_obj = corrupt
            .join(".git/objects")
            .join(&tree_hex[..2])
            .join(&tree_hex[2..]);
        std::fs::remove_file(&tree_obj).unwrap();
        let plain_log = CliArgs::try_parse_cli_from(["tigrs", "log"]).unwrap();
        let prep_corrupt = prepare_repository_launch(&plain_log, &cfg, &corrupt_eng).unwrap();
        match prep_corrupt.initial_view {
            InitialView::Log(log_view) => assert!(log_view.line_count() >= 1),
            _ => panic!("expected LogView"),
        }
    }
}
