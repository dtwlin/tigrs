// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Prompt line command execution, search dispatch, and macro handling.

use super::actions::execute_action;
use super::dispatch::{
    NavMotion, dispatch_nav_motion, sync_split_views_after_motion, sync_split_views_after_scroll,
};
use super::{AppState, Flow};
use crate::keymap::{RunCommand, RunFlags};
use crate::prompt::{ModalState, ParsedCommand, PromptKind};
use crate::search::{ActiveSearch, SearchDirection, SearchPattern, SearchResult};
use std::sync::Arc;
use tigrs_core::macro_ctx::MacroContext;
pub use tigrs_git::grep::{parse_git_grep_output, run_git_grep};

/// Executes a parsed prompt command line on the application state.
pub fn execute_parsed_command(
    app: &mut AppState,
    cmd: ParsedCommand,
    visible_height: usize,
) -> Flow {
    match cmd {
        ParsedCommand::Empty => Flow::Continue,

        ParsedCommand::LineNumber(n) => {
            let target_line = n.saturating_sub(1);
            dispatch_nav_motion(app, NavMotion::SetCursor(target_line), visible_height);
            sync_split_views_after_motion(app);
            Flow::Continue
        }

        ParsedCommand::Goto(target) => {
            let prefer_log = app.active_view() == Some(crate::app::layout::ViewKind::Log)
                || app.split_views().is_some_and(|(p, s)| {
                    p == crate::app::layout::ViewKind::Log || s == crate::app::layout::ViewKind::Log
                })
                || (app.views.main().is_none() && app.views.log().is_some());
            let jump_main_row = |app: &mut AppState, row: usize| {
                app.tasks.pending_reload_main_selection = None;
                let main_visible = app.active_view() == Some(crate::app::layout::ViewKind::Main)
                    || (!app.views.is_maximized()
                        && app.split_views().is_some_and(|(p, s)| {
                            p == crate::app::layout::ViewKind::Main
                                || s == crate::app::layout::ViewKind::Main
                        }))
                    || (app.views.is_maximized()
                        && app.active_view() == Some(crate::app::layout::ViewKind::Diff)
                        && app.split_views()
                            == Some((
                                crate::app::layout::ViewKind::Main,
                                crate::app::layout::ViewKind::Diff,
                            )));
                if !main_visible {
                    app.push_view(crate::app::layout::ViewKind::Main);
                }
                let main_vis =
                    app.visible_height_for(crate::app::layout::ViewKind::Main, visible_height);
                if let Some(main) = app.views.main_mut() {
                    main.set_cursor(row, main_vis);
                }
                sync_split_views_after_scroll(app, crate::app::layout::ViewKind::Main);
            };
            if let Some(oid) = app
                .engine
                .as_ref()
                .and_then(|engine| engine.resolve_commit(&target).ok())
            {
                if prefer_log {
                    let log_has_oid = app.views.log().is_some_and(|l| {
                        l.commit_indices()
                            .iter()
                            .any(|&i| l.line_at(i).is_some_and(|line| line.commit_id == oid))
                    });
                    if log_has_oid {
                        let log_visible = app.active_view()
                            == Some(crate::app::layout::ViewKind::Log)
                            || (!app.views.is_maximized()
                                && app.split_views().is_some_and(|(p, s)| {
                                    p == crate::app::layout::ViewKind::Log
                                        || s == crate::app::layout::ViewKind::Log
                                }))
                            || (app.views.is_maximized()
                                && app.active_view() == Some(crate::app::layout::ViewKind::Diff)
                                && app.split_views()
                                    == Some((
                                        crate::app::layout::ViewKind::Log,
                                        crate::app::layout::ViewKind::Diff,
                                    )));
                        if !log_visible {
                            app.push_view(crate::app::layout::ViewKind::Log);
                        }
                        let log_vis = app
                            .visible_height_for(crate::app::layout::ViewKind::Log, visible_height);
                        if let Some(log) = app.views.log_mut()
                            && log.jump_to_commit(&oid, log_vis)
                        {
                            app.tasks.clear_pending_reload_log();
                            sync_split_views_after_scroll(app, crate::app::layout::ViewKind::Log);
                            return Flow::Continue;
                        }
                    }
                }
                if let Some(row) = app.views.main().and_then(|m| m.row_for_commit_id(&oid)) {
                    jump_main_row(app, row);
                    return Flow::Continue;
                }
            }
            // Fallback: zero-allocation nibble prefix match on commit ID in MainView
            if let Some(row) = app
                .views
                .main()
                .and_then(|m| m.find_row_by_hex_prefix(&target))
            {
                jump_main_row(app, row);
                return Flow::Continue;
            }
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(crate::i18n::fmt::fmt1(
                cat.notices.cannot_resolve_revision,
                &target,
            ));
            Flow::Continue
        }

        ParsedCommand::Grep(pattern) => {
            let work_dir = app.engine.as_ref().map(|e| e.work_dir().to_path_buf());
            if app.tasks.grep_task.has_sender() {
                if let (req_id, token, Some(worker_tx)) = app.tasks.grep_task.begin_request() {
                    let clean_pat = tigrs_core::strip_control_chars(&pattern).into_owned();
                    let cat = crate::i18n::catalog(app.config.options.locale());
                    app.ui.status_message = Some(crate::i18n::fmt::fmt1(
                        cat.notices.searching_for,
                        &clean_pat,
                    ));
                    let pat = pattern;
                    tigrs_core::global_compute_pool().spawn(move || {
                        if token.is_cancelled() {
                            return;
                        }
                        let res = run_git_grep(&pat, work_dir.as_deref());
                        if token.is_cancelled() {
                            return;
                        }
                        let _ = tigrs_core::send_or_yield(
                            &worker_tx,
                            crate::app::GrepWorkerResponse {
                                pattern: pat,
                                request_id: req_id,
                                result: res,
                            },
                            &token,
                        );
                    });
                }
                return Flow::Continue;
            }

            match run_git_grep(&pattern, work_dir.as_deref()) {
                Ok(matches) => {
                    let count = matches.len();
                    let gv = crate::view::GrepView::new(pattern.clone(), matches);
                    app.views.open_grep(gv);
                    crate::app::dispatch::sync_split_grep_blob_if_open_force(app, true);
                    app.invalidate_screen();
                    let locale = app.config.options.locale();
                    let cat = crate::i18n::catalog(locale);
                    let tpl = crate::i18n::fmt::pick_plural(
                        locale,
                        count,
                        cat.notices.grep_found_one,
                        cat.notices.grep_found_many,
                    );
                    app.ui.status_message =
                        Some(crate::i18n::fmt::fmt2(tpl, &count.to_string(), &pattern));
                }
                Err(err) => {
                    app.ui.status_message = Some(format!("Grep failed: {err}"));
                }
            }
            Flow::Continue
        }

        ParsedCommand::Shell {
            command,
            foreground,
        } => {
            if app.check_read_only_blocked("shell command") {
                return Flow::Continue;
            }
            let flags = if foreground {
                RunFlags::empty()
            } else {
                RunFlags::ECHO
            };
            let cmd_obj = std::sync::Arc::new(RunCommand { flags, command });
            super::handle_run_command_action(app, &cmd_obj)
        }

        ParsedCommand::Builtin(action) => execute_action(app, &action, visible_height),

        ParsedCommand::Toggle(name) => {
            app.toggle_option(&name);
            Flow::Continue
        }

        ParsedCommand::Set { variable, value } => {
            let prev_ro = app.config.options.read_only;
            let prev_mouse = app.config.options.mouse;
            let prev_lg = app.config.options.line_graphics;
            let prev_file_filter = app.config.options.file_filter;
            let prev_rev_filter = app.config.options.rev_filter;
            let prev_viewport_sig = app.viewport_layout_signature();
            match app.config.options.set_by_name(&variable, &value) {
                Ok((msg, effect)) => {
                    if app.config.options.read_only != prev_ro
                        || crate::options::targets_read_only(&variable)
                    {
                        app.config.read_only_modified_in_session = true;
                    }
                    if app.config.options.mouse != prev_mouse
                        || crate::options::targets_mouse(&variable)
                    {
                        app.config.mouse_modified_in_session = true;
                    }
                    if app.config.options.line_graphics != prev_lg
                        || crate::options::targets_line_graphics(&variable)
                    {
                        app.config.line_graphics_modified_in_session = true;
                    }
                    if app.config.options.file_filter != prev_file_filter
                        || crate::options::targets_file_filter(&variable)
                    {
                        app.config.file_filter_modified_in_session = true;
                    }
                    if app.config.options.rev_filter != prev_rev_filter
                        || crate::options::targets_rev_filter(&variable)
                    {
                        app.config.rev_filter_modified_in_session = true;
                    }
                    app.sync_read_only_state();
                    app.sync_history_size();
                    let var_lower = variable.trim().to_ascii_lowercase();
                    if matches!(
                        var_lower.as_str(),
                        "editor-line-number" | "editor_line_number"
                    ) && app.config.options.editor_line_number
                    {
                        app.config.editor_line_number_disabled = false;
                    }
                    if matches!(var_lower.as_str(), "split-view-width" | "split_view_width") {
                        app.ui.mouse.session_split_width = None;
                        app.reconcile_split_viewports();
                    } else if matches!(
                        var_lower.as_str(),
                        "split-view-height" | "split_view_height"
                    ) {
                        app.ui.mouse.session_split_height = None;
                        app.reconcile_split_viewports();
                    } else if app.viewport_layout_signature() != prev_viewport_sig {
                        app.reconcile_split_viewports();
                    }
                    app.invalidate_screen();
                    app.ui.status_message = Some(msg);
                    app.apply_option_effect(effect);
                    if app.config.options.read_only != prev_ro
                        && !app.config.options.diff_formatter.trim().is_empty()
                    {
                        app.refresh_diff_view();
                    }
                }
                Err(err) => {
                    app.ui.status_message = Some(err);
                }
            }
            Flow::Continue
        }

        ParsedCommand::SaveConfig { path, minimal } => {
            app.save_config_to_toml(path.as_deref(), minimal);
            Flow::Continue
        }

        ParsedCommand::SourceConfig(path) => {
            app.source_config_from_toml(&path);
            Flow::Continue
        }

        ParsedCommand::Search { query, backward } => {
            let dir = if backward {
                SearchDirection::Backward
            } else {
                SearchDirection::Forward
            };
            execute_search(app, &query, dir, visible_height);
            Flow::Continue
        }

        ParsedCommand::Echo(msg) => {
            app.ui.status_message = Some(msg);
            Flow::Continue
        }

        ParsedCommand::Unknown(raw_cmd) => {
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(crate::i18n::fmt::fmt1(
                cat.notices.unknown_command,
                &raw_cmd,
            ));
            Flow::Continue
        }
    }
}

/// Builds a POSIX `/bin/sh -c` command so shell quoting from `tigrs_core::quote`
/// is evaluated consistently regardless of the user's login `$SHELL`.
pub(crate) fn build_shell_command(command_line: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.arg("-c").arg(command_line);
    cmd
}

/// Resolves the target directory for an external command or editor invocation
/// (falling back to the current working directory in piped / repo-less mode)
/// and unconditionally applies untrusted-repository Git environment hardening.
pub(crate) fn harden_external_command(
    app: &AppState,
    cmd: &mut std::process::Command,
) -> std::result::Result<(), String> {
    let dir = if let Some(ref eng) = app.engine {
        let wd = eng.work_dir().to_path_buf();
        cmd.current_dir(&wd);
        wd
    } else {
        std::env::current_dir().map_err(|e| format!("Failed to resolve working directory: {e}"))?
    };
    tigrs_git::apply_untrusted_repo_env(cmd, &dir).map_err(|e| e.to_string())
}

/// Maximum recursion depth for nested internal prompt commands (`:` chaining).
const MAX_RUN_COMMAND_DEPTH: u8 = 8;

/// Canonical English security-block notice when an unquoted `INTERNAL` command
/// expansion attempts to dispatch a shell or external run command.
const UNQUOTED_INTERNAL_SHELL_BLOCKED_MSG: &str =
    "Command blocked: unquoted internal command cannot execute shell commands";

/// Returns `true` when an `INTERNAL` binding runs a pure built-in colon command (not a
/// shell/run command prefixed with `!`, `+`, `@`, `<`, or `>`, even after repeated leading `:`).
pub(crate) fn is_internal_non_shell_command(cmd: &RunCommand, template: &str) -> bool {
    if !cmd.flags.contains(RunFlags::INTERNAL) {
        return false;
    }
    let s = template.trim_start_matches(|c: char| c.is_whitespace() || c == ':');
    !matches!(s.as_bytes().first(), Some(b'!' | b'+' | b'@' | b'<' | b'>'))
}

/// Executes an external shell or internal command.
pub fn execute_run_command(app: &mut AppState, command_line: &str, cmd: &RunCommand) -> Flow {
    execute_run_command_inner(app, command_line, cmd, false, 0)
}

fn execute_run_command_inner(
    app: &mut AppState,
    command_line: &str,
    cmd: &RunCommand,
    disallow_shell: bool,
    depth: u8,
) -> Flow {
    if depth >= MAX_RUN_COMMAND_DEPTH {
        app.ui.status_message =
            Some("Command blocked: maximum internal command recursion depth exceeded".to_string());
        return Flow::Continue;
    }

    if cmd.flags.contains(RunFlags::INTERNAL) {
        let disallow_shell = disallow_shell || is_internal_non_shell_command(cmd, &cmd.command);
        let parsed = ParsedCommand::parse(command_line);
        if let ParsedCommand::Shell {
            command,
            foreground,
        } = parsed
        {
            if disallow_shell {
                app.ui.status_message = Some(UNQUOTED_INTERNAL_SHELL_BLOCKED_MSG.to_string());
                return Flow::Continue;
            }
            // Macros (including `%(prompt)` and `RunFlags::CONFIRM`) were already expanded once
            // by the caller before reaching `execute_run_command`; execute the shell command
            // directly instead of re-entering `handle_run_command_action` (which would double-expand).
            let mut shell_flags = if foreground {
                RunFlags::empty()
            } else {
                RunFlags::ECHO
            };
            shell_flags |= cmd.flags & (RunFlags::EXIT | RunFlags::SILENT);
            let shell_cmd = RunCommand {
                flags: shell_flags,
                command,
            };
            return execute_run_command_inner(
                app,
                &shell_cmd.command,
                &shell_cmd,
                disallow_shell,
                depth + 1,
            );
        }
        if let ParsedCommand::Builtin(crate::keymap::Action::Run(inner)) = parsed {
            if disallow_shell
                && (!inner.flags.contains(RunFlags::INTERNAL)
                    || inner.flags.contains(RunFlags::CONFIRM))
            {
                app.ui.status_message = Some(UNQUOTED_INTERNAL_SHELL_BLOCKED_MSG.to_string());
                return Flow::Continue;
            }
            // Prevent double macro expansion for `:@...` / `:<...` / `:>...` internal bindings,
            // while still enforcing read-only mode and any inner `RunFlags::CONFIRM` (`?`).
            let mut merged = (*inner).clone();
            merged.flags |= cmd.flags & (RunFlags::EXIT | RunFlags::SILENT);
            if !merged.flags.contains(RunFlags::INTERNAL)
                && app.check_read_only_blocked("external command")
            {
                return Flow::Continue;
            }
            if merged.flags.contains(RunFlags::CONFIRM) && !cmd.flags.contains(RunFlags::CONFIRM) {
                let safe_preview = tigrs_core::strip_control_chars(&merged.command);
                let cat = crate::i18n::catalog(app.config.options.locale());
                let prompt_text =
                    crate::i18n::fmt::fmt1(cat.notices.confirm_run, safe_preview.as_ref());
                let cmd_str = merged.command.clone();
                app.modal = Some(crate::prompt::ModalState::confirm(
                    prompt_text,
                    cmd_str,
                    std::sync::Arc::new(merged),
                ));
                return Flow::Continue;
            }
            return execute_run_command_inner(
                app,
                &merged.command,
                &merged,
                disallow_shell,
                depth + 1,
            );
        }
        let visible_height = app
            .ui
            .last_terminal_size
            .map_or(24, |(w, h)| app.active_view_visible_height(w, h));
        let flow = execute_parsed_command(app, parsed, visible_height);
        if cmd.flags.contains(RunFlags::EXIT) {
            if let Some((_, ref mut handover_cmd)) = app.ui.pending_handover {
                handover_cmd.flags |= RunFlags::EXIT;
            } else if app.ui.pending_editor.is_some() {
                app.ui.pending_exit_after_editor = true;
            } else {
                return Flow::Quit;
            }
        }
        return flow;
    }

    if disallow_shell {
        app.ui.status_message = Some(UNQUOTED_INTERNAL_SHELL_BLOCKED_MSG.to_string());
        return Flow::Continue;
    }

    if app.check_read_only_blocked("external command") {
        return Flow::Continue;
    }

    if let Err(err) = tigrs_core::verify_shell_safety(command_line) {
        app.ui.status_message = Some(format!("Invalid command: {err}"));
        return Flow::Continue;
    }

    if cmd.flags.contains(RunFlags::SILENT) {
        let mut child_cmd = build_shell_command(command_line);
        child_cmd
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        if let Err(err) = harden_external_command(app, &mut child_cmd) {
            app.ui.status_message = Some(format!("Command blocked: {err}"));
            return Flow::Continue;
        }
        match child_cmd.spawn() {
            Ok(mut child) => {
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                let cat = crate::i18n::catalog(app.config.options.locale());
                app.ui.status_message = Some(cat.notices.command_started_bg.to_string());
            }
            Err(err) => {
                app.ui.status_message = Some(format!("Failed to start command: {err}"));
            }
        }
    } else if cmd.flags.contains(RunFlags::ECHO) {
        let mut child_cmd = build_shell_command(command_line);
        child_cmd.stdin(std::process::Stdio::null());
        if let Err(err) = harden_external_command(app, &mut child_cmd) {
            app.ui.status_message = Some(format!("Command blocked: {err}"));
            return Flow::Continue;
        }
        let output = child_cmd.output();
        match output {
            Ok(out) => {
                let cat = crate::i18n::catalog(app.config.options.locale());
                let echo_msg = if out.status.success() {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let msg = stdout.lines().next().unwrap_or(cat.notices.command_done);
                    tigrs_core::strip_control_chars(msg).into_owned()
                } else {
                    let err = String::from_utf8_lossy(&out.stderr);
                    let msg = err.lines().next().unwrap_or(cat.notices.command_failed);
                    tigrs_core::strip_control_chars(msg).into_owned()
                };
                if !cmd.flags.contains(RunFlags::EXIT) {
                    if let Some(ref mut eng) = app.engine {
                        let _ = eng.purge_caches();
                    }
                    app.tasks.changes_diff_cache.clear();
                    app.tasks.diff_document_cache.borrow_mut().clear();
                    let dims = app.ui.last_terminal_size.unwrap_or((80, 24));
                    crate::app::refresh_after_editor(app, dims);
                    crate::app::refresh_history_and_secondary_views_after_handover(app, dims);
                    app.invalidate_screen();
                }
                app.ui.status_message = Some(echo_msg);
            }
            Err(e) => {
                app.ui.status_message = Some(format!("Failed to execute command: {e}"));
            }
        }
    } else {
        // Foreground execution requiring TTY handover; defer RunFlags::EXIT until
        // after `process_ui_event` runs the handover command.
        app.ui.pending_handover = Some((command_line.to_string(), cmd.clone()));
    }

    if cmd.flags.contains(RunFlags::EXIT) && app.ui.pending_handover.is_none() {
        Flow::Quit
    } else {
        Flow::Continue
    }
}

/// Resolves [`tigrs_core::IgnoreCaseMode`] into [`SearchPattern::new`]'s `case_sensitive` flag.
#[inline]
#[must_use]
pub(crate) const fn search_case_sensitive(mode: crate::options::IgnoreCaseMode) -> Option<bool> {
    match mode {
        crate::options::IgnoreCaseMode::No => Some(true),
        crate::options::IgnoreCaseMode::Yes => Some(false),
        crate::options::IgnoreCaseMode::SmartCase => None,
    }
}

/// Searches the active view for a query string in the given direction and moves the cursor to the first match.
pub fn execute_search(
    app: &mut AppState,
    query: &str,
    direction: SearchDirection,
    visible_height: usize,
) {
    if query.is_empty() {
        return;
    }

    let pattern = SearchPattern::new(query, search_case_sensitive(app.config.options.ignore_case));
    app.ui.active_search = Some(ActiveSearch {
        pattern: pattern.clone(),
        direction,
    });

    execute_search_with_pattern(app, &pattern, direction, visible_height);
}

const MAX_SEARCH_SCAN_ITEMS: usize = 500_000;

/// Executes a search with a precompiled [`SearchPattern`] in the given direction.
pub fn execute_search_with_pattern(
    app: &mut AppState,
    pattern: &SearchPattern,
    direction: SearchDirection,
    visible_height: usize,
) {
    let (_search_source, search_cancel) = tigrs_core::cancel::CancellationToken::new();
    let wrap_search = app.config.options.wrap_search;
    let locale = app.config.options.locale();
    let result = if let Some(kind) = app.active_view() {
        let search_res = if let Some(view) = app.view_ref(kind) {
            let total = view.line_count().min(MAX_SEARCH_SCAN_ITEMS);
            let start = view.cursor().min(total.saturating_sub(1));
            crate::search::search_items_with_wrap(
                total,
                start,
                direction,
                pattern,
                wrap_search,
                Some(&search_cancel),
                |idx, pat| view.matches_search(idx, pat, locale),
            )
        } else {
            SearchResult::NotFound
        };
        if let SearchResult::Found { index, .. } = search_res {
            match kind {
                crate::app::layout::ViewKind::Main => {
                    app.tasks.pending_reload_main_selection = None;
                }
                crate::app::layout::ViewKind::Log => {
                    app.tasks.clear_pending_reload_log();
                }
                _ => {}
            }
            if let Some(view) = app.view_mut(kind) {
                view.set_cursor(index, visible_height);
            }
        }
        search_res
    } else {
        SearchResult::NotFound
    };

    let cat = crate::i18n::catalog(locale);
    match result {
        SearchResult::Found { wrapped: true, .. } => {
            app.ui.status_message = Some(if direction.is_forward() {
                cat.notices.search_wrapped_top.to_string()
            } else {
                cat.notices.search_wrapped_bottom.to_string()
            });
        }
        SearchResult::Found { wrapped: false, .. } => {
            app.ui.status_message = None;
        }
        SearchResult::NotFound => {
            let clean_pat = tigrs_core::strip_control_chars(pattern.raw());
            let tpl = if wrap_search {
                cat.notices.search_not_found
            } else if direction.is_forward() {
                cat.notices.search_hit_bottom
            } else {
                cat.notices.search_hit_top
            };
            app.ui.status_message = Some(crate::i18n::fmt::fmt1(tpl, clean_pat.as_ref()));
        }
        SearchResult::Cancelled => {
            app.ui.status_message = Some(cat.notices.search_cancelled.to_string());
        }
    }

    if matches!(result, SearchResult::Found { .. }) {
        sync_split_views_after_motion(app);
    }
}

/// Handles user input submission for interactive macro prompt (`%(prompt)`).
pub(crate) fn handle_interactive_macro_submit(
    app: &mut AppState,
    template: &str,
    mut answers: Vec<String>,
    user_input: &str,
    run_cmd: Option<&RunCommand>,
    saved_context: Option<Box<MacroContext>>,
) -> Flow {
    answers.push(user_input.to_string());
    let labels = MacroContext::extract_prompt_labels(template);

    if answers.len() < labels.len() {
        let next_label = tigrs_core::strip_control_chars(&labels[answers.len()]);
        app.modal = Some(ModalState::prompt(PromptKind::InteractiveMacro {
            label: if next_label.is_empty() {
                ": ".to_string()
            } else if next_label.ends_with(':') {
                format!("{next_label} ")
            } else {
                format!("{next_label}: ")
            },
            template: template.to_string(),
            answers,
            run_command: run_cmd.map(|c| Arc::new(c.clone())),
            context: saved_context,
        }));
        Flow::Continue
    } else {
        let ctx = saved_context.map_or_else(|| app.macro_context(), |b| *b);
        let mut answers_iter = answers.into_iter();
        let is_internal_non_shell =
            run_cmd.is_some_and(|c| is_internal_non_shell_command(c, template));
        let expanded_res = if is_internal_non_shell {
            ctx.expand_unquoted(template, |_| answers_iter.next())
        } else {
            ctx.expand(template, |_| answers_iter.next())
        };
        match expanded_res {
            Ok(expanded) => {
                let safe_expanded = tigrs_core::strip_control_chars(&expanded);
                let default_cmd = RunCommand {
                    flags: RunFlags::default(),
                    command: expanded.clone(),
                };
                let cmd = run_cmd.unwrap_or(&default_cmd);
                if cmd.flags.contains(RunFlags::CONFIRM) {
                    let cat = crate::i18n::catalog(app.config.options.locale());
                    app.modal = Some(ModalState::confirm(
                        crate::i18n::fmt::fmt1(cat.notices.confirm_run, safe_expanded.as_ref()),
                        expanded,
                        Arc::new(cmd.clone()),
                    ));
                    Flow::Continue
                } else {
                    execute_run_command_inner(app, &expanded, cmd, is_internal_non_shell, 0)
                }
            }
            Err(e) => {
                app.ui.status_message =
                    Some(tigrs_core::strip_control_chars(&e.to_string()).into_owned());
                Flow::Continue
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_execute_parsed_command_core_variants() {
        let mut app = AppState::default();
        app.views
            .set_main(crate::view::MainView::new("main".to_string()));

        // Empty command continues cleanly
        assert_eq!(
            execute_parsed_command(&mut app, ParsedCommand::Empty, 20),
            Flow::Continue
        );

        // Echo command updates status message
        assert_eq!(
            execute_parsed_command(
                &mut app,
                ParsedCommand::Echo("Hello Linux SQE".to_string()),
                20
            ),
            Flow::Continue
        );
        assert_eq!(app.ui.status_message.as_deref(), Some("Hello Linux SQE"));

        // Goto unknown revision sets error message
        assert_eq!(
            execute_parsed_command(&mut app, ParsedCommand::Goto("deadbeef999".to_string()), 20),
            Flow::Continue
        );
        assert!(
            app.ui
                .status_message
                .as_deref()
                .unwrap()
                .contains("Cannot resolve revision")
        );

        // Toggle option via ParsedCommand::parse
        let orig_ln = app.config.options.line_number;
        execute_parsed_command(&mut app, ParsedCommand::parse("toggle line-number"), 20);
        assert_eq!(app.config.options.line_number, !orig_ln);

        // Set option via ParsedCommand::parse
        execute_parsed_command(&mut app, ParsedCommand::parse("set tab-size = 4"), 20);
        assert_eq!(app.config.options.tab_size, 4);

        // Quit command returns Flow::Quit
        assert_eq!(
            execute_parsed_command(&mut app, ParsedCommand::parse("quit"), 20),
            Flow::Quit
        );
    }

    #[test]
    fn test_execute_run_command_inner_recursion_echo_silent_exit_and_disallow_shell() {
        let mut app = AppState::default();
        app.config.options.read_only = false;

        let echo_internal = RunCommand {
            flags: RunFlags::INTERNAL,
            command: "echo hi".to_string(),
        };
        assert_eq!(
            execute_run_command_inner(
                &mut app,
                "echo hi",
                &echo_internal,
                false,
                MAX_RUN_COMMAND_DEPTH
            ),
            Flow::Continue
        );
        assert!(
            app.ui
                .status_message
                .as_deref()
                .is_some_and(|m| m.contains("recursion depth exceeded"))
        );

        // Non-internal command with disallow_shell == true is blocked.
        let raw_cmd = RunCommand {
            flags: RunFlags::empty(),
            command: "true".to_string(),
        };
        assert_eq!(
            execute_run_command_inner(&mut app, "true", &raw_cmd, true, 0),
            Flow::Continue
        );
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(UNQUOTED_INTERNAL_SHELL_BLOCKED_MSG)
        );

        // INTERNAL wrapping `Action::Run` blocked in read-only mode.
        app.config.options.read_only = true;
        let wrap_at = RunCommand {
            flags: RunFlags::INTERNAL,
            command: "@true".to_string(),
        };
        assert_eq!(
            execute_run_command(&mut app, "@true", &wrap_at),
            Flow::Continue
        );
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(crate::app::READ_ONLY_WARNING_MSG)
        );

        // INTERNAL wrapping `Action::Run` with inner CONFIRM (`@?true` / `?` prefix) or `<true`.
        app.config.options.read_only = false;
        let wrap_exit = RunCommand {
            flags: RunFlags::INTERNAL | RunFlags::EXIT,
            command: "!true".to_string(),
        };
        assert_eq!(
            execute_run_command(&mut app, "!true", &wrap_exit),
            Flow::Continue
        );
        assert!(
            app.ui
                .pending_handover
                .as_ref()
                .is_some_and(|(_, c)| c.flags.contains(RunFlags::EXIT))
        );
        app.ui.pending_handover = None;

        // RunFlags::ECHO: non-zero stderr line, empty stderr fallback, empty stdout fallback, and EXIT.
        let echo_flags = RunCommand {
            flags: RunFlags::ECHO,
            command: String::new(),
        };
        assert_eq!(
            execute_run_command(&mut app, "printf 'boom\\007\\n' >&2; exit 2", &echo_flags),
            Flow::Continue
        );
        assert_eq!(app.ui.status_message.as_deref(), Some("boom"));

        let cat = crate::i18n::catalog(app.config.options.locale());
        assert_eq!(
            execute_run_command(&mut app, "exit 3", &echo_flags),
            Flow::Continue
        );
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cat.notices.command_failed)
        );

        assert_eq!(
            execute_run_command(&mut app, "true", &echo_flags),
            Flow::Continue
        );
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cat.notices.command_done)
        );

        let echo_exit = RunCommand {
            flags: RunFlags::ECHO | RunFlags::EXIT,
            command: "true".to_string(),
        };
        assert_eq!(
            execute_run_command(&mut app, "true", &echo_exit),
            Flow::Quit
        );

        // RunFlags::SILENT with EXIT returns Flow::Quit without queueing handover.
        let silent_exit = RunCommand {
            flags: RunFlags::SILENT | RunFlags::EXIT,
            command: "true".to_string(),
        };
        assert_eq!(
            execute_run_command(&mut app, "true", &silent_exit),
            Flow::Quit
        );
        assert!(app.ui.pending_handover.is_none());

        // Interactive macro submit: empty label formats `": "`, `run_cmd == None` defaults, bad expand sets error.
        assert_eq!(
            handle_interactive_macro_submit(
                &mut app,
                "echo %(prompt) %(prompt)",
                Vec::new(),
                "a",
                None,
                None,
            ),
            Flow::Continue
        );
        assert!(matches!(app.modal, Some(ModalState::Prompt(_))));
        app.modal = None;

        assert_eq!(
            handle_interactive_macro_submit(
                &mut app,
                "echo %(prompt)",
                Vec::new(),
                "val",
                None,
                None,
            ),
            Flow::Continue
        );
        assert!(app.ui.pending_handover.is_some());
        app.ui.pending_handover = None;

        // Invalid/ambiguous shell construct fails expansion and records status_message.
        app.ui.status_message = None;
        assert_eq!(
            handle_interactive_macro_submit(
                &mut app,
                "echo $((1+%(prompt)))",
                Vec::new(),
                "2",
                None,
                None,
            ),
            Flow::Continue
        );
        assert!(app.ui.status_message.is_some());
        assert!(app.ui.pending_handover.is_none());
    }

    #[test]
    fn test_parsed_command_set_split_grep_goto_and_search_boundaries() {
        let mut app = AppState::default();
        // Empty search query is a no-op; search with no active view reports not found.
        execute_search(&mut app, "", SearchDirection::Forward, 10);
        assert!(app.ui.active_search.is_none());
        execute_search(&mut app, "needle", SearchDirection::Forward, 10);
        assert!(app.ui.status_message.is_some());

        // Pager with 2 lines: wrap_search == false forward/backward hit bottom/top; wrap == true wraps.
        app.views.open_pager(crate::view::PagerView::new(
            "p".to_string(),
            vec!["alpha".to_string(), "beta".to_string()],
        ));
        app.config.options.wrap_search = false;
        let cat = crate::i18n::catalog(app.config.options.locale());
        execute_search(&mut app, "missing", SearchDirection::Forward, 10);
        assert!(
            app.ui
                .status_message
                .as_deref()
                .is_some_and(|m| m.contains("missing"))
        );
        execute_search(&mut app, "missing", SearchDirection::Backward, 10);
        assert!(
            app.ui
                .status_message
                .as_deref()
                .is_some_and(|m| m.contains("missing"))
        );

        app.config.options.wrap_search = true;
        if let Some(p) = app.views.pager_mut() {
            crate::view::View::set_cursor(p, 1, 10);
        }
        execute_search(&mut app, "alpha", SearchDirection::Forward, 10);
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cat.notices.search_wrapped_top)
        );
        if let Some(p) = app.views.pager_mut() {
            crate::view::View::set_cursor(p, 0, 10);
        }
        execute_search(&mut app, "beta", SearchDirection::Backward, 10);
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cat.notices.search_wrapped_bottom)
        );

        // Set split-view-width / split-view-height clears session_split_*; editor-line-number resets flag; invalid Set errors.
        app.ui.mouse.session_split_width = Some(tigrs_core::SplitSize::Cells(30));
        app.ui.mouse.session_split_height = Some(tigrs_core::SplitSize::Cells(12));
        app.config.editor_line_number_disabled = true;
        app.config.options.editor_line_number = false;
        execute_parsed_command(
            &mut app,
            ParsedCommand::Set {
                variable: "split-view-width".to_string(),
                value: "50%".to_string(),
            },
            20,
        );
        assert!(app.ui.mouse.session_split_width.is_none());
        execute_parsed_command(
            &mut app,
            ParsedCommand::Set {
                variable: "split-view-height".to_string(),
                value: "50%".to_string(),
            },
            20,
        );
        assert!(app.ui.mouse.session_split_height.is_none());
        execute_parsed_command(
            &mut app,
            ParsedCommand::Set {
                variable: "editor-line-number".to_string(),
                value: "true".to_string(),
            },
            20,
        );
        assert!(!app.config.editor_line_number_disabled);
        execute_parsed_command(
            &mut app,
            ParsedCommand::Set {
                variable: "no-such-option".to_string(),
                value: "1".to_string(),
            },
            20,
        );
        assert!(app.ui.status_message.is_some());

        // Unknown command and missing SourceConfig set status messages.
        execute_parsed_command(&mut app, ParsedCommand::Unknown("bogus".to_string()), 20);
        assert!(
            app.ui
                .status_message
                .as_deref()
                .is_some_and(|m| m.contains("bogus"))
        );
        execute_parsed_command(
            &mut app,
            ParsedCommand::SourceConfig("/nonexistent-tigrs-cfg-0000.toml".to_string()),
            20,
        );
        assert!(
            app.ui
                .status_message
                .as_deref()
                .is_some_and(|m| m.contains("Failed to source config"))
        );

        // Set read-only with non-empty diff_formatter + Sync grep error on non-repo dir + INTERNAL|EXIT -> edit.
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let run_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(root)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_COUNT", "1")
                .env("GIT_CONFIG_KEY_0", "user.useConfigOnly")
                .env("GIT_CONFIG_VALUE_0", "true")
                .args([
                    "-c",
                    "user.name=Alice Developer",
                    "-c",
                    "user.email=alice@example.com",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(args)
                .output()
                .expect("git");
            assert!(out.status.success(), "git {args:?} failed");
        };
        run_git(&["init", "-b", "main"]);
        std::fs::write(root.join("a.txt"), "hello\n").unwrap();
        run_git(&["add", "a.txt"]);
        run_git(&["commit", "-m", "init"]);
        std::fs::write(root.join("a.txt"), "hello world\n").unwrap();
        let eng = tigrs_git::GitEngine::open(Some(root)).expect("open repo");
        let head = eng.head_commit_id().unwrap();
        let (_s, tok) = tigrs_core::cancel::CancellationToken::new();
        let report = eng.load_status(&tok).unwrap();
        app.engine = Some(eng.clone());
        app.views.open_status(crate::view::StatusView::new(report));
        app.views.status_mut().unwrap().set_cursor(1, 20);
        let edit_exit = RunCommand {
            flags: RunFlags::INTERNAL | RunFlags::EXIT,
            command: "edit".to_string(),
        };
        assert_eq!(
            execute_run_command(&mut app, "edit", &edit_exit),
            Flow::Continue
        );
        assert!(app.ui.pending_exit_after_editor);
        app.ui.pending_editor = None;
        app.ui.pending_exit_after_editor = false;

        // Goto with LogView preferred (when Main is absent) and buried Main pushed.
        let diff = eng.compute_commit_diff(head).unwrap();
        let mut log = crate::view::LogView::new("main");
        log.append_commit_diff(&diff, None);
        app.views.open_log(log);
        let hex = head.to_string();
        execute_parsed_command(&mut app, ParsedCommand::Goto(hex.clone()), 20);
        assert_eq!(app.active_view(), Some(crate::app::layout::ViewKind::Log));

        let mut main = crate::view::MainView::new("main".to_string());
        main.append_commits(vec![tigrs_git::CommitSummary {
            id: head,
            parents: smallvec::SmallVec::new(),
            author_name: Arc::from("Alice Developer"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("init"),
        }]);
        app.views.set_main(main);
        app.views.open_help(crate::view::HelpView::new());
        execute_parsed_command(&mut app, ParsedCommand::Goto(hex[..7].to_string()), 20);
        assert_eq!(app.active_view(), Some(crate::app::layout::ViewKind::Main));
    }
}
