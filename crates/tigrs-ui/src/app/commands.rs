// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Prompt line command execution, search dispatch, and macro handling.

use super::actions::execute_action;
use super::dispatch::{NavMotion, dispatch_nav_motion, sync_split_views_after_motion};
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
            Flow::Continue
        }

        ParsedCommand::Goto(target) => {
            if let Some(ref engine) = app.engine
                && let Ok(oid) = engine.resolve_revision(&target)
                && let Some(main) = app.views.main_mut()
                && let Some(row) = main.row_for_commit_id(&oid)
            {
                main.set_cursor(row, visible_height);
                return Flow::Continue;
            }
            // Fallback: zero-allocation nibble prefix match on commit ID in MainView
            if let Some(main) = app.views.main_mut()
                && let Some(row) = main.find_row_by_hex_prefix(&target)
            {
                main.set_cursor(row, visible_height);
                return Flow::Continue;
            }
            app.ui.status_message = Some(format!("Cannot resolve revision: '{target}'"));
            Flow::Continue
        }

        ParsedCommand::Grep(pattern) => {
            let work_dir = app.engine.as_ref().map(|e| e.work_dir().to_path_buf());
            if app.tasks.grep_task.has_sender() {
                if let (req_id, token, Some(worker_tx)) = app.tasks.grep_task.begin_request() {
                    let clean_pat = tigrs_core::strip_control_chars(&pattern).into_owned();
                    app.ui.status_message = Some(format!("Searching for '{clean_pat}'..."));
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
                    app.invalidate_screen();
                    app.ui.status_message =
                        Some(format!("Found {count} grep matches for '{pattern}'"));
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
            match app.config.options.set_by_name(&variable, &value) {
                Ok((msg, effect)) => {
                    app.sync_read_only_state();
                    app.sync_history_size();
                    app.invalidate_screen();
                    app.ui.status_message = Some(msg);
                    app.apply_option_effect(effect);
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

        ParsedCommand::Echo(msg) | ParsedCommand::Unknown(msg) => {
            app.ui.status_message = Some(msg);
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

/// Executes an external shell or internal command.
pub fn execute_run_command(app: &mut AppState, command_line: &str, cmd: &RunCommand) -> Flow {
    if cmd.flags.contains(RunFlags::INTERNAL) {
        let parsed = ParsedCommand::parse(command_line);
        return execute_parsed_command(app, parsed, 24);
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
                app.ui.status_message = Some("Command started in background".to_string());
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
                if out.status.success() {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let msg = stdout.lines().next().unwrap_or("Done");
                    app.ui.status_message = Some(tigrs_core::strip_control_chars(msg).into_owned());
                } else {
                    let err = String::from_utf8_lossy(&out.stderr);
                    let msg = err.lines().next().unwrap_or("Command failed");
                    app.ui.status_message = Some(tigrs_core::strip_control_chars(msg).into_owned());
                }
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
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return;
    }

    let pattern = SearchPattern::new(
        trimmed,
        search_case_sensitive(app.config.options.ignore_case),
    );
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
                |idx, pat| view.matches_search(idx, pat),
            )
        } else {
            SearchResult::NotFound
        };
        if let SearchResult::Found { index, .. } = search_res
            && let Some(view) = app.view_mut(kind)
        {
            view.set_cursor(index, visible_height);
        }
        search_res
    } else {
        SearchResult::NotFound
    };

    match result {
        SearchResult::Found { wrapped: true, .. } => {
            app.ui.status_message = Some(if direction.is_forward() {
                "Search wrapped to top".to_string()
            } else {
                "Search wrapped to bottom".to_string()
            });
        }
        SearchResult::Found { wrapped: false, .. } => {
            app.ui.status_message = None;
        }
        SearchResult::NotFound => {
            let clean_pat = tigrs_core::strip_control_chars(pattern.raw());
            app.ui.status_message = Some(if wrap_search {
                format!("Pattern not found: '{clean_pat}'")
            } else if direction.is_forward() {
                format!("Search hit BOTTOM without match for '{clean_pat}'")
            } else {
                format!("Search hit TOP without match for '{clean_pat}'")
            });
        }
        SearchResult::Cancelled => {
            app.ui.status_message = Some("Search cancelled".to_string());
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
        }));
        Flow::Continue
    } else {
        let ctx = app.macro_context();
        let mut answers_iter = answers.into_iter();
        match ctx.expand(template, |_| answers_iter.next()) {
            Ok(expanded) => {
                let safe_expanded = tigrs_core::strip_control_chars(&expanded);
                let default_cmd = RunCommand {
                    flags: RunFlags::default(),
                    command: expanded.clone(),
                };
                let cmd = run_cmd.unwrap_or(&default_cmd);
                if cmd.flags.contains(RunFlags::CONFIRM) {
                    app.modal = Some(ModalState::confirm(
                        format!("Run: {safe_expanded}? [y/N]"),
                        expanded,
                        Arc::new(cmd.clone()),
                    ));
                    Flow::Continue
                } else {
                    execute_run_command(app, &expanded, cmd)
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
}
