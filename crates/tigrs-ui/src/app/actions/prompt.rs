// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Command prompt, search, external execution, and editor invocation action handlers.

use crate::app::commands::{execute_run_command, execute_search_with_pattern};
use crate::app::{AppState, Flow};
use crate::keymap::{RunCommand, RunFlags};
use crate::prompt::{ModalState, PromptKind};
use std::sync::Arc;
use tigrs_core::macro_ctx::MacroContext;

/// Handles the `Prompt` action: opens the `:` ex command prompt.
pub fn handle_prompt(app: &mut AppState) -> Flow {
    app.modal = Some(ModalState::prompt(PromptKind::Command));
    Flow::Continue
}

/// Handles the `Search` action: opens the `/` forward search prompt.
pub fn handle_search(app: &mut AppState) -> Flow {
    app.modal = Some(ModalState::prompt(PromptKind::SearchForward));
    Flow::Continue
}

/// Handles the `SearchBack` action: opens the `?` backward search prompt.
pub fn handle_search_back(app: &mut AppState) -> Flow {
    app.modal = Some(ModalState::prompt(PromptKind::SearchBackward));
    Flow::Continue
}

/// Handles the `Run` action: executes a user-defined external command or macro.
pub fn handle_run_command_action(app: &mut AppState, cmd: &Arc<RunCommand>) -> Flow {
    let ctx = app.macro_context();
    if MacroContext::has_prompt_token(&cmd.command) {
        let labels = MacroContext::extract_prompt_labels(&cmd.command);
        let first_label = labels
            .first()
            .map(|l| tigrs_core::strip_control_chars(l).into_owned())
            .unwrap_or_default();
        app.modal = Some(ModalState::prompt(PromptKind::InteractiveMacro {
            label: if first_label.is_empty() {
                ": ".to_string()
            } else if first_label.ends_with(':') {
                format!("{first_label} ")
            } else {
                format!("{first_label}: ")
            },
            template: cmd.command.clone(),
            answers: Vec::new(),
            run_command: Some(Arc::clone(cmd)),
            context: Some(Box::new(ctx)),
        }));
        Flow::Continue
    } else {
        let trimmed = cmd.command.trim_start();
        let is_internal_non_shell = cmd.flags.contains(RunFlags::INTERNAL)
            && !trimmed.starts_with('!')
            && !trimmed.starts_with('+');
        let expanded_res = if is_internal_non_shell {
            ctx.expand_unquoted(&cmd.command, |_| None)
        } else {
            ctx.expand(&cmd.command, |_| None)
        };
        match expanded_res {
            Ok(expanded) => {
                if cmd.flags.contains(RunFlags::CONFIRM) {
                    let safe_preview = tigrs_core::strip_control_chars(&expanded);
                    let cat = crate::i18n::catalog(app.config.options.locale());
                    app.modal = Some(ModalState::confirm(
                        crate::i18n::fmt::fmt1(cat.notices.confirm_run, safe_preview.as_ref()),
                        expanded,
                        Arc::clone(cmd),
                    ));
                    Flow::Continue
                } else {
                    execute_run_command(app, &expanded, cmd)
                }
            }
            Err(err) => {
                app.ui.status_message = Some(err.to_string());
                Flow::Continue
            }
        }
    }
}

/// Handles the `FindNext` action: repeats search in current direction.
pub fn handle_find_next(app: &mut AppState, visible_height: usize) -> Flow {
    if let Some(search) = app.ui.active_search.clone() {
        let pattern = crate::search::SearchPattern::new(
            search.pattern.raw(),
            crate::app::commands::search_case_sensitive(app.config.options.ignore_case),
        );
        execute_search_with_pattern(app, &pattern, search.direction, visible_height);
    } else {
        let cat = crate::i18n::catalog(app.config.options.locale());
        app.ui.status_message = Some(cat.notices.search_no_previous.to_string());
    }
    Flow::Continue
}

/// Handles the `FindPrev` action: repeats search in reverse direction.
pub fn handle_find_prev(app: &mut AppState, visible_height: usize) -> Flow {
    if let Some(search) = app.ui.active_search.clone() {
        let pattern = crate::search::SearchPattern::new(
            search.pattern.raw(),
            crate::app::commands::search_case_sensitive(app.config.options.ignore_case),
        );
        execute_search_with_pattern(app, &pattern, search.direction.reverse(), visible_height);
    } else {
        let cat = crate::i18n::catalog(app.config.options.locale());
        app.ui.status_message = Some(cat.notices.search_no_previous.to_string());
    }
    Flow::Continue
}

/// Handles the `Edit` action: opens the file and line at cursor in `$EDITOR`.
pub fn handle_edit(app: &mut AppState) -> Flow {
    if let Some(ref engine) = app.engine {
        if engine.info().is_bare {
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(cat.notices.edit_nothing_to_edit.to_string());
            return Flow::Continue;
        }
        if app.config.core_editor.is_none() {
            app.config.core_editor = engine.core_editor(false);
        }
    }
    match crate::editor::resolve_edit_target(app) {
        Ok(target) => {
            let editor = crate::editor::resolve_editor(
                &|k| std::env::var(k).ok(),
                app.config.core_editor.as_deref(),
            );
            let line_numbers_enabled =
                app.config.options.editor_line_number && !app.config.editor_line_number_disabled;
            let used_line_number = target.line.is_some() && line_numbers_enabled;
            let command_line =
                crate::editor::build_editor_command_line(&editor, &target, line_numbers_enabled);
            app.ui.pending_editor = Some(crate::editor::EditorInvocation {
                command_line,
                target,
                used_line_number,
            });
        }
        Err(refusal) => {
            app.ui.status_message = Some(refusal.message_localized(app.config.options.locale()));
        }
    }
    Flow::Continue
}
