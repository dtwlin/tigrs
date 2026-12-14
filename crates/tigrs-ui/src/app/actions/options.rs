// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Option toggles and settings menu action handlers.

use crate::app::{AppState, Flow};
use crate::keymap::Action;
use crate::options::MenuAction;
use crate::prompt::ModalState;

/// Handles option toggles and settings menu actions.
/// Returns `Some(Flow)` if `action` was recognized as an options action, or `None` otherwise.
pub fn handle_options_action(app: &mut AppState, action: &Action) -> Option<Flow> {
    match action {
        Action::Options => {
            app.modal = Some(ModalState::option_menu_for_view_with_config_and_locale(
                app.active_view(),
                app.config.config_file_path.clone(),
                app.config.options.locale(),
            ));
            Some(Flow::Continue)
        }

        Action::ToggleOption(id) => {
            app.apply_menu_action(MenuAction::Toggle(*id));
            Some(Flow::Continue)
        }

        Action::ToggleDiffContext(delta) => {
            app.apply_menu_action(MenuAction::DiffContext(*delta));
            Some(Flow::Continue)
        }

        _ => None,
    }
}
