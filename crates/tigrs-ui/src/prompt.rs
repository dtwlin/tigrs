// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Interactive prompt line state machine and command parser for tigrs.
//!
//! Handles command (`:`), search (`/`, `?`), interactive macro (`%(prompt)`),
//! and execution confirmation prompts with full cursor navigation, UTF-8 editing,
//! and persistent history navigation.

use crate::keymap::{Action, RunCommand};
use crate::options::MenuAction;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::sync::Arc;
use tigrs_core::history::HistoryManager;
use unicode_width::UnicodeWidthStr;

/// The category of text-entry prompt currently active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromptKind {
    /// Command line prompt (`:`).
    Command,
    /// Forward search prompt (`/`).
    SearchForward,
    /// Backward search prompt (`?`).
    SearchBackward,
    /// User input prompt for `%(prompt)` macro expansion.
    InteractiveMacro {
        /// Optional prompt message shown to the user (e.g. `"Branch name: "`).
        label: String,
        /// The command template being expanded.
        template: String,
        /// Collected user inputs for each `%(prompt)` token in order.
        answers: Vec<String>,
        /// `RunCommand` descriptor if triggered by keybinding.
        run_command: Option<Arc<RunCommand>>,
        /// Invocation-time [`tigrs_core::macro_ctx::MacroContext`] snapshot so background
        /// watcher refreshes while typing cannot shift `%(file)`/`%(commit)` to another row.
        context: Option<Box<tigrs_core::macro_ctx::MacroContext>>,
    },
}

/// Yes/No confirmation modal prompt (e.g. `"Run: git reset --hard? [y/N]"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmState {
    /// Prompt question displayed in the bottom status bar.
    pub message: String,
    /// Expanded command string to execute if confirmed.
    pub expanded_command: String,
    /// `RunCommand` descriptor controlling execution flags.
    pub run_command: Arc<RunCommand>,
}

impl ConfirmState {
    /// Creates a new confirmation modal state.
    #[must_use]
    pub fn new(message: String, expanded_command: String, run_command: Arc<RunCommand>) -> Self {
        Self {
            message,
            expanded_command,
            run_command,
        }
    }

    /// Processes a keyboard event in confirmation mode (only plain `y`/`Y`/`n`/`N`/`Enter`/`Esc`/`Ctrl-C`).
    #[must_use]
    pub fn handle_key(&self, key: &KeyEvent) -> PromptResult {
        let no_ctrl_alt = !key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        match key.code {
            KeyCode::Char('y' | 'Y') if no_ctrl_alt => PromptResult::Confirm(true),
            KeyCode::Char('n' | 'N') if no_ctrl_alt => PromptResult::Confirm(false),
            KeyCode::Enter | KeyCode::Esc => PromptResult::Confirm(false),
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                PromptResult::Confirm(false)
            }
            _ => PromptResult::None,
        }
    }

    /// Formats the confirmation prompt line padded/truncated to `width` display columns.
    #[must_use]
    pub fn render_line(&self, width: usize) -> (String, usize) {
        let clean = tigrs_core::ansi::strip_control_chars(&self.message);
        let msg_w = UnicodeWidthStr::width(clean.as_ref());
        if width <= msg_w {
            return (
                tigrs_core::ansi::truncate_display_width(clean.as_ref(), width).to_string(),
                0,
            );
        }
        let mut line = clean.into_owned();
        line.push_str(&" ".repeat(width - msg_w));
        (line, msg_w.min(width.saturating_sub(1)))
    }
}

/// Top-level modal UI overlay intercepting keyboard input above all views.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModalState {
    /// Single-line text-entry prompt (`:`, `/`, `?`, `%(prompt)`).
    Prompt(PromptState),
    /// Interactive Options & Configuration drawer (`o`).
    OptionMenu(crate::options::OptionMenuState),
    /// Yes/No confirmation bar (`?` flag on user commands).
    Confirm(ConfirmState),
    /// Right-click context menu overlay (including typed Discard confirmation).
    ContextMenu(Box<crate::context_menu::ContextMenuState>),
}

impl ModalState {
    /// Creates a new empty text-entry prompt modal.
    #[must_use]
    pub fn prompt(kind: PromptKind) -> Self {
        Self::Prompt(PromptState::new(kind))
    }

    /// Creates a text-entry prompt modal pre-populated with `initial` text.
    #[must_use]
    pub fn prompt_with_initial_text(kind: PromptKind, initial: &str) -> Self {
        Self::Prompt(PromptState::with_initial_text(kind, initial))
    }

    /// Creates an interactive option menu modal initialized on the `All` tab.
    #[must_use]
    pub fn option_menu() -> Self {
        Self::OptionMenu(crate::options::OptionMenuState::new())
    }

    /// Creates a context-aware option menu modal pre-selected on the tab matching `view`.
    #[must_use]
    pub fn option_menu_for_view(view: Option<crate::app::layout::ViewKind>) -> Self {
        Self::option_menu_for_view_with_locale(view, tigrs_core::Locale::En)
    }

    /// Creates a context-aware option menu modal pre-selected on the tab matching `view`,
    /// using `locale` for display and search.
    #[must_use]
    pub fn option_menu_for_view_with_locale(
        view: Option<crate::app::layout::ViewKind>,
        locale: tigrs_core::Locale,
    ) -> Self {
        Self::OptionMenu(crate::options::OptionMenuState::for_view_with_locale(
            view, locale,
        ))
    }

    /// Creates a Yes/No confirmation modal.
    #[must_use]
    pub fn confirm(
        message: String,
        expanded_command: String,
        run_command: Arc<RunCommand>,
    ) -> Self {
        Self::Confirm(ConfirmState::new(message, expanded_command, run_command))
    }

    /// Returns a reference to the inner [`PromptState`] when this modal is a text-entry prompt.
    #[must_use]
    pub fn as_prompt(&self) -> Option<&PromptState> {
        match self {
            Self::Prompt(p) => Some(p),
            Self::OptionMenu(_) | Self::Confirm(_) | Self::ContextMenu(_) => None,
        }
    }

    /// Returns a mutable reference to the inner [`PromptState`] when this modal is a text-entry prompt.
    #[must_use]
    pub fn as_prompt_mut(&mut self) -> Option<&mut PromptState> {
        match self {
            Self::Prompt(p) => Some(p),
            Self::OptionMenu(_) | Self::Confirm(_) | Self::ContextMenu(_) => None,
        }
    }

    /// Returns a reference to the inner [`OptionMenuState`](crate::options::OptionMenuState) when active.
    #[must_use]
    pub fn as_option_menu(&self) -> Option<&crate::options::OptionMenuState> {
        match self {
            Self::OptionMenu(m) => Some(m),
            Self::Prompt(_) | Self::Confirm(_) | Self::ContextMenu(_) => None,
        }
    }

    /// Returns a mutable reference to the inner [`OptionMenuState`](crate::options::OptionMenuState) when active.
    #[must_use]
    pub fn as_option_menu_mut(&mut self) -> Option<&mut crate::options::OptionMenuState> {
        match self {
            Self::OptionMenu(m) => Some(m),
            Self::Prompt(_) | Self::Confirm(_) | Self::ContextMenu(_) => None,
        }
    }

    /// Returns a reference to the inner [`ConfirmState`] when active.
    #[must_use]
    pub fn as_confirm(&self) -> Option<&ConfirmState> {
        match self {
            Self::Confirm(c) => Some(c),
            Self::Prompt(_) | Self::OptionMenu(_) | Self::ContextMenu(_) => None,
        }
    }

    /// Returns a reference to the inner [`ContextMenuState`](crate::context_menu::ContextMenuState) when active.
    #[must_use]
    pub fn as_context_menu(&self) -> Option<&crate::context_menu::ContextMenuState> {
        match self {
            Self::ContextMenu(m) => Some(m),
            Self::Prompt(_) | Self::OptionMenu(_) | Self::Confirm(_) => None,
        }
    }

    /// Returns a mutable reference to the inner [`ContextMenuState`](crate::context_menu::ContextMenuState) when active.
    #[must_use]
    pub fn as_context_menu_mut(&mut self) -> Option<&mut crate::context_menu::ContextMenuState> {
        match self {
            Self::ContextMenu(m) => Some(m),
            Self::Prompt(_) | Self::OptionMenu(_) | Self::Confirm(_) => None,
        }
    }

    /// Processes an incoming keyboard event for the active modal variant.
    pub fn handle_key(&mut self, key: &KeyEvent, history: &mut HistoryManager) -> PromptResult {
        match self {
            Self::Prompt(p) => p.handle_key(key, history),
            Self::OptionMenu(menu) => handle_option_menu_key(menu, key),
            Self::Confirm(confirm) => confirm.handle_key(key),
            Self::ContextMenu(menu) => {
                let no_ctrl_alt = !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
                if key.code == KeyCode::Esc
                    || (key.code == KeyCode::Char('q') && no_ctrl_alt)
                    || (key.code == KeyCode::Char('c')
                        && key.modifiers.contains(KeyModifiers::CONTROL))
                {
                    return PromptResult::Cancel;
                }
                match menu.phase {
                    crate::context_menu::ContextMenuPhase::Browse => match key.code {
                        KeyCode::Down | KeyCode::Char('j')
                            if key.code == KeyCode::Down || no_ctrl_alt =>
                        {
                            menu.select_next(usize::MAX);
                        }
                        KeyCode::Up | KeyCode::Char('k')
                            if key.code == KeyCode::Up || no_ctrl_alt =>
                        {
                            menu.select_prev(usize::MAX);
                        }
                        _ => {}
                    },
                    crate::context_menu::ContextMenuPhase::ConfirmDiscard(ref mut cfg) => {
                        match key.code {
                            KeyCode::Left
                            | KeyCode::Right
                            | KeyCode::Tab
                            | KeyCode::BackTab
                            | KeyCode::Char('h' | 'l')
                                if !matches!(key.code, KeyCode::Char(_)) || no_ctrl_alt =>
                            {
                                cfg.focused_confirm = !cfg.focused_confirm;
                            }
                            _ => {}
                        }
                    }
                    crate::context_menu::ContextMenuPhase::Preparing { .. }
                    | crate::context_menu::ContextMenuPhase::Validating { .. } => {}
                }
                PromptResult::None
            }
        }
    }

    /// Formats a single-line representation `(text, cursor_x)` for compact bottom-bar rendering.
    #[must_use]
    pub fn render_line(&self, width: usize) -> (String, usize) {
        match self {
            Self::Prompt(p) => p.render_line(width),
            Self::OptionMenu(menu) => {
                let rendered = menu.render_line(width);
                let len = UnicodeWidthStr::width(rendered.as_str());
                (rendered, len.min(width.saturating_sub(1)))
            }
            Self::Confirm(confirm) => confirm.render_line(width),
            Self::ContextMenu(menu) => {
                let rendered = menu.render_compact_line(width);
                let len = UnicodeWidthStr::width(rendered.as_str());
                (rendered, len.min(width.saturating_sub(1)))
            }
        }
    }
}

/// Processes a keyboard event inside the interactive Options & Config drawer.
fn handle_option_menu_key(
    menu: &mut crate::options::OptionMenuState,
    key: &KeyEvent,
) -> PromptResult {
    use crate::options::OptionMenuMode;

    // Any keypress dismisses a one-shot save/reset notice on the bottom line.
    menu.notice = None;

    match menu.mode {
        OptionMenuMode::ConfirmResetAll => {
            let no_ctrl_alt = !key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
            match key.code {
                KeyCode::Char('y' | 'Y') if no_ctrl_alt => {
                    menu.mode = OptionMenuMode::Browse;
                    PromptResult::OptionChanged(MenuAction::ResetAll)
                }
                KeyCode::Char('n' | 'N') if no_ctrl_alt => {
                    menu.mode = OptionMenuMode::Browse;
                    PromptResult::None
                }
                KeyCode::Enter | KeyCode::Esc => {
                    menu.mode = OptionMenuMode::Browse;
                    PromptResult::None
                }
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    menu.mode = OptionMenuMode::Browse;
                    PromptResult::None
                }
                _ => PromptResult::None,
            }
        }
        OptionMenuMode::Search => {
            if key.code == KeyCode::Esc
                || (key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL))
            {
                menu.filter_query.clear();
                menu.mode = OptionMenuMode::Browse;
                menu.sync_selection_to_visible();
                return PromptResult::None;
            }
            if key.code == KeyCode::Enter {
                if menu.filter_query.trim().is_empty() {
                    menu.filter_query.clear();
                }
                menu.mode = OptionMenuMode::Browse;
                return PromptResult::None;
            }
            if key.code == KeyCode::Up {
                if menu.filter_query.trim().is_empty() {
                    menu.filter_query.clear();
                }
                menu.mode = OptionMenuMode::Browse;
                menu.prev();
                return PromptResult::None;
            }
            if key.code == KeyCode::Down {
                if menu.filter_query.trim().is_empty() {
                    menu.filter_query.clear();
                }
                menu.mode = OptionMenuMode::Browse;
                menu.next();
                return PromptResult::None;
            }
            match key.code {
                KeyCode::Backspace => {
                    if menu.filter_query.pop().is_none() {
                        menu.mode = OptionMenuMode::Browse;
                    }
                    menu.sync_selection_to_visible();
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    menu.filter_query.clear();
                    menu.sync_selection_to_visible();
                }
                KeyCode::Char(c)
                    if !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                        && !c.is_control() =>
                {
                    menu.filter_query.push(c);
                    menu.sync_selection_to_visible();
                }
                _ => {}
            }
            PromptResult::None
        }
        OptionMenuMode::Browse => {
            if key.code == KeyCode::Esc {
                if !menu.filter_query.trim().is_empty() {
                    menu.filter_query.clear();
                    menu.sync_selection_to_visible();
                    return PromptResult::None;
                }
                menu.filter_query.clear();
                return PromptResult::Cancel;
            }
            if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                return PromptResult::Cancel;
            }
            if key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL) {
                return PromptResult::SaveConfig {
                    path: None,
                    minimal: true,
                };
            }
            if key.code == KeyCode::Char('u') && key.modifiers.contains(KeyModifiers::CONTROL) {
                menu.page_up_viewport();
                return PromptResult::None;
            }
            if key.code == KeyCode::Char('d') && key.modifiers.contains(KeyModifiers::CONTROL) {
                menu.page_down_viewport();
                return PromptResult::None;
            }
            if key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                && matches!(key.code, KeyCode::Char(_))
            {
                return PromptResult::None;
            }
            match key.code {
                KeyCode::Char('q' | 'o') => PromptResult::Cancel,
                KeyCode::Enter | KeyCode::Right | KeyCode::Char(' ' | 'l' | ']') => {
                    menu.sync_selection_to_visible();
                    if menu.visible_indices().is_empty() {
                        return PromptResult::None;
                    }
                    PromptResult::OptionChanged(menu.current_item().action)
                }
                KeyCode::Left | KeyCode::Char('h' | '[') => {
                    menu.sync_selection_to_visible();
                    if menu.visible_indices().is_empty() {
                        return PromptResult::None;
                    }
                    PromptResult::OptionChanged(menu.current_prev_action())
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    menu.prev();
                    PromptResult::None
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    menu.next();
                    PromptResult::None
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    menu.first();
                    PromptResult::None
                }
                KeyCode::End | KeyCode::Char('G') => {
                    menu.last();
                    PromptResult::None
                }
                KeyCode::PageUp => {
                    menu.page_up_viewport();
                    PromptResult::None
                }
                KeyCode::PageDown => {
                    menu.page_down_viewport();
                    PromptResult::None
                }
                KeyCode::Tab => {
                    menu.next_category_tab();
                    PromptResult::None
                }
                KeyCode::BackTab => {
                    menu.prev_category_tab();
                    PromptResult::None
                }
                KeyCode::Char('/') => {
                    menu.mode = OptionMenuMode::Search;
                    PromptResult::None
                }
                KeyCode::Char(c @ '1'..='5') => {
                    menu.set_category_tab(c as u8 - b'0');
                    PromptResult::None
                }
                KeyCode::Char('r') => {
                    menu.sync_selection_to_visible();
                    if menu.visible_indices().is_empty() {
                        return PromptResult::None;
                    }
                    menu.current_reset_action()
                        .map_or(PromptResult::None, PromptResult::OptionChanged)
                }
                KeyCode::Char('R') => {
                    menu.mode = OptionMenuMode::ConfirmResetAll;
                    PromptResult::None
                }
                KeyCode::Char('p') => PromptResult::SaveConfig {
                    path: None,
                    minimal: true,
                },
                _ => PromptResult::None,
            }
        }
    }
}

/// The result of processing a key event in prompt mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromptResult {
    /// The key was consumed; prompt remains active.
    None,
    /// The user submitted the prompt input with Enter.
    Submit(String),
    /// The user cancelled the prompt with Esc or Ctrl-C.
    Cancel,
    /// The user responded to a confirmation prompt.
    Confirm(bool),
    /// Option menu entry activated and menu should close.
    OptionSelected(MenuAction),
    /// Option modified in-place inside the interactive Options & Config drawer (`Space`, `←`/`→`, `r`, `R`); drawer stays open.
    OptionChanged(MenuAction),
    /// User triggered config persistence from the Options & Config drawer (`p` or `Ctrl+S`).
    SaveConfig {
        /// Optional custom target `.toml` path (`None` = default/active `config.toml`).
        path: Option<String>,
        /// True when saving only non-default / modified keys; false when saving all keys.
        minimal: bool,
    },
}

/// Parsed representation of a `:` command string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedCommand {
    /// Jump to 1-based line number (e.g. `:42`).
    LineNumber(usize),
    /// Jump to commit SHA, ref, or revision (e.g. `:2f12bcc`, `:HEAD~1`).
    Goto(String),
    /// Shell command execution (e.g. `:!git status`, `:!make`).
    Shell {
        /// Raw shell command string to execute.
        command: String,
        /// Whether the command runs interactively in the foreground terminal.
        foreground: bool,
    },
    /// Built-in Tig request action (e.g. `:quit`, `:toggle line-number`, `:view-diff`).
    Builtin(Action),
    /// Toggle option by name (e.g. `:toggle line-number`).
    Toggle(String),
    /// Set option by name and value (e.g. `:set mouse = true`).
    Set {
        /// Option name or alias.
        variable: String,
        /// Raw string value to assign.
        value: String,
    },
    /// Persist current runtime options to a TOML config file (`:save-config [path]`, `:wconfig [path]`).
    SaveConfig {
        /// Optional custom `.toml` file path (`None` = active/default `config.toml`).
        path: Option<String>,
        /// Whether to write only non-default keys (`true`) or all keys (`false`, via `:save-config!`).
        minimal: bool,
    },
    /// Reload configuration from a specified TOML file (`:source <path>`).
    SourceConfig(String),
    /// Search pattern (e.g. `:/pattern`, `:?pattern`).
    Search {
        /// Regular expression search query.
        query: String,
        /// True when searching upward (`?`), false when searching downward (`/`).
        backward: bool,
    },
    /// Status message echo (e.g. `:echo hello`).
    Echo(String),
    /// Grep search (e.g. `:grep <pattern>`).
    Grep(String),
    /// Empty command (user just pressed Enter at empty `:` prompt).
    Empty,
    /// Unrecognized command with error explanation.
    Unknown(String),
}

impl ParsedCommand {
    /// Parses a raw command line string entered at the `:` prompt.
    pub fn parse(input: &str) -> Self {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Self::Empty;
        }

        // 1. Line number jump: e.g. "42", ":42", ": 42"
        let s = trimmed.strip_prefix(':').map_or(trimmed, str::trim_start);
        if s.is_empty() {
            return Self::Empty;
        }
        if let Ok(lineno) = s.parse::<usize>() {
            return Self::LineNumber(lineno);
        }

        // 2. Shell execution: e.g. "!git status" (foreground) or "+echo hi" (echo output)
        if let Some(cmd) = s.strip_prefix('!') {
            return Self::Shell {
                command: cmd.trim().to_string(),
                foreground: true,
            };
        }
        if let Some(cmd) = s.strip_prefix('+') {
            return Self::Shell {
                command: cmd.trim().to_string(),
                foreground: false,
            };
        }

        // 3. Search triggers: e.g. "/pattern", "?pattern"
        if let Some(pattern) = s.strip_prefix('/') {
            return Self::Search {
                query: pattern.to_string(),
                backward: false,
            };
        }
        if let Some(pattern) = s.strip_prefix('?') {
            return Self::Search {
                query: pattern.to_string(),
                backward: true,
            };
        }

        // 4. Echo command: e.g. "echo hello" or bare "echo"
        if s == "echo" {
            return Self::Echo(String::new());
        }
        if let Some(msg) = s.strip_prefix("echo ") {
            return Self::Echo(msg.to_string());
        }

        // 5. Goto command: e.g. "goto 2f12bcc" or "goto 42"
        if let Some(arg) = s.strip_prefix("goto ") {
            let arg = arg.trim();
            if let Ok(line) = arg.parse::<usize>() {
                return Self::LineNumber(line);
            }
            return Self::Goto(arg.to_string());
        }

        // 6. Common abbreviations
        if s == "q" || s == "quit" {
            return Self::Builtin(Action::Quit);
        }
        if s == "options" || s == "config" {
            return Self::Builtin(Action::Options);
        }
        if s == "version" {
            return Self::Builtin(Action::ShowVersion);
        }
        if matches!(
            s.to_ascii_lowercase().as_str(),
            "update-mode" | "update_mode" | "rw"
        ) {
            return Self::Set {
                variable: "read-only".to_string(),
                value: "false".to_string(),
            };
        }
        if matches!(
            s.to_ascii_lowercase().as_str(),
            "read-only" | "read_only" | "readonly" | "ro"
        ) {
            return Self::Set {
                variable: "read-only".to_string(),
                value: "true".to_string(),
            };
        }

        // 6a. SaveConfig and SourceConfig commands:
        //     `:save-config [path]`, `:wconfig [path]`, `:save-config! [path]`, `:wconfig! [path]`, `:source <path>`
        for (prefix, minimal) in [
            ("save-config!", false),
            ("wconfig!", false),
            ("save-config", true),
            ("wconfig", true),
        ] {
            if s == prefix {
                return Self::SaveConfig {
                    path: None,
                    minimal,
                };
            }
            if let Some(rest) = s.strip_prefix(prefix)
                && rest.starts_with(char::is_whitespace)
            {
                let arg = rest.trim().trim_matches('"').trim_matches('\'');
                return Self::SaveConfig {
                    path: if arg.is_empty() {
                        None
                    } else {
                        Some(arg.to_string())
                    },
                    minimal,
                };
            }
        }
        if let Some(rest) = s.strip_prefix("source ") {
            let arg = rest.trim().trim_matches('"').trim_matches('\'');
            if !arg.is_empty() {
                return Self::SourceConfig(arg.to_string());
            }
        }

        // 6b. Toggle command: e.g. "toggle line-number" or parameterized builtin actions like
        //     "toggle diff-context +1", "toggle diff-context -1", "toggle sort-order", "toggle sort-field".
        if let Some(arg) = s.strip_prefix("toggle ") {
            let trimmed_arg = arg.trim();
            let norm = trimmed_arg.split_whitespace().collect::<Vec<_>>().join(" ");
            if let Ok(action) = Action::parse(&format!(":toggle {norm}"))
                && matches!(
                    action,
                    Action::ToggleDiffContext(_)
                        | Action::ToggleSortOrder
                        | Action::ToggleSortField
                )
            {
                return Self::Builtin(action);
            }
            return Self::Toggle(trimmed_arg.to_string());
        }

        // 6c. Set command: e.g. "set mouse = true", "set syntax-theme ?", "set syntax-theme Nord",
        //     or Vim line-number/read-only shorthands ("set number", "set nu", "set nonumber", "set nonu", "set ro", "set noro")
        if let Some(arg) = s.strip_prefix("set ") {
            let arg = arg.trim();
            match arg.to_ascii_lowercase().as_str() {
                "number" | "nu" | "line-number" | "lineno" => {
                    return Self::Set {
                        variable: "line-number".to_string(),
                        value: "yes".to_string(),
                    };
                }
                "nonumber" | "nonu" | "no-line-number" | "nolineno" => {
                    return Self::Set {
                        variable: "line-number".to_string(),
                        value: "no".to_string(),
                    };
                }
                "invnumber" | "invnu" | "number!" | "nu!" => {
                    return Self::Toggle("line-number".to_string());
                }
                "ro" | "readonly" | "read-only" | "read_only" => {
                    return Self::Set {
                        variable: "read-only".to_string(),
                        value: "true".to_string(),
                    };
                }
                "noro" | "noreadonly" | "no-read-only" | "no_read_only" | "update-mode"
                | "update_mode" | "rw" => {
                    return Self::Set {
                        variable: "read-only".to_string(),
                        value: "false".to_string(),
                    };
                }
                "invro" | "ro!" | "readonly!" | "read-only!" => {
                    return Self::Toggle("read-only".to_string());
                }
                "wrap" | "wrap-lines" | "wrap_lines" => {
                    return Self::Set {
                        variable: "wrap-lines".to_string(),
                        value: "yes".to_string(),
                    };
                }
                "nowrap" | "no-wrap" | "no-wrap-lines" | "no_wrap_lines" => {
                    return Self::Set {
                        variable: "wrap-lines".to_string(),
                        value: "no".to_string(),
                    };
                }
                "invwrap" | "wrap!" | "wrap-lines!" => {
                    return Self::Toggle("wrap-lines".to_string());
                }
                _ => {}
            }
            if let Some((var, val)) = arg.split_once('=') {
                return Self::Set {
                    variable: var.trim().to_string(),
                    value: val.trim().trim_matches('"').trim_matches('\'').to_string(),
                };
            }
            if let Some((var, val)) = arg.split_once(char::is_whitespace) {
                return Self::Set {
                    variable: var.trim().to_string(),
                    value: val.trim().trim_matches('"').trim_matches('\'').to_string(),
                };
            }
            return Self::Toggle(arg.to_string());
        }

        // 6d. Grep command: e.g. "grep <pattern>"
        if let Some(arg) = s.strip_prefix("grep ") {
            return Self::Grep(arg.trim().to_string());
        }

        // Bare keyword commands missing required arguments must not fall through to Git `Goto`.
        if matches!(s, "source" | "goto" | "grep" | "set" | "toggle") {
            return Self::Unknown(trimmed.to_string());
        }

        // 7. Built-in action parsing (e.g. "view-main", ":toggle line-number")

        if let Ok(action) = Action::parse(s) {
            return Self::Builtin(action);
        }

        // 8. Hex SHA or Git ref pattern (7-40 hex chars or ref like HEAD~1, main)
        let is_hex_sha = s.len() >= 7 && s.len() <= 64 && s.chars().all(|c| c.is_ascii_hexdigit());
        let is_ref = !s.is_empty()
            && (s.starts_with("HEAD")
                || s.contains('~')
                || s.contains('^')
                || s.contains('/')
                || (!s.contains(' ')
                    && s.chars()
                        .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.')));

        if is_hex_sha || is_ref {
            return Self::Goto(s.to_string());
        }

        Self::Unknown(trimmed.to_string())
    }
}

/// Interactive prompt state machine managing input buffer, cursor, and history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptState {
    /// The prompt kind and associated metadata.
    pub kind: PromptKind,
    /// Character buffer of currently typed input.
    pub buffer: String,
    /// Cursor position in character (Unicode scalar value) offset.
    pub cursor: usize,
}

impl PromptState {
    /// Creates a new empty [`PromptState`] of the given kind.
    pub fn new(kind: PromptKind) -> Self {
        Self {
            kind,
            buffer: String::new(),
            cursor: 0,
        }
    }

    /// Creates a prompt initialized with pre-filled input text and cursor at the end.
    pub fn with_initial_text(kind: PromptKind, initial: &str) -> Self {
        let char_count = initial.chars().count();
        Self {
            kind,
            buffer: initial.to_string(),
            cursor: char_count,
        }
    }

    /// Returns the prompt prefix string displayed on the terminal screen.
    pub fn prompt_prefix(&self) -> &str {
        match &self.kind {
            PromptKind::Command => ":",
            PromptKind::SearchForward => "/",
            PromptKind::SearchBackward => "?",
            PromptKind::InteractiveMacro { label, .. } => {
                if label.is_empty() {
                    ":"
                } else {
                    label.as_str()
                }
            }
        }
    }

    /// Returns the number of characters in the current buffer.
    pub fn char_count(&self) -> usize {
        self.buffer.chars().count()
    }

    /// Returns the starting Unicode scalar index of the grapheme cluster immediately preceding `self.cursor`.
    fn prev_grapheme_char_idx(&self) -> usize {
        use unicode_segmentation::UnicodeSegmentation as _;
        if self.cursor == 0 {
            return 0;
        }
        let mut char_pos = 0usize;
        let mut prev_start = 0usize;
        for g in self.buffer.graphemes(true) {
            let g_chars = g.chars().count();
            let next_pos = char_pos + g_chars;
            if next_pos >= self.cursor {
                return if char_pos < self.cursor {
                    char_pos
                } else {
                    prev_start
                };
            }
            prev_start = char_pos;
            char_pos = next_pos;
        }
        prev_start
    }

    /// Returns the ending Unicode scalar index of the grapheme cluster at or enclosing `self.cursor`.
    fn next_grapheme_char_idx(&self) -> usize {
        use unicode_segmentation::UnicodeSegmentation as _;
        let mut char_pos = 0usize;
        for g in self.buffer.graphemes(true) {
            let next_pos = char_pos + g.chars().count();
            if next_pos > self.cursor {
                return next_pos;
            }
            char_pos = next_pos;
        }
        char_pos
    }

    /// Maps a Unicode scalar offset in `self.buffer` to its UTF-8 byte offset.
    fn byte_offset_for_char(&self, char_idx: usize) -> usize {
        self.buffer
            .char_indices()
            .nth(char_idx)
            .map_or(self.buffer.len(), |(idx, _)| idx)
    }

    /// Inserts a character at the current cursor position.
    pub fn insert_char(&mut self, c: char) {
        if c.is_control() && c != '\t' {
            return;
        }
        let byte_idx = self.byte_offset_for_char(self.cursor);
        self.buffer.insert(byte_idx, c);
        self.cursor += 1;
    }

    /// Deletes the extended grapheme cluster immediately preceding the cursor (Backspace).
    pub fn delete_char_before_cursor(&mut self) {
        if self.cursor > 0 {
            let new_cursor = self.prev_grapheme_char_idx();
            let start_byte = self.byte_offset_for_char(new_cursor);
            let end_byte = self.byte_offset_for_char(self.cursor);
            if start_byte < end_byte {
                self.buffer.drain(start_byte..end_byte);
                self.cursor = new_cursor;
            }
        }
    }

    /// Deletes the extended grapheme cluster directly under the cursor (Delete).
    pub fn delete_char_at_cursor(&mut self) {
        let next_cursor = self.next_grapheme_char_idx();
        let start_byte = self.byte_offset_for_char(self.cursor);
        let end_byte = self.byte_offset_for_char(next_cursor);
        if start_byte < end_byte {
            self.buffer.drain(start_byte..end_byte);
        }
    }

    /// Deletes the word preceding the cursor (`Ctrl-W`).
    pub fn delete_word_backward(&mut self) {
        if self.cursor == 0 {
            return;
        }

        let chars: Vec<char> = self.buffer.chars().collect();
        let mut new_cursor = self.cursor;

        // Skip trailing spaces
        while new_cursor > 0 && chars[new_cursor - 1].is_whitespace() {
            new_cursor -= 1;
        }
        // Skip word characters
        while new_cursor > 0 && !chars[new_cursor - 1].is_whitespace() {
            new_cursor -= 1;
        }

        let start_byte = self
            .buffer
            .char_indices()
            .nth(new_cursor)
            .map_or(self.buffer.len(), |(idx, _)| idx);
        let end_byte = self
            .buffer
            .char_indices()
            .nth(self.cursor)
            .map_or(self.buffer.len(), |(idx, _)| idx);

        self.buffer.drain(start_byte..end_byte);
        self.cursor = new_cursor;
    }

    /// Clears the line from the cursor position to the end (`Ctrl-K`).
    pub fn kill_to_end(&mut self) {
        let byte_idx = self
            .buffer
            .char_indices()
            .nth(self.cursor)
            .map_or(self.buffer.len(), |(idx, _)| idx);
        self.buffer.truncate(byte_idx);
    }

    /// Clears the entire prompt buffer (`Ctrl-U`).
    pub fn clear_line(&mut self) {
        self.buffer.clear();
        self.cursor = 0;
    }

    /// Processes an incoming keyboard event, updating prompt state or returning a result.
    pub fn handle_key(&mut self, key: &KeyEvent, history: &mut HistoryManager) -> PromptResult {
        // Cancel on Esc or Ctrl-C
        if key.code == KeyCode::Esc
            || (key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL))
        {
            history.reset_navigation();
            return PromptResult::Cancel;
        }

        // Submit on Enter
        if key.code == KeyCode::Enter {
            history.reset_navigation();
            return PromptResult::Submit(self.buffer.clone());
        }

        // Cursor movement & editing
        match key.code {
            KeyCode::Char('a') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.cursor = 0;
            }
            KeyCode::Char('e') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.cursor = self.char_count();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.clear_line();
            }
            KeyCode::Char('k') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.kill_to_end();
            }
            KeyCode::Char('w') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.delete_word_backward();
            }

            KeyCode::Left => {
                if self.cursor > 0 {
                    self.cursor = self.prev_grapheme_char_idx();
                }
            }
            KeyCode::Right => {
                let total = self.char_count();
                if self.cursor < total {
                    self.cursor = self.next_grapheme_char_idx().min(total);
                }
            }
            KeyCode::Home => {
                self.cursor = 0;
            }
            KeyCode::End => {
                self.cursor = self.char_count();
            }
            KeyCode::Backspace => {
                self.delete_char_before_cursor();
            }
            KeyCode::Delete => {
                self.delete_char_at_cursor();
            }

            // History navigation
            KeyCode::Up | KeyCode::Char('p')
                if key.code == KeyCode::Up || key.modifiers.contains(KeyModifiers::CONTROL) =>
            {
                if let Some(entry) = history.prev(&self.buffer) {
                    self.buffer = entry.to_string();
                    self.cursor = self.char_count();
                }
            }
            KeyCode::Down | KeyCode::Char('n')
                if key.code == KeyCode::Down || key.modifiers.contains(KeyModifiers::CONTROL) =>
            {
                if let Some(entry) = history.next() {
                    self.buffer = entry.to_string();
                    self.cursor = self.char_count();
                }
            }

            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                    && !c.is_control() =>
            {
                self.insert_char(c);
            }

            _ => {}
        }

        PromptResult::None
    }

    /// Returns a compact fingerprint of the currently rendered prompt text, cursor, and
    /// horizontal window at `width` so `PresentedHitMap` bumps its revision whenever prompt
    /// input, history recall, scrolling, or prompt chaining changes painted columns.
    #[must_use]
    pub(crate) fn hit_fingerprint(&self, width: usize) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mix_u64 = |state: &mut u64, v: u64| {
            for b in v.to_le_bytes() {
                *state ^= u64::from(b);
                *state = state.wrapping_mul(0x0100_0000_01b3);
            }
        };
        let mix_bytes = |state: &mut u64, bytes: &[u8]| {
            for &b in bytes {
                *state ^= u64::from(b);
                *state = state.wrapping_mul(0x0100_0000_01b3);
            }
        };
        mix_u64(&mut h, self.cursor as u64);
        mix_u64(&mut h, width as u64);
        mix_bytes(&mut h, self.prompt_prefix().as_bytes());
        mix_u64(&mut h, 0xff);
        let buf = self.buffer.as_bytes();
        mix_u64(&mut h, buf.len() as u64);
        if buf.len() <= 256 {
            mix_bytes(&mut h, buf);
        } else {
            mix_bytes(&mut h, &buf[..128]);
            mix_bytes(&mut h, &buf[buf.len() - 128..]);
        }
        h
    }

    /// Moves the prompt cursor to the character offset corresponding to 0-based terminal
    /// column `col` on a prompt bar of `width` columns, snapping to extended grapheme boundaries.
    ///
    /// Returns `true` if `self.cursor` changed. Prefix clicks jump to `0`; trailing padding
    /// clicks jump to the end of the visible text; ambiguous positions leave the cursor intact.
    pub(crate) fn set_cursor_from_column(&mut self, col: usize, width: usize) -> bool {
        let Some(target) = self.cursor_index_for_col(col, width) else {
            return false;
        };
        if target == self.cursor {
            return false;
        }
        self.cursor = target;
        true
    }

    /// Computes the original Unicode scalar index in `self.buffer` matching terminal column `col`.
    #[must_use]
    pub(crate) fn cursor_index_for_col(&self, col: usize, width: usize) -> Option<usize> {
        let win = self.compute_render_window(width)?;
        if col < win.prefix_width {
            return Some(0);
        }
        let rel = col - win.prefix_width;
        if win.has_stripped_controls {
            // When control sequences were stripped from `self.buffer`, only unambiguous
            // start/end anchors are safe; never place the cursor into a shifted middle offset.
            if rel >= win.used_width {
                return Some(self.char_count());
            }
            return None;
        }
        if rel >= win.used_width {
            return Some(win.end_char);
        }
        for seg in &win.graphemes {
            if rel < seg.col_end {
                // Click in left half of a wide cluster places cursor before it; right half after it.
                let width_cells = seg.col_end.saturating_sub(seg.col_start);
                if width_cells > 1 && rel > seg.col_start {
                    return Some(seg.char_end);
                }
                return Some(seg.char_start);
            }
        }
        Some(win.end_char)
    }

    /// Shared render window computation used by both [`Self::render_line`] and
    /// [`Self::cursor_index_for_col`] so display cells and pointer clicks stay 1:1.
    fn compute_render_window(&self, width: usize) -> Option<PromptRenderWindow> {
        use unicode_segmentation::UnicodeSegmentation;

        let prefix_cow = tigrs_core::ansi::strip_control_chars(self.prompt_prefix());
        let prefix = prefix_cow.as_ref();
        let prefix_width = crate::canvas::display_width_graphemes(prefix);
        if width <= prefix_width {
            return None;
        }

        let max_content_width = width - prefix_width;
        let safe_cow = tigrs_core::ansi::strip_control_chars(&self.buffer);
        let has_stripped_controls = matches!(safe_cow, std::borrow::Cow::Owned(_));
        let safe_buf = safe_cow.as_ref();

        // Partition into extended grapheme clusters tracking scalar offsets and display widths.
        let mut all_clusters: Vec<(usize, usize, usize, &str)> = Vec::new();
        let mut scalar_pos = 0usize;
        for g in safe_buf.graphemes(true) {
            let count = g.chars().count();
            let gw = if g == "\t" {
                1
            } else {
                crate::canvas::display_width_graphemes(g)
            };
            all_clusters.push((scalar_pos, scalar_pos + count, gw, g));
            scalar_pos += count;
        }
        let total_chars = scalar_pos;
        let cursor_idx = self.cursor.min(total_chars);

        // Locate cluster containing cursor_idx.
        let cursor_cluster_idx = all_clusters
            .iter()
            .position(|&(start, end, _, _)| cursor_idx >= start && cursor_idx < end)
            .unwrap_or(all_clusters.len());
        let width_before_cursor: usize = all_clusters[..cursor_cluster_idx]
            .iter()
            .map(|&(_, _, gw, _)| gw)
            .sum();

        let cursor_cell_width = all_clusters
            .get(cursor_cluster_idx)
            .map_or(1, |&(_, _, gw, _)| gw)
            .max(1);

        let (start_cluster, screen_cursor) =
            if width_before_cursor + cursor_cell_width <= max_content_width {
                (0, prefix_width + width_before_cursor)
            } else {
                let avail_before = max_content_width.saturating_sub(cursor_cell_width);
                let mut start = cursor_cluster_idx;
                let mut acc = 0usize;
                while start > 0 {
                    let gw = all_clusters[start - 1].2;
                    if acc + gw > avail_before {
                        break;
                    }
                    acc += gw;
                    start -= 1;
                }
                (start, prefix_width + acc)
            };

        let mut visible_chars = String::new();
        let mut used_width = 0usize;
        let mut graphemes = Vec::new();
        let mut end_char = all_clusters
            .get(start_cluster)
            .map_or(total_chars, |&(s, _, _, _)| s);
        for &(c_start, c_end, gw, g) in all_clusters.iter().skip(start_cluster) {
            if used_width + gw > max_content_width {
                break;
            }
            let col_start = used_width;
            used_width += gw;
            if g == "\t" {
                visible_chars.push(' ');
            } else {
                visible_chars.push_str(g);
            }
            graphemes.push(PromptGraphemeSpan {
                col_start,
                col_end: used_width,
                char_start: c_start,
                char_end: c_end,
            });
            end_char = c_end;
        }

        Some(PromptRenderWindow {
            prefix: prefix.to_string(),
            prefix_width,
            visible_chars,
            used_width,
            screen_cursor: screen_cursor.min(width.saturating_sub(1)),
            end_char,
            graphemes,
            has_stripped_controls,
        })
    }

    /// Formats the prompt line for rendering on the screen within the given `width`.
    ///
    /// Returns a tuple `(rendered_text, screen_cursor_x)` where `screen_cursor_x`
    /// is the 0-based column index where the terminal cursor should be placed.
    pub fn render_line(&self, width: usize) -> (String, usize) {
        let Some(win) = self.compute_render_window(width) else {
            let prefix_cow = tigrs_core::ansi::strip_control_chars(self.prompt_prefix());
            return (
                tigrs_core::ansi::truncate_display_width(prefix_cow.as_ref(), width).to_string(),
                0,
            );
        };

        let mut line = format!("{}{}", win.prefix, win.visible_chars);
        let total_line_width = win.prefix_width + win.used_width;
        if total_line_width < width {
            let pad = " ".repeat(width - total_line_width);
            line.push_str(&pad);
        }
        (line, win.screen_cursor)
    }
}

/// One visible extended grapheme cluster inside a rendered prompt line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PromptGraphemeSpan {
    col_start: usize,
    col_end: usize,
    char_start: usize,
    char_end: usize,
}

/// Shared layout computed once for prompt rendering and pointer cursor placement.
#[derive(Debug, Clone)]
struct PromptRenderWindow {
    prefix: String,
    prefix_width: usize,
    visible_chars: String,
    used_width: usize,
    screen_cursor: usize,
    end_char: usize,
    graphemes: Vec<PromptGraphemeSpan>,
    has_stripped_controls: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::ViewKind;
    use crate::keymap::RunFlags;
    use crate::options::OptionId;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl_key(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    #[test]
    fn test_parsed_command_variants() {
        assert_eq!(ParsedCommand::parse("42"), ParsedCommand::LineNumber(42));
        assert_eq!(ParsedCommand::parse(":100"), ParsedCommand::LineNumber(100));

        assert_eq!(
            ParsedCommand::parse("!git status"),
            ParsedCommand::Shell {
                command: "git status".to_string(),
                foreground: true,
            }
        );

        assert_eq!(
            ParsedCommand::parse("/needle"),
            ParsedCommand::Search {
                query: "needle".to_string(),
                backward: false,
            }
        );
        assert_eq!(
            ParsedCommand::parse("?backneedle"),
            ParsedCommand::Search {
                query: "backneedle".to_string(),
                backward: true,
            }
        );

        assert_eq!(
            ParsedCommand::parse("q"),
            ParsedCommand::Builtin(Action::Quit)
        );
        assert_eq!(
            ParsedCommand::parse("quit"),
            ParsedCommand::Builtin(Action::Quit)
        );
        assert_eq!(
            ParsedCommand::parse("view-diff"),
            ParsedCommand::Builtin(Action::OpenView(ViewKind::Diff))
        );

        assert_eq!(
            ParsedCommand::parse("echo Hello Tig"),
            ParsedCommand::Echo("Hello Tig".to_string())
        );

        assert_eq!(
            ParsedCommand::parse("2f12bcc"),
            ParsedCommand::Goto("2f12bcc".to_string())
        );
    }

    #[test]
    fn test_prompt_character_editing() {
        let mut prompt = PromptState::new(PromptKind::Command);
        let mut hist = HistoryManager::new(10);

        prompt.handle_key(&key(KeyCode::Char('f')), &mut hist);
        prompt.handle_key(&key(KeyCode::Char('o')), &mut hist);
        prompt.handle_key(&key(KeyCode::Char('o')), &mut hist);
        assert_eq!(prompt.buffer, "foo");
        assert_eq!(prompt.cursor, 3);

        prompt.handle_key(&key(KeyCode::Left), &mut hist);
        assert_eq!(prompt.cursor, 2);

        prompt.handle_key(&key(KeyCode::Char('x')), &mut hist);
        assert_eq!(prompt.buffer, "foxo");
        assert_eq!(prompt.cursor, 3);

        prompt.handle_key(&key(KeyCode::Backspace), &mut hist);
        assert_eq!(prompt.buffer, "foo");
        assert_eq!(prompt.cursor, 2);

        prompt.handle_key(&ctrl_key('a'), &mut hist);
        assert_eq!(prompt.cursor, 0);

        prompt.handle_key(&ctrl_key('e'), &mut hist);
        assert_eq!(prompt.cursor, 3);
    }

    #[test]
    fn test_prompt_word_kill_and_clear() {
        let mut prompt = PromptState::with_initial_text(PromptKind::Command, "git commit -m");
        let mut hist = HistoryManager::new(10);

        prompt.handle_key(&ctrl_key('w'), &mut hist);
        assert_eq!(prompt.buffer, "git commit ");

        prompt.handle_key(&ctrl_key('u'), &mut hist);
        assert_eq!(prompt.buffer, "");
        assert_eq!(prompt.cursor, 0);
    }

    #[test]
    fn test_prompt_history_navigation() {
        let mut prompt = PromptState::new(PromptKind::Command);
        let mut hist = HistoryManager::new(10);
        hist.add("status");
        hist.add("diff");

        prompt.handle_key(&key(KeyCode::Up), &mut hist);
        assert_eq!(prompt.buffer, "diff");

        prompt.handle_key(&key(KeyCode::Up), &mut hist);
        assert_eq!(prompt.buffer, "status");

        prompt.handle_key(&key(KeyCode::Down), &mut hist);
        assert_eq!(prompt.buffer, "diff");

        prompt.handle_key(&key(KeyCode::Down), &mut hist);
        assert_eq!(prompt.buffer, "");
    }

    #[test]
    fn test_prompt_confirmation() {
        let mut modal = ModalState::confirm(
            "Reset? [y/N]".to_string(),
            "git reset".to_string(),
            Arc::new(RunCommand {
                flags: RunFlags::default(),
                command: "git reset".to_string(),
            }),
        );
        let mut hist = HistoryManager::new(10);

        let res = modal.handle_key(&key(KeyCode::Char('y')), &mut hist);
        assert_eq!(res, PromptResult::Confirm(true));

        let res = modal.handle_key(&key(KeyCode::Char('n')), &mut hist);
        assert_eq!(res, PromptResult::Confirm(false));
    }

    #[test]
    fn test_prompt_option_menu_interactions() {
        let mut modal = ModalState::option_menu();
        let mut hist = HistoryManager::new(10);

        // Starts on item 0: UI Color Theme
        assert!(modal.render_line(40).0.contains("UI Color Theme"));

        // Press Down to move to Code Syntax Theme
        let res = modal.handle_key(&key(KeyCode::Down), &mut hist);
        assert_eq!(res, PromptResult::None);
        assert!(modal.render_line(40).0.contains("Code Syntax Theme"));

        // Press Enter to cycle/toggle in-place (menu stays open!)
        let res = modal.handle_key(&key(KeyCode::Enter), &mut hist);
        assert_eq!(
            res,
            PromptResult::OptionChanged(MenuAction::Toggle(OptionId::SyntaxTheme))
        );

        // Former per-option hotkeys, M, P, and Backspace outside search must do nothing.
        let mut modal2 = ModalState::option_menu();
        for ch in [
            '.', 'D', 'S', 'H', 'A', 'T', '~', 'b', '#', '*', 'W', 'w', 'I', 'F', 'C', 'u', 'X',
            '%', '^', '$', 'd', '|', 'y', 's', 'c', 'm', 't', 'i', 'L', 'V', 'K', 'B', 'E', 'a',
            '&', 'U', '+', '=', '!', '_', '?', '@', ';', 'x', 'z', 'M', 'P', 'Z',
        ] {
            let res = modal2.handle_key(&key(KeyCode::Char(ch)), &mut hist);
            assert_eq!(
                res,
                PromptResult::None,
                "key {ch:?} outside the menu key table must do nothing"
            );
            assert_eq!(modal2.as_option_menu().unwrap().selected, 0);
        }
        assert_eq!(
            modal2.handle_key(&key(KeyCode::Backspace), &mut hist),
            PromptResult::None,
            "Backspace outside search must do nothing"
        );

        // R enters ConfirmResetAll: Enter / n / Esc cancel, stray keys ignored, y confirms.
        assert_eq!(
            modal2.handle_key(&key(KeyCode::Char('R')), &mut hist),
            PromptResult::None
        );
        assert_eq!(
            modal2.as_option_menu().unwrap().mode,
            crate::options::OptionMenuMode::ConfirmResetAll
        );
        assert_eq!(
            modal2.handle_key(&key(KeyCode::Char('x')), &mut hist),
            PromptResult::None
        );
        assert_eq!(
            modal2.as_option_menu().unwrap().mode,
            crate::options::OptionMenuMode::ConfirmResetAll
        );
        assert_eq!(
            modal2.handle_key(&key(KeyCode::Enter), &mut hist),
            PromptResult::None
        );
        assert_eq!(
            modal2.as_option_menu().unwrap().mode,
            crate::options::OptionMenuMode::Browse
        );
        // R then y emits ResetAll and returns to Browse
        assert_eq!(
            modal2.handle_key(&key(KeyCode::Char('R')), &mut hist),
            PromptResult::None
        );
        assert_eq!(
            modal2.handle_key(&key(KeyCode::Char('y')), &mut hist),
            PromptResult::OptionChanged(MenuAction::ResetAll)
        );
        assert_eq!(
            modal2.as_option_menu().unwrap().mode,
            crate::options::OptionMenuMode::Browse
        );

        // Test inline '/' search filter and Esc clearing filter before cancelling
        let mut modal3 = ModalState::option_menu();
        assert_eq!(
            modal3.handle_key(&key(KeyCode::Char('/')), &mut hist),
            PromptResult::None
        );
        for ch in "date".chars() {
            assert_eq!(
                modal3.handle_key(&key(KeyCode::Char(ch)), &mut hist),
                PromptResult::None
            );
        }
        // Enter exits filter typing while keeping selection on Date
        assert_eq!(
            modal3.handle_key(&key(KeyCode::Enter), &mut hist),
            PromptResult::None
        );
        // Pressing Enter again toggles Date in-place
        assert_eq!(
            modal3.handle_key(&key(KeyCode::Enter), &mut hist),
            PromptResult::OptionChanged(MenuAction::Toggle(OptionId::Date))
        );
        // First Esc clears the filter query without closing the menu
        assert_eq!(
            modal3.handle_key(&key(KeyCode::Esc), &mut hist),
            PromptResult::None
        );
        // Second Esc cancels and closes the menu
        let res = modal3.handle_key(&key(KeyCode::Esc), &mut hist);
        assert_eq!(res, PromptResult::Cancel);
    }

    #[test]
    fn test_prompt_multibyte_utf8_and_cjk_editing() {
        let mut prompt = PromptState::new(PromptKind::Command);
        let mut hist = HistoryManager::new(10);

        // Insert CJK characters
        for c in "你好世界".chars() {
            prompt.handle_key(&key(KeyCode::Char(c)), &mut hist);
        }
        assert_eq!(prompt.buffer, "你好世界");
        assert_eq!(prompt.char_count(), 4);
        assert_eq!(prompt.cursor, 4);

        // Navigate left across multibyte character boundary
        prompt.handle_key(&key(KeyCode::Left), &mut hist);
        assert_eq!(prompt.cursor, 3);

        // Backspace deletes '世'
        prompt.handle_key(&key(KeyCode::Backspace), &mut hist);
        assert_eq!(prompt.buffer, "你好界");
        assert_eq!(prompt.cursor, 2);

        // Insert emoji '🚀'
        prompt.handle_key(&key(KeyCode::Char('🚀')), &mut hist);
        assert_eq!(prompt.buffer, "你好🚀界");
        assert_eq!(prompt.cursor, 3);

        // Delete key deletes '界'
        prompt.handle_key(&key(KeyCode::Delete), &mut hist);
        assert_eq!(prompt.buffer, "你好🚀");
        assert_eq!(prompt.cursor, 3);

        // Word kill backward with mixed ASCII and CJK
        let mut prompt2 = PromptState::with_initial_text(PromptKind::Command, "echo 你好 世界");
        prompt2.handle_key(&ctrl_key('w'), &mut hist);
        assert_eq!(prompt2.buffer, "echo 你好 ");

        // Render line with CJK and emoji doesn't panic and renders prefix
        let (rendered, cursor_col) = prompt.render_line(40);
        assert!(rendered.starts_with(':'));
        assert!(rendered.contains("你好🚀"));
        assert!(cursor_col > 0);
    }

    #[test]
    fn test_prompt_long_line_and_scrolling() {
        let long_str = "a".repeat(2000);
        let mut prompt = PromptState::with_initial_text(PromptKind::Command, &long_str);
        let mut hist = HistoryManager::new(10);

        assert_eq!(prompt.char_count(), 2000);
        assert_eq!(prompt.cursor, 2000);

        // Render in narrow terminal (width 80)
        let (rendered, col) = prompt.render_line(80);
        assert_eq!(rendered.len(), 80);
        assert!(col <= 80);

        // Backspace on long line
        prompt.handle_key(&key(KeyCode::Backspace), &mut hist);
        assert_eq!(prompt.char_count(), 1999);
    }

    #[test]
    fn test_prompt_additional_coverage() {
        // 1. ParsedCommand variants
        assert_eq!(ParsedCommand::parse(""), ParsedCommand::Empty);
        assert_eq!(ParsedCommand::parse("   "), ParsedCommand::Empty);
        assert_eq!(
            ParsedCommand::parse("goto 42"),
            ParsedCommand::LineNumber(42)
        );
        assert_eq!(
            ParsedCommand::parse("goto my_tag"),
            ParsedCommand::Goto("my_tag".to_string())
        );
        assert_eq!(
            ParsedCommand::parse("grep search_target"),
            ParsedCommand::Grep("search_target".to_string())
        );
        match ParsedCommand::parse("completely unknown command with spaces") {
            ParsedCommand::Unknown(msg) => {
                assert!(msg.contains("completely unknown command with spaces"));
            }
            other => panic!("Expected Unknown, got {other:?}"),
        }

        // 2. Prefixes
        let forward_prompt = PromptState::new(PromptKind::SearchForward);
        assert_eq!(forward_prompt.prompt_prefix(), "/");
        let backward_prompt = PromptState::new(PromptKind::SearchBackward);
        assert_eq!(backward_prompt.prompt_prefix(), "?");
        let prompt_cmd = PromptState::new(PromptKind::Command);
        assert_eq!(prompt_cmd.prompt_prefix(), ":");

        // 3. Narrow terminal rendering (width < prefix)
        let (narrow_rendered, narrow_col) = prompt_cmd.render_line(0);
        assert_eq!(narrow_rendered, "");
        assert_eq!(narrow_col, 0);

        // 4. Ctrl-k (kill to end), Home, End
        let mut prompt = PromptState::with_initial_text(PromptKind::Command, "hello world");
        let mut hist = HistoryManager::new(10);
        // Move to start with Home
        prompt.handle_key(&key(KeyCode::Home), &mut hist);
        assert_eq!(prompt.cursor, 0);
        // Move right 5 chars
        for _ in 0..5 {
            prompt.handle_key(&key(KeyCode::Right), &mut hist);
        }
        assert_eq!(prompt.cursor, 5);
        // Ctrl-k kills to end
        prompt.handle_key(&ctrl_key('k'), &mut hist);
        assert_eq!(prompt.buffer, "hello");
        // End moves to end
        prompt.handle_key(&key(KeyCode::End), &mut hist);
        assert_eq!(prompt.cursor, 5);

        // 5. Option menu with Up arrow (menu.prev())
        let mut opt_modal = ModalState::option_menu();
        let _ = opt_modal.handle_key(&key(KeyCode::Down), &mut hist);
        let _ = opt_modal.handle_key(&key(KeyCode::Up), &mut hist);
        assert!(opt_modal.render_line(40).0.contains("UI Color Theme"));

        // 6. Confirmation with Ctrl-c
        let mut confirm_modal = ModalState::confirm(
            "Sure? [y/N]".to_string(),
            "cmd".to_string(),
            Arc::new(RunCommand {
                flags: RunFlags::default(),
                command: "cmd".to_string(),
            }),
        );
        let res = confirm_modal.handle_key(&ctrl_key('c'), &mut hist);
        assert_eq!(res, PromptResult::Confirm(false));
    }

    #[test]
    fn test_prompt_render_line_wide_utf8_display_columns() {
        let prompt = PromptState::with_initial_text(PromptKind::SearchForward, "測試🦀abc");
        // Prefix "/" is 1 col; "測" (2) + "試" (2) + "🦀" (2) + "abc" (3) = 9 cols -> total 10 cols
        let (rendered, cursor_x) = prompt.render_line(20);
        assert_eq!(UnicodeWidthStr::width(rendered.as_str()), 20);
        assert_eq!(cursor_x, 10);
    }

    #[test]
    fn test_prompt_ignores_unhandled_ctrl_and_alt_chars() {
        let mut prompt = PromptState::new(PromptKind::Command);
        let mut hist = HistoryManager::new(10);

        prompt.handle_key(&ctrl_key('x'), &mut hist);
        prompt.handle_key(
            &KeyEvent::new(KeyCode::Char('f'), KeyModifiers::ALT),
            &mut hist,
        );
        prompt.handle_key(
            &KeyEvent::new(
                KeyCode::Char('z'),
                KeyModifiers::CONTROL | KeyModifiers::ALT,
            ),
            &mut hist,
        );
        assert!(
            prompt.buffer.is_empty(),
            "Ctrl+char and Alt+char must not leak into prompt buffer, got: {:?}",
            prompt.buffer
        );
    }

    #[test]
    fn test_option_menu_stray_letter_does_not_switch_tab() {
        let mut modal = ModalState::option_menu_for_view(Some(crate::app::layout::ViewKind::Diff));
        let mut hist = HistoryManager::new(10);

        // Start on Diff tab; pressing former hotkey 'D' must do nothing and stay on Diff tab.
        let res = modal.handle_key(&key(KeyCode::Char('D')), &mut hist);
        assert_eq!(res, PromptResult::None);
        if let ModalState::OptionMenu(ref menu) = modal {
            assert_eq!(menu.category, Some(crate::options::OptionCategory::Diff));
        } else {
            panic!("expected OptionMenu");
        }
    }

    #[test]
    fn test_option_menu_notice_clears_on_next_key() {
        let mut modal = ModalState::option_menu();
        let mut hist = HistoryManager::new(10);
        modal.as_option_menu_mut().unwrap().notice = Some("Saved!".to_string());
        let _ = modal.handle_key(&key(KeyCode::Down), &mut hist);
        assert_eq!(modal.as_option_menu().unwrap().notice, None);
    }

    #[test]
    fn test_option_menu_whitespace_search_clears_on_exit() {
        let mut hist = HistoryManager::new(10);
        for exit_key in [KeyCode::Enter, KeyCode::Down, KeyCode::Up] {
            let mut modal = ModalState::option_menu();
            let _ = modal.handle_key(&key(KeyCode::Char('/')), &mut hist);
            let _ = modal.handle_key(&key(KeyCode::Char(' ')), &mut hist);
            let _ = modal.handle_key(&key(KeyCode::Char(' ')), &mut hist);
            assert_eq!(modal.as_option_menu().unwrap().filter_query, "  ");
            let _ = modal.handle_key(&key(exit_key), &mut hist);
            let menu = modal.as_option_menu().unwrap();
            assert_eq!(menu.mode, crate::options::OptionMenuMode::Browse);
            assert!(
                menu.filter_query.is_empty(),
                "Whitespace-only filter_query must clear when leaving Search via {exit_key:?}"
            );
        }
    }

    #[test]
    fn test_option_menu_actions_sync_stale_selection_to_visible_item() {
        let mut hist = HistoryManager::new(10);
        for (press, expected) in [
            (
                KeyCode::Char(' '),
                PromptResult::OptionChanged(crate::options::MenuAction::Toggle(OptionId::Language)),
            ),
            (
                KeyCode::Left,
                PromptResult::OptionChanged(crate::options::MenuAction::Prev(OptionId::Language)),
            ),
            (
                KeyCode::Char('r'),
                PromptResult::OptionChanged(crate::options::MenuAction::Reset(OptionId::Language)),
            ),
        ] {
            let mut modal = ModalState::option_menu();
            {
                let menu = modal.as_option_menu_mut().unwrap();
                menu.selected = 0; // UiTheme (hidden once filter_query is set directly)
                menu.filter_query = "language".to_string();
            }
            let res = modal.handle_key(&key(press), &mut hist);
            assert_eq!(
                res, expected,
                "Pressing {press:?} with stale selected=0 must act on visible Language row"
            );
        }
    }

    #[test]
    fn test_confirm_prompt_ignores_ctrl_and_alt_y_n() {
        let cmd = crate::keymap::RunCommand {
            flags: crate::keymap::RunFlags::CONFIRM,
            command: "echo hi".to_string(),
        };
        let mut modal = ModalState::confirm(
            "Run?".to_string(),
            "echo hi".to_string(),
            std::sync::Arc::new(cmd),
        );
        let mut hist = HistoryManager::new(10);

        let ctrl_y = KeyEvent::new(KeyCode::Char('y'), KeyModifiers::CONTROL);
        let alt_y = KeyEvent::new(KeyCode::Char('y'), KeyModifiers::ALT);
        let ctrl_n = KeyEvent::new(KeyCode::Char('n'), KeyModifiers::CONTROL);
        assert_eq!(modal.handle_key(&ctrl_y, &mut hist), PromptResult::None);
        assert_eq!(modal.handle_key(&alt_y, &mut hist), PromptResult::None);
        assert_eq!(modal.handle_key(&ctrl_n, &mut hist), PromptResult::None);

        let plain_y = key(KeyCode::Char('y'));
        assert_eq!(
            modal.handle_key(&plain_y, &mut hist),
            PromptResult::Confirm(true)
        );
    }

    #[test]
    fn test_round23_ui_p0_5_toggle_builtin_actions_route_properly() {
        assert_eq!(
            ParsedCommand::parse("toggle diff-context +1"),
            ParsedCommand::Builtin(crate::keymap::Action::ToggleDiffContext(1))
        );
        assert_eq!(
            ParsedCommand::parse("toggle diff-context -1"),
            ParsedCommand::Builtin(crate::keymap::Action::ToggleDiffContext(-1))
        );
        assert_eq!(
            ParsedCommand::parse("toggle   diff-context   -1"),
            ParsedCommand::Builtin(crate::keymap::Action::ToggleDiffContext(-1))
        );
        assert_eq!(
            ParsedCommand::parse("toggle sort-order"),
            ParsedCommand::Builtin(crate::keymap::Action::ToggleSortOrder)
        );
        assert_eq!(
            ParsedCommand::parse("toggle sort-field"),
            ParsedCommand::Builtin(crate::keymap::Action::ToggleSortField)
        );
        assert_eq!(
            ParsedCommand::parse("toggle line-number"),
            ParsedCommand::Toggle("line-number".to_string())
        );
    }

    #[test]
    fn test_confirm_state_modal_accessors_option_menu_keys_and_command_parse() {
        let cmd = RunCommand {
            flags: RunFlags::CONFIRM,
            command: "echo ok".to_string(),
        };
        let mut confirm_modal = ModalState::confirm(
            "Run dangerous\x07 op? [y/N]".to_string(),
            "echo ok".to_string(),
            std::sync::Arc::new(cmd),
        );
        // Accessor None/Some checks
        assert!(confirm_modal.as_prompt().is_none());
        assert!(confirm_modal.as_prompt_mut().is_none());
        assert!(confirm_modal.as_option_menu().is_none());
        assert!(confirm_modal.as_option_menu_mut().is_none());
        assert!(confirm_modal.as_confirm().is_some());

        // ConfirmState::render_line pads wide and truncates narrow, stripping control chars
        let (wide, cx) = confirm_modal.render_line(40);
        assert_eq!(wide.len(), 40);
        assert!(!wide.contains('\x07'));
        assert!(cx > 0 && cx < 40);
        let (narrow, ncx) = confirm_modal.render_line(6);
        assert_eq!(narrow, "Run da");
        assert_eq!(ncx, 0);

        // Confirm keys: Enter, Esc, n, Ctrl-C all confirm false
        let mut hist = HistoryManager::new(10);
        for k in [
            key(KeyCode::Enter),
            key(KeyCode::Esc),
            key(KeyCode::Char('n')),
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
        ] {
            assert_eq!(
                confirm_modal.handle_key(&k, &mut hist),
                PromptResult::Confirm(false)
            );
        }

        // Prompt modal accessors & render_line
        let mut prompt_modal = ModalState::prompt(PromptKind::Command);
        assert!(prompt_modal.as_prompt_mut().is_some());
        assert!(prompt_modal.as_option_menu().is_none());
        assert!(prompt_modal.as_confirm().is_none());
        let (p_line, _) = prompt_modal.render_line(20);
        assert!(p_line.starts_with(':'));

        // OptionMenu modal: Browse, Search, ConfirmResetAll key matrix
        let mut menu_modal = ModalState::option_menu();
        assert!(menu_modal.as_prompt_mut().is_none());
        assert!(menu_modal.as_confirm().is_none());

        // Enter Search mode, type filter, Ctrl-U clear, Backspace exits Search on empty
        assert_eq!(
            menu_modal.handle_key(&key(KeyCode::Char('/')), &mut hist),
            PromptResult::None
        );
        assert_eq!(
            menu_modal.handle_key(&key(KeyCode::Char('x')), &mut hist),
            PromptResult::None
        );
        assert_eq!(
            menu_modal.handle_key(
                &KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL),
                &mut hist
            ),
            PromptResult::None
        );
        assert_eq!(
            menu_modal.handle_key(&key(KeyCode::Backspace), &mut hist),
            PromptResult::None
        );
        assert_eq!(
            menu_modal.as_option_menu().unwrap().mode,
            crate::options::OptionMenuMode::Browse
        );

        // Search + Up/Down/Enter/Esc paths
        menu_modal.handle_key(&key(KeyCode::Char('/')), &mut hist);
        menu_modal.handle_key(&key(KeyCode::Down), &mut hist);
        menu_modal.handle_key(&key(KeyCode::Char('/')), &mut hist);
        menu_modal.handle_key(&key(KeyCode::Up), &mut hist);
        menu_modal.handle_key(&key(KeyCode::Char('/')), &mut hist);
        menu_modal.handle_key(&key(KeyCode::Char('a')), &mut hist);
        menu_modal.handle_key(&key(KeyCode::Enter), &mut hist);
        // Esc in Browse with active filter clears filter rather than cancelling modal
        assert_eq!(
            menu_modal.handle_key(&key(KeyCode::Esc), &mut hist),
            PromptResult::None
        );
        assert!(menu_modal.as_option_menu().unwrap().filter_query.is_empty());

        // Paging, Home/End, Tab/BackTab, Ctrl-U/Ctrl-D, Ctrl-S, `r`, `R` confirm-reset-all
        for k in [
            key(KeyCode::Tab),
            key(KeyCode::BackTab),
            key(KeyCode::PageDown),
            key(KeyCode::PageUp),
            KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL),
            KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL),
            key(KeyCode::End),
            key(KeyCode::Home),
            KeyEvent::new(KeyCode::Char('z'), KeyModifiers::ALT),
        ] {
            assert_eq!(menu_modal.handle_key(&k, &mut hist), PromptResult::None);
        }
        assert_eq!(
            menu_modal.handle_key(
                &KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL),
                &mut hist
            ),
            PromptResult::SaveConfig {
                path: None,
                minimal: true
            }
        );
        assert_eq!(
            menu_modal.handle_key(&key(KeyCode::Char('p')), &mut hist),
            PromptResult::SaveConfig {
                path: None,
                minimal: true
            }
        );
        assert!(matches!(
            menu_modal.handle_key(&key(KeyCode::Char('r')), &mut hist),
            PromptResult::OptionChanged(_)
        ));

        // ConfirmResetAll mode: n, Esc, Ctrl-C cancel; y emits ResetAll
        menu_modal.handle_key(&key(KeyCode::Char('R')), &mut hist);
        assert_eq!(
            menu_modal.handle_key(&key(KeyCode::Char('n')), &mut hist),
            PromptResult::None
        );
        menu_modal.handle_key(&key(KeyCode::Char('R')), &mut hist);
        assert_eq!(
            menu_modal.handle_key(&key(KeyCode::Esc), &mut hist),
            PromptResult::None
        );
        menu_modal.handle_key(&key(KeyCode::Char('R')), &mut hist);
        assert_eq!(
            menu_modal.handle_key(
                &KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
                &mut hist
            ),
            PromptResult::None
        );
        menu_modal.handle_key(&key(KeyCode::Char('R')), &mut hist);
        assert_eq!(
            menu_modal.handle_key(&key(KeyCode::Char('y')), &mut hist),
            PromptResult::OptionChanged(MenuAction::ResetAll)
        );
        assert_eq!(
            menu_modal.handle_key(
                &KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
                &mut hist
            ),
            PromptResult::Cancel
        );

        // ParsedCommand::parse additional shorthands & save/source/set variants
        assert_eq!(ParsedCommand::parse("   "), ParsedCommand::Empty);
        assert_eq!(
            ParsedCommand::parse("goto 42"),
            ParsedCommand::LineNumber(42)
        );
        assert_eq!(
            ParsedCommand::parse("echo hello world"),
            ParsedCommand::Echo("hello world".to_string())
        );
        assert_eq!(
            ParsedCommand::parse("version"),
            ParsedCommand::Builtin(crate::keymap::Action::ShowVersion)
        );
        assert_eq!(
            ParsedCommand::parse("ro"),
            ParsedCommand::Set {
                variable: "read-only".to_string(),
                value: "true".to_string()
            }
        );
        assert_eq!(
            ParsedCommand::parse("rw"),
            ParsedCommand::Set {
                variable: "read-only".to_string(),
                value: "false".to_string()
            }
        );
        assert_eq!(
            ParsedCommand::parse("wconfig! '/tmp/out.toml'"),
            ParsedCommand::SaveConfig {
                path: Some("/tmp/out.toml".to_string()),
                minimal: false
            }
        );
        assert_eq!(
            ParsedCommand::parse("source \"my.toml\""),
            ParsedCommand::SourceConfig("my.toml".to_string())
        );
        assert_eq!(
            ParsedCommand::parse("set nonu"),
            ParsedCommand::Set {
                variable: "line-number".to_string(),
                value: "no".to_string()
            }
        );
        assert_eq!(
            ParsedCommand::parse("set nu!"),
            ParsedCommand::Toggle("line-number".to_string())
        );
        assert_eq!(
            ParsedCommand::parse("set ro!"),
            ParsedCommand::Toggle("read-only".to_string())
        );
        assert_eq!(
            ParsedCommand::parse("set wrap"),
            ParsedCommand::Set {
                variable: "wrap-lines".to_string(),
                value: "yes".to_string()
            }
        );
        assert_eq!(
            ParsedCommand::parse("set nowrap"),
            ParsedCommand::Set {
                variable: "wrap-lines".to_string(),
                value: "no".to_string()
            }
        );
        assert_eq!(
            ParsedCommand::parse("set wrap!"),
            ParsedCommand::Toggle("wrap-lines".to_string())
        );
        assert_eq!(
            ParsedCommand::parse("set syntax-theme Nord"),
            ParsedCommand::Set {
                variable: "syntax-theme".to_string(),
                value: "Nord".to_string()
            }
        );
        assert_eq!(
            ParsedCommand::parse("set mouse"),
            ParsedCommand::Toggle("mouse".to_string())
        );
    }

    #[test]
    fn test_prompt_render_window_wide_cjk_cursor_does_not_clip_and_fingerprint() {
        // Prefix ":" occupies 1 cell; at width = 6, max_content_width = 5.
        // With "abcd漢" and cursor on '漢' (byte index 4), width_before_cursor = 4 and
        // cursor_cell_width = 2 -> 4 + 2 = 6 > 5, so the window must scroll left rather than
        // clipping the 2-cell glyph off the right edge.
        let mut p = PromptState::with_initial_text(PromptKind::Command, "abcd漢");
        p.cursor = 4; // on '漢'
        let (rendered, cursor_x) = p.render_line(6);
        assert!(
            cursor_x + 2 <= 6,
            "2-cell char under cursor must fit inside terminal width: cursor_x={cursor_x}, rendered={rendered:?}"
        );
        assert!(
            rendered.contains('漢'),
            "wide CJK char under cursor must remain visible: {rendered:?}"
        );

        let fp1 = p.hit_fingerprint(6);
        p.insert_char('x');
        let fp2 = p.hit_fingerprint(6);
        assert_ne!(
            fp1, fp2,
            "prompt hit_fingerprint must change when buffer/window mutates"
        );
    }

    #[test]
    fn test_round1_d7_d12_grapheme_cursor_editing_and_command_edge_parsing() {
        let mut hist = HistoryManager::new(10);

        // D7: Left/Right/Backspace/Delete step across whole extended grapheme clusters (ZWJ + NFD).
        let mut p = PromptState::with_initial_text(
            PromptKind::Command,
            "a\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}e\u{0301}b",
        );
        assert_eq!(p.cursor, p.buffer.chars().count());
        // Left from end jumps over 'b' -> before 'b'
        p.handle_key(&key(KeyCode::Left), &mut hist);
        assert_eq!(p.cursor, p.buffer.chars().count() - 1);
        // Left jumps over whole NFD `e\u{0301}` (2 scalars) in one step
        let before_e_accent = p.cursor - 2;
        p.handle_key(&key(KeyCode::Left), &mut hist);
        assert_eq!(p.cursor, before_e_accent);
        // Delete removes whole NFD `e\u{0301}` atomically
        p.handle_key(&key(KeyCode::Delete), &mut hist);
        assert_eq!(p.buffer, "a\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}b");
        // Backspace removes whole ZWJ family emoji atomically
        p.handle_key(&key(KeyCode::Backspace), &mut hist);
        assert_eq!(p.buffer, "ab");
        assert_eq!(p.cursor, 1);
        // Right steps over 'b' to end
        p.handle_key(&key(KeyCode::Right), &mut hist);
        assert_eq!(p.cursor, 2);

        // D12: Bare colon, colon-space-number, bare echo, and bare argument-requiring verbs.
        assert_eq!(ParsedCommand::parse(":"), ParsedCommand::Empty);
        assert_eq!(ParsedCommand::parse(":   "), ParsedCommand::Empty);
        assert_eq!(ParsedCommand::parse(": 42"), ParsedCommand::LineNumber(42));
        assert_eq!(
            ParsedCommand::parse("echo"),
            ParsedCommand::Echo(String::new())
        );
        assert_eq!(
            ParsedCommand::parse(":echo"),
            ParsedCommand::Echo(String::new())
        );
        for bare in ["source", "goto", "grep", "set", "toggle"] {
            assert!(
                matches!(ParsedCommand::parse(bare), ParsedCommand::Unknown(_)),
                "bare `{bare}` must return Unknown, got {:?}",
                ParsedCommand::parse(bare)
            );
        }
    }

    #[test]
    fn test_modal_context_menu_keys_render_and_prompt_edge_paths() {
        use crate::app::actions::staging::CheckedMutationOp;
        use crate::context_menu::{
            ConfirmDiscardState, ContextMenuActionId, ContextMenuItem, ContextMenuPayload,
            ContextMenuPhase, ContextMenuState, ContextMenuTargetSnapshot, StatusBaselineState,
        };
        use tigrs_git::{
            StatusItem, StatusSection, WorktreeEntryFingerprint, WorktreeFileState,
            WorktreeTargetFingerprint,
        };

        let make_menu = || ContextMenuState {
            menu_id: 7,
            locale: tigrs_core::Locale::En,
            anchor: (0, 0),
            pane_kind: ViewKind::Main,
            target: ContextMenuTargetSnapshot {
                pane_kind: ViewKind::Main,
                owner_pane: None,
                pane_identity: 1,
                source_generation: None,
                row_identity: None,
                is_chrome: false,
                commit_id: None,
                changes_kind: None,
                status_item: None,
                diff_doc_identity: None,
                diff_cursor: None,
                diff_row_anchor: None,
                reviewed_diff: None,
            },
            title: "[main] - abcdef12".to_string(),
            items: vec![
                ContextMenuItem::Action {
                    id: ContextMenuActionId::OpenPrimary,
                    label: "Open diff".to_string(),
                    shortcut: None,
                    enabled: true,
                    destructive: false,
                    payload: Box::new(ContextMenuPayload::AppAction(Action::Enter)),
                },
                ContextMenuItem::Action {
                    id: ContextMenuActionId::Refresh,
                    label: "Refresh".to_string(),
                    shortcut: None,
                    enabled: true,
                    destructive: false,
                    payload: Box::new(ContextMenuPayload::AppAction(Action::Refresh)),
                },
            ],
            selected: Some(0),
            hovered: None,
            first_visible: 0,
            phase: ContextMenuPhase::Browse,
            pressed_item_id: None,
            status_baseline: StatusBaselineState::NotNeeded,
        };

        let mut hist = HistoryManager::new(8);
        let mut non_cm = ModalState::Prompt(PromptState::new(PromptKind::Command));
        assert!(non_cm.as_context_menu().is_none());
        assert!(non_cm.as_context_menu_mut().is_none());

        let mut modal = ModalState::ContextMenu(Box::new(make_menu()));
        assert!(modal.as_context_menu().is_some());

        // Ctrl/Alt-modified char shortcuts must not navigate or cancel `ContextMenu`.
        let alt_key = |c: char| KeyEvent::new(KeyCode::Char(c), KeyModifiers::ALT);
        for ignored in [
            ctrl_key('q'),
            alt_key('q'),
            ctrl_key('j'),
            alt_key('j'),
            ctrl_key('k'),
            alt_key('k'),
            key(KeyCode::Char('x')),
        ] {
            assert_eq!(modal.handle_key(&ignored, &mut hist), PromptResult::None);
            assert_eq!(modal.as_context_menu().unwrap().selected, Some(0));
        }

        // Plain Browse navigation and cancel keys.
        assert_eq!(
            modal.handle_key(&key(KeyCode::Char('j')), &mut hist),
            PromptResult::None
        );
        assert_eq!(modal.as_context_menu().unwrap().selected, Some(1));
        assert_eq!(
            modal.handle_key(&key(KeyCode::Char('k')), &mut hist),
            PromptResult::None
        );
        assert_eq!(modal.as_context_menu().unwrap().selected, Some(0));
        assert_eq!(
            modal.handle_key(&key(KeyCode::Down), &mut hist),
            PromptResult::None
        );
        assert_eq!(modal.as_context_menu().unwrap().selected, Some(1));
        assert_eq!(
            modal.handle_key(&key(KeyCode::Up), &mut hist),
            PromptResult::None
        );
        assert_eq!(modal.as_context_menu().unwrap().selected, Some(0));

        assert_eq!(
            modal.handle_key(&key(KeyCode::Esc), &mut hist),
            PromptResult::Cancel
        );
        assert_eq!(
            modal.handle_key(&key(KeyCode::Char('q')), &mut hist),
            PromptResult::Cancel
        );
        assert_eq!(
            modal.handle_key(&ctrl_key('c'), &mut hist),
            PromptResult::Cancel
        );

        // Compact line rendering at normal and zero width.
        let (line, cur) = modal.render_line(40);
        assert!(line.contains("[main]"));
        assert!(cur < 40);
        let (empty_line, empty_cur) = modal.render_line(0);
        assert!(empty_line.is_empty());
        assert_eq!(empty_cur, 0);

        // ConfirmDiscard phase toggles `focused_confirm` on plain h/l and arrows/Tab, not Ctrl/Alt.
        let item = StatusItem::new('M', StatusSection::Unstaged, "a.rs", None);
        let fp = WorktreeTargetFingerprint {
            primary: WorktreeEntryFingerprint {
                worktree: WorktreeFileState::Missing,
                index_entries: Vec::new(),
            },
            old: None,
        };
        modal.as_context_menu_mut().unwrap().phase =
            ContextMenuPhase::ConfirmDiscard(Box::new(ConfirmDiscardState {
                op: CheckedMutationOp::DiscardFile {
                    status_item: item.clone(),
                    from_diff: false,
                },
                scope_title: "Discard file".to_string(),
                display_path: "a.rs".to_string(),
                hunk_range: None,
                confirm_label: "Discard".to_string(),
                cancel_label: "Cancel".to_string(),
                focused_confirm: false,
                snapshot: fp,
                status_item: item,
                browse_discard_row: None,
                presented_at_rev: None,
                initiating_click_at: std::time::Instant::now(),
                pressed_button: None,
            }));
        for ignored in [ctrl_key('l'), alt_key('h'), key(KeyCode::Char('z'))] {
            assert_eq!(modal.handle_key(&ignored, &mut hist), PromptResult::None);
            assert!(matches!(
                modal.as_context_menu().unwrap().phase,
                ContextMenuPhase::ConfirmDiscard(ref c) if !c.focused_confirm
            ));
        }
        assert_eq!(
            modal.handle_key(&key(KeyCode::Char('l')), &mut hist),
            PromptResult::None
        );
        assert!(matches!(
            modal.as_context_menu().unwrap().phase,
            ContextMenuPhase::ConfirmDiscard(ref c) if c.focused_confirm
        ));
        assert_eq!(
            modal.handle_key(&key(KeyCode::BackTab), &mut hist),
            PromptResult::None
        );
        assert!(matches!(
            modal.as_context_menu().unwrap().phase,
            ContextMenuPhase::ConfirmDiscard(ref c) if !c.focused_confirm
        ));

        // Preparing / Validating phases ignore nav keys.
        for phase in [
            ContextMenuPhase::Preparing {
                request_id: 1,
                action_id: ContextMenuActionId::PrimaryMutation,
                is_destructive: false,
                initiating_click_at: std::time::Instant::now(),
                browse_item_row: None,
            },
            ContextMenuPhase::Validating {
                request_id: 2,
                op: Box::new(CheckedMutationOp::StageFile {
                    status_item: StatusItem::new('M', StatusSection::Unstaged, "a.rs", None),
                    from_diff: false,
                }),
            },
        ] {
            modal.as_context_menu_mut().unwrap().phase = phase;
            assert_eq!(
                modal.handle_key(&key(KeyCode::Down), &mut hist),
                PromptResult::None
            );
        }

        // Command parsing variants.
        assert_eq!(
            ParsedCommand::parse("options"),
            ParsedCommand::Builtin(Action::Options)
        );
        assert_eq!(
            ParsedCommand::parse("config"),
            ParsedCommand::Builtin(Action::Options)
        );
        assert_eq!(
            ParsedCommand::parse("save-config"),
            ParsedCommand::SaveConfig {
                path: None,
                minimal: true,
            }
        );
        assert_eq!(
            ParsedCommand::parse("save-config!"),
            ParsedCommand::SaveConfig {
                path: None,
                minimal: false,
            }
        );
        assert_eq!(
            ParsedCommand::parse("save-config \"\""),
            ParsedCommand::SaveConfig {
                path: None,
                minimal: true,
            }
        );
        assert_eq!(
            ParsedCommand::parse("source /tmp/tigrs-test.toml"),
            ParsedCommand::SourceConfig("/tmp/tigrs-test.toml".to_string())
        );

        // PromptState cursor, control-char, tab, word-kill, and >256-byte fingerprint edges.
        let mut p = PromptState::new(PromptKind::Command);
        assert_eq!(p.prev_grapheme_char_idx(), 0);
        p.insert_char('\x07');
        assert!(p.buffer.is_empty());
        p.delete_char_before_cursor();
        p.delete_char_at_cursor();
        let _ = p.handle_key(&ctrl_key('w'), &mut hist);
        p.insert_char('a');
        p.insert_char('\t');
        p.insert_char(' ');
        let (rendered_tab, _) = p.render_line(10);
        assert!(rendered_tab.starts_with(":a  "));
        let _ = p.handle_key(&ctrl_key('w'), &mut hist);
        assert_eq!(p.buffer, "");

        let long_a = format!("a{}z", "x".repeat(300));
        let long_b = format!("b{}z", "x".repeat(300));
        let mut pl = PromptState::with_initial_text(PromptKind::Command, &long_a);
        let fp_a = pl.hit_fingerprint(40);
        pl.buffer = long_b;
        assert_ne!(pl.hit_fingerprint(40), fp_a);
        assert!(!pl.set_cursor_from_column(0, 0));
        pl.cursor = 0;
        let _ = pl.render_line(5);
        assert!(!pl.set_cursor_from_column(0, 10));
        assert!(pl.set_cursor_from_column(3, 10));

        let ctrl_p = PromptState::with_initial_text(PromptKind::Command, "ab\x1b[31mcd");
        assert_eq!(
            ctrl_p.cursor_index_for_col(20, 40),
            Some(ctrl_p.char_count())
        );

        // OptionMenu with empty filter: Esc clears in Search mode; Left/Right ignored in Browse.
        let mut om = crate::options::OptionMenuState::new();
        om.filter_query = "zzzz-no-matching-option".to_string();
        om.mode = crate::options::OptionMenuMode::Search;
        let mut om_modal = ModalState::OptionMenu(om);
        assert_eq!(
            om_modal.handle_key(&key(KeyCode::Insert), &mut hist),
            PromptResult::None
        );
        assert_eq!(
            om_modal.handle_key(&key(KeyCode::Esc), &mut hist),
            PromptResult::None
        );
        assert!(om_modal.as_option_menu().unwrap().filter_query.is_empty());
        assert_eq!(
            om_modal.as_option_menu().unwrap().mode,
            crate::options::OptionMenuMode::Browse
        );
        om_modal.as_option_menu_mut().unwrap().filter_query = "zzzz-no-matching-option".to_string();
        assert_eq!(
            om_modal.handle_key(&key(KeyCode::Right), &mut hist),
            PromptResult::None
        );
        assert_eq!(
            om_modal.handle_key(&key(KeyCode::Left), &mut hist),
            PromptResult::None
        );
    }
}
