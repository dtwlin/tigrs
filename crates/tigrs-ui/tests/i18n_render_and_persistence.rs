// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Multi-locale headless rendering, CJK/popover layout, and config persistence
//! isolation tests for `tigrs-ui`.

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use std::sync::Arc;
use tempfile::TempDir;
use tigrs_core::{Config, Language, Locale, LocaleContext, LocaleSource};
use tigrs_git::{
    BlameLine, BlameResult, BlobContent, CommitDiff, CommitSummary, DiffHunk, DiffLineKind,
    DiffSummaryStats, FileChangeStatus, FileDiff, HunkLine, ObjectId, ParentIds, RefEntry, RefKind,
    ReflogEntry, StashEntry, StatusItem, StatusReport, StatusSection, SyntheticDiffKind, TreeEntry,
    TreeEntryKind, TreeListing,
};
use tigrs_ui::canvas::render_view_to_writer;
use tigrs_ui::diff::DiffRenderKey;
use tigrs_ui::options::OptionMenuState;
use tigrs_ui::term_cap::ColorProfile;
use tigrs_ui::view::View;
use tigrs_ui::{
    AppState, BlameView, BlobView, ChangesKind, ChangesRow, DateFormat, DiffView, EditRefusal,
    GrepMatch, GrepView, HeadlessTerminal, HelpView, KeymapEngine, LogView, MainView, ModalState,
    OptionId, PagerView, ParsedCommand, ReflogView, RefsView, SearchPattern, StashView, StatusView,
    TerminalCapabilities, TreeView, ViewOptions, execute_parsed_command,
    handle_event_with_dimensions, render_active,
};

fn key(code: KeyCode) -> Event {
    Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
}

fn make_oid(byte: u8) -> ObjectId {
    ObjectId::from_bytes_or_panic(&[byte; 20])
}

fn render_view(view: &dyn View, w: u16, h: u16, opts: &ViewOptions) -> HeadlessTerminal {
    let mut term = HeadlessTerminal::new(w, h);
    render_view_to_writer(
        view,
        &mut term,
        w,
        h,
        opts,
        &TerminalCapabilities::default(),
    )
    .expect("render view");
    term
}

fn sample_commits() -> Vec<CommitSummary> {
    vec![
        CommitSummary {
            id: make_oid(0x11),
            parents: ParentIds::new(),
            author_name: Arc::from("Ada Lovelace"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("feat: initial repository import"),
        },
        CommitSummary {
            id: make_oid(0x22),
            parents: ParentIds::from_slice(&[make_oid(0x11)]),
            author_name: Arc::from("林小明"),
            author_time_secs: 1_700_086_400,
            summary: Box::from("docs: 添加中文文档与说明"),
        },
    ]
}

fn sample_diff_with_cjk_path() -> CommitDiff {
    CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: make_oid(0x22),
        parent_ids: vec![make_oid(0x11)],
        author_name: Arc::from("Ada Lovelace"),
        author_email: Arc::from("ada@example.org"),
        author_date: "Tue Nov 14 22:13:20 2023 +0000".to_string(),
        committer_name: Arc::from("Ada Lovelace"),
        committer_email: Arc::from("ada@example.org"),
        committer_date: "Tue Nov 14 22:13:20 2023 +0000".to_string(),
        title: Arc::from("docs: update localized docs"),
        body: Some("Add bilingual documentation notes.".to_string()),
        files: vec![FileDiff {
            path: "文档/说明.md".to_string(),
            status: FileChangeStatus::Modified,
            old_id: Some(make_oid(0x31)),
            new_id: Some(make_oid(0x32)),
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_644),
            is_binary: false,
            additions: 2,
            deletions: 1,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 2,
                new_start: 1,
                new_len: 3,
                func_context: Some("fn render_header()".to_string()),
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "# Guide".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "Old text".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "New localized text".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "第二行说明".to_string(),
                        no_newline_at_eof: false,
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        }],
        stats: DiffSummaryStats {
            files_changed: 1,
            insertions: 2,
            deletions: 1,
        },
    }
}

fn sample_status_report() -> StatusReport {
    StatusReport {
        staged: vec![StatusItem::new(
            'A',
            StatusSection::Staged,
            "src/i18n.rs",
            None,
        )],
        unstaged: vec![StatusItem::new(
            'M',
            StatusSection::Unstaged,
            "文档/说明.md",
            None,
        )],
        untracked: vec![StatusItem::new(
            '?',
            StatusSection::Untracked,
            "notes.txt",
            None,
        )],
        unmerged: vec![StatusItem::new(
            'U',
            StatusSection::Unmerged,
            "conflict.rs",
            None,
        )],
        branch: "main".to_string(),
        head_commit: Some(make_oid(0x22)),
    }
}

fn assert_no_placeholder_leaks(term: &HeadlessTerminal, context: &str) {
    let dump = term.screen_text();
    let bytes = dump.as_bytes();
    for i in 0..bytes.len().saturating_sub(2) {
        if bytes[i] == b'{' && bytes[i + 1].is_ascii_digit() && bytes[i + 2] == b'}' {
            // Allow Git reflog/stash selectors such as `stash@{0}` and `HEAD@{0}`.
            if i > 0 && bytes[i - 1] == b'@' {
                continue;
            }
            let token = &dump[i..i + 3];
            panic!("{context}: leaked raw placeholder {token} in screen dump:\n{dump}");
        }
    }
}

fn options_for_locale(locale: Locale) -> ViewOptions {
    ViewOptions::default().with_locale_context(LocaleContext::uniform(locale))
}

#[test]
fn all_13_views_and_popover_render_cleanly_across_all_8_locales_and_sizes() {
    let sizes: &[(u16, u16)] = &[(1, 1), (15, 5), (29, 7), (40, 12), (80, 24), (120, 30)];

    // Distinct localized marker per locale to prove each catalog is actually active.
    let status_staged_marker = |loc: Locale| match loc {
        Locale::En => "Changes to be committed",
        Locale::ZhCn => "要提交的变更",
        Locale::ZhTw => "要提交的變更",
        Locale::Es => "Cambios a ser confirmados",
        Locale::Ja => "コミット予定の変更",
        Locale::Fr => "Modifications qui seront validées",
        Locale::De => "Zum Commit vorgemerkte Änderungen",
        Locale::PtBr => "Mudanças a serem commitadas",
    };

    for &locale in Locale::ALL {
        let opts = options_for_locale(locale);

        for &(w, h) in sizes {
            // 1. MainView (with uncommitted rows + commits)
            {
                let mut main = MainView::new("main".to_string());
                main.set_changes(vec![
                    ChangesRow {
                        kind: ChangesKind::Staged,
                        file_count: 1,
                    },
                    ChangesRow {
                        kind: ChangesKind::Unstaged,
                        file_count: 2,
                    },
                    ChangesRow {
                        kind: ChangesKind::Untracked,
                        file_count: 1,
                    },
                ]);
                main.append_commits(sample_commits());
                main.set_finished();
                let term = render_view(&main, w, h, &opts);
                assert_no_placeholder_leaks(&term, &format!("MainView {locale} {w}x{h}"));
            }

            // 2. DiffView (synthetic + real + File Details popover `i`)
            {
                let mut synthetic = sample_diff_with_cjk_path();
                synthetic.synthetic_kind =
                    Some(SyntheticDiffKind::StagedFile("src/i18n.rs".into()));
                let mut diff = DiffView::new_with_options(synthetic, &opts, None);
                let term = render_view(&diff, w, h, &opts);
                assert_no_placeholder_leaks(&term, &format!("DiffView {locale} {w}x{h}"));

                // Toggle File Details popover (`i`) and verify borders close cleanly on >=80x24.
                diff.toggle_file_details();
                let pop_term = render_view(&diff, w, h, &opts);
                assert_no_placeholder_leaks(&pop_term, &format!("DiffPopover {locale} {w}x{h}"));
                if w >= 80 && h >= 24 {
                    let dump = pop_term.screen_text();
                    assert!(
                        dump.contains('┌')
                            && dump.contains('┐')
                            && dump.contains('└')
                            && dump.contains('┘'),
                        "DiffPopover {locale} {w}x{h}: missing box border corners:\n{dump}"
                    );
                    let h_usize = usize::from(h);
                    let top_row = (0..h_usize)
                        .find(|&r| pop_term.line_text(r).contains('┌'))
                        .expect("popover top border row");
                    let bot_row = (0..h_usize)
                        .find(|&r| pop_term.line_text(r).contains('└'))
                        .expect("popover bottom border row");
                    assert!(bot_row > top_row + 2, "popover height too small");
                    let top_cells = pop_term.line_cells(top_row).expect("top cells");
                    let bot_cells = pop_term.line_cells(bot_row).expect("bot cells");
                    let left_x = top_cells
                        .iter()
                        .position(|c| c.ch == '┌')
                        .expect("top-left cell");
                    let right_x = top_cells
                        .iter()
                        .position(|c| c.ch == '┐')
                        .expect("top-right cell");
                    assert_eq!(
                        bot_cells.get(left_x).map(|c| c.ch),
                        Some('└'),
                        "popover bottom-left corner misaligned in {locale} {w}x{h}"
                    );
                    assert_eq!(
                        bot_cells.get(right_x).map(|c| c.ch),
                        Some('┘'),
                        "popover bottom-right corner misaligned in {locale} {w}x{h}"
                    );
                    for row in (top_row + 1)..bot_row {
                        let cells = pop_term.line_cells(row).expect("popover row cells");
                        assert_eq!(
                            cells.get(left_x).map(|c| c.ch),
                            Some('│'),
                            "popover row {row} left border misaligned in {locale} {w}x{h}: {:?}",
                            pop_term.line_text(row)
                        );
                        assert_eq!(
                            cells.get(right_x).map(|c| c.ch),
                            Some('│'),
                            "popover row {row} right border misaligned in {locale} {w}x{h}: {:?}",
                            pop_term.line_text(row)
                        );
                    }
                }
            }

            // 3. StatusView
            {
                let status = StatusView::new(sample_status_report());
                let term = render_view(&status, w, h, &opts);
                assert_no_placeholder_leaks(&term, &format!("StatusView {locale} {w}x{h}"));
                if w >= 80 {
                    let dump = term.screen_text();
                    assert!(
                        dump.contains(status_staged_marker(locale)),
                        "StatusView {locale} {w}x{h}: missing localized section header {:?}:\n{dump}",
                        status_staged_marker(locale)
                    );
                }
            }

            // 4. LogView (both unselected and selected CJK diffstat rows!)
            {
                let mut log = LogView::new_with_locale("main", locale);
                log.append_commit_diff(&sample_diff_with_cjk_path(), None);
                let term = render_view(&log, w, h, &opts);
                assert_no_placeholder_leaks(&term, &format!("LogView unselected {locale} {w}x{h}"));

                for _ in 0..log.line_count() {
                    if log.selected_file().is_some() {
                        break;
                    }
                    log.move_down(1, usize::from(h));
                }
                let sel_term = render_view(&log, w, h, &opts);
                assert_no_placeholder_leaks(
                    &sel_term,
                    &format!("LogView selected {locale} {w}x{h}"),
                );
            }

            // 5. TreeView
            {
                let listing = TreeListing {
                    commit_oid: make_oid(0x22),
                    path: "src".to_string(),
                    parent_path: Some(String::new()),
                    entries: vec![
                        TreeEntry {
                            name: "i18n".to_string(),
                            path: "src/i18n".to_string(),
                            raw_path: None,
                            mode: 0o040_000,
                            kind: TreeEntryKind::Tree,
                            oid: make_oid(0x41),
                            size: None,
                        },
                        TreeEntry {
                            name: "main.rs".to_string(),
                            path: "src/main.rs".to_string(),
                            raw_path: None,
                            mode: 0o100_644,
                            kind: TreeEntryKind::Blob,
                            oid: make_oid(0x42),
                            size: Some(2048),
                        },
                    ],
                };
                let tree = TreeView::new(listing);
                let term = render_view(&tree, w, h, &opts);
                assert_no_placeholder_leaks(&term, &format!("TreeView {locale} {w}x{h}"));
            }

            // 6. BlobView (text and binary)
            {
                let blob_text = BlobContent {
                    path: "src/main.rs".to_string(),
                    oid: make_oid(0x42),
                    size: 42,
                    is_binary: false,
                    lines: vec!["fn main() {}".to_string(), "// 你好".to_string()].into(),
                };
                let blob = BlobView::new(make_oid(0x22), blob_text.clone());
                let term = render_view(&blob, w, h, &opts);
                assert_no_placeholder_leaks(&term, &format!("BlobView text {locale} {w}x{h}"));

                let blob_bin = BlobContent {
                    path: "logo.bin".to_string(),
                    oid: make_oid(0x43),
                    size: 1024,
                    is_binary: true,
                    lines: Vec::new().into(),
                };
                let blob2 = BlobView::new(make_oid(0x22), blob_bin);
                let term2 = render_view(&blob2, w, h, &opts);
                assert_no_placeholder_leaks(&term2, &format!("BlobView binary {locale} {w}x{h}"));

                // 7. BlameView (loaded + loading via from_blob_with_options)
                let blame_res = BlameResult {
                    path: "src/main.rs".to_string(),
                    commit_id: make_oid(0x22),
                    is_binary: false,
                    lines: vec![BlameLine {
                        line_number: 1,
                        commit_id: make_oid(0x22),
                        short_commit_id: Arc::from("22222222"),
                        author: Arc::from("Ada Lovelace"),
                        author_date: Arc::from("2023-11-14"),
                        summary: Arc::from("initial commit"),
                        content: "fn main() {}".to_string(),
                        is_hunk_start: true,
                        parent_commit_id: None,
                        source_path: None,
                        raw_source_path: None,
                        source_line_number: 1,
                    }],
                };
                let blame = BlameView::from_result_with_options(blame_res, &opts);
                let term = render_view(&blame, w, h, &opts);
                assert_no_placeholder_leaks(&term, &format!("BlameView {locale} {w}x{h}"));

                let loading_blame =
                    BlameView::from_blob_with_options(make_oid(0x22), &blob_text, &opts);
                let term2 = render_view(&loading_blame, w, h, &opts);
                assert_no_placeholder_leaks(&term2, &format!("BlameView loading {locale} {w}x{h}"));
            }

            // 8. RefsView
            {
                let refs = RefsView::new(vec![RefEntry {
                    name: "main".to_string(),
                    full_name: "refs/heads/main".to_string(),
                    kind: RefKind::LocalBranch,
                    commit_id: make_oid(0x22),
                    author_time_secs: 1_700_000_000,
                    author_name: "Ada Lovelace".to_string(),
                    summary: "docs: update".to_string(),
                }]);
                let term = render_view(&refs, w, h, &opts);
                assert_no_placeholder_leaks(&term, &format!("RefsView {locale} {w}x{h}"));
            }

            // 9. StashView
            {
                let stash = StashView::new(vec![StashEntry {
                    index: 0,
                    commit_id: make_oid(0x55),
                    time_secs: 1_700_000_000,
                    summary: "WIP on main: wip".to_string(),
                }]);
                let term = render_view(&stash, w, h, &opts);
                assert_no_placeholder_leaks(&term, &format!("StashView {locale} {w}x{h}"));
            }

            // 10. ReflogView
            {
                let reflog = ReflogView::new(
                    "HEAD".to_string(),
                    vec![ReflogEntry {
                        index: 0,
                        old_id: make_oid(0x11),
                        new_id: make_oid(0x22),
                        committer_name: "Ada Lovelace".to_string(),
                        time_secs: 1_700_000_000,
                        message: "commit: initial".to_string(),
                    }],
                );
                let term = render_view(&reflog, w, h, &opts);
                assert_no_placeholder_leaks(&term, &format!("ReflogView {locale} {w}x{h}"));
            }

            // 11. GrepView
            {
                let grep = GrepView::new(
                    "render".to_string(),
                    vec![GrepMatch {
                        path: "src/main.rs".to_string(),
                        raw_path: None,
                        line_num: 10,
                        content: "fn render() {}".to_string(),
                    }],
                );
                let term = render_view(&grep, w, h, &opts);
                assert_no_placeholder_leaks(&term, &format!("GrepView {locale} {w}x{h}"));
            }

            // 12. PagerView
            {
                let pager = PagerView::new(
                    "stdin".to_string(),
                    vec!["line 1".to_string(), "line 2".to_string()],
                );
                let term = render_view(&pager, w, h, &opts);
                assert_no_placeholder_leaks(&term, &format!("PagerView {locale} {w}x{h}"));
            }

            // 13. HelpView
            {
                let help = HelpView::from_keymap_with_locale(&KeymapEngine::default(), locale);
                let term = render_view(&help, w, h, &opts);
                assert_no_placeholder_leaks(&term, &format!("HelpView {locale} {w}x{h}"));
            }
        }
    }
}

#[test]
fn option_menu_renders_language_row_restart_hint_and_override_hint_across_all_locales() {
    let restart_marker = |loc: Locale| match loc {
        Locale::En => "Restart tigrs to apply",
        Locale::ZhCn => "重启 tigrs 后生效",
        Locale::ZhTw => "重新啟動 tigrs 後生效",
        Locale::Es => "Reinicia tigrs para aplicar",
        Locale::Ja => "再起動後に反映",
        Locale::Fr => "Redémarrez tigrs pour appliquer",
        Locale::De => "tigrs neu starten zum Übernehmen",
        Locale::PtBr => "Reinicie o tigrs para aplicar",
    };

    for &locale in Locale::ALL {
        // Case A: Config-sourced locale, user modifies Language -> pending restart hint appears.
        let mut app = AppState::with_engine_and_config_and_locale(
            None,
            None,
            LocaleContext::uniform(locale),
            &[],
        );
        app.views.set_main(MainView::new("main".to_string()));
        let target_lang = if locale == Locale::En {
            Language::ZhCn
        } else {
            Language::En
        };
        app.config.options.language = target_lang;
        app.modal = Some(ModalState::option_menu_for_view_with_locale(
            app.active_view(),
            locale,
        ));
        // Switch to tab 1 (`Theme & UI`) and select Language row (4th row, index 3).
        handle_event_with_dimensions(&key(KeyCode::Char('1')), &mut app, 120, 30);
        if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
            menu.selected = 3;
        }
        for &(w, h) in &[(40, 12), (80, 24), (120, 30)] {
            let mut term = HeadlessTerminal::new(w, h);
            render_active(&app, &mut term, w, h).expect("render OptionMenu");
            assert_no_placeholder_leaks(&term, &format!("OptionMenu restart {locale} {w}x{h}"));
            if w >= 80 {
                let dump = term.screen_text();
                assert!(
                    dump.contains(restart_marker(locale)),
                    "OptionMenu {locale} {w}x{h}: missing restart hint {:?}:\n{dump}",
                    restart_marker(locale)
                );
            }
        }

        // Case B: CLI `--lang` override -> description line shows `--lang` session indicator,
        // and when user also changes `language`, BOTH session override AND restart hint appear
        // without any East Asian Ambiguous `·` separator.
        let mut app_cli = AppState::with_engine_and_config_and_locale(
            None,
            None,
            LocaleContext {
                system: Locale::En,
                active: locale,
                source: LocaleSource::Cli,
                startup_config: Locale::En,
            },
            &[],
        );
        app_cli.views.set_main(MainView::new("main".to_string()));
        app_cli.config.options.language = Language::Fr;
        app_cli.modal = Some(ModalState::option_menu_for_view_with_locale(
            app_cli.active_view(),
            locale,
        ));
        handle_event_with_dimensions(&key(KeyCode::Char('1')), &mut app_cli, 120, 30);
        if let Some(ModalState::OptionMenu(ref mut menu)) = app_cli.modal {
            menu.selected = 3;
        }
        let mut term_cli = HeadlessTerminal::new(160, 30);
        render_active(&app_cli, &mut term_cli, 160, 30).expect("render OptionMenu CLI");
        assert_no_placeholder_leaks(&term_cli, &format!("OptionMenu CLI {locale}"));
        let dump_cli = term_cli.screen_text();
        assert!(
            dump_cli.contains("(--lang)")
                && dump_cli.contains(locale.native_name())
                && dump_cli.contains(restart_marker(locale)),
            "OptionMenu CLI override+pending {locale}: missing combined notice:\n{dump_cli}"
        );
        let desc_line = term_cli.line_text(28);
        assert!(
            desc_line.contains("(--lang)") && desc_line.contains(restart_marker(locale)),
            "OptionMenu description line {locale} dropped override/restart notice: {desc_line:?}"
        );

        // Case C: `TIGRS_LANG` env override -> description line shows `(TIGRS_LANG)`.
        let mut app_env = AppState::with_engine_and_config_and_locale(
            None,
            None,
            LocaleContext {
                system: Locale::En,
                active: locale,
                source: LocaleSource::Env,
                startup_config: Locale::En,
            },
            &[],
        );
        app_env.views.set_main(MainView::new("main".to_string()));
        app_env.modal = Some(ModalState::option_menu_for_view_with_locale(
            app_env.active_view(),
            locale,
        ));
        handle_event_with_dimensions(&key(KeyCode::Char('1')), &mut app_env, 120, 30);
        if let Some(ModalState::OptionMenu(ref mut menu)) = app_env.modal {
            menu.selected = 3;
        }
        let mut term_env = HeadlessTerminal::new(120, 30);
        render_active(&app_env, &mut term_env, 120, 30).expect("render OptionMenu ENV");
        assert_no_placeholder_leaks(&term_env, &format!("OptionMenu ENV {locale}"));
        let dump_env = term_env.screen_text();
        assert!(
            dump_env.contains("(TIGRS_LANG)") && dump_env.contains(locale.native_name()),
            "OptionMenu ENV override {locale}: missing session override hint:\n{dump_env}"
        );
    }
}

#[test]
fn lang_override_never_leaks_into_saved_config_on_save_save_as_reset_or_source() {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("config.toml");
    let save_as_path = dir.path().join("exported.toml");
    let source_path = dir.path().join("sourced.toml");
    std::fs::write(&cfg_path, "[general]\n").expect("write initial config");
    std::fs::write(&source_path, "[general]\nlanguage = \"de\"\n").expect("write sourced config");

    let mut cfg = Config::load_from_file(&cfg_path).expect("load config");
    cfg.loaded_path = Some(cfg_path.clone());

    // Launch under `--lang zh-CN` while config has `language = auto` (system = en).
    let mut app = AppState::with_engine_and_config_and_locale(
        None,
        Some(&cfg),
        LocaleContext {
            system: Locale::En,
            active: Locale::ZhCn,
            source: LocaleSource::Cli,
            startup_config: Locale::En,
        },
        &[],
    );
    app.views.set_main(MainView::new("main".to_string()));
    assert_eq!(app.config.options.language, Language::Auto);
    assert_eq!(app.config.options.locale(), Locale::ZhCn);
    assert_eq!(app.config.options.active_locale_source(), LocaleSource::Cli);

    // Edit an unrelated option (`line-number`) and save (`:save-config`).
    execute_parsed_command(
        &mut app,
        ParsedCommand::Set {
            variable: "line-number".to_string(),
            value: "true".to_string(),
        },
        24,
    );
    execute_parsed_command(
        &mut app,
        ParsedCommand::SaveConfig {
            path: None,
            minimal: true,
        },
        24,
    );
    let saved = std::fs::read_to_string(&cfg_path).expect("read saved config");
    assert!(
        !saved.contains("zh-CN"),
        "CLI --lang override leaked into config.toml:\n{saved}"
    );

    // Save-As to a second file must also not leak `zh-CN`.
    execute_parsed_command(
        &mut app,
        ParsedCommand::SaveConfig {
            path: Some(save_as_path.to_string_lossy().into_owned()),
            minimal: false,
        },
        24,
    );
    let exported = std::fs::read_to_string(&save_as_path).expect("read exported config");
    assert!(
        !exported.contains("zh-CN"),
        "CLI --lang override leaked into Save-As config:\n{exported}"
    );

    // Explicit `:set language = fr` updates the saved setting while keeping session frozen on zh-CN.
    execute_parsed_command(
        &mut app,
        ParsedCommand::Set {
            variable: "language".to_string(),
            value: "fr".to_string(),
        },
        24,
    );
    assert_eq!(app.config.options.language, Language::Fr);
    assert_eq!(app.config.options.locale(), Locale::ZhCn);
    let msg = app.ui.status_message.clone().unwrap_or_default();
    assert!(
        msg.contains("fr") && msg.contains("简体中文"),
        "expected override-aware toast, got: {msg:?}"
    );
    execute_parsed_command(
        &mut app,
        ParsedCommand::SaveConfig {
            path: None,
            minimal: true,
        },
        24,
    );
    // Note: SaveConfig with explicit path updates active config_file_path to `save_as_path`.
    let saved_fr = std::fs::read_to_string(&save_as_path).expect("read config after set language");
    assert!(
        saved_fr.contains("language = \"fr\""),
        "explicit :set language = fr was not persisted:\n{saved_fr}"
    );

    // ResetAll (`R` + `y` in Options menu) resets options.language back to Auto while preserving frozen session locale!
    // Pressing `R` then `Enter` cancels without resetting.
    handle_event_with_dimensions(&key(KeyCode::Char('o')), &mut app, 120, 30);
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut app, 120, 30);
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app, 120, 30);
    assert_eq!(
        app.config.options.language,
        Language::Fr,
        "R then Enter must cancel ResetAll"
    );
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut app, 120, 30);
    handle_event_with_dimensions(&key(KeyCode::Char('y')), &mut app, 120, 30);
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app, 120, 30);
    assert_eq!(app.config.options.language, Language::Auto);
    assert_eq!(app.config.options.locale(), Locale::ZhCn);
    assert_eq!(app.config.options.active_locale_source(), LocaleSource::Cli);

    // `:toggle language` under `TIGRS_LANG=es` steps cleanly Auto -> En without snapping to Es.
    let mut env_app = AppState::with_engine_and_config_and_locale(
        None,
        Some(&cfg),
        LocaleContext {
            system: Locale::En,
            active: Locale::Es,
            source: LocaleSource::Env,
            startup_config: Locale::En,
        },
        &[],
    );
    env_app.views.set_main(MainView::new("main".to_string()));
    execute_parsed_command(
        &mut env_app,
        ParsedCommand::Toggle("language".to_string()),
        24,
    );
    assert_eq!(env_app.config.options.language, Language::En);
    assert_eq!(env_app.config.options.locale(), Locale::Es);
    assert_eq!(
        env_app.config.options.active_locale_source(),
        LocaleSource::Env
    );

    // `:source` loading `language = "de"` in a Config-sourced En session keeps locale frozen on En
    // and appends the restart-to-apply hint.
    let mut cfg_app = AppState::with_engine_and_config_and_locale(
        None,
        Some(&cfg),
        LocaleContext::uniform(Locale::En),
        &[],
    );
    cfg_app.views.set_main(MainView::new("main".to_string()));
    execute_parsed_command(
        &mut cfg_app,
        ParsedCommand::SourceConfig(source_path.to_string_lossy().into_owned()),
        24,
    );
    assert_eq!(cfg_app.config.options.language, Language::De);
    assert_eq!(cfg_app.config.options.locale(), Locale::En);
    let src_msg = cfg_app.ui.status_message.clone().unwrap_or_default();
    assert!(
        src_msg.contains("restart tigrs to apply language"),
        "expected restart hint on :source language change, got: {src_msg:?}"
    );
}

#[test]
fn cli_read_only_override_does_not_leak_into_saved_config_unless_explicitly_edited() {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("config.toml");
    let source_path = dir.path().join("sourced.toml");
    std::fs::write(&cfg_path, "[general]\n").expect("write initial config");
    std::fs::write(&source_path, "[general]\nread_only = false\n").expect("write sourced config");

    // Simulate `tigrs --read-only`: on-disk `read_only` is default (false), CLI override is Some(true).
    let mut cfg = Config::load_from_file(&cfg_path).expect("load config");
    cfg.loaded_path = Some(cfg_path.clone());
    cfg.persisted_read_only = Some(cfg.general.read_only);
    cfg.cli_read_only_override = Some(true);
    cfg.general.read_only = true;

    let mut app = AppState::with_engine_and_config(None, Some(&cfg));
    app.views.set_main(MainView::new("main".to_string()));
    assert!(app.config.options.read_only, "session must be read-only");
    assert!(!app.config.read_only_modified_in_session);

    // Open Options (`o`), toggle an unrelated option via `:set line-number = true`, and save (`p`).
    execute_parsed_command(
        &mut app,
        ParsedCommand::Set {
            variable: "line-number".to_string(),
            value: "true".to_string(),
        },
        24,
    );
    handle_event_with_dimensions(&key(KeyCode::Char('o')), &mut app, 120, 30);
    handle_event_with_dimensions(&key(KeyCode::Char('p')), &mut app, 120, 30);
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app, 120, 30);

    let saved = std::fs::read_to_string(&cfg_path).expect("read config after unrelated save");
    assert!(
        !saved.contains("read_only = true"),
        "CLI --read-only leaked into config.toml after saving unrelated option:\n{saved}"
    );
    assert!(
        app.config.options.read_only,
        "running session must remain read-only after saving"
    );

    // Explicit interactive `:set read-only = true` marks read_only_modified_in_session and DOES persist.
    execute_parsed_command(
        &mut app,
        ParsedCommand::Set {
            variable: "read-only".to_string(),
            value: "true".to_string(),
        },
        24,
    );
    assert!(app.config.read_only_modified_in_session);
    execute_parsed_command(
        &mut app,
        ParsedCommand::SaveConfig {
            path: None,
            minimal: true,
        },
        24,
    );
    let saved_explicit =
        std::fs::read_to_string(&cfg_path).expect("read config after explicit set");
    assert!(
        saved_explicit.contains("read_only = true"),
        "explicit :set read-only = true failed to persist:\n{saved_explicit}"
    );

    // `:source` resets `read_only_modified_in_session` and preserves CLI override in-session
    // while keeping the sourced on-disk `read_only = false` as `persisted_read_only`.
    execute_parsed_command(
        &mut app,
        ParsedCommand::SourceConfig(source_path.to_string_lossy().into_owned()),
        24,
    );
    assert!(!app.config.read_only_modified_in_session);
    assert_eq!(app.config.persisted_read_only, Some(false));
    assert!(app.config.options.read_only);
}

#[test]
fn log_view_long_cjk_and_binary_paths_never_panic_and_preserve_styling() {
    // Regression test for P0 UTF-8 char-boundary panic when diffstat path > 50 cols
    // and binary label is multi-byte CJK ("二进制" / "二進位").
    let long_ascii = "a/very/deeply/nested/directory/structure/exceeding/fifty/columns/archive.bin";
    let long_cjk =
        "中文路径测试目录/更深一层的子目录/非常长的文件名用来超过五十列显示宽度/资源包.bin";
    let diff = CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: make_oid(0x77),
        parent_ids: vec![make_oid(0x66)],
        author_name: Arc::from("Ada Lovelace"),
        author_email: Arc::from("ada@example.org"),
        author_date: "Tue Nov 14 22:13:20 2023 +0000".to_string(),
        committer_name: Arc::from("Ada Lovelace"),
        committer_email: Arc::from("ada@example.org"),
        committer_date: "Tue Nov 14 22:13:20 2023 +0000".to_string(),
        title: Arc::from("test: long binary and text paths"),
        body: None,
        files: vec![
            FileDiff {
                path: long_ascii.to_string(),
                status: FileChangeStatus::Added,
                is_binary: true,
                ..Default::default()
            },
            FileDiff {
                path: long_cjk.to_string(),
                status: FileChangeStatus::Modified,
                is_binary: true,
                ..Default::default()
            },
            FileDiff {
                path: "another/very/long/path/exceeding/fifty/display/columns/source_file.rs"
                    .to_string(),
                status: FileChangeStatus::Modified,
                is_binary: false,
                additions: 5,
                deletions: 2,
                ..Default::default()
            },
        ],
        stats: DiffSummaryStats {
            files_changed: 3,
            insertions: 5,
            deletions: 2,
        },
    };

    for locale in [
        Locale::En,
        Locale::ZhCn,
        Locale::ZhTw,
        Locale::Ja,
        Locale::De,
    ] {
        let opts = options_for_locale(locale);
        let mut log = LogView::new_with_locale("main", locale);
        log.append_commit_diff(&diff, None);
        let term = render_view(&log, 120, 24, &opts);
        let dump = term.screen_text();
        assert_no_placeholder_leaks(&term, &format!("LogView long paths {locale}"));
        assert!(
            dump.contains("archive.bin") && dump.contains("source_file.rs"),
            "LogView {locale} must not truncate long diffstat filenames:\n{dump}"
        );
        assert!(
            dump.contains("+++++--"),
            "LogView {locale} must render diffstat +/- bars for >50-col paths:\n{dump}"
        );
    }
}

#[test]
fn read_only_update_mode_reset_all_and_option_menu_badges_are_consistent() {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("config.toml");
    std::fs::write(&cfg_path, "[general]\nread_only = true\n").expect("write config");

    // 1. `--update-mode` overriding `config.toml` `read_only = true`:
    //    - Saving an unrelated option preserves `read_only = true` on disk.
    //    - OptionMenu header reports `0 unsaved` / `1 custom` (reflecting disk).
    let mut cfg = Config::load_from_file(&cfg_path).expect("load config");
    cfg.loaded_path = Some(cfg_path.clone());
    cfg.persisted_read_only = Some(true);
    cfg.cli_read_only_override = Some(false);
    cfg.general.read_only = false;

    let mut app = AppState::with_engine_and_config(None, Some(&cfg));
    app.views.set_main(MainView::new("main".to_string()));
    assert!(!app.config.options.read_only);
    assert!(app.effective_disk_options().read_only);
    assert_eq!(
        app.effective_disk_options()
            .count_modified_from(&app.config.saved_options_baseline),
        0
    );

    execute_parsed_command(
        &mut app,
        ParsedCommand::Set {
            variable: "line-number".to_string(),
            value: "true".to_string(),
        },
        24,
    );
    execute_parsed_command(
        &mut app,
        ParsedCommand::SaveConfig {
            path: None,
            minimal: true,
        },
        24,
    );
    let saved1 = std::fs::read_to_string(&cfg_path).expect("read after unrelated save");
    assert!(
        saved1.contains("read_only = true"),
        "--update-mode overwrote read_only = true on unrelated save:\n{saved1}"
    );

    // 2. `:set update-mode = true` (and `:set rw = yes`) MUST mark `read_only_modified_in_session`
    //    so Save persists `read_only = false` (removes `read_only = true`).
    execute_parsed_command(
        &mut app,
        ParsedCommand::Set {
            variable: "update-mode".to_string(),
            value: "true".to_string(),
        },
        24,
    );
    assert!(app.config.read_only_modified_in_session);
    assert_eq!(
        app.effective_disk_options()
            .count_modified_from(&app.config.saved_options_baseline),
        1
    );
    execute_parsed_command(
        &mut app,
        ParsedCommand::SaveConfig {
            path: None,
            minimal: true,
        },
        24,
    );
    let saved2 = std::fs::read_to_string(&cfg_path).expect("read after :set update-mode = true");
    assert!(
        !saved2.contains("read_only = true"),
        "explicit :set update-mode = true failed to clear read_only = true:\n{saved2}"
    );

    // 3. Re-create `read_only = true` on disk, launch under `--update-mode`, press `R` (ResetAll)
    //    then `p` (Save) -> MUST reset on-disk `read_only` to default `false`!
    std::fs::write(&cfg_path, "[general]\nread_only = true\n").expect("rewrite config");
    let mut cfg2 = Config::load_from_file(&cfg_path).expect("reload config");
    cfg2.loaded_path = Some(cfg_path.clone());
    cfg2.persisted_read_only = Some(true);
    cfg2.cli_read_only_override = Some(false);
    cfg2.general.read_only = false;
    let mut app2 = AppState::with_engine_and_config(None, Some(&cfg2));
    app2.views.set_main(MainView::new("main".to_string()));
    handle_event_with_dimensions(&key(KeyCode::Char('o')), &mut app2, 120, 30);
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut app2, 120, 30);
    handle_event_with_dimensions(&key(KeyCode::Char('y')), &mut app2, 120, 30);
    assert_eq!(app2.config.persisted_read_only, Some(false));
    handle_event_with_dimensions(&key(KeyCode::Char('p')), &mut app2, 120, 30);
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app2, 120, 30);
    let saved3 = std::fs::read_to_string(&cfg_path).expect("read after ResetAll + Save");
    assert!(
        !saved3.contains("read_only = true"),
        "ResetAll + Save under --update-mode failed to reset persisted read_only = true:\n{saved3}"
    );

    // 4. Under `--read-only` (default disk `read_only = false`), OptionMenu initially shows
    //    `0 custom` / `0 unsaved`, and `:set rw = no` marks `1 unsaved`.
    let mut cfg3 = Config {
        loaded_path: Some(cfg_path),
        persisted_read_only: Some(false),
        cli_read_only_override: Some(true),
        ..Config::default()
    };
    cfg3.general.read_only = true;
    let mut app3 = AppState::with_engine_and_config(None, Some(&cfg3));
    app3.views.set_main(MainView::new("main".to_string()));
    assert_eq!(
        app3.effective_disk_options()
            .count_modified_from(&ViewOptions::default()),
        0,
        "--read-only must not count as a custom disk option"
    );
    execute_parsed_command(
        &mut app3,
        ParsedCommand::Set {
            variable: "rw".to_string(),
            value: "no".to_string(),
        },
        24,
    );
    assert!(app3.config.read_only_modified_in_session);
    assert_eq!(
        app3.effective_disk_options()
            .count_modified_from(&app3.config.saved_options_baseline),
        1,
        "explicit :set rw = no must show 1 unsaved change"
    );
}

#[test]
fn localized_search_keybinding_views_reset_by_id_edit_refusal_and_narrow_banner() {
    // 1. Single-item `r` reset (`reset_by_id`) on Language emits restart & override notices.
    let mut opts_cfg = ViewOptions::default().with_locale_context(LocaleContext {
        system: Locale::En,
        active: Locale::ZhCn,
        source: LocaleSource::Config,
        startup_config: Locale::ZhCn,
    });
    opts_cfg.language = Language::ZhCn;
    let (msg_cfg, _) = opts_cfg.reset_by_id(OptionId::Language);
    assert!(
        msg_cfg.contains(":reset language = auto") && msg_cfg.contains("重启 tigrs 后生效"),
        "single-item reset on Language missing restart notice: {msg_cfg:?}"
    );

    let mut opts_cli = ViewOptions::default().with_locale_context(LocaleContext {
        system: Locale::En,
        active: Locale::Fr,
        source: LocaleSource::Cli,
        startup_config: Locale::En,
    });
    opts_cli.language = Language::De;
    let (msg_cli, _) = opts_cli.reset_by_id(OptionId::Language);
    assert!(
        msg_cli.contains(":reset language = auto") && msg_cli.contains("Français"),
        "single-item reset under CLI override missing override notice: {msg_cli:?}"
    );

    // 2. View::matches_search works with localized text AND English fallback.
    let status = StatusView::new(sample_status_report());
    let pat_zh = SearchPattern::new("要提交的变更", Some(false));
    let pat_en = SearchPattern::new("Changes to be committed", Some(false));
    assert!(status.matches_search(0, &pat_zh, Locale::ZhCn));
    assert!(status.matches_search(0, &pat_en, Locale::ZhCn));

    let blob_text = BlobContent {
        path: "src/main.rs".to_string(),
        oid: make_oid(0x42),
        size: 12,
        is_binary: false,
        lines: vec!["fn main() {}".to_string()].into(),
    };
    let loading_blame = BlameView::from_blob_with_options(
        make_oid(0x22),
        &blob_text,
        &options_for_locale(Locale::De),
    );
    let pat_de_loading = SearchPattern::new("lädt", Some(false));
    assert!(loading_blame.matches_search(0, &pat_de_loading, Locale::De));

    // 3. `:version`, `?` (HelpView), and `:source` preserve startup-frozen locale end-to-end.
    let dir = TempDir::new().expect("tempdir");
    let src_path = dir.path().join("src.toml");
    std::fs::write(&src_path, "[general]\nlanguage = \"en\"\n").expect("write src");
    let mut app = AppState::with_engine_and_config_and_locale(
        None,
        None,
        LocaleContext::uniform(Locale::Fr),
        &[],
    );
    app.views.set_main(MainView::new("main".to_string()));
    execute_parsed_command(&mut app, ParsedCommand::parse("version"), 24);
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("version")),
        ":version should route through localized ShowVersion: {:?}",
        app.ui.status_message
    );
    handle_event_with_dimensions(&key(KeyCode::Char('h')), &mut app, 100, 24);
    let mut help_term = HeadlessTerminal::new(100, 24);
    render_active(&app, &mut help_term, 100, 24).expect("render HelpView via h");
    assert!(
        help_term.screen_text().contains("Référence des raccourcis"),
        "HelpView opened via 'h' must render French catalog:\n{}",
        help_term.screen_text()
    );
    // `:source` while HelpView is open must keep HelpView in frozen French locale!
    execute_parsed_command(
        &mut app,
        ParsedCommand::SourceConfig(src_path.to_string_lossy().into_owned()),
        24,
    );
    let mut help_after = HeadlessTerminal::new(100, 24);
    render_active(&app, &mut help_after, 100, 24).expect("render HelpView after :source");
    assert!(
        help_after
            .screen_text()
            .contains("Référence des raccourcis"),
        "HelpView after :source must stay frozen in French:\n{}",
        help_after.screen_text()
    );

    // 4. MainView loading, empty, spotlight, and relative date across all 8 locales.
    for &loc in Locale::ALL {
        let mut opts = options_for_locale(loc);
        opts.date_format = DateFormat::Relative;

        let loading_main = MainView::new("main".to_string());
        let t_load = render_view(&loading_main, 80, 12, &opts);
        assert_no_placeholder_leaks(&t_load, &format!("MainView loading {loc}"));

        let mut empty_main = MainView::new("main".to_string());
        empty_main.set_finished();
        let t_empty = render_view(&empty_main, 80, 12, &opts);
        assert_no_placeholder_leaks(&t_empty, &format!("MainView empty {loc}"));

        let mut spot_main = MainView::new("main".to_string());
        spot_main.append_commits(sample_commits());
        spot_main.set_finished();
        let t_spot = render_view(&spot_main, 100, 12, &opts);
        assert_no_placeholder_leaks(&t_spot, &format!("MainView relative {loc}"));
    }

    // 5. EditRefusal::message_localized across all variants.
    assert_eq!(
        EditRefusal::NothingToEdit.message_localized(Locale::ZhCn),
        "没有可编辑的内容"
    );
    assert_eq!(
        EditRefusal::Deleted.message_localized(Locale::De),
        "Datei wurde gelöscht."
    );
    assert_eq!(
        EditRefusal::NotAFile.message_localized(Locale::Fr),
        "L'édition n'est prise en charge que pour les fichiers"
    );
    assert!(
        EditRefusal::Unreadable("secret.txt".to_string())
            .message_localized(Locale::Ja)
            .contains("secret.txt")
    );

    // 6. Localized "Binary files differ" and narrow-width banner hint stripping (<100 cols).
    let mut bin_diff = sample_diff_with_cjk_path();
    bin_diff.files.push(FileDiff {
        path: "image.png".to_string(),
        status: FileChangeStatus::Added,
        is_binary: true,
        ..Default::default()
    });
    let zh_opts = options_for_locale(Locale::ZhCn);
    let dv = DiffView::new_with_options(bin_diff, &zh_opts, None);
    let wide_zh = render_view(&dv, 120, 30, &zh_opts);
    let wide_dump = wide_zh.screen_text();
    assert!(
        wide_dump.contains("二进制文件不同"),
        "DiffView must localize Binary files differ in zh-CN:\n{wide_dump}"
    );
    assert!(
        wide_dump.contains("za 折叠  e 编辑  i 详情  y 复制"),
        "DiffView >=100 cols must show localized banner_hints:\n{wide_dump}"
    );
    let narrow_zh = render_view(&dv, 80, 30, &zh_opts);
    let narrow_dump = narrow_zh.screen_text();
    assert!(
        narrow_dump.contains("二进制文件不同"),
        "DiffView narrow must still show localized Binary files differ:\n{narrow_dump}"
    );
    assert!(
        !narrow_dump.contains("za 折叠  e 编辑  i 详情  y 复制"),
        "DiffView <100 cols must strip localized banner_hints:\n{narrow_dump}"
    );
}

#[test]
fn round1_review_regressions_diff_cache_key_menu_height_r_guard_and_line_plurals() {
    // 1. DiffRenderKey includes locale so DiffDocumentCache never returns wrong-locale bodies.
    let key_en =
        DiffRenderKey::from_options(&options_for_locale(Locale::En), ColorProfile::Ansi256);
    let key_zh =
        DiffRenderKey::from_options(&options_for_locale(Locale::ZhCn), ColorProfile::Ansi256);
    assert_ne!(key_en, key_zh);

    // 2. OptionMenuState::panel_height_for_locale and render_panel_lines stay in sync
    //    even when the caller constructs an English-default menu (selected == 0) and
    //    renders against zh-CN options where row 0 is filtered out.
    let mut menu = OptionMenuState::new();
    menu.filter_query = "语言".to_string();
    let zh_opts = options_for_locale(Locale::ZhCn);
    let expected_h = menu.panel_height_for_locale(100, 18, Locale::ZhCn);
    assert_eq!(expected_h, 18, "drawer height stays steady while filtering");
    let lines = menu.render_panel_lines(&zh_opts, &zh_opts, 100, 18);
    assert_eq!(lines.len(), expected_h);
    let mut zh_term = HeadlessTerminal::new(100, expected_h as u16);
    for line in &lines {
        use std::io::Write as _;
        zh_term.write_all(line.as_bytes()).unwrap();
    }
    assert!(
        zh_term.line_text(2).contains("▸") && zh_term.line_text(2).contains("显示语言"),
        "rendered panel must focus Chinese Language row even when selected == 0:\n{}",
        zh_term.screen_text()
    );
    assert!(
        zh_term
            .line_text(expected_h - 2)
            .contains("界面显示语言 (重启 tigrs 后生效)"),
        "description bar must match visible Language row rather than hidden row 0:\n{}",
        zh_term.screen_text()
    );
    // Tiny terminal compact fallback (`width < 30` or `height < 8`) never panics across locales.
    for &loc in Locale::ALL {
        let mut m = OptionMenuState::for_view_with_locale(None, loc);
        m.filter_query = "diff".to_string();
        assert_eq!(m.panel_height_for_locale(15, 5, loc), 1);
        let loc_opts = options_for_locale(loc);
        let compact_lines = m.render_panel_lines(&loc_opts, &loc_opts, 15, 5);
        assert_eq!(compact_lines.len(), 1);
    }

    // 3. Pressing 'r' in OptionMenu when filtered list is empty must be a no-op (must NOT reset hidden selection).
    let mut cfg = Config::default();
    cfg.general.language = Language::De;
    let mut app = AppState::with_engine_and_config_and_locale(
        None,
        Some(&cfg),
        LocaleContext::uniform(Locale::ZhCn),
        &[],
    );
    app.views.set_main(MainView::new("main".to_string()));
    let mut empty_menu = OptionMenuState::for_view_with_locale(None, Locale::ZhCn);
    // Point hidden `selected` at `OptionId::Language` while the filter hides every row.
    empty_menu.selected = 3;
    empty_menu.filter_query = "zzzz_no_option_matches_this_query".to_string();
    empty_menu.mode = tigrs_ui::options::OptionMenuMode::Browse;
    assert!(empty_menu.visible_indices().is_empty());
    app.modal = Some(ModalState::OptionMenu(empty_menu));
    handle_event_with_dimensions(&key(KeyCode::Char('r')), &mut app, 100, 24);
    assert_eq!(
        app.config.options.language,
        Language::De,
        "'r' on empty filtered OptionMenu must not reset hidden Language option"
    );

    // 4. BlobView and BlameView pluralize 1-line vs 2-line titles across English, German, and French (0/1 singular).
    let make_blob = |n: usize| BlobContent {
        path: "one.rs".to_string(),
        oid: make_oid(0x55),
        size: n * 10,
        is_binary: false,
        lines: (0..n)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .into(),
    };
    for (loc, blob_one, blob_two, blame_one, blame_two) in [
        (Locale::En, "1 line (", "2 lines (", "1 line", "2 lines"),
        (Locale::De, "1 Zeile (", "2 Zeilen (", "1 Zeile", "2 Zeilen"),
        (Locale::Fr, "1 ligne (", "2 lignes (", "1 ligne", "2 lignes"),
        (Locale::Es, "1 línea (", "2 líneas (", "1 línea", "2 líneas"),
        (
            Locale::PtBr,
            "1 linha (",
            "2 linhas (",
            "1 linha",
            "2 linhas",
        ),
    ] {
        let opts = options_for_locale(loc);
        let b1 = BlobView::new_with_options(make_oid(0x22), make_blob(1), &opts);
        let b2 = BlobView::new_with_options(make_oid(0x22), make_blob(2), &opts);
        assert!(
            render_view(&b1, 100, 10, &opts)
                .line_text(0)
                .contains(blob_one)
        );
        assert!(
            render_view(&b2, 100, 10, &opts)
                .line_text(0)
                .contains(blob_two)
        );

        let bl1 = BlameView::from_blob_with_options(make_oid(0x22), &make_blob(1), &opts);
        let bl2 = BlameView::from_blob_with_options(make_oid(0x22), &make_blob(2), &opts);
        let t1 = render_view(&bl1, 100, 10, &opts).line_text(0);
        let t2 = render_view(&bl2, 100, 10, &opts).line_text(0);
        assert!(
            t1.contains(blame_one) && !t1.contains(blame_two),
            "{loc}: {t1}"
        );
        assert!(t2.contains(blame_two), "{loc}: {t2}");
    }
    // French 0-line blob uses singular "0 ligne"
    let fr_opts = options_for_locale(Locale::Fr);
    let b0 = BlobView::new_with_options(make_oid(0x22), make_blob(0), &fr_opts);
    assert!(
        render_view(&b0, 100, 10, &fr_opts)
            .line_text(0)
            .contains("0 ligne (")
    );
}

#[test]
fn round2_review_regressions_capabilities_isolation_worktree_section_diffs_and_filter_ux() {
    use std::process::Command;
    use tigrs_core::LineGraphics;
    use tigrs_git::GitEngine;
    use tigrs_ui::options::MenuAction;

    // 1. Ephemeral `with_capabilities` ASCII downgrade does not show false unsaved or leak to disk.
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("cap_test.toml");
    let cfg = Config {
        loaded_path: Some(cfg_path.clone()),
        ..Config::default()
    };
    let mut app = AppState::with_engine_and_config_and_locale(
        None,
        Some(&cfg),
        LocaleContext::uniform(Locale::En),
        &[],
    );
    app.views.set_main(MainView::new("main".to_string()));
    let ascii_caps = TerminalCapabilities {
        supports_unicode_box: false,
        ..TerminalCapabilities::default()
    };
    app.apply_terminal_capabilities(ascii_caps);
    assert_eq!(app.config.options.line_graphics, LineGraphics::Ascii);
    assert_eq!(
        app.effective_disk_options().line_graphics,
        LineGraphics::Utf8
    );
    assert_eq!(
        app.effective_disk_options()
            .count_modified_from(&app.config.saved_options_baseline),
        0,
        "ephemeral ASCII capability downgrade must not show false unsaved options"
    );

    // Save an unrelated option -> `line_graphics = "ascii"` must NOT leak into config.toml.
    app.toggle_option("id");
    app.save_config_to_toml(None, true);
    let saved = std::fs::read_to_string(&cfg_path).expect("read saved config");
    assert!(saved.contains("id = true"));
    assert!(
        !saved.contains("line_graphics = \"ascii\""),
        "capability downgrade leaked line_graphics = ascii:\n{saved}"
    );

    // Explicitly setting `line-graphics = ascii` DOES persist, and `ResetAll` resets disk back to default.
    execute_parsed_command(
        &mut app,
        ParsedCommand::Set {
            variable: "line-graphics".to_string(),
            value: "ascii".to_string(),
        },
        24,
    );
    app.save_config_to_toml(None, true);
    let saved_explicit = std::fs::read_to_string(&cfg_path).expect("read explicit ascii");
    assert!(saved_explicit.contains("line_graphics = \"ascii\""));

    app.apply_menu_action(MenuAction::ResetAll);
    assert_eq!(
        app.config.options.line_graphics,
        LineGraphics::Ascii,
        "live runtime option stays clamped to ASCII on non-Unicode terminal"
    );
    assert_eq!(
        app.effective_disk_options().line_graphics,
        LineGraphics::Utf8,
        "ResetAll resets persisted line_graphics to default Utf8"
    );
    app.save_config_to_toml(None, true);
    let saved_reset = std::fs::read_to_string(&cfg_path).expect("read reset config");
    assert!(
        !saved_reset.contains("line_graphics = \"ascii\""),
        "ResetAll + Save must clear persisted line_graphics = ascii:\n{saved_reset}"
    );

    // 2. `:source` surfaces `cfg.startup_warnings` (e.g. invalid `general.language`).
    let bad_src = dir.path().join("bad_lang.toml");
    std::fs::write(&bad_src, "[general]\nlanguage = \"klingon\"\n").expect("write bad src");
    execute_parsed_command(
        &mut app,
        ParsedCommand::SourceConfig(bad_src.to_string_lossy().into_owned()),
        24,
    );
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("klingon")),
        ":source must surface invalid language warning, got: {:?}",
        app.ui.status_message
    );

    // 3. Multi-file `UnstagedSection` diff: `Enter` opens LIVE worktree blob (not stale HEAD),
    //    `+` expands hidden context from worktree, and real commit titled `"Unstaged changes"`
    //    does NOT collide with the MainView `Unstaged` working-tree row.
    let repo_dir = TempDir::new().expect("temp repo");
    let rp = repo_dir.path();
    let run_git = |args: &[&str]| {
        let st = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(rp)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    };
    run_git(&["init", "-b", "main"]);
    let orig_lines: Vec<String> = (1..=20).map(|i| format!("orig line {i}")).collect();
    std::fs::write(rp.join("alpha.txt"), format!("{}\n", orig_lines.join("\n"))).expect("alpha");
    std::fs::write(rp.join("beta.txt"), format!("{}\n", orig_lines.join("\n"))).expect("beta");
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "Unstaged changes"]);

    // Edit line 18 in both files so lines 1..14 are outside default -U3 context.
    let mut mod_a = orig_lines.clone();
    mod_a[17] = "WORKTREE_ALPHA_SENTINEL".to_string();
    std::fs::write(rp.join("alpha.txt"), format!("{}\n", mod_a.join("\n"))).expect("mod alpha");
    let mut mod_b = orig_lines;
    mod_b[17] = "WORKTREE_BETA_SENTINEL".to_string();
    std::fs::write(rp.join("beta.txt"), format!("{}\n", mod_b.join("\n"))).expect("mod beta");

    let engine = GitEngine::open(Some(rp)).expect("open engine");
    let head_oid = engine.head_commit_id().expect("head");
    let head_diff = engine.compute_commit_diff(head_oid).expect("head diff");
    let (_cancel_src, token) = tigrs_core::cancel::CancellationToken::new();
    let report = engine.load_status(&token).expect("status");

    let mut repo_app = AppState::with_engine_and_config_and_locale(
        Some(engine.clone()),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    let mut mv = MainView::new("main".to_string());
    mv.set_changes(vec![ChangesRow::new(ChangesKind::Unstaged, 2)]);
    mv.set_finished();
    repo_app.views.open_main(mv);
    repo_app.tasks.changes_report = Some(report.clone());
    // Pre-open the real commit titled literally `"Unstaged changes"` in DiffView.
    let commit_dv = repo_app.create_diff_view(head_diff);
    assert_eq!(commit_dv.title(), "Unstaged changes");
    assert_eq!(commit_dv.diff().synthetic_kind, None);
    repo_app.views.set_diff(commit_dv);
    // Focus MainView (in split mode alongside the pre-opened commit DiffView).
    repo_app.push_view(tigrs_ui::ViewKind::Main);

    // Pressing Enter on the MainView `Unstaged` row MUST open the synthetic section diff, NOT keep the commit!
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut repo_app, 100, 24);
    {
        let dv = repo_app.views.diff().expect("diff view open");
        assert_eq!(
            dv.diff().synthetic_kind,
            Some(SyntheticDiffKind::UnstagedSection),
            "MainView Unstaged row must not collide with real commit titled 'Unstaged changes'"
        );
        assert!(dv.is_worktree_backed());
        assert!(dv.worktree_fallback_path().is_some());
    }

    // Move cursor to the second file's modified line (`WORKTREE_BETA_SENTINEL`) and press `+` to expand context.
    if let Some(dv) = repo_app.views.diff_mut() {
        for idx in 0..dv.line_count() {
            dv.set_cursor(idx, 24);
            if dv
                .selected_file_and_lineno()
                .is_some_and(|(f, _)| f.path == "beta.txt")
            {
                // Walk down to the added line inside beta.txt's hunk.
                let target_idx = (idx..dv.line_count()).find(|&i| {
                    dv.set_cursor(i, 24);
                    dv.selected_file_and_lineno()
                        .is_some_and(|(f, ln)| f.path == "beta.txt" && ln >= 18)
                });
                if let Some(ti) = target_idx {
                    dv.set_cursor(ti, 24);
                }
                break;
            }
        }
    }
    let lines_before_expand = repo_app.views.diff().expect("dv").line_count();
    handle_event_with_dimensions(&key(KeyCode::Char('+')), &mut repo_app, 100, 24);
    let lines_after_expand = repo_app.views.diff().expect("dv").line_count();
    assert!(
        lines_after_expand > lines_before_expand,
        "expanding hunk context on multi-file UnstagedSection diff failed ({lines_before_expand} -> {lines_after_expand})"
    );

    // Now press Enter on beta.txt's unstaged line -> must open BlobView containing live worktree sentinel!
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut repo_app, 100, 24);
    let blob_view = repo_app
        .views
        .blob()
        .expect("Enter on UnstagedSection line must open BlobView");
    let blob_screen = render_view(blob_view, 100, 30, &repo_app.config.options).screen_text();
    assert!(
        blob_screen.contains("WORKTREE_BETA_SENTINEL"),
        "BlobView opened from UnstagedSection showed stale HEAD instead of live worktree:\n{blob_screen}"
    );

    // 4. OptionMenu empty-filter description stays blank, Backspace outside search is a no-op,
    //    and compact 1-line mode reflects the active filter query.
    let mut zmenu = OptionMenuState::for_view_with_locale(None, Locale::En);
    zmenu.filter_query = "zzz_nomatch".to_string();
    zmenu.mode = tigrs_ui::options::OptionMenuMode::Browse;
    let defaults = ViewOptions::default();
    let panel_txt = zmenu
        .render_panel_lines(&defaults, &defaults, 100, 12)
        .join("\n");
    assert!(
        !panel_txt.contains(":set "),
        "empty-filter footer must not display stale hidden item `:set` inspector:\n{panel_txt}"
    );
    assert!(
        zmenu.render_line(80).contains("zzz_nomatch"),
        "compact OptionMenu fallback must surface active filter query"
    );
    let mut modal_app = AppState::with_engine_and_config(None, None);
    modal_app.views.set_main(MainView::new("main".to_string()));
    modal_app.modal = Some(ModalState::OptionMenu(zmenu));
    handle_event_with_dimensions(&key(KeyCode::Backspace), &mut modal_app, 100, 24);
    if let Some(ModalState::OptionMenu(ref m)) = modal_app.modal {
        assert_eq!(
            m.filter_query, "zzz_nomatch",
            "Backspace outside Search mode must be a no-op"
        );
    } else {
        panic!("OptionMenu modal closed unexpectedly on Backspace");
    }
}

#[test]
fn round3_review_regressions_multi_file_worktree_deleted_wrap_sticky_and_line_graphics() {
    use std::process::Command;
    use tigrs_core::LineGraphics;
    use tigrs_git::GitEngine;
    use tigrs_ui::DiffPresentation;
    use tigrs_ui::options::MenuAction;

    let make_repo = |dir: &std::path::Path| {
        let st = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(dir)
            .args(["init", "-b", "main"])
            .status()
            .expect("git");
        assert!(st.success());
    };
    let run_git_ok = |dir: &std::path::Path, args: &[&str]| {
        let st = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    };

    // 1. Multi-file `UntrackedSection` + `diff_context = full`:
    //    `a.txt` (20 lines) and `b.txt` (5 lines sharing line 1) must NEVER cross-contaminate
    //    via `ObjectId::null()` blob caching!
    let untr_dir = TempDir::new().expect("untracked repo");
    make_repo(untr_dir.path());
    std::fs::write(untr_dir.path().join("README.md"), "base\n").expect("readme");
    run_git_ok(untr_dir.path(), &["add", "."]);
    run_git_ok(untr_dir.path(), &["commit", "-m", "init"]);

    let mut a_lines = vec!["SHARED_FIRST_LINE".to_string()];
    a_lines.extend((2..=20).map(|i| format!("A_ONLY_LINE_{i}")));
    std::fs::write(
        untr_dir.path().join("a.txt"),
        format!("{}\n", a_lines.join("\n")),
    )
    .expect("a.txt");
    let mut b_lines = vec!["SHARED_FIRST_LINE".to_string()];
    b_lines.extend((2..=5).map(|i| format!("B_ONLY_LINE_{i}")));
    std::fs::write(
        untr_dir.path().join("b.txt"),
        format!("{}\n", b_lines.join("\n")),
    )
    .expect("b.txt");

    let untr_engine = GitEngine::open(Some(untr_dir.path())).expect("open untracked engine");
    let (_cs1, tok1) = tigrs_core::cancel::CancellationToken::new();
    let untr_report = untr_engine.load_status(&tok1).expect("untracked status");
    let untr_diff = untr_engine
        .compute_status_section_diff(StatusSection::Untracked, &untr_report.untracked)
        .expect("untracked section diff");
    assert_eq!(
        untr_diff.synthetic_kind,
        Some(SyntheticDiffKind::UntrackedSection)
    );
    assert_eq!(untr_diff.files.len(), 2);

    let mut untr_app = AppState::with_engine_and_config_and_locale(
        Some(untr_engine),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    untr_app.config.options.diff_context = 100;
    let untr_dv = untr_app.create_diff_view(untr_diff);
    let rendered_untr = render_view(&untr_dv, 120, 80, &untr_app.config.options).screen_text();
    assert!(
        rendered_untr.contains("A_ONLY_LINE_20") && rendered_untr.contains("B_ONLY_LINE_5"),
        "both untracked files should render their own contents:\n{rendered_untr}"
    );
    // Split rendered screen at `b.txt` file header (after `a.txt` body) and verify `A_ONLY_LINE_`
    // does NOT appear under `b.txt`.
    let a_end = rendered_untr
        .find("A_ONLY_LINE_20")
        .expect("a.txt body must render");
    let b_rel = rendered_untr[a_end..]
        .find("b.txt")
        .expect("b.txt header must follow a.txt body");
    let after_b = &rendered_untr[a_end + b_rel..];
    assert!(
        after_b.contains("B_ONLY_LINE_5"),
        "b.txt section must render its own lines:\n{after_b}"
    );
    assert!(
        !after_b.contains("A_ONLY_LINE_"),
        "b.txt section was contaminated by a.txt's cached worktree lines:\n{after_b}"
    );

    // 2. Multi-file `UnmergedSection` merge conflict + `+` hunk expansion on second file `c2.txt`:
    //    expanding `c2.txt` MUST load `c2.txt`'s own worktree lines (NOT `c1.txt`'s!).
    let merge_dir = TempDir::new().expect("merge repo");
    make_repo(merge_dir.path());
    let c1_base: Vec<String> = (1..=20).map(|i| format!("C1_CTX_LINE_{i}")).collect();
    let c2_base: Vec<String> = (1..=20).map(|i| format!("C2_CTX_LINE_{i}")).collect();
    std::fs::write(
        merge_dir.path().join("c1.txt"),
        format!("{}\n", c1_base.join("\n")),
    )
    .expect("c1 base");
    std::fs::write(
        merge_dir.path().join("c2.txt"),
        format!("{}\n", c2_base.join("\n")),
    )
    .expect("c2 base");
    run_git_ok(merge_dir.path(), &["add", "."]);
    run_git_ok(merge_dir.path(), &["commit", "-m", "base"]);

    run_git_ok(merge_dir.path(), &["checkout", "-b", "branch-b"]);
    let mut c1_b = c1_base.clone();
    c1_b[17] = "C1_BRANCH_B".to_string();
    let mut c2_b = c2_base.clone();
    c2_b[17] = "C2_BRANCH_B".to_string();
    std::fs::write(
        merge_dir.path().join("c1.txt"),
        format!("{}\n", c1_b.join("\n")),
    )
    .expect("c1 b");
    std::fs::write(
        merge_dir.path().join("c2.txt"),
        format!("{}\n", c2_b.join("\n")),
    )
    .expect("c2 b");
    run_git_ok(merge_dir.path(), &["commit", "-am", "branch b"]);

    run_git_ok(merge_dir.path(), &["checkout", "main"]);
    let mut c1_m = c1_base;
    c1_m[17] = "C1_MAIN".to_string();
    let mut c2_m = c2_base;
    c2_m[17] = "C2_MAIN".to_string();
    std::fs::write(
        merge_dir.path().join("c1.txt"),
        format!("{}\n", c1_m.join("\n")),
    )
    .expect("c1 m");
    std::fs::write(
        merge_dir.path().join("c2.txt"),
        format!("{}\n", c2_m.join("\n")),
    )
    .expect("c2 m");
    run_git_ok(merge_dir.path(), &["commit", "-am", "main"]);

    // Intentionally trigger merge conflict (expected non-zero exit).
    let merge_st = Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.com")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.com")
        .current_dir(merge_dir.path())
        .args(["merge", "branch-b"])
        .status()
        .expect("git merge");
    assert!(!merge_st.success(), "expected merge conflict");

    let merge_engine = GitEngine::open(Some(merge_dir.path())).expect("open merge engine");
    let (_cs2, tok2) = tigrs_core::cancel::CancellationToken::new();
    let merge_report = merge_engine.load_status(&tok2).expect("merge status");
    let merge_diff = merge_engine
        .compute_status_section_diff(StatusSection::Unmerged, &merge_report.unmerged)
        .expect("unmerged section diff");
    assert_eq!(
        merge_diff.synthetic_kind,
        Some(SyntheticDiffKind::UnmergedSection)
    );
    assert_eq!(merge_diff.files.len(), 2);

    let mut merge_app = AppState::with_engine_and_config_and_locale(
        Some(merge_engine),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    let merge_dv = merge_app.create_diff_view(merge_diff);
    merge_app.views.set_diff(merge_dv);
    merge_app.push_view(tigrs_ui::ViewKind::Diff);

    // Move cursor into `c2.txt` and expand its hunk with `+`.
    if let Some(dv) = merge_app.views.diff_mut() {
        for i in 0..dv.line_count() {
            dv.set_cursor(i, 24);
            if dv
                .selected_file_and_lineno()
                .is_some_and(|(f, ln)| f.path == "c2.txt" && ln >= 15)
            {
                break;
            }
        }
    }
    let lines_before = merge_app.views.diff().expect("dv").line_count();
    handle_event_with_dimensions(&key(KeyCode::Char('+')), &mut merge_app, 120, 40);
    let lines_after = merge_app.views.diff().expect("dv").line_count();
    assert!(
        lines_after > lines_before,
        "expanding hunk in c2.txt of UnmergedSection must add lines ({lines_before} -> {lines_after})"
    );
    if let Some(dv) = merge_app.views.diff_mut() {
        dv.set_cursor(0, 90);
    }
    let merge_dump = render_view(
        merge_app.views.diff().expect("dv"),
        120,
        90,
        &merge_app.config.options,
    )
    .screen_text();
    let c1_end = merge_dump
        .find("C1_BRANCH_B")
        .expect("c1.txt conflict body must render");
    let c2_rel = merge_dump[c1_end..]
        .find("c2.txt")
        .expect("c2.txt file header must follow c1.txt");
    let c2_slice = &merge_dump[c1_end + c2_rel..];
    assert!(
        c2_slice.contains("C2_CTX_LINE_1\n") || c2_slice.contains("C2_CTX_LINE_1 "),
        "expanded c2.txt hunk should splice c2.txt's own context lines (including line 1):\n{c2_slice}"
    );
    assert!(
        !c2_slice.contains("C1_CTX_LINE_"),
        "expanded c2.txt hunk was polluted by c1.txt's lines:\n{c2_slice}"
    );

    // 3. Deleted file + emptied Modified file in `UnstagedSection` with `diff_context = full`:
    //    must NEVER splice phantom context lines; `Enter` on Deleted opens `old_id` blob cleanly.
    let del_dir = TempDir::new().expect("deleted repo");
    make_repo(del_dir.path());
    let kept: Vec<String> = (1..=10).map(|i| format!("DEL_OLD_LINE_{i}")).collect();
    std::fs::write(
        del_dir.path().join("removed.txt"),
        format!("{}\n", kept.join("\n")),
    )
    .expect("removed");
    std::fs::write(
        del_dir.path().join("emptied.txt"),
        "EMPTIED_OLD_1\nEMPTIED_OLD_2\n",
    )
    .expect("emptied");
    run_git_ok(del_dir.path(), &["add", "."]);
    run_git_ok(del_dir.path(), &["commit", "-m", "initial"]);

    std::fs::remove_file(del_dir.path().join("removed.txt")).expect("rm removed");
    std::fs::write(del_dir.path().join("emptied.txt"), "").expect("truncate emptied");

    let del_engine = GitEngine::open(Some(del_dir.path())).expect("open del engine");
    let (_cs3, tok3) = tigrs_core::cancel::CancellationToken::new();
    let del_report = del_engine.load_status(&tok3).expect("del status");
    let del_diff = del_engine
        .compute_status_section_diff(StatusSection::Unstaged, &del_report.unstaged)
        .expect("del unstaged diff");
    let mut del_app = AppState::with_engine_and_config_and_locale(
        Some(del_engine),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    del_app.config.options.diff_context = 100;
    let del_dv = del_app.create_diff_view(del_diff);
    let del_dump = render_view(&del_dv, 120, 40, &del_app.config.options).screen_text();
    // Every `DEL_OLD_LINE_` must appear with `-` prefix (never as a spliced context line).
    for line in del_dump.lines() {
        if line.contains("DEL_OLD_LINE_") {
            assert!(
                line.contains('-'),
                "deleted file line rendered as phantom context instead of removal: {line:?}"
            );
        }
    }
    del_app.views.set_diff(del_dv);
    del_app.push_view(tigrs_ui::ViewKind::Diff);
    if let Some(dv) = del_app.views.diff_mut() {
        for i in 0..dv.line_count() {
            dv.set_cursor(i, 24);
            if dv
                .selected_file_and_lineno()
                .is_some_and(|(f, _)| f.path == "removed.txt")
            {
                break;
            }
        }
    }
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut del_app, 100, 24);
    let del_blob = del_app
        .views
        .blob()
        .expect("Enter on Deleted file in UnstagedSection must open old_id BlobView");
    let del_blob_dump = render_view(del_blob, 100, 20, &del_app.config.options).screen_text();
    assert!(
        del_blob_dump.contains("DEL_OLD_LINE_1"),
        "BlobView for Deleted file should display old blob contents:\n{del_blob_dump}"
    );

    // 4. `wrap_lines = true` + `diff_sticky_header = true`:
    //    when cursor sits on a long wrapped line that shifts `effective_top_row` forward to row 1,
    //    the sticky header MUST NOT paint over the selected cursor line!
    let mut wrap_diff = CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: make_oid(0x99),
        parent_ids: vec![make_oid(0x88)],
        author_name: Arc::from("Ada Lovelace"),
        author_email: Arc::from("ada@example.org"),
        author_date: "Tue Nov 14 22:13:20 2023 +0000".to_string(),
        committer_name: Arc::from("Ada Lovelace"),
        committer_email: Arc::from("ada@example.org"),
        committer_date: "Tue Nov 14 22:13:20 2023 +0000".to_string(),
        title: Arc::from("wrap sticky header test"),
        body: None,
        files: vec![FileDiff {
            path: "src/wrapped_sticky.rs".to_string(),
            status: FileChangeStatus::Modified,
            additions: 1,
            deletions: 0,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 5,
                new_start: 1,
                new_len: 6,
                func_context: None,
                raw_lines: Vec::new(),
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "short line 1".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "short line 2".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "short line 3".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: format!("WRAP_CURSOR_SENTINEL_{}", "X".repeat(260)),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "short line 5".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "short line 6".to_string(),
                        no_newline_at_eof: false,
                    },
                ],
            }],
            ..Default::default()
        }],
        stats: DiffSummaryStats {
            files_changed: 1,
            insertions: 1,
            deletions: 0,
        },
    };
    let mut wrap_opts = options_for_locale(Locale::En);
    wrap_opts.wrap_lines = true;
    wrap_opts.diff_sticky_header = true;
    wrap_opts.diff_presentation = DiffPresentation::Fancy;
    let mut wrap_dv = DiffView::new_with_options(wrap_diff.clone(), &wrap_opts, None);
    // Select the long wrapped `WRAP_CURSOR_SENTINEL_...` line and render in a tight 50x8 viewport
    // where wrapping pushes `effective_top_row` directly onto the cursor line!
    let sentinel_row = (0..wrap_dv.line_count())
        .find(|&i| {
            wrap_dv.set_cursor(i, 6);
            wrap_dv
                .selected_file_and_lineno()
                .is_some_and(|(_, ln)| ln == 4)
        })
        .expect("find sentinel row");
    wrap_dv.set_cursor(sentinel_row, 6);
    let wrap_term = render_view(&wrap_dv, 50, 8, &wrap_opts);
    let row1 = wrap_term.line_text(1);
    assert!(
        row1.contains("WRAP_CURSOR_SENTINEL"),
        "sticky header overwrote wrapped cursor line on row 1! row1={row1:?}\n{}",
        wrap_term.screen_text()
    );

    // 5. Toggling `line-graphics = ascii` while a `DiffPresentation::Fancy` DiffView is open
    //    immediately refreshes the open DiffView and replaces `─` dividers with ASCII `-`.
    wrap_diff.files[0].hunks[0].lines[3].content = "short added line".to_string();
    let mut lg_app = AppState::with_engine_and_config_and_locale(
        None,
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    lg_app.config.options.diff_presentation = DiffPresentation::Fancy;
    lg_app.config.options.line_graphics = LineGraphics::Utf8;
    let lg_dv = lg_app.create_diff_view(wrap_diff);
    lg_app.views.set_diff(lg_dv);
    lg_app.push_view(tigrs_ui::ViewKind::Diff);
    let before_ascii = render_view(
        lg_app.views.diff().expect("dv"),
        100,
        24,
        &lg_app.config.options,
    )
    .screen_text();
    assert!(
        before_ascii.contains('─'),
        "Fancy UTF-8 DiffView should render Unicode horizontal divider:\n{before_ascii}"
    );
    execute_parsed_command(
        &mut lg_app,
        ParsedCommand::Set {
            variable: "line-graphics".to_string(),
            value: "ascii".to_string(),
        },
        24,
    );
    let after_ascii = render_view(
        lg_app.views.diff().expect("dv"),
        100,
        24,
        &lg_app.config.options,
    )
    .screen_text();
    assert!(
        !after_ascii.contains('─'),
        "After :set line-graphics = ascii, open Fancy DiffView must immediately drop U+2500 box chars:\n{after_ascii}"
    );

    // 6. Single-item `MenuAction::Reset(OptionId::LineGraphics)` on non-Unicode terminal keeps live
    //    rendering clamped to ASCII while resetting persisted disk preference back to `Utf8`;
    //    whitespace-only OptionMenu filter closes cleanly on Esc.
    let mut cap_app = AppState::with_engine_and_config_and_locale(
        None,
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    cap_app.views.set_main(MainView::new("main".to_string()));
    cap_app.apply_terminal_capabilities(TerminalCapabilities {
        supports_unicode_box: false,
        ..TerminalCapabilities::default()
    });
    execute_parsed_command(
        &mut cap_app,
        ParsedCommand::Set {
            variable: "line-graphics".to_string(),
            value: "ascii".to_string(),
        },
        24,
    );
    assert_eq!(
        cap_app.effective_disk_options().line_graphics,
        LineGraphics::Ascii
    );
    cap_app.apply_menu_action(MenuAction::Reset(OptionId::LineGraphics));
    assert_eq!(cap_app.config.options.line_graphics, LineGraphics::Ascii);
    assert_eq!(
        cap_app.effective_disk_options().line_graphics,
        LineGraphics::Utf8,
        "single-item reset of LineGraphics must reset persisted preference to Utf8 while keeping ASCII clamp"
    );

    let mut ws_menu = OptionMenuState::for_view_with_locale(None, Locale::En);
    ws_menu.filter_query = "   ".to_string();
    ws_menu.mode = tigrs_ui::options::OptionMenuMode::Browse;
    cap_app.modal = Some(ModalState::OptionMenu(ws_menu));
    handle_event_with_dimensions(&key(KeyCode::Esc), &mut cap_app, 100, 24);
    assert!(
        cap_app.modal.is_none(),
        "Esc on OptionMenu with whitespace-only filter_query must close the modal cleanly"
    );
}

#[test]
fn round4_review_regressions_narrow_sbs_context_spliced_target_wrap_sticky_and_refresh() {
    use std::process::Command;
    use tigrs_git::GitEngine;
    use tigrs_ui::view::SelectedFileTarget;
    use tigrs_ui::{DIFF_CONTEXT_FULL, DiffLayout, DiffPresentation};

    let run_git_ok = |dir: &std::path::Path, args: &[&str]| {
        let st = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    };

    let dir = TempDir::new().expect("temp repo");
    let rp = dir.path();
    run_git_ok(rp, &["init", "-b", "main"]);
    let base_lines: Vec<String> = (1..=22).map(|i| format!("CTX_BASE_LINE_{i:02}")).collect();
    std::fs::write(rp.join("demo.txt"), format!("{}\n", base_lines.join("\n"))).expect("base");
    run_git_ok(rp, &["add", "."]);
    run_git_ok(rp, &["commit", "-m", "initial"]);

    // Commit modifying only line 20 so lines 1..16 lie outside default `-U3` context.
    let mut c2_lines = base_lines.clone();
    c2_lines[19] = "COMMIT2_LINE_20_EDITED".to_string();
    std::fs::write(rp.join("demo.txt"), format!("{}\n", c2_lines.join("\n"))).expect("commit2");
    run_git_ok(rp, &["commit", "-am", "edit line 20"]);

    let engine = GitEngine::open(Some(rp)).expect("open engine");
    let head_oid = engine.head_commit_id().expect("head");
    let commit_diff = engine.compute_commit_diff(head_oid).expect("commit diff");

    // 1. Narrow SideBySide fallback (`w = 70 < side_by_side_min_width = 80`) MUST preserve
    //    `diff_context = full` across (a) `refresh_diff_view` (3 -> full), (b) fresh
    //    `create_diff_view`, and (c) `diff_document_cache` hits, AND cursor steps across spliced lines!
    let mut app = AppState::with_engine_and_config_and_locale(
        Some(engine.clone()),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    app.config.options.diff_layout = DiffLayout::SideBySide;
    app.config.options.diff_context = 3;
    let initial_dv = app.create_diff_view(commit_diff.clone());
    app.views.set_diff(initial_dv);
    app.push_view(tigrs_ui::ViewKind::Diff);

    // Raise diff_context from 3 -> FULL via `:set diff-context = full` (`refresh_diff_view` miss)
    execute_parsed_command(
        &mut app,
        ParsedCommand::Set {
            variable: "diff-context".to_string(),
            value: "full".to_string(),
        },
        30,
    );
    assert_eq!(app.config.options.diff_context, DIFF_CONTEXT_FULL);

    // Render in narrow 70x40 pane (< 80 min width -> triggers `unified_fallback_document`).
    let narrow_after_refresh =
        render_view(app.views.diff().expect("dv"), 70, 40, &app.config.options).screen_text();
    assert!(
        narrow_after_refresh.contains("CTX_BASE_LINE_01"),
        "narrow SideBySide fallback after refresh_diff_view dropped full context line 1:\n{narrow_after_refresh}"
    );
    assert!(
        narrow_after_refresh.contains("COMMIT2_LINE_20_EDITED"),
        "narrow SideBySide fallback missing edited line 20:\n{narrow_after_refresh}"
    );

    // Verify cursor steps cleanly across spliced lines in narrow fallback (does NOT freeze on hunk header),
    // AND verify `selected_file_target()` on spliced line 2 returns `line: Some(2)` (not hunk.new_start=17!).
    let line2_idx = {
        let dv = app.views.diff_mut().expect("dv");
        (0..dv.line_count())
            .find(|&i| {
                dv.set_cursor(i, 30);
                dv.selected_file_and_lineno().is_some_and(|(_, ln)| ln == 2)
            })
            .expect("find spliced line 2")
    };
    let line3_idx = {
        let dv = app.views.diff_mut().expect("dv");
        (0..dv.line_count())
            .find(|&i| {
                dv.set_cursor(i, 30);
                dv.selected_file_and_lineno().is_some_and(|(_, ln)| ln == 3)
            })
            .expect("find spliced line 3")
    };
    assert_ne!(line2_idx, line3_idx);
    app.views.diff_mut().expect("dv").set_cursor(line2_idx, 30);
    // Spliced line 2 has `selected_line() == None`, so `selected_file_target()` MUST return `Some(2)`.
    assert!(app.views.diff().expect("dv").selected_line().is_none());
    match app.views.diff().expect("dv").selected_file_target() {
        Some(SelectedFileTarget::File { line, .. }) => {
            assert_eq!(
                line,
                Some(2),
                "selected_file_target on spliced context line 2 must report Some(2), not hunk.new_start"
            );
        }
        other => panic!("unexpected selected_file_target on spliced line 2: {other:?}"),
    }

    // Compare highlighted screen row between cursor on spliced line 2 vs line 3 in narrow 70x40 fallback.
    let term_l2 = render_view(app.views.diff().expect("dv"), 70, 40, &app.config.options);
    app.views.diff_mut().expect("dv").set_cursor(line3_idx, 30);
    let term_l3 = render_view(app.views.diff().expect("dv"), 70, 40, &app.config.options);
    let find_selected_row = |term: &HeadlessTerminal| -> Option<usize> {
        (1..39).find(|&y| {
            let text = term.line_text(y);
            text.contains("CTX_BASE_LINE_02") || text.contains("CTX_BASE_LINE_03")
        })
    };
    assert!(find_selected_row(&term_l2).is_some());
    // Inspect style background difference between line 2 and line 3 across the two renders.
    let row_of = |term: &HeadlessTerminal, needle: &str| -> usize {
        (1..39)
            .find(|&y| term.line_text(y).contains(needle))
            .expect(needle)
    };
    let y2 = row_of(&term_l2, "CTX_BASE_LINE_02");
    let y3 = row_of(&term_l3, "CTX_BASE_LINE_03");
    assert_ne!(y2, y3);
    let cell_style = |term: &HeadlessTerminal, y: usize| {
        let c = term.cell(20, y).expect("cell");
        (c.fg, c.bg, c.attrs)
    };
    assert_ne!(
        cell_style(&term_l2, y2),
        cell_style(&term_l3, y2),
        "cursor highlight failed to move off spliced line 2 in narrow SideBySide fallback"
    );
    assert_ne!(
        cell_style(&term_l2, y3),
        cell_style(&term_l3, y3),
        "cursor highlight failed to move onto spliced line 3 in narrow SideBySide fallback"
    );

    // Now test `diff_document_cache` HIT path (second `create_diff_view` for the same commit + full context)
    // AND `refresh_diff_view` cache-hit roundtrip (full -> 3 -> full).
    let cached_dv = app.create_diff_view(commit_diff);
    let narrow_cached_hit = render_view(&cached_dv, 70, 40, &app.config.options).screen_text();
    assert!(
        narrow_cached_hit.contains("CTX_BASE_LINE_01"),
        "narrow SideBySide fallback on diff_document_cache HIT dropped full context:\n{narrow_cached_hit}"
    );
    execute_parsed_command(
        &mut app,
        ParsedCommand::Set {
            variable: "diff-context".to_string(),
            value: "3".to_string(),
        },
        30,
    );
    execute_parsed_command(
        &mut app,
        ParsedCommand::Set {
            variable: "diff-context".to_string(),
            value: "full".to_string(),
        },
        30,
    );
    let narrow_roundtrip =
        render_view(app.views.diff().expect("dv"), 70, 40, &app.config.options).screen_text();
    assert!(
        narrow_roundtrip.contains("CTX_BASE_LINE_01"),
        "narrow SideBySide fallback after refresh_diff_view cache HIT dropped full context:\n{narrow_roundtrip}"
    );

    // 2. Worktree-backed `UnstagedSection` in narrow SideBySide + `ViewBlob` (`v`) + `Action::Refresh` (`R`):
    let mut wt_lines = c2_lines;
    wt_lines[19] = "WORKTREE_V1_SENTINEL".to_string();
    std::fs::write(rp.join("demo.txt"), format!("{}\n", wt_lines.join("\n"))).expect("wt v1");
    let (_cs, tok) = tigrs_core::cancel::CancellationToken::new();
    let report = engine.load_status(&tok).expect("status");
    let wt_diff = engine
        .compute_status_section_diff(StatusSection::Unstaged, &report.unstaged)
        .expect("unstaged diff");
    let wt_dv = app.create_diff_view(wt_diff);
    app.views.set_diff(wt_dv);
    let narrow_wt =
        render_view(app.views.diff().expect("dv"), 70, 40, &app.config.options).screen_text();
    assert!(
        narrow_wt.contains("CTX_BASE_LINE_01") && narrow_wt.contains("WORKTREE_V1_SENTINEL"),
        "narrow SideBySide worktree UnstagedSection diff dropped full context:\n{narrow_wt}"
    );

    // Press `Action::ViewBlob` on worktree diff -> must open LIVE worktree content, NOT stale HEAD!
    if let Some(dv) = app.views.diff_mut() {
        for i in 0..dv.line_count() {
            dv.set_cursor(i, 30);
            if dv
                .selected_file_and_lineno()
                .is_some_and(|(_, ln)| ln == 20)
            {
                break;
            }
        }
    }
    let _ = tigrs_ui::app::actions::view_switch::handle_view_blob(&mut app, 30);
    let bv = app
        .views
        .blob()
        .expect("Action::ViewBlob on worktree UnstagedSection diff must open BlobView");
    let blob_dump = render_view(bv, 100, 30, &app.config.options).screen_text();
    assert!(
        blob_dump.contains("WORKTREE_V1_SENTINEL"),
        "Action::ViewBlob on worktree diff showed stale HEAD instead of live worktree:\n{blob_dump}"
    );

    // Pop back to DiffView, edit `demo.txt` on disk to `WORKTREE_V2_AFTER_REFRESH`, press `R` (`Refresh`).
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app, 100, 30);
    wt_lines[19] = "WORKTREE_V2_AFTER_REFRESH".to_string();
    std::fs::write(rp.join("demo.txt"), format!("{}\n", wt_lines.join("\n"))).expect("wt v2");
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut app, 100, 30);
    let refreshed_dump =
        render_view(app.views.diff().expect("dv"), 70, 40, &app.config.options).screen_text();
    assert!(
        refreshed_dump.contains("WORKTREE_V2_AFTER_REFRESH"),
        "Action::Refresh (R) in worktree DiffView kept stale CommitDiff/cached_blobs:\n{refreshed_dump}"
    );

    // 3. `wrap_lines = true` + `diff_sticky_header = true`:
    //    when `sticky_top_row` wraps onto multiple visual rows (`y = 1, 2, ...`) and cursor is below it,
    //    sticky header must NOT overwrite `y = 1` leaving orphaned `↪` continuation rows on `y = 2`.
    let mut wrap_lines_hunk = vec![HunkLine {
        kind: DiffLineKind::Add,
        content: format!("TOP_WRAPPED_FIRST_SEG_{}", "W".repeat(120)),
        no_newline_at_eof: false,
    }];
    for i in 2..=14 {
        wrap_lines_hunk.push(HunkLine {
            kind: DiffLineKind::Context,
            content: format!("plain line {i}"),
            no_newline_at_eof: false,
        });
    }
    let multi_wrap_diff = CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: make_oid(0xAA),
        parent_ids: vec![make_oid(0x99)],
        author_name: Arc::from("Ada Lovelace"),
        author_email: Arc::from("ada@example.org"),
        author_date: "Tue Nov 14 22:13:20 2023 +0000".to_string(),
        committer_name: Arc::from("Ada Lovelace"),
        committer_email: Arc::from("ada@example.org"),
        committer_date: "Tue Nov 14 22:13:20 2023 +0000".to_string(),
        title: Arc::from("multi-line wrapped top row sticky test"),
        body: None,
        files: vec![FileDiff {
            path: "src/multi_wrap.rs".to_string(),
            status: FileChangeStatus::Modified,
            additions: 1,
            deletions: 0,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 13,
                new_start: 1,
                new_len: 14,
                func_context: None,
                raw_lines: Vec::new(),
                lines: wrap_lines_hunk,
            }],
            ..Default::default()
        }],
        stats: DiffSummaryStats {
            files_changed: 1,
            insertions: 1,
            deletions: 0,
        },
    };
    let mut mwrap_opts = options_for_locale(Locale::En);
    mwrap_opts.wrap_lines = true;
    mwrap_opts.diff_sticky_header = true;
    mwrap_opts.diff_presentation = DiffPresentation::Fancy;
    let mut mwrap_dv = DiffView::new_with_options(multi_wrap_diff, &mwrap_opts, None);
    let top_wrapped_idx = (0..mwrap_dv.line_count())
        .find(|&i| {
            mwrap_dv.set_cursor(i, 16);
            mwrap_dv
                .selected_file_and_lineno()
                .is_some_and(|(_, ln)| ln == 1)
        })
        .expect("find top wrapped row");
    // Scroll so `scroll_offset == top_wrapped_idx` (after file header) and place cursor 4 lines below.
    mwrap_dv.set_cursor(0, 14);
    mwrap_dv.scroll_line_down(top_wrapped_idx, 14);
    mwrap_dv.set_cursor(top_wrapped_idx + 4, 14);
    assert_eq!(mwrap_dv.scroll_offset(), top_wrapped_idx);
    let mwrap_term = render_view(&mwrap_dv, 50, 16, &mwrap_opts);
    let y1 = mwrap_term.line_text(1);
    assert!(
        y1.contains("TOP_WRAPPED_FIRST_SEG"),
        "sticky header overwrote first visual line of multi-line wrapped top row leaving orphaned continuations! y1={y1:?}\n{}",
        mwrap_term.screen_text()
    );
}

#[test]
fn round5_review_regressions_view_blob_sbs_lineno_deleted_target_refresh_and_clone_isolation() {
    use std::process::Command;
    use tigrs_git::GitEngine;
    use tigrs_ui::view::SelectedFileTarget;
    use tigrs_ui::{DIFF_CONTEXT_FULL, DiffLayout};

    let run_git_ok = |dir: &std::path::Path, args: &[&str]| {
        let st = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    };

    // 1. Staged Added file on UNBORN HEAD: `handle_view_blob` works from BOTH `DiffView` and `StatusView`!
    let unborn_dir = TempDir::new().expect("unborn repo");
    run_git_ok(unborn_dir.path(), &["init", "-b", "main"]);
    std::fs::write(
        unborn_dir.path().join("fresh.txt"),
        "UNBORN_STAGED_LINE_1\nUNBORN_STAGED_LINE_2\n",
    )
    .expect("fresh");
    run_git_ok(unborn_dir.path(), &["add", "fresh.txt"]);
    let unborn_engine = GitEngine::open(Some(unborn_dir.path())).expect("open unborn engine");
    let (_cs0, tok0) = tigrs_core::cancel::CancellationToken::new();
    let unborn_report = unborn_engine.load_status(&tok0).expect("unborn status");
    assert_eq!(unborn_report.staged.len(), 1);
    let unborn_item = unborn_report.staged[0].clone();
    let unborn_diff = unborn_engine
        .compute_status_item_diff(&unborn_item)
        .expect("unborn staged diff");

    let mut unborn_app = AppState::with_engine_and_config_and_locale(
        Some(unborn_engine),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    unborn_app.views.set_status(StatusView::new(unborn_report));
    unborn_app.push_view(tigrs_ui::ViewKind::Status);
    if let Some(sv) = unborn_app.views.status_mut() {
        for i in 0..sv.line_count() {
            sv.set_cursor(i, 24);
            if sv.selected_item().is_some() {
                break;
            }
        }
    }
    let _ = tigrs_ui::app::actions::view_switch::handle_view_blob(&mut unborn_app, 24);
    let unborn_sv_blob = unborn_app
        .views
        .blob()
        .expect("ViewBlob from StatusView on unborn-HEAD staged file must open BlobView");
    assert!(
        render_view(unborn_sv_blob, 80, 20, &unborn_app.config.options)
            .screen_text()
            .contains("UNBORN_STAGED_LINE_1")
    );
    // Pop BlobView and test ViewBlob from Staged DiffView on unborn HEAD too.
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut unborn_app, 80, 24);
    let unborn_dv = unborn_app.create_status_diff_view(unborn_diff, unborn_item);
    unborn_app.views.set_diff(unborn_dv);
    unborn_app.push_view(tigrs_ui::ViewKind::Diff);
    if let Some(dv) = unborn_app.views.diff_mut() {
        for i in 0..dv.line_count() {
            dv.set_cursor(i, 24);
            if dv.selected_file_and_lineno().is_some() {
                break;
            }
        }
    }
    let _ = tigrs_ui::app::actions::view_switch::handle_view_blob(&mut unborn_app, 24);
    let unborn_diff_blob = unborn_app
        .views
        .blob()
        .expect("ViewBlob from DiffView on unborn-HEAD staged file must open BlobView");
    assert!(
        render_view(unborn_diff_blob, 80, 20, &unborn_app.config.options)
            .screen_text()
            .contains("UNBORN_STAGED_LINE_2")
    );

    // 2. Deleted file in a commit diff + SideBySide multi-line replacement line number accuracy
    //    + Staged Modified/Renamed ViewBlob reads staged index blob (NOT stale HEAD)!
    let dir = TempDir::new().expect("repo");
    let rp = dir.path();
    run_git_ok(rp, &["init", "-b", "main"]);
    let gone_lines: Vec<String> = (1..=18).map(|i| format!("GONE_OLD_LINE_{i:02}")).collect();
    std::fs::write(rp.join("gone.txt"), format!("{}\n", gone_lines.join("\n"))).expect("gone");
    let mut sbs_lines: Vec<String> = (1..=18).map(|i| format!("SBS_BASE_{i:02}")).collect();
    std::fs::write(rp.join("sbs.txt"), format!("{}\n", sbs_lines.join("\n"))).expect("sbs");
    std::fs::write(rp.join("mod_staged.txt"), "HEAD_OLD_CONTENT\n").expect("mod");
    std::fs::write(rp.join("ren_old.txt"), "RENAME_BASE_CONTENT\n").expect("ren");
    run_git_ok(rp, &["add", "."]);
    run_git_ok(rp, &["commit", "-m", "initial"]);

    // Commit 2: delete `gone.txt` AND replace 3 consecutive lines (11..=13) in `sbs.txt`.
    std::fs::remove_file(rp.join("gone.txt")).expect("rm gone");
    sbs_lines[10] = "SBS_NEW_11".to_string();
    sbs_lines[11] = "SBS_NEW_12".to_string();
    sbs_lines[12] = "SBS_NEW_13".to_string();
    std::fs::write(rp.join("sbs.txt"), format!("{}\n", sbs_lines.join("\n"))).expect("sbs2");
    run_git_ok(rp, &["add", "-A"]);
    run_git_ok(
        rp,
        &["commit", "-m", "delete gone and replace 3 lines in sbs"],
    );

    let engine = GitEngine::open(Some(rp)).expect("open engine");
    let c2_oid = engine.head_commit_id().expect("c2");
    let c2_diff = engine.compute_commit_diff(c2_oid).expect("c2 diff");

    let mut app = AppState::with_engine_and_config_and_locale(
        Some(engine.clone()),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    app.config.options.diff_layout = DiffLayout::SideBySide;
    app.config.options.diff_context = DIFF_CONTEXT_FULL;
    let c2_dv = app.create_diff_view(c2_diff);
    // Test Clone isolation (P1 #1): clearing a clone's cached_blobs must NOT break the original's narrow fallback!
    let mut cloned_dv = c2_dv.clone();
    let mut empty_commit = c2_dv.diff().clone();
    empty_commit.files.clear();
    empty_commit.stats = DiffSummaryStats::default();
    cloned_dv.replace_status_diff_preserving_state(
        empty_commit,
        StatusItem::new('M', StatusSection::Unstaged, "sbs.txt", None),
        &app.config.options,
        &app.config.caps,
        None,
        24,
    );
    let orig_narrow = render_view(&c2_dv, 70, 40, &app.config.options).screen_text();
    assert!(
        orig_narrow.contains("SBS_BASE_01"),
        "mutating cloned DiffView corrupted original's cached_blobs:\n{orig_narrow}"
    );

    app.views.set_diff(c2_dv);
    app.push_view(tigrs_ui::ViewKind::Diff);

    // 2a. On `sbs.txt` paired row 3 (`-SBS_BASE_13 | +SBS_NEW_13`), `selected_file_target()` MUST return `line: Some(13)`!
    let sbs13_row = {
        let dv = app.views.diff_mut().expect("dv");
        (0..dv.line_count())
            .find(|&i| {
                dv.set_cursor(i, 30);
                dv.selected_file_and_lineno()
                    .is_some_and(|(f, ln)| f.path == "sbs.txt" && ln == 13)
            })
            .expect("find paired row 13 in sbs.txt")
    };
    app.views.diff_mut().expect("dv").set_cursor(sbs13_row, 30);
    match app.views.diff().expect("dv").selected_file_target() {
        Some(SelectedFileTarget::File {
            path,
            line,
            blob_oid,
            ..
        }) => {
            assert_eq!(path, "sbs.txt");
            assert_eq!(
                line,
                Some(13),
                "SideBySide paired row 3 must target line 13, not first line of block (11)"
            );
            assert!(blob_oid.is_some(), "DiffView must populate blob_oid");
        }
        other => panic!("unexpected target on sbs.txt line 13: {other:?}"),
    }

    // 2b. On deleted `gone.txt` line 15, `selected_file_target()` MUST return `line: Some(15)` (NOT 0!)
    //     and `handle_view_blob` MUST open the pre-deletion blob at line 15!
    let gone15_row = {
        let dv = app.views.diff_mut().expect("dv");
        (0..dv.line_count())
            .find(|&i| {
                dv.set_cursor(i, 30);
                dv.selected_file_and_lineno()
                    .is_some_and(|(f, ln)| f.path == "gone.txt" && ln == 15)
            })
            .expect("find deleted line 15 in gone.txt")
    };
    app.views.diff_mut().expect("dv").set_cursor(gone15_row, 30);
    match app.views.diff().expect("dv").selected_file_target() {
        Some(SelectedFileTarget::File {
            path,
            line,
            blob_oid,
            is_deleted,
            ..
        }) => {
            assert_eq!(path, "gone.txt");
            assert!(is_deleted);
            assert_eq!(
                line,
                Some(15),
                "deleted file line 15 must report Some(15), not Some(0)"
            );
            assert!(blob_oid.is_some(), "deleted commit file must expose old_id");
        }
        other => panic!("unexpected target on gone.txt line 15: {other:?}"),
    }
    let _ = tigrs_ui::app::actions::view_switch::handle_view_blob(&mut app, 30);
    let gone_blob = app
        .views
        .blob()
        .expect("ViewBlob on deleted commit file must open pre-deletion BlobView");
    assert_eq!(
        gone_blob.cursor(),
        14,
        "deleted commit BlobView should land on 0-based index 14 (line 15)"
    );
    assert!(
        render_view(gone_blob, 80, 24, &app.config.options)
            .screen_text()
            .contains("GONE_OLD_LINE_15")
    );
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app, 80, 30);

    // 2c. Staged Modified (`mod_staged.txt`) + Staged Renamed (`ren_old.txt` -> `ren_new.txt`):
    //     `handle_view_blob` from `DiffView` opens the STAGED index blob (NOT stale HEAD)!
    std::fs::write(rp.join("mod_staged.txt"), "STAGED_INDEX_SENTINEL\n").expect("stage mod");
    run_git_ok(rp, &["mv", "ren_old.txt", "ren_new.txt"]);
    std::fs::write(rp.join("ren_new.txt"), "STAGED_RENAMED_SENTINEL\n").expect("stage ren");
    run_git_ok(rp, &["add", "mod_staged.txt", "ren_new.txt"]);
    // Also modify worktree of `mod_staged.txt` differently so HEAD != Index != Worktree!
    std::fs::write(rp.join("mod_staged.txt"), "WORKTREE_DIFFERENT_CONTENT\n").expect("wt diff");

    let (_cs1, tok1) = tigrs_core::cancel::CancellationToken::new();
    let st_rep = engine.load_status(&tok1).expect("status");
    let staged_mod_item = st_rep
        .staged
        .iter()
        .find(|i| i.path == "mod_staged.txt")
        .expect("staged mod")
        .clone();
    let staged_ren_item = st_rep
        .staged
        .iter()
        .find(|i| i.path == "ren_new.txt")
        .expect("staged ren")
        .clone();

    for (item, expected_sentinel) in [
        (staged_mod_item, "STAGED_INDEX_SENTINEL"),
        (staged_ren_item, "STAGED_RENAMED_SENTINEL"),
    ] {
        let sdiff = engine
            .compute_status_item_diff(&item)
            .expect("staged item diff");
        let sdv = app.create_status_diff_view(sdiff, item);
        app.views.set_diff(sdv);
        if let Some(dv) = app.views.diff_mut() {
            for i in 0..dv.line_count() {
                dv.set_cursor(i, 24);
                if dv.selected_file_and_lineno().is_some() {
                    break;
                }
            }
        }
        let _ = tigrs_ui::app::actions::view_switch::handle_view_blob(&mut app, 24);
        let sbv = app
            .views
            .blob()
            .expect("ViewBlob on Staged DiffView must open staged index blob");
        let txt = render_view(sbv, 80, 20, &app.config.options).screen_text();
        assert!(
            txt.contains(expected_sentinel),
            "Staged ViewBlob must show '{expected_sentinel}', got:\n{txt}"
        );
        handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app, 80, 24);
    }

    // 3. `Action::Refresh` (`R`) in `Status | Diff` split on a `StatusItem` diff:
    //    when the item is externally reverted so it becomes clean, `R` refreshes `StatusView`
    //    AND closes/syncs the phantom `+0 -0` `DiffView`!
    let (_cs2, tok2) = tigrs_core::cancel::CancellationToken::new();
    let rep2 = engine.load_status(&tok2).expect("status 2");
    let unstaged_item = rep2
        .unstaged
        .iter()
        .find(|i| i.path == "mod_staged.txt")
        .expect("unstaged mod_staged.txt")
        .clone();
    let unstaged_diff = engine
        .compute_status_item_diff(&unstaged_item)
        .expect("unstaged item diff");

    let mut split_app = AppState::with_engine_and_config_and_locale(
        Some(engine),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    split_app.views.set_status(StatusView::new(rep2));
    split_app.push_view(tigrs_ui::ViewKind::Status);
    let u_dv = split_app.create_status_diff_view(unstaged_diff, unstaged_item);
    split_app.views.set_diff(u_dv);
    split_app.push_view(tigrs_ui::ViewKind::Diff);

    // Externally revert `mod_staged.txt` back to its staged index content -> zero unstaged changes!
    std::fs::write(rp.join("mod_staged.txt"), "STAGED_INDEX_SENTINEL\n").expect("revert wt");
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut split_app, 100, 24);
    assert!(
        split_app
            .views
            .status()
            .expect("status view")
            .report()
            .unstaged
            .is_empty(),
        "R in DiffView must also refresh underlying StatusView!"
    );
    assert_eq!(
        split_app.active_view(),
        Some(tigrs_ui::ViewKind::Status),
        "R on a now-clean StatusItem DiffView must pop back to StatusView instead of showing phantom +0 -0 diff"
    );
}

#[test]
fn round6_review_regressions_pure_rename_typechange_submodule_main_refresh_and_sha256_search() {
    use std::process::Command;
    use tigrs_git::GitEngine;
    use tigrs_ui::view::SelectedFileTarget;

    let run_git_ok = |dir: &std::path::Path, args: &[&str]| {
        let st = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    };
    let git_out = |dir: &std::path::Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("git");
        assert!(out.status.success(), "git {args:?} failed");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    // 1. `SearchPattern::is_match_oid` (P1 #4): uses `id.kind().len_in_hex()` cleanly on a 64-byte stack buffer.
    let sample_oid = ObjectId::from_bytes_or_panic(&[0xABu8; 20]);
    let oid_pat = SearchPattern::new("abababab", Some(false));
    assert!(
        oid_pat.is_match_oid(&sample_oid),
        "is_match_oid must match hex OIDs via id.kind().len_in_hex()"
    );

    // 2. Build a repo with:
    //    - `pure.txt` -> staged 100% pure rename (`git mv pure.txt pure_renamed.txt`)
    //    - `tc.txt` -> staged TypeChanged (`T`, regular file -> symlink)
    //    - `submod` -> real submodule advanced in worktree and staged
    //    - `shift.txt` -> 10 lines inserted near top + 1 line deleted at old line 15 (new line 25)
    //    - `trunc.txt` -> tracked file truncated to 0 bytes (`@@ -1,N +0,0 @@`)
    let root_tmp = TempDir::new().expect("temp root");
    let sub_src = root_tmp.path().join("sub_src");
    let rp = root_tmp.path().join("main_repo");
    std::fs::create_dir_all(&sub_src).expect("sub_src");
    std::fs::create_dir_all(&rp).expect("main_repo");

    run_git_ok(&sub_src, &["init", "-b", "main"]);
    std::fs::write(sub_src.join("s.txt"), "sub v1\n").expect("sub v1");
    run_git_ok(&sub_src, &["add", "."]);
    run_git_ok(&sub_src, &["commit", "-m", "sub v1"]);
    let sub_c1 = git_out(&sub_src, &["rev-parse", "HEAD"]);
    std::fs::write(sub_src.join("s.txt"), "sub v2\n").expect("sub v2");
    run_git_ok(&sub_src, &["commit", "-am", "sub v2"]);
    let sub_c2 = git_out(&sub_src, &["rev-parse", "HEAD"]);
    assert_ne!(sub_c1, sub_c2);

    run_git_ok(&rp, &["init", "-b", "main"]);
    std::fs::write(rp.join("pure.txt"), "PURE_RENAME_BODY\nline2\n").expect("pure");
    std::fs::write(rp.join("tc.txt"), "OLD_REGULAR_FILE_HEAD_BODY\n").expect("tc");
    let shift_base: Vec<String> = (1..=20).map(|i| format!("SHIFT_LINE_{i:02}")).collect();
    std::fs::write(rp.join("shift.txt"), format!("{}\n", shift_base.join("\n"))).expect("shift");
    std::fs::write(rp.join("trunc.txt"), "TRUNC_1\nTRUNC_2\n").expect("trunc");
    run_git_ok(&rp, &["add", "."]);
    run_git_ok(&rp, &["commit", "-m", "initial"]);

    // Add submodule at `sub_c1` and commit.
    run_git_ok(
        &rp,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub_src.to_str().expect("utf8 path"),
            "submod",
        ],
    );
    run_git_ok(&rp.join("submod"), &["checkout", &sub_c1]);
    run_git_ok(&rp, &["add", "submod", ".gitmodules"]);
    run_git_ok(&rp, &["commit", "-m", "add submod at c1"]);

    // Pure 100% staged rename (NO content edits).
    run_git_ok(&rp, &["mv", "pure.txt", "pure_renamed.txt"]);

    // Staged TypeChanged (`T`): regular file -> symlink (Unix).
    #[cfg(unix)]
    {
        std::fs::remove_file(rp.join("tc.txt")).expect("rm tc");
        std::os::unix::fs::symlink("NEW_SYMLINK_TARGET_SENTINEL", rp.join("tc.txt"))
            .expect("symlink tc");
        run_git_ok(&rp, &["add", "tc.txt"]);
    }

    // Advance submodule to `sub_c2` (unstaged first!).
    run_git_ok(&rp.join("submod"), &["checkout", &sub_c2]);

    // Shift lines in `shift.txt`: insert 10 lines before line 1, delete old line 15 (`SHIFT_LINE_15`).
    let mut shifted: Vec<String> = (1..=10).map(|i| format!("INSERTED_TOP_{i:02}")).collect();
    for line in &shift_base {
        if line != "SHIFT_LINE_15" {
            shifted.push(line.clone());
        }
    }
    std::fs::write(rp.join("shift.txt"), format!("{}\n", shifted.join("\n"))).expect("shift mod");

    // Truncate `trunc.txt` to 0 bytes (emptied tracked file).
    std::fs::write(rp.join("trunc.txt"), "").expect("trunc empty");

    let engine = GitEngine::open(Some(&rp)).expect("open engine");
    let (_cs, tok) = tigrs_core::cancel::CancellationToken::new();
    let report = engine.load_status(&tok).expect("status");

    let mut app = AppState::with_engine_and_config_and_locale(
        Some(engine.clone()),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    app.views.set_status(StatusView::new(report.clone()));
    app.push_view(tigrs_ui::ViewKind::Status);

    // Helper: select an item by (section, path) in StatusView and run `handle_view_blob`.
    let view_blob_from_status =
        |app: &mut AppState, section: StatusSection, path: &str| -> String {
            if let Some(sv) = app.views.status_mut() {
                let mut found = false;
                for i in 0..sv.line_count() {
                    sv.set_cursor(i, 24);
                    if sv
                        .selected_item()
                        .is_some_and(|it| it.section == section && it.path == path)
                    {
                        found = true;
                        break;
                    }
                }
                assert!(found, "StatusView missing ({section:?}, {path})");
            }
            let _ = tigrs_ui::app::actions::view_switch::handle_view_blob(app, 24);
            assert_eq!(
                app.active_view(),
                Some(tigrs_ui::ViewKind::Blob),
                "handle_view_blob failed to open BlobView for ({section:?}, {path})"
            );
            let screen = render_view(
                app.views.blob().expect("blob"),
                100,
                24,
                &app.config.options,
            )
            .screen_text();
            handle_event_with_dimensions(&key(KeyCode::Char('q')), app, 100, 24);
            screen
        };

    // P0-1a: Staged 100% pure rename from StatusView -> opens `PURE_RENAME_BODY` under `pure_renamed.txt`.
    let pure_sv_screen = view_blob_from_status(&mut app, StatusSection::Staged, "pure_renamed.txt");
    assert!(
        pure_sv_screen.contains("PURE_RENAME_BODY") && pure_sv_screen.contains("pure_renamed.txt"),
        "ViewBlob on staged 100% pure rename from StatusView failed:\n{pure_sv_screen}"
    );

    // P0-1b: Staged 100% pure rename from DiffView -> opens `PURE_RENAME_BODY` under `pure_renamed.txt`.
    let pure_item = report
        .staged
        .iter()
        .find(|i| i.path == "pure_renamed.txt")
        .expect("pure staged item")
        .clone();
    let pure_diff = engine
        .compute_status_item_diff(&pure_item)
        .expect("pure diff");
    app.views
        .set_diff(app.create_status_diff_view(pure_diff, pure_item));
    app.push_view(tigrs_ui::ViewKind::Diff);
    if let Some(dv) = app.views.diff_mut() {
        for i in 0..dv.line_count() {
            dv.set_cursor(i, 24);
            if dv.current_file() == Some("pure_renamed.txt") {
                break;
            }
        }
    }
    let _ = tigrs_ui::app::actions::view_switch::handle_view_blob(&mut app, 24);
    assert_eq!(app.active_view(), Some(tigrs_ui::ViewKind::Blob));
    let pure_diff_screen = render_view(
        app.views.blob().expect("blob"),
        100,
        24,
        &app.config.options,
    )
    .screen_text();
    assert!(
        pure_diff_screen.contains("PURE_RENAME_BODY")
            && pure_diff_screen.contains("pure_renamed.txt"),
        "ViewBlob on staged 100% pure rename from DiffView failed:\n{pure_diff_screen}"
    );
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app, 100, 24);
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app, 100, 24);

    // P0-2a: Staged `TypeChanged` (`T`) in StatusView opens the NEW staged symlink target, NOT deleted HEAD body!
    #[cfg(unix)]
    {
        let tc_screen = view_blob_from_status(&mut app, StatusSection::Staged, "tc.txt");
        assert!(
            tc_screen.contains("NEW_SYMLINK_TARGET_SENTINEL"),
            "ViewBlob on staged TypeChanged (T) must show new symlink target, got:\n{tc_screen}"
        );
        assert!(
            !tc_screen.contains("OLD_REGULAR_FILE_HEAD_BODY"),
            "ViewBlob on staged TypeChanged (T) leaked deleted old HEAD body:\n{tc_screen}"
        );
    }

    // P0-2b & P0-3a: Unstaged modified submodule in StatusView (`b`) AND DiffView (`Enter`)
    //                both show `sub_c2` (NOT stale `sub_c1` from HEAD)!
    let sub_unstaged_sv = view_blob_from_status(&mut app, StatusSection::Unstaged, "submod");
    assert!(
        sub_unstaged_sv.contains(&sub_c2),
        "ViewBlob on unstaged submodule in StatusView must show new commit {sub_c2}, got:\n{sub_unstaged_sv}"
    );
    let sub_item = report
        .unstaged
        .iter()
        .find(|i| i.path == "submod")
        .expect("unstaged submod item")
        .clone();
    let sub_diff = engine
        .compute_status_item_diff(&sub_item)
        .expect("submod diff");
    app.views
        .set_diff(app.create_status_diff_view(sub_diff, sub_item));
    app.push_view(tigrs_ui::ViewKind::Diff);
    if let Some(dv) = app.views.diff_mut() {
        for i in 0..dv.line_count() {
            dv.set_cursor(i, 24);
            if dv.selected_file_and_lineno().is_some() {
                break;
            }
        }
    }
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app, 100, 24);
    assert_eq!(app.active_view(), Some(tigrs_ui::ViewKind::Blob));
    let sub_enter_screen = render_view(
        app.views.blob().expect("blob"),
        100,
        24,
        &app.config.options,
    )
    .screen_text();
    assert!(
        sub_enter_screen.contains(&sub_c2),
        "Enter on submodule in DiffView must show new commit {sub_c2}, got:\n{sub_enter_screen}"
    );
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app, 100, 24);
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app, 100, 24);

    // Also stage the submodule and verify `StatusView` `b` shows `sub_c2` (not stale HEAD `sub_c1`).
    run_git_ok(&rp, &["add", "submod"]);
    let (_cs_sub, tok_sub) = tigrs_core::cancel::CancellationToken::new();
    let rep_sub = engine
        .load_status(&tok_sub)
        .expect("status after stage submod");
    app.views.status_mut().expect("sv").refresh(rep_sub);
    let sub_staged_sv = view_blob_from_status(&mut app, StatusSection::Staged, "submod");
    assert!(
        sub_staged_sv.contains(&sub_c2),
        "ViewBlob on staged submodule in StatusView must show staged commit {sub_c2}, got:\n{sub_staged_sv}"
    );

    // P0-3b: `Enter` on a `DiffDel` line of modified `shift.txt` (old line 15 -> new line 25)
    //        jumps to new line 25 (index 24), NOT old line 15 (index 14)!
    let shift_item = report
        .unstaged
        .iter()
        .find(|i| i.path == "shift.txt")
        .expect("shift item")
        .clone();
    let shift_diff = engine
        .compute_status_item_diff(&shift_item)
        .expect("shift diff");
    app.views
        .set_diff(app.create_status_diff_view(shift_diff, shift_item));
    app.push_view(tigrs_ui::ViewKind::Diff);
    let del_row = {
        let dv = app.views.diff_mut().expect("dv");
        (0..dv.line_count())
            .find(|&i| {
                dv.set_cursor(i, 24);
                dv.selected_line()
                    .is_some_and(|(_, h, li)| h.lines[li].content == "SHIFT_LINE_15")
            })
            .expect("find -SHIFT_LINE_15 row")
    };
    app.views.diff_mut().expect("dv").set_cursor(del_row, 24);
    assert_eq!(
        app.views
            .diff()
            .expect("dv")
            .selected_file_and_lineno()
            .map(|(_, ln)| ln),
        Some(25),
        "selected_file_and_lineno on DiffDel of modified file must map to new line 25"
    );
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app, 100, 24);
    assert_eq!(app.active_view(), Some(tigrs_ui::ViewKind::Blob));
    assert_eq!(
        app.views.blob().expect("blob").cursor(),
        24,
        "Enter on DiffDel of modified file must jump to 0-based line 24 (new line 25)"
    );
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app, 100, 24);
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app, 100, 24);

    // P1 #2: Emptied tracked file (`trunc.txt`, `@@ -1,2 +0,0 @@`) must NEVER emit `line: Some(0)`!
    let trunc_item = report
        .unstaged
        .iter()
        .find(|i| i.path == "trunc.txt")
        .expect("trunc item")
        .clone();
    let trunc_diff = engine
        .compute_status_item_diff(&trunc_item)
        .expect("trunc diff");
    let mut trunc_dv = app.create_status_diff_view(trunc_diff, trunc_item);
    for i in 0..trunc_dv.line_count() {
        trunc_dv.set_cursor(i, 24);
        if let Some(SelectedFileTarget::File { line, .. }) = trunc_dv.selected_file_target() {
            assert_ne!(
                line,
                Some(0),
                "selected_file_target must never emit 1-based line Some(0) on emptied tracked file (row {i})"
            );
        }
    }

    // P0-4 & P1 #1: `Action::Refresh` (`R`) from `MainView` in split `Main | Diff` showing
    //               `"Unstaged changes"` MUST recompute the split diff on external V1 -> V2 edit
    //               AND switch to HEAD when reverted clean!
    let main_dir = TempDir::new().expect("main refresh repo");
    let mp = main_dir.path();
    run_git_ok(mp, &["init", "-b", "main"]);
    std::fs::write(mp.join("demo.txt"), "BASE_CONTENT\n").expect("base");
    run_git_ok(mp, &["add", "."]);
    run_git_ok(mp, &["commit", "-m", "initial commit"]);
    std::fs::write(mp.join("demo.txt"), "UNSTAGED_V1_SENTINEL\n").expect("v1");

    let m_engine = GitEngine::open(Some(mp)).expect("open m_engine");
    let (_cs_m, tok_m) = tigrs_core::cancel::CancellationToken::new();
    let m_report = m_engine.load_status(&tok_m).expect("m status");
    let head_id = m_engine.head_commit_id().expect("head");
    let commits = vec![CommitSummary {
        id: head_id,
        parents: ParentIds::new(),
        author_name: Arc::from("Tester"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("initial commit"),
    }];
    let mut main_app = AppState::with_engine_and_config_and_locale(
        Some(m_engine),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    let mut mv = MainView::new("main".to_string());
    mv.append_commits(commits);
    mv.set_finished();
    main_app.views.open_main(mv);
    main_app.tasks.changes_report = Some(m_report);
    main_app.apply_changes_rows();

    // Select `"Unstaged changes"`, press Enter to open split `Main | Diff`, then focus `MainView`.
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut main_app, 100, 24);
    assert_eq!(main_app.active_view(), Some(tigrs_ui::ViewKind::Diff));
    assert!(
        render_view(
            main_app.views.diff().expect("dv"),
            100,
            24,
            &main_app.config.options
        )
        .screen_text()
        .contains("UNSTAGED_V1_SENTINEL")
    );
    // Focus MainView (keeping split `Main | Diff` open).
    main_app.push_view(tigrs_ui::ViewKind::Main);
    assert_eq!(main_app.active_view(), Some(tigrs_ui::ViewKind::Main));

    // Edit `demo.txt` V1 -> V2 and press `R` from `MainView`!
    std::fs::write(mp.join("demo.txt"), "UNSTAGED_V2_AFTER_MAIN_R\n").expect("v2");
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut main_app, 100, 24);
    let split_v2 = render_view(
        main_app.views.diff().expect("dv"),
        100,
        24,
        &main_app.config.options,
    )
    .screen_text();
    assert!(
        split_v2.contains("UNSTAGED_V2_AFTER_MAIN_R"),
        "R from MainView in split Main|Diff kept stale V1 diff instead of V2:\n{split_v2}"
    );
    assert!(
        !split_v2.contains("UNSTAGED_V1_SENTINEL"),
        "R from MainView leaked stale V1 hunks:\n{split_v2}"
    );

    // Now revert `demo.txt` clean and press `R` from `MainView` -> split Diff must switch to HEAD commit!
    std::fs::write(mp.join("demo.txt"), "BASE_CONTENT\n").expect("clean");
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut main_app, 100, 24);
    assert_eq!(
        main_app.views.diff().expect("dv").diff().synthetic_kind,
        None,
        "R from MainView after reverting clean must replace stale UnstagedSection with HEAD commit diff"
    );
    assert_eq!(main_app.views.diff().expect("dv").commit_id(), head_id);

    // P1 #1: Make dirty again, move to newly inserted Unstaged changes row (row 0), open UnstagedSection
    // DiffView, revert clean, press `R` on DiffView -> pops!
    std::fs::write(mp.join("demo.txt"), "DIRTY_AGAIN\n").expect("dirty again");
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut main_app, 100, 24);
    handle_event_with_dimensions(&key(KeyCode::Char('k')), &mut main_app, 100, 24);
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut main_app, 100, 24);
    assert_eq!(
        main_app.views.diff().expect("dv").diff().synthetic_kind,
        Some(SyntheticDiffKind::UnstagedSection)
    );
    std::fs::write(mp.join("demo.txt"), "BASE_CONTENT\n").expect("clean again");
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut main_app, 100, 24);
    assert_eq!(
        main_app.active_view(),
        Some(tigrs_ui::ViewKind::Main),
        "R on an empty StatusSection DiffView must pop back instead of showing 0 files changed"
    );
}

#[test]
fn round7_review_regressions_bare_repo_refresh_status_header_split_and_unborn_clean() {
    use std::process::Command;
    use tigrs_git::GitEngine;

    let run_git_ok = |dir: &std::path::Path, args: &[&str]| {
        let st = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    };

    // 1. Sync bare-repo `Action::Refresh` (R) from MainView and DiffView succeeds with `"Refreshed"`.
    let tmp = TempDir::new().expect("tempdir");
    let src = tmp.path().join("src_repo");
    let bare = tmp.path().join("bare.git");
    std::fs::create_dir_all(&src).expect("mkdir src");
    run_git_ok(&src, &["init", "-b", "main"]);
    std::fs::write(src.join("a.txt"), "hello bare\n").expect("a.txt");
    run_git_ok(&src, &["add", "."]);
    run_git_ok(&src, &["commit", "-m", "initial"]);
    run_git_ok(
        tmp.path(),
        &[
            "clone",
            "--bare",
            src.to_str().expect("utf8"),
            bare.to_str().expect("utf8"),
        ],
    );
    let bare_engine = GitEngine::open(Some(&bare)).expect("open bare");
    let head = bare_engine.head_commit_id().expect("bare head");
    let head_diff = bare_engine.compute_commit_diff(head).expect("bare diff");
    let mut bare_app = AppState::with_engine_and_config_and_locale(
        Some(bare_engine),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    let mut bmv = MainView::new("main".to_string());
    bmv.append_commits(vec![CommitSummary {
        id: head,
        parents: ParentIds::new(),
        author_name: Arc::from("Tester"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("initial"),
    }]);
    bmv.set_finished();
    bare_app.views.open_main(bmv);
    let bdv = bare_app.create_diff_view(head_diff);
    bare_app.open_diff_view(bdv, false);
    bare_app.push_view(tigrs_ui::ViewKind::Main);
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut bare_app, 100, 24);
    assert_eq!(bare_app.ui.status_message.as_deref(), Some("Refreshed"));
    bare_app.push_view(tigrs_ui::ViewKind::Diff);
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut bare_app, 100, 24);
    assert_eq!(bare_app.ui.status_message.as_deref(), Some("Refreshed"));

    // 2. Split `Status | Diff` with cursor on `StatusRow::Header` (`Unstaged`):
    //    - External edit V1 -> V2 + `R` MUST refresh the visible split section diff to V2.
    //    - Reverting `a.txt` clean while an untracked file remains (`!report.is_empty()`) + `R`
    //      MUST update/clear the stale split diff (never leave stale V2 on screen).
    std::fs::write(src.join("a.txt"), "HEADER_SPLIT_V1\n").expect("v1");
    std::fs::write(src.join("other_untracked.txt"), "keep non-empty\n").expect("untracked");
    let wt_engine = GitEngine::open(Some(&src)).expect("open wt");
    let (_cs1, tok1) = tigrs_core::cancel::CancellationToken::new();
    let rep1 = wt_engine.load_status(&tok1).expect("status 1");
    let mut st_app = AppState::with_engine_and_config_and_locale(
        Some(wt_engine),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    st_app.views.open_status(StatusView::new(rep1));
    // Place cursor directly on the Unstaged section header (`StatusRow::Header`).
    if let Some(sv) = st_app.views.status_mut() {
        let mut found = false;
        for i in 0..sv.line_count() {
            sv.set_cursor(i, 24);
            if sv.selected_section() == Some(StatusSection::Unstaged) {
                found = true;
                break;
            }
        }
        assert!(found, "StatusView must have Unstaged section header");
    }
    // Press Enter on section header -> opens split `Status | Diff` with UnstagedSection.
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut st_app, 100, 24);
    assert_eq!(
        st_app.split_views(),
        Some((tigrs_ui::ViewKind::Status, tigrs_ui::ViewKind::Diff))
    );
    // Focus back on StatusView (cursor still on Unstaged header).
    st_app.push_view(tigrs_ui::ViewKind::Status);
    assert_eq!(
        st_app.views.status().and_then(StatusView::selected_section),
        Some(StatusSection::Unstaged)
    );
    assert!(
        render_view(
            st_app.views.diff().expect("dv"),
            100,
            24,
            &st_app.config.options
        )
        .screen_text()
        .contains("HEADER_SPLIT_V1")
    );

    // Edit `a.txt` V1 -> V2 and press `R` while cursor is on the Unstaged header!
    std::fs::write(src.join("a.txt"), "HEADER_SPLIT_V2\n").expect("v2");
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut st_app, 100, 24);
    let after_v2 = render_view(
        st_app.views.diff().expect("dv"),
        100,
        24,
        &st_app.config.options,
    )
    .screen_text();
    assert!(
        after_v2.contains("HEADER_SPLIT_V2") && !after_v2.contains("HEADER_SPLIT_V1"),
        "R in split Status|Diff on section header must refresh V1 -> V2:\n{after_v2}"
    );

    // Revert `a.txt` clean (while `other_untracked.txt` stays so `report` is NOT empty!) and press `R`.
    std::fs::write(src.join("a.txt"), "hello bare\n").expect("revert a.txt");
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut st_app, 100, 24);
    if let Some(dv) = st_app.views.diff() {
        let after_clean = render_view(dv, 100, 24, &st_app.config.options).screen_text();
        assert!(
            !after_clean.contains("HEADER_SPLIT_V2"),
            "R after reverting Unstaged section clean must not keep stale V2 diff:\n{after_clean}"
        );
    }

    // 3. Unborn-HEAD repo (`0 commits`) with split `Main | Diff` on Untracked changes:
    //    deleting the untracked file and pressing `R` from MainView clears the stale split DiffView!
    let unborn_dir = TempDir::new().expect("unborn");
    run_git_ok(unborn_dir.path(), &["init", "-b", "main"]);
    std::fs::write(unborn_dir.path().join("u.txt"), "UNBORN_UNTRACKED\n").expect("u.txt");
    let u_engine = GitEngine::open(Some(unborn_dir.path())).expect("open unborn");
    let (_csu, unborn_tok) = tigrs_core::cancel::CancellationToken::new();
    let u_rep = u_engine.load_status(&unborn_tok).expect("unborn status");
    let mut u_app = AppState::with_engine_and_config_and_locale(
        Some(u_engine),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    let mut umv = MainView::new("main".to_string());
    umv.set_finished();
    u_app.views.open_main(umv);
    u_app.tasks.changes_report = Some(u_rep);
    u_app.apply_changes_rows();
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut u_app, 100, 24);
    u_app.push_view(tigrs_ui::ViewKind::Main);
    assert_eq!(
        u_app.split_views(),
        Some((tigrs_ui::ViewKind::Main, tigrs_ui::ViewKind::Diff))
    );
    std::fs::remove_file(unborn_dir.path().join("u.txt")).expect("rm u.txt");
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut u_app, 100, 24);
    assert!(
        u_app.views.diff().is_none(),
        "R on unborn-HEAD MainView after reverting all changes clean must clear stale synthetic DiffView"
    );
}

#[test]
fn round8_review_regressions_main_refresh_preserves_status_owned_diff_and_clears_hidden_synthetic()
{
    use std::process::Command;
    use tigrs_git::GitEngine;

    let run_git_ok = |dir: &std::path::Path, args: &[&str]| {
        let st = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    };

    let tmp = TempDir::new().expect("tempdir");
    let rp = tmp.path();
    run_git_ok(rp, &["init", "-b", "main"]);
    std::fs::write(rp.join("a.txt"), "base line\n").expect("a.txt");
    run_git_ok(rp, &["add", "."]);
    run_git_ok(rp, &["commit", "-m", "initial commit"]);
    std::fs::write(rp.join("a.txt"), "STAGING_V1\n").expect("v1");

    let engine = GitEngine::open(Some(rp)).expect("open engine");
    let head = engine.head_commit_id().expect("head");
    let mut app = AppState::with_engine_and_config_and_locale(
        Some(engine),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    let mut mv = MainView::new("main".to_string());
    mv.append_commits(vec![CommitSummary {
        id: head,
        parents: ParentIds::new(),
        author_name: Arc::from("Tester"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("initial commit"),
    }]);
    mv.set_finished();
    app.views.open_main(mv);

    // 1. Open StatusView (`s`), select `a.txt`, press Enter -> split `Status | Diff` (owned by Status).
    //    Then press `m` (`ViewMain`) and press `R` -> MUST NOT clobber Status's staging DiffView!
    handle_event_with_dimensions(&key(KeyCode::Char('s')), &mut app, 100, 24);
    if let Some(sv) = app.views.status_mut() {
        for i in 0..sv.line_count() {
            sv.set_cursor(i, 24);
            if sv.selected_item().is_some_and(|it| it.path == "a.txt") {
                break;
            }
        }
    }
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app, 100, 24);
    assert_eq!(
        app.split_views(),
        Some((tigrs_ui::ViewKind::Status, tigrs_ui::ViewKind::Diff))
    );
    let expected_item = app
        .views
        .diff()
        .and_then(DiffView::status_item)
        .expect("staging diff must hold StatusItem")
        .clone();

    // Switch to Main (`m`) — `diff_owner` remains `Status`, `split_views()` is `None`.
    handle_event_with_dimensions(&key(KeyCode::Char('m')), &mut app, 100, 24);
    assert_eq!(app.active_view(), Some(tigrs_ui::ViewKind::Main));
    assert_eq!(app.split_views(), None);

    // Press `R` in MainView -> Status's staging `DiffView` must remain intact!
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut app, 100, 24);
    assert_eq!(
        app.views.diff().and_then(DiffView::status_item),
        Some(&expected_item),
        "R in MainView must NOT clobber a DiffView owned by StatusView"
    );
    // Move MainView cursor off the newly-added Unstaged row onto the commit row so `c` re-focuses
    // Status's staging `DiffView` via the `else if status_item.is_some()` path.
    handle_event_with_dimensions(&key(KeyCode::Char('j')), &mut app, 100, 24);
    handle_event_with_dimensions(&key(KeyCode::Char('c')), &mut app, 100, 24);
    assert_eq!(
        app.active_view(),
        Some(tigrs_ui::ViewKind::Diff),
        "`c` (ViewStage) must still open Status's staging DiffView after R in MainView"
    );
    assert_eq!(
        app.views.diff().and_then(DiffView::status_item),
        Some(&expected_item)
    );

    // 2. Hidden synthetic `DiffView` (`Main` -> Enter on Unstaged -> `q` -> edit V1->V2 -> `R` -> Enter):
    //    must clear hidden stale synthetic diff on `R` so reopening via `Enter` computes fresh V2!
    let mut app2 = AppState::with_engine_and_config_and_locale(
        app.engine.clone(),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    let mut mv2 = MainView::new("main".to_string());
    mv2.append_commits(vec![CommitSummary {
        id: head,
        parents: ParentIds::new(),
        author_name: Arc::from("Tester"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("initial commit"),
    }]);
    mv2.set_finished();
    app2.views.open_main(mv2);
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut app2, 100, 24);
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app2, 100, 24);
    assert!(
        render_view(
            app2.views.diff().expect("dv"),
            100,
            24,
            &app2.config.options
        )
        .screen_text()
        .contains("STAGING_V1")
    );
    // Close DiffView (`q`), edit disk V1 -> V2, press `R`, reopen via `Enter`.
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app2, 100, 24);
    assert_eq!(app2.active_view(), Some(tigrs_ui::ViewKind::Main));
    std::fs::write(rp.join("a.txt"), "STAGING_V2_AFTER_CLOSE_AND_R\n").expect("v2");
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut app2, 100, 24);
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app2, 100, 24);
    let reopened = render_view(
        app2.views.diff().expect("dv"),
        100,
        24,
        &app2.config.options,
    )
    .screen_text();
    assert!(
        reopened.contains("STAGING_V2_AFTER_CLOSE_AND_R"),
        "Reopening UnstagedSection after q -> edit -> R -> Enter showed stale V1:\n{reopened}"
    );
}

#[test]
fn round9_review_regressions_buried_dynamic_diffs_and_stash_split_refresh() {
    use std::process::Command;
    use tigrs_git::GitEngine;

    let run_git_ok = |dir: &std::path::Path, args: &[&str]| {
        let st = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    };

    let dir = TempDir::new().expect("tempdir");
    let rp = dir.path();
    run_git_ok(rp, &["init", "-b", "main"]);
    std::fs::write(rp.join("a.txt"), "BASE_LINE\n").expect("base");
    run_git_ok(rp, &["add", "."]);
    run_git_ok(rp, &["commit", "-m", "initial commit"]);
    std::fs::write(rp.join("a.txt"), "R9_BURIED_V1\n").expect("v1");

    let mut engine = GitEngine::open(Some(rp)).expect("open engine");
    let head = engine.head_commit_id().expect("head");
    let make_app = |eng: GitEngine| {
        let mut app = AppState::with_engine_and_config_and_locale(
            Some(eng),
            None,
            LocaleContext::uniform(Locale::En),
            &[],
        );
        let mut mv = MainView::new("main".to_string());
        mv.append_commits(vec![CommitSummary {
            id: head,
            parents: ParentIds::new(),
            author_name: Arc::from("Tester"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("initial commit"),
        }]);
        mv.set_finished();
        app.views.open_main(mv);
        app
    };

    // 1. P0-2 (buried StatusItem): `Status | Diff` on `a.txt` (V1) -> `m` (ViewMain) ->
    //    edit V1 -> V2 -> `R` on Main -> buried staging DiffView must keep StatusItem AND refresh to V2!
    //    Then revert `a.txt` clean -> `R` on Main -> buried staging DiffView must be cleared (`None`).
    let mut app = make_app(engine.clone());
    handle_event_with_dimensions(&key(KeyCode::Char('s')), &mut app, 100, 24);
    if let Some(sv) = app.views.status_mut() {
        for i in 0..sv.line_count() {
            sv.set_cursor(i, 24);
            if sv.selected_item().is_some_and(|it| it.path == "a.txt") {
                break;
            }
        }
    }
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app, 100, 24);
    assert_eq!(
        app.split_views(),
        Some((tigrs_ui::ViewKind::Status, tigrs_ui::ViewKind::Diff))
    );
    handle_event_with_dimensions(&key(KeyCode::Char('m')), &mut app, 100, 24);
    assert_eq!(app.active_view(), Some(tigrs_ui::ViewKind::Main));

    std::fs::write(rp.join("a.txt"), "R9_BURIED_V2_REFRESHED\n").expect("v2");
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut app, 100, 24);
    assert!(
        app.views
            .diff()
            .and_then(DiffView::status_item)
            .is_some_and(|it| it.path == "a.txt"),
        "buried StatusItem DiffView must stay intact while a.txt is still modified"
    );
    let buried_v2 =
        render_view(app.views.diff().expect("dv"), 100, 24, &app.config.options).screen_text();
    assert!(
        buried_v2.contains("R9_BURIED_V2_REFRESHED"),
        "buried StatusItem DiffView must show V2 after R on Main, got:\n{buried_v2}"
    );

    // Watcher generation bump without `R`, followed by `c` (ViewStage) on commit row -> refreshes to V3!
    std::fs::write(rp.join("a.txt"), "R9_STAGE_V3_WATCHER\n").expect("v3");
    let _ = engine.purge_caches();
    handle_event_with_dimensions(&key(KeyCode::Char('j')), &mut app, 100, 24);
    handle_event_with_dimensions(&key(KeyCode::Char('c')), &mut app, 100, 24);
    assert_eq!(app.active_view(), Some(tigrs_ui::ViewKind::Diff));
    let stage_v3 =
        render_view(app.views.diff().expect("dv"), 100, 24, &app.config.options).screen_text();
    assert!(
        stage_v3.contains("R9_STAGE_V3_WATCHER"),
        "`c` (ViewStage) after watcher generation bump must recompute V3, got:\n{stage_v3}"
    );
    handle_event_with_dimensions(&key(KeyCode::Char('m')), &mut app, 100, 24);

    // Revert clean -> `R` on Main -> buried staging DiffView must be cleared (`None`).
    std::fs::write(rp.join("a.txt"), "BASE_LINE\n").expect("revert");
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut app, 100, 24);
    assert!(
        app.views.diff().is_none(),
        "buried StatusItem DiffView must be cleared after item reverts clean and R runs on Main"
    );

    // 2. P0-2 (buried Main|Diff UnstagedSection): `Main | Diff` (Unstaged V1) -> `s` (ViewStatus) ->
    //    edit V1 -> V2 -> `R` on Status -> `q` back to Main|Diff -> must show V2!
    //    Then revert clean -> `s` -> `R` -> `q` -> buried UnstagedSection must be cleared!
    std::fs::write(rp.join("a.txt"), "R9_MAIN_UNSTAGED_V1\n").expect("main v1");
    let mut app2 = make_app(engine.clone());
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut app2, 100, 24);
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app2, 100, 24);
    assert_eq!(
        app2.split_views(),
        Some((tigrs_ui::ViewKind::Main, tigrs_ui::ViewKind::Diff))
    );
    handle_event_with_dimensions(&key(KeyCode::Char('s')), &mut app2, 100, 24);
    assert_eq!(app2.active_view(), Some(tigrs_ui::ViewKind::Status));

    std::fs::write(rp.join("a.txt"), "R9_MAIN_UNSTAGED_V2\n").expect("main v2");
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut app2, 100, 24);
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app2, 100, 24);
    assert_eq!(
        app2.split_views(),
        Some((tigrs_ui::ViewKind::Main, tigrs_ui::ViewKind::Diff))
    );
    let main_v2 = render_view(
        app2.views.diff().expect("dv"),
        100,
        24,
        &app2.config.options,
    )
    .screen_text();
    assert!(
        main_v2.contains("R9_MAIN_UNSTAGED_V2"),
        "buried Main|Diff UnstagedSection must show V2 after R on Status + q, got:\n{main_v2}"
    );

    // Revert clean -> `s` -> `R` -> buried UnstagedSection must be cleared!
    std::fs::write(rp.join("a.txt"), "BASE_LINE\n").expect("revert2");
    handle_event_with_dimensions(&key(KeyCode::Char('s')), &mut app2, 100, 24);
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut app2, 100, 24);
    assert!(
        app2.views.diff().is_none(),
        "buried UnstagedSection DiffView must be cleared after reverting clean and pressing R on Status"
    );

    // 3. P1 #1 (`Stash | Diff`): open StashView (`y`), Enter -> `Stash | Diff`, drop stash externally,
    //    press `R` in StashView -> StashView becomes empty AND split DiffView is cleared!
    std::fs::write(rp.join("a.txt"), "R9_STASH_PAYLOAD\n").expect("stash payload");
    run_git_ok(rp, &["stash", "push", "-m", "r9 stash entry"]);
    let mut app3 = make_app(engine);
    handle_event_with_dimensions(&key(KeyCode::Char('y')), &mut app3, 100, 24);
    assert_eq!(app3.active_view(), Some(tigrs_ui::ViewKind::Stash));
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app3, 100, 24);
    assert_eq!(
        app3.split_views(),
        Some((tigrs_ui::ViewKind::Stash, tigrs_ui::ViewKind::Diff))
    );
    // Focus StashView (`Tab`), externally drop stash, press `R` -> split DiffView must clear!
    handle_event_with_dimensions(&key(KeyCode::Tab), &mut app3, 100, 24);
    assert_eq!(app3.active_view(), Some(tigrs_ui::ViewKind::Stash));
    run_git_ok(rp, &["stash", "drop"]);
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut app3, 100, 24);
    assert!(
        app3.views.diff().is_none(),
        "Stash | Diff split must clear DiffView when external stash drop leaves StashView empty on R"
    );
}

#[test]
fn round10_review_regressions_context_trim_stage_resurrect_parent_popover_and_reset() {
    use std::process::Command;
    use tigrs_git::GitEngine;
    use tigrs_ui::options::{MenuAction, OptionEffect, OptionMenuState, TOGGLE_MENU_ITEMS};

    let run_git_ok = |dir: &std::path::Path, args: &[&str]| {
        let st = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    };

    let dir = TempDir::new().expect("tempdir");
    let rp = dir.path();
    run_git_ok(rp, &["init", "-b", "main"]);
    let base: Vec<String> = (1..=12).map(|i| format!("CTX_LINE_{i:02}")).collect();
    std::fs::write(rp.join("a.txt"), format!("{}\n", base.join("\n"))).expect("a.txt");
    std::fs::write(rp.join("b.txt"), "B_BASE\n").expect("b.txt");
    std::fs::write(rp.join("old_name.txt"), "RENAMED_BODY\n").expect("old_name.txt");
    run_git_ok(rp, &["add", "."]);
    run_git_ok(rp, &["commit", "-m", "initial commit"]);

    // Commit a rename so we can test the file details popover (P1 #6).
    run_git_ok(rp, &["mv", "old_name.txt", "new_name.txt"]);
    run_git_ok(rp, &["commit", "-m", "rename file"]);

    // Edit line 6 of a.txt (3 leading context lines 3..=5, 3 trailing context lines 7..=9).
    let mut edited = base.clone();
    edited[5] = "CTX_LINE_06_EDITED".to_string();
    std::fs::write(rp.join("a.txt"), format!("{}\n", edited.join("\n"))).expect("a mod");
    std::fs::write(rp.join("b.txt"), "B_MODIFIED\n").expect("b mod");
    std::fs::write(rp.join("u.txt"), "UNTRACKED_PAYLOAD\n").expect("u.txt");

    let mut engine = GitEngine::open(Some(rp)).expect("open engine");
    let head = engine.head_commit_id().expect("head");

    // 1. P0-1: Trailing context trimming for `diff_context = 1` and `2` must keep lines
    //    IMMEDIATELY following the edit (`CTX_LINE_07`, `CTX_LINE_08`), NOT drop them!
    let (_cs, tok) = tigrs_core::cancel::CancellationToken::new();
    let rep = engine.load_status(&tok).expect("status");
    let a_item = rep
        .unstaged
        .iter()
        .find(|it| it.path == "a.txt")
        .expect("a.txt unstaged")
        .clone();
    let a_diff = engine.compute_status_item_diff(&a_item).expect("a diff");

    let opts1 = ViewOptions {
        diff_context: 1,
        ..ViewOptions::default()
    };
    let dv1 = DiffView::new_with_options(a_diff.clone(), &opts1, None);
    let screen1 = render_view(&dv1, 100, 24, &opts1).screen_text();
    assert!(
        screen1.contains("CTX_LINE_05") && screen1.contains("CTX_LINE_07"),
        "diff_context=1 must keep adjacent leading CTX_LINE_05 and trailing CTX_LINE_07:\n{screen1}"
    );
    assert!(
        !screen1.contains("CTX_LINE_08") && !screen1.contains("CTX_LINE_09"),
        "diff_context=1 must trim outer trailing lines 08 and 09:\n{screen1}"
    );

    let opts2 = ViewOptions {
        diff_context: 2,
        ..ViewOptions::default()
    };
    let dv2 = DiffView::new_with_options(a_diff, &opts2, None);
    let screen2 = render_view(&dv2, 100, 24, &opts2).screen_text();
    assert!(
        screen2.contains("CTX_LINE_07")
            && screen2.contains("CTX_LINE_08")
            && !screen2.contains("CTX_LINE_09"),
        "diff_context=2 must keep CTX_LINE_07 and CTX_LINE_08 and trim CTX_LINE_09:\n{screen2}"
    );

    // 2. P1 #6: File details popover on renamed file must show `diff --git a/old_name.txt b/new_name.txt`.
    let rename_diff = engine.compute_commit_diff(head).expect("rename diff");
    let mut rename_dv = DiffView::new_with_options(rename_diff, &ViewOptions::default(), None);
    for i in 0..rename_dv.line_count() {
        rename_dv.set_cursor(i, 24);
        if rename_dv.current_file() == Some("new_name.txt") {
            break;
        }
    }
    rename_dv.toggle_file_details();
    let popover_screen = render_view(&rename_dv, 120, 24, &ViewOptions::default()).screen_text();
    assert!(
        popover_screen.contains("diff --git a/old_name.txt b/new_name.txt"),
        "File details popover on renamed file must use source_path, got:\n{popover_screen}"
    );

    // 3. P1 #7: `OptionMenuState::current_reset_action` on `DiffContext` returns `ResetDiffContext`
    //    and resets `diff_context` back to 3 with `OptionEffect::RefreshDiff`.
    let diff_ctx_idx = TOGGLE_MENU_ITEMS
        .iter()
        .position(|it| matches!(it.action, MenuAction::DiffContext(_)))
        .expect("diff context item");
    let mut menu = OptionMenuState::new();
    menu.selected = diff_ctx_idx;
    assert_eq!(
        menu.current_reset_action(),
        Some(MenuAction::ResetDiffContext)
    );
    let mut opts_reset = ViewOptions {
        diff_context: 7,
        ..ViewOptions::default()
    };
    let (msg, eff) = opts_reset.apply_menu_action(MenuAction::ResetDiffContext);
    assert_eq!(opts_reset.diff_context, 3);
    assert_eq!(eff, OptionEffect::RefreshDiff);
    assert_eq!(msg, ":reset diff-context = 3");

    // 4. P1 #1: `,` (`Action::Parent`) inside `Status | Diff` steps `StatusView` (NOT buried `MainView`)!
    let mut app = AppState::with_engine_and_config_and_locale(
        Some(engine.clone()),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    let mut mv = MainView::new("main".to_string());
    mv.append_commits(vec![CommitSummary {
        id: head,
        parents: ParentIds::new(),
        author_name: Arc::from("Tester"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("rename file"),
    }]);
    mv.set_finished();
    app.views.open_main(mv);
    handle_event_with_dimensions(&key(KeyCode::Char('s')), &mut app, 100, 24);
    assert!(app.views.status_mut().expect("sv").select_item(
        StatusSection::Unstaged,
        std::ffi::OsStr::new("a.txt"),
        24,
    ));
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app, 100, 24);
    assert_eq!(
        app.split_views(),
        Some((tigrs_ui::ViewKind::Status, tigrs_ui::ViewKind::Diff))
    );
    let main_cursor_before = app.views.main().expect("main").cursor();
    handle_event_with_dimensions(&key(KeyCode::Char(',')), &mut app, 100, 24);
    assert_eq!(
        app.split_views(),
        Some((tigrs_ui::ViewKind::Status, tigrs_ui::ViewKind::Diff)),
        "`,` in Status|Diff must preserve Status|Diff ownership"
    );
    assert_eq!(
        app.views.main().expect("main").cursor(),
        main_cursor_before,
        "`,` in Status|Diff must NOT mutate buried MainView cursor"
    );
    assert_eq!(
        app.views
            .diff()
            .and_then(DiffView::status_item)
            .map(|i| i.path.as_str()),
        Some("b.txt"),
        "`,` in Status|Diff must advance StatusView to b.txt"
    );

    // 5. P0-3a & P1 #2: Externally reverting `b.txt` clean + watcher generation bump ->
    //    pressing `c` (`ViewStage`) or `d` (`ViewDiff` from Tree) must clear DiffView (NO zombie empty diff!).
    handle_event_with_dimensions(&key(KeyCode::Char('m')), &mut app, 100, 24);
    std::fs::write(rp.join("b.txt"), "B_BASE\n").expect("revert b.txt");
    let _ = engine.purge_caches();
    // Move to commit row (past any Changes rows) before pressing `c`.
    if let Some(m) = app.views.main_mut() {
        let last = m.line_count().saturating_sub(1);
        m.set_cursor(last, 24);
    }
    handle_event_with_dimensions(&key(KeyCode::Char('c')), &mut app, 100, 24);
    assert_eq!(
        app.active_view(),
        Some(tigrs_ui::ViewKind::Main),
        "`c` on cleaned StatusItem must NOT focus a zombie empty DiffView"
    );
    assert!(app.views.diff().is_none());

    // 6. P0-3b: Formerly `Untracked` file `u.txt` that is now staged via `git add u.txt` ->
    //    pressing `c` (`ViewStage`) must clear DiffView and MUST NOT reopen `"Untracked file: u.txt"`!
    handle_event_with_dimensions(&key(KeyCode::Char('s')), &mut app, 100, 24);
    assert!(app.views.status_mut().expect("sv").select_item(
        StatusSection::Untracked,
        std::ffi::OsStr::new("u.txt"),
        24,
    ));
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app, 100, 24);
    assert_eq!(
        app.views
            .diff()
            .and_then(DiffView::status_item)
            .map(|i| (i.section, i.path.as_str())),
        Some((StatusSection::Untracked, "u.txt"))
    );
    handle_event_with_dimensions(&key(KeyCode::Char('m')), &mut app, 100, 24);
    run_git_ok(rp, &["add", "u.txt"]);
    let _ = engine.purge_caches();
    if let Some(m) = app.views.main_mut() {
        let last = m.line_count().saturating_sub(1);
        m.set_cursor(last, 24);
    }
    handle_event_with_dimensions(&key(KeyCode::Char('c')), &mut app, 100, 24);
    assert!(
        app.views.diff().is_none(),
        "`c` on formerly Untracked file after `git add` must clear DiffView, never resurrect bogus Untracked diff!"
    );

    // 7. P1 #2 (`ViewDiff` from Tree on stale buried dynamic diff) & P1 #4 (worktree BlobView flag).
    handle_event_with_dimensions(&key(KeyCode::Char('s')), &mut app, 100, 24);
    assert!(app.views.status_mut().expect("sv").select_item(
        StatusSection::Unstaged,
        std::ffi::OsStr::new("a.txt"),
        24,
    ));
    // Open BlobView (`b`) from StatusView on unstaged `a.txt` -> must be worktree-backed!
    let _ = tigrs_ui::app::actions::view_switch::handle_view_blob(&mut app, 24);
    assert_eq!(app.active_view(), Some(tigrs_ui::ViewKind::Blob));
    assert!(
        app.views.blob().expect("blob").is_worktree_backed(),
        "BlobView opened from unstaged StatusView item must be marked worktree-backed"
    );
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app, 100, 24);

    // Open DiffView on unstaged `a.txt`, switch to Tree (`t`), revert `a.txt`, purge caches, press `d`!
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app, 100, 24);
    handle_event_with_dimensions(&key(KeyCode::Char('t')), &mut app, 100, 24);
    assert_eq!(app.active_view(), Some(tigrs_ui::ViewKind::Tree));
    std::fs::write(rp.join("a.txt"), format!("{}\n", base.join("\n"))).expect("revert a.txt");
    let _ = engine.purge_caches();
    handle_event_with_dimensions(&key(KeyCode::Char('d')), &mut app, 100, 24);
    assert_eq!(
        app.active_view(),
        Some(tigrs_ui::ViewKind::Tree),
        "`d` from TreeView must clear stale reverted DiffView instead of resurfacing it"
    );
    assert!(app.views.diff().is_none());
}

#[test]
fn round11_review_regressions_expand_context_gaps_unmerged_main_changes_and_banner_header() {
    use std::collections::BTreeMap;
    use std::process::Command;
    use tigrs_core::DiffPresentation;
    use tigrs_git::GitEngine;
    use tigrs_ui::diff::ExpandedItem;
    use tigrs_ui::diff::expand::{expand_file_items, expand_file_items_with_hunk_context};

    let run_git = |dir: &std::path::Path, args: &[&str]| {
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("git")
    };
    let run_git_ok = |dir: &std::path::Path, args: &[&str]| {
        let out = run_git(dir, args);
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // 1. P0-2 & P1 #4: Per-hunk expansion under `diff_context = 0` (both directions + `is_full`)
    //    must NEVER drop unchanged lines mid-stream, and Banner headers must account for
    //    `DIFF_CONTEXT_FULL` and `prev_hunk_extra`!
    let dir = TempDir::new().expect("tempdir");
    let rp = dir.path();
    run_git_ok(rp, &["init", "-b", "main"]);
    // 18 lines; edits on line 2 and line 15 -> Hunk 0 covers 1..=5, gap is 6..=11 (6 lines), Hunk 1 covers 12..=18.
    let base: Vec<String> = (1..=18).map(|i| format!("ROW_{i:02}")).collect();
    std::fs::write(rp.join("gap.txt"), format!("{}\n", base.join("\n"))).expect("base");
    run_git_ok(rp, &["add", "."]);
    run_git_ok(rp, &["commit", "-m", "base"]);

    let mut edited = base.clone();
    edited[1] = "ROW_02_EDITED".to_string();
    edited[14] = "ROW_15_EDITED".to_string();
    std::fs::write(rp.join("gap.txt"), format!("{}\n", edited.join("\n"))).expect("edited");

    let engine = GitEngine::open(Some(rp)).expect("open");
    let (_cs, tok) = tigrs_core::cancel::CancellationToken::new();
    let rep = engine.load_status(&tok).expect("status");
    let gap_item = rep
        .unstaged
        .iter()
        .find(|i| i.path == "gap.txt")
        .expect("gap.txt")
        .clone();
    let gap_diff = engine
        .compute_status_item_diff(&gap_item)
        .expect("gap diff");
    let file = &gap_diff.files[0];
    assert_eq!(file.hunks.len(), 2, "expected 2 hunks in gap.txt");

    let edited_arcs: Arc<[Arc<str>]> = edited.iter().map(|s| Arc::from(s.as_str())).collect();

    // 1a. Global `diff_context = 0`, expand Hunk 1 by +10 (`next_extra = 7 >= total_gap (6)`):
    //     lines 2..=15 must ALL appear in strictly ascending order with ZERO missing lines!
    let mut extra_h1 = BTreeMap::new();
    extra_h1.insert((0, 1), 10usize);
    let items_h1 =
        expand_file_items_with_hunk_context(0, file, Some(&edited_arcs), 0, false, Some(&extra_h1));
    let new_lns_h1: Vec<u32> = items_h1
        .iter()
        .filter_map(|it| match it {
            ExpandedItem::Line(l) => l.new_lineno,
            ExpandedItem::HunkHeader { .. } => None,
        })
        .collect();
    for expected in 2u32..=15u32 {
        assert!(
            new_lns_h1.contains(&expected),
            "P0-2 regression (expand Hunk 1 with diff_context=0): missing line {expected} in {new_lns_h1:?}"
        );
    }
    assert!(
        new_lns_h1.windows(2).all(|w| w[0] < w[1]),
        "expanded lines must be strictly ascending with no duplicates: {new_lns_h1:?}"
    );

    // 1b. Symmetric: Global `diff_context = 0`, expand Hunk 0 by +10 (`prev_extra = 7 >= total_gap`):
    //     lines 1..=15 must ALL appear with ZERO missing leading context lines in Hunk 1!
    let mut extra_h0 = BTreeMap::new();
    extra_h0.insert((0, 0), 10usize);
    let items_h0 =
        expand_file_items_with_hunk_context(0, file, Some(&edited_arcs), 0, false, Some(&extra_h0));
    let new_lns_h0: Vec<u32> = items_h0
        .iter()
        .filter_map(|it| match it {
            ExpandedItem::Line(l) => l.new_lineno,
            ExpandedItem::HunkHeader { .. } => None,
        })
        .collect();
    for expected in 1u32..=15u32 {
        assert!(
            new_lns_h0.contains(&expected),
            "P0-2 regression (expand Hunk 0 with diff_context=0): missing line {expected} in {new_lns_h0:?}"
        );
    }
    assert!(new_lns_h0.windows(2).all(|w| w[0] < w[1]));

    // 1c. `is_full = true` with `context = 0`: ALL 18 lines must appear with ZERO holes!
    let items_full = expand_file_items(0, file, Some(&edited_arcs), 0, true);
    let new_lns_full: Vec<u32> = items_full
        .iter()
        .filter_map(|it| match it {
            ExpandedItem::Line(l) => l.new_lineno,
            ExpandedItem::HunkHeader { .. } => None,
        })
        .collect();
    assert_eq!(new_lns_full, (1u32..=18u32).collect::<Vec<_>>());

    // 1d. P1 #4: Banner mode with `DIFF_CONTEXT_FULL` must NOT say "unchanged lines"!
    let opts_full_banner = ViewOptions {
        diff_context: ViewOptions::DIFF_CONTEXT_FULL,
        diff_presentation: DiffPresentation::Banner,
        ..ViewOptions::default()
    };
    let blob_provider = |_: tigrs_git::ObjectId| Some(Arc::clone(&edited_arcs));
    let dv_full =
        DiffView::new_with_options(gap_diff.clone(), &opts_full_banner, Some(&blob_provider));
    let screen_full = render_view(&dv_full, 120, 40, &opts_full_banner).screen_text();
    assert!(
        !screen_full.contains("unchanged line"),
        "Banner mode with diff_context=full must not display 'unchanged lines' hint:\n{screen_full}"
    );

    // 2. P0-3: `MainView` `"Unstaged changes"` folds `report.unmerged`:
    //    opening AND refreshing it must display conflicted files (NOT empty / NOT auto-closed!).
    let cdir = TempDir::new().expect("conflict dir");
    let cp = cdir.path();
    run_git_ok(cp, &["init", "-b", "main"]);
    std::fs::write(cp.join("conflict.txt"), "base_conflict\n").expect("c base");
    std::fs::write(cp.join("normal.txt"), "base_normal\n").expect("n base");
    run_git_ok(cp, &["add", "."]);
    run_git_ok(cp, &["commit", "-m", "base"]);
    run_git_ok(cp, &["checkout", "-b", "side"]);
    std::fs::write(cp.join("conflict.txt"), "SIDE_BRANCH_VALUE\n").expect("side");
    run_git_ok(cp, &["add", "conflict.txt"]);
    run_git_ok(cp, &["commit", "-m", "side change"]);
    run_git_ok(cp, &["checkout", "main"]);
    std::fs::write(cp.join("conflict.txt"), "MAIN_BRANCH_VALUE\n").expect("main");
    run_git_ok(cp, &["add", "conflict.txt"]);
    run_git_ok(cp, &["commit", "-m", "main change"]);
    // Trigger merge conflict (`report.unmerged` = [conflict.txt], `report.unstaged` = []).
    let merge_out = run_git(cp, &["merge", "side"]);
    assert!(!merge_out.status.success(), "expected merge conflict");

    let c_eng = GitEngine::open(Some(cp)).expect("open c_eng");
    let c_head = c_eng.head_commit_id().expect("c_head");
    let (_cs_c, tok_c) = tigrs_core::cancel::CancellationToken::new();
    let c_rep = c_eng.load_status(&tok_c).expect("c status");
    assert!(c_rep.unstaged.is_empty());
    assert_eq!(c_rep.unmerged.len(), 1);

    let mut c_app = AppState::with_engine_and_config_and_locale(
        Some(c_eng),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    let mut cmv = MainView::new("main".to_string());
    cmv.append_commits(vec![CommitSummary {
        id: c_head,
        parents: ParentIds::new(),
        author_name: Arc::from("Tester"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("main change"),
    }]);
    cmv.set_finished();
    c_app.views.open_main(cmv);
    c_app.tasks.changes_report = Some(c_rep);
    c_app.apply_changes_rows();
    // Row 0 is `"Unstaged changes"` (folding unmerged `conflict.txt`); press Enter -> must show `conflict.txt`!
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut c_app, 100, 24);
    assert_eq!(c_app.active_view(), Some(tigrs_ui::ViewKind::Diff));
    let c_screen = render_view(
        c_app.views.diff().expect("dv"),
        100,
        24,
        &c_app.config.options,
    )
    .screen_text();
    assert!(
        c_screen.contains("conflict.txt"),
        "MainView Unstaged changes with only unmerged conflicts must render conflict.txt, got:\n{c_screen}"
    );
    // Pressing `R` on that `UnstagedSection` DiffView must keep it open and STILL show `conflict.txt`!
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut c_app, 100, 24);
    assert_eq!(c_app.active_view(), Some(tigrs_ui::ViewKind::Diff));
    let c_screen_refreshed = render_view(
        c_app.views.diff().expect("dv"),
        100,
        24,
        &c_app.config.options,
    )
    .screen_text();
    assert!(
        c_screen_refreshed.contains("conflict.txt"),
        "R on UnstagedSection DiffView with only unmerged conflicts must NOT close/empty it:\n{c_screen_refreshed}"
    );
    // Also edit `normal.txt` so BOTH unstaged and unmerged exist -> R must show BOTH files!
    std::fs::write(cp.join("normal.txt"), "MODIFIED_NORMAL_R11\n").expect("normal mod");
    handle_event_with_dimensions(&key(KeyCode::Char('R')), &mut c_app, 100, 24);
    let c_both = format!("{:?}", c_app.views.diff().expect("dv").diff().files);
    assert!(
        c_both.contains("normal.txt") && c_both.contains("conflict.txt"),
        "UnstagedSection with both unstaged + unmerged must show both files, got: {c_both}"
    );
}

#[test]
fn round12_review_regressions_hunk0_prefix_order_formatter_sgr_and_banner_deleted_range() {
    use std::collections::BTreeMap;
    use tigrs_core::DiffPresentation;
    use tigrs_git::{
        CommitDiff, DiffHunk, DiffLineKind, DiffSummaryStats, FileChangeStatus, FileDiff, HunkLine,
        ObjectId,
    };
    use tigrs_ui::diff::expand::{ExpandedItem, expand_file_items_with_hunk_context};
    use tigrs_ui::diff::{LineMarker, RowCell, RowPair, run_external_formatter};

    // 1. P0-5: Hunk 0 leading context expansion must emit `HunkHeader { hunk_idx: 0 }` BEFORE
    //    the expanded prefix lines so `⋯ N unchanged lines ⋯` never sits between adjacent lines!
    let blob: Vec<Arc<str>> = (1..=30)
        .map(|i| Arc::from(format!("LINE_{i:02}")))
        .collect();
    let hunk0_file = FileDiff {
        path: "top_gap.rs".to_string(),
        status: FileChangeStatus::Modified,
        additions: 1,
        deletions: 1,
        hunks: vec![DiffHunk {
            old_start: 20,
            old_len: 7,
            new_start: 20,
            new_len: 7,
            lines: vec![
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "LINE_20".into(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "LINE_21".into(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "LINE_22".into(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Remove,
                    content: "OLD_23".into(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "LINE_23".into(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "LINE_24".into(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "LINE_25".into(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Context,
                    content: "LINE_26".into(),
                    no_newline_at_eof: false,
                },
            ],
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut extra = BTreeMap::new();
    extra.insert((0, 0), 10usize);
    let items =
        expand_file_items_with_hunk_context(0, &hunk0_file, Some(&blob), 3, false, Some(&extra));
    assert!(
        matches!(
            items.first(),
            Some(ExpandedItem::HunkHeader { hunk_idx: 0 })
        ),
        "HunkHeader 0 must precede hunk 0's expanded prefix lines, got: {:?}",
        items.first()
    );
    let first_line_no = match items.get(1) {
        Some(ExpandedItem::Line(l)) => l.new_lineno,
        other => panic!("expected ExpandedItem::Line after HunkHeader 0, got: {other:?}"),
    };
    assert_eq!(first_line_no, Some(10));

    // Render in Banner mode and verify the "9 unchanged lines" banner appears ABOVE LINE_10!
    let top_diff = CommitDiff {
        commit_id: ObjectId::empty_tree(gix::hash::Kind::Sha1),
        parent_ids: Vec::new(),
        author_name: Arc::from("Tester"),
        author_email: Arc::from("tester@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Tester"),
        committer_email: Arc::from("tester@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("top gap test"),
        body: None,
        files: vec![hunk0_file.clone()],
        stats: DiffSummaryStats {
            files_changed: 1,
            insertions: 1,
            deletions: 1,
        },
        is_shallow: false,
        synthetic_kind: None,
    };
    let opts_banner = ViewOptions {
        diff_presentation: DiffPresentation::Banner,
        ..ViewOptions::default()
    };
    let blob_arc: Arc<[Arc<str>]> = Arc::from(blob.as_slice());
    let provider = |_: ObjectId| Some(Arc::clone(&blob_arc));
    let mut dv_top = DiffView::new_with_options(top_diff, &opts_banner, Some(&provider));
    for i in 0..dv_top.line_count() {
        dv_top.set_cursor(i, 24);
        if dv_top.document_arc().rows[i].row_type == tigrs_ui::diff::DiffLineType::HunkHeader {
            break;
        }
    }
    let _ = dv_top.expand_current_hunk_context(10, &opts_banner, Some(&provider), 24);
    let banner_screen = render_view(&dv_top, 100, 30, &opts_banner).screen_text();
    let banner_pos = banner_screen
        .find("9 unchanged lines")
        .expect("expected '9 unchanged lines' banner");
    let line10_pos = banner_screen.find("LINE_10").expect("expected LINE_10");
    assert!(
        banner_pos < line10_pos,
        "Banner '9 unchanged lines' must appear ABOVE expanded LINE_10:\n{banner_screen}"
    );

    // 2. P1 #2: Deleted file (`new_start == 0, new_len == 0`) in Banner mode shows `1..2`, NOT `0..0`,
    //    and `diff_context = 0` adds trimmed canonical context lines to Banner `unchanged` count!
    let del_diff = CommitDiff {
        commit_id: ObjectId::empty_tree(gix::hash::Kind::Sha1),
        parent_ids: Vec::new(),
        author_name: Arc::from("Tester"),
        author_email: Arc::from("tester@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Tester"),
        committer_email: Arc::from("tester@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("deleted file test"),
        body: None,
        files: vec![FileDiff {
            path: "gone.txt".to_string(),
            status: FileChangeStatus::Deleted,
            deletions: 2,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 2,
                new_start: 0,
                new_len: 0,
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "bye 1".into(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "bye 2".into(),
                        no_newline_at_eof: false,
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        }],
        stats: DiffSummaryStats {
            files_changed: 1,
            insertions: 0,
            deletions: 2,
        },
        is_shallow: false,
        synthetic_kind: None,
    };
    let dv_del = DiffView::new_with_options(del_diff, &opts_banner, None);
    let del_screen = render_view(&dv_del, 100, 20, &opts_banner).screen_text();
    assert!(
        !del_screen.contains("0..0") && del_screen.contains("1..2"),
        "Deleted file Banner header must show 1..2, not 0..0:\n{del_screen}"
    );

    // 3. P0-6: External diff formatter preserves SGR colors in `RowCell` & painted `Canvas`,
    //    while stripping SGR from `search_text` and `yank_text_at_cursor`!
    let sgr_cell = RowCell::new_sgr_sanitized(
        LineMarker::None,
        "\x1b[32m+green_sgr\x1b[0m\x1b]0;evil_osc\x07",
        None,
    );
    assert!(
        sgr_cell.text.contains("\x1b[32m"),
        "RowCell::new_sgr_sanitized must preserve SGR escape sequences, got: {:?}",
        sgr_cell.text
    );
    assert!(
        !sgr_cell.text.contains("evil_osc"),
        "RowCell::new_sgr_sanitized must strip non-SGR OSC sequences"
    );
    let sgr_pair = RowPair::unified(sgr_cell, None, tigrs_ui::diff::DiffLineType::DiffHeader);
    assert_eq!(
        sgr_pair.search_text.as_ref(),
        "+green_sgr",
        "RowPair::unified must strip SGR from search_text"
    );

    #[cfg(unix)]
    {
        let caps_true = TerminalCapabilities {
            color_profile: ColorProfile::TrueColor,
            ..TerminalCapabilities::default()
        };
        let fmt_diff = CommitDiff {
            commit_id: ObjectId::empty_tree(gix::hash::Kind::Sha1),
            parent_ids: Vec::new(),
            author_name: Arc::from("Tester"),
            author_email: Arc::from("tester@example.com"),
            author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
            committer_name: Arc::from("Tester"),
            committer_email: Arc::from("tester@example.com"),
            committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
            title: Arc::from("fmt test"),
            body: None,
            files: vec![hunk0_file],
            stats: DiffSummaryStats {
                files_changed: 1,
                insertions: 1,
                deletions: 1,
            },
            is_shallow: false,
            synthetic_kind: None,
        };
        let doc = run_external_formatter(
            &fmt_diff,
            "printf '\\033[32m+formatted_green\\033[0m\\n'",
            60,
            &caps_true,
        )
        .expect("run external formatter");
        assert_eq!(doc.rows.len(), 1);
        let cell_text = doc.rows[0].left.as_ref().expect("left").text.as_ref();
        assert!(
            cell_text.contains("\x1b[32m"),
            "run_external_formatter must preserve SGR color sequences, got: {cell_text:?}"
        );
        assert_eq!(doc.rows[0].search_text.as_ref(), "+formatted_green");

        // Render via `render_view_to_writer` and verify green SGR (`32m`) is emitted on the row!
        let fmt_dv = DiffView::from_arc_and_document(
            Arc::new(fmt_diff),
            Arc::new(doc),
            None,
            true,
            &ViewOptions::default(),
        );
        let mut raw_ansi = Vec::new();
        render_view_to_writer(
            &fmt_dv,
            &mut raw_ansi,
            60,
            4,
            &ViewOptions::default(),
            &caps_true,
        )
        .expect("render external formatter diff");
        let ansi_str = String::from_utf8_lossy(&raw_ansi);
        assert!(
            ansi_str.contains("\x1b[32m") || ansi_str.contains(";32m"),
            "rendered external formatter row must emit green SGR color, got: {ansi_str:?}"
        );
        assert_eq!(
            fmt_dv.yank_text_at_cursor().as_deref(),
            Some("+formatted_green")
        );
    }
}

#[test]
fn round13_review_regressions_yank_no_newline_and_status_excludes_unmerged_isolation() {
    use std::process::Command;
    use tigrs_git::GitEngine;

    // 1. P1 #4: `yank_text_at_cursor()` on `\ No newline at end of file` must copy the row text,
    //    NOT `diff --git a/... b/...`!
    let no_nl_diff = CommitDiff {
        commit_id: make_oid(0x44),
        parent_ids: Vec::new(),
        author_name: Arc::from("Tester"),
        author_email: Arc::from("tester@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Tester"),
        committer_email: Arc::from("tester@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("no newline test"),
        body: None,
        files: vec![FileDiff {
            path: "no_nl.txt".to_string(),
            status: FileChangeStatus::Modified,
            additions: 1,
            deletions: 1,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 1,
                new_start: 1,
                new_len: 1,
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "old".into(),
                        no_newline_at_eof: true,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "new".into(),
                        no_newline_at_eof: true,
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        }],
        stats: DiffSummaryStats {
            files_changed: 1,
            insertions: 1,
            deletions: 1,
        },
        is_shallow: false,
        synthetic_kind: None,
    };
    let mut no_nl_dv = DiffView::new_with_options(no_nl_diff, &ViewOptions::default(), None);
    let no_nl_row = (0..no_nl_dv.line_count())
        .find(|&i| {
            no_nl_dv.document_arc().rows[i]
                .search_text
                .contains("\\ No newline")
        })
        .expect("find \\ No newline row");
    no_nl_dv.set_cursor(no_nl_row, 24);
    let yanked = no_nl_dv.yank_text_at_cursor().expect("yank no-newline row");
    assert!(
        yanked.contains("\\ No newline") && !yanked.starts_with("diff --git"),
        "yanking \\ No newline row must copy row text, not diff --git header, got: {yanked:?}"
    );

    // 2. P1 #2: Opening StatusView's `Unstaged` section header (which excludes `unmerged`),
    //    closing `StatusView` (`diff_owner = None`), and then opening `MainView`'s `"Unstaged changes"`
    //    must recompute to INCLUDE the unmerged file (not reuse StatusView's `excludes_unmerged` diff)!
    let dir = TempDir::new().expect("tempdir");
    let rp = dir.path();
    let run_git = |args: &[&str]| {
        Command::new("git")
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
            .expect("git")
    };
    let run_ok = |args: &[&str]| {
        let out = run_git(args);
        assert!(out.status.success(), "git {args:?} failed");
    };
    run_ok(&["init", "-b", "main"]);
    std::fs::write(rp.join("conflict.txt"), "base\n").expect("c");
    std::fs::write(rp.join("normal.txt"), "base_n\n").expect("n");
    run_ok(&["add", "."]);
    run_ok(&["commit", "-m", "base"]);
    run_ok(&["checkout", "-b", "side"]);
    std::fs::write(rp.join("conflict.txt"), "side\n").expect("side");
    run_ok(&["add", "conflict.txt"]);
    run_ok(&["commit", "-m", "side"]);
    run_ok(&["checkout", "main"]);
    std::fs::write(rp.join("conflict.txt"), "main\n").expect("main");
    run_ok(&["add", "conflict.txt"]);
    run_ok(&["commit", "-m", "main"]);
    assert!(!run_git(&["merge", "side"]).status.success());
    std::fs::write(rp.join("normal.txt"), "modified_n\n").expect("mod n");

    let eng = GitEngine::open(Some(rp)).expect("open");
    let head = eng.head_commit_id().expect("head");
    let (_cs, tok) = tigrs_core::cancel::CancellationToken::new();
    let rep = eng.load_status(&tok).expect("status");
    assert!(!rep.unstaged.is_empty() && !rep.unmerged.is_empty());

    let mut app = AppState::with_engine_and_config_and_locale(
        Some(eng),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    let mut mv = MainView::new("main".to_string());
    mv.append_commits(vec![CommitSummary {
        id: head,
        parents: ParentIds::new(),
        author_name: Arc::from("Tester"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("main"),
    }]);
    mv.set_finished();
    app.views.open_main(mv);
    app.tasks.changes_report = Some(rep);
    app.apply_changes_rows();

    // Open StatusView, select its `Unstaged` header, press Enter -> creates `excludes_unmerged` diff!
    handle_event_with_dimensions(&key(KeyCode::Char('s')), &mut app, 100, 24);
    if let Some(sv) = app.views.status_mut() {
        for i in 0..sv.line_count() {
            sv.set_cursor(i, 24);
            if sv.selected_section() == Some(StatusSection::Unstaged) {
                break;
            }
        }
    }
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app, 100, 24);
    let status_diff_dump = format!("{:?}", app.views.diff().expect("dv").diff().files);
    assert!(
        status_diff_dump.contains("normal.txt") && !status_diff_dump.contains("conflict.txt"),
        "StatusView Unstaged header must exclude unmerged conflict.txt: {status_diff_dump}"
    );
    // Switch to Status (`Tab`) and close Status (`q`), leaving `[Main, Diff]` with `diff_owner == None`!
    handle_event_with_dimensions(&key(KeyCode::Tab), &mut app, 100, 24);
    handle_event_with_dimensions(&key(KeyCode::Char('q')), &mut app, 100, 24);
    // Focus Main (`m`), ensure cursor is on `"Unstaged changes"`, press Enter -> MUST include `conflict.txt`!
    handle_event_with_dimensions(&key(KeyCode::Char('m')), &mut app, 100, 24);
    app.views.main_mut().expect("mv").set_cursor(0, 24);
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app, 100, 24);
    let main_diff_dump = format!("{:?}", app.views.diff().expect("dv").diff().files);
    assert!(
        main_diff_dump.contains("normal.txt") && main_diff_dump.contains("conflict.txt"),
        "MainView Unstaged changes must NOT reuse StatusView's excludes_unmerged diff after StatusView closes: {main_diff_dump}"
    );
}

#[test]
fn round14_review_regressions_narrow_sbs_grep_blame_unmerged_and_polish() {
    use std::process::Command;
    use tigrs_git::GitEngine;

    let dir = TempDir::new().expect("tempdir");
    let rp = dir.path();
    let run_git = |args: &[&str]| {
        Command::new("git")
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
            .expect("git")
    };
    let run_ok = |args: &[&str]| {
        let out = run_git(args);
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_ok(&["init", "-b", "main"]);
    std::fs::write(rp.join("edit.txt"), "old_line_1\nold_line_2\n").unwrap();
    std::fs::write(rp.join("old_name.rs"), "l1\nl2\ntarget_line\nl4\n").unwrap();
    std::fs::write(rp.join("gone.rs"), "will be deleted\n").unwrap();
    run_ok(&["add", "."]);
    run_ok(&["commit", "-m", "c1"]);

    std::fs::write(rp.join("old_name.rs"), "l1\nl2\ntarget_line_v2\nl4\n").unwrap();
    run_ok(&["add", "old_name.rs"]);
    run_ok(&["commit", "-m", "c2 edit target"]);

    // Rename old_name.rs -> new_name.rs and prepend 5 lines, plus delete gone.rs.
    run_ok(&["mv", "old_name.rs", "new_name.rs"]);
    std::fs::write(
        rp.join("new_name.rs"),
        "p1\np2\np3\np4\np5\nl1\nl2\ntarget_line_v2\nl4\n",
    )
    .unwrap();
    run_ok(&["rm", "gone.rs"]);
    run_ok(&["add", "new_name.rs"]);
    run_ok(&["commit", "-m", "c3 rename and delete"]);
    let eng = GitEngine::open(Some(rp)).unwrap();
    let c3 = eng.head_commit_id().unwrap();

    // 1. P0-3: Narrow Side-by-Side split downgrades primary DiffDocument to Unified so `+` lines
    //    are reachable and `1` stages ONLY the single selected `-` line, not paired `+`!
    std::fs::write(rp.join("edit.txt"), "new_line_1\nnew_line_2\n").unwrap();
    let mut sbs_app = AppState::with_engine_and_config_and_locale(
        Some(eng.clone()),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    sbs_app.config.options.diff_layout = tigrs_ui::options::DiffLayout::SideBySide;
    sbs_app.config.options.side_by_side_min_width = 80;
    sbs_app.config.options.vertical_split = tigrs_core::VerticalSplitMode::Vertical;
    let (_cs, tok) = tigrs_core::cancel::CancellationToken::new();
    sbs_app
        .views
        .open_status(StatusView::new(eng.load_status(&tok).unwrap()));
    // Open `Status | Diff` split at width 120 (Diff pane width ~60 < 80 -> Unified primary doc!).
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut sbs_app, 120, 24);
    assert_eq!(sbs_app.active_view(), Some(tigrs_ui::ViewKind::Diff));
    assert!(
        !sbs_app.views.diff().unwrap().is_side_by_side_document(),
        "narrow split DiffView must build Unified primary document"
    );
    // Find the `-old_line_1` row and verify `selected_lines()` returns ONLY 1 line index (not paired Add!).
    let del_row = {
        let dv = sbs_app.views.diff_mut().unwrap();
        (0..dv.line_count())
            .find(|&i| {
                dv.set_cursor(i, 22);
                dv.selected_lines().is_some_and(|(_, h, idxs)| {
                    idxs.len() == 1 && h.lines[idxs[0]].content == "old_line_1"
                })
            })
            .expect("find single -old_line_1 row in narrow fallback")
    };
    let add_row = {
        let dv = sbs_app.views.diff_mut().unwrap();
        (0..dv.line_count())
            .find(|&i| {
                dv.set_cursor(i, 22);
                dv.selected_lines().is_some_and(|(_, h, idxs)| {
                    idxs.len() == 1 && h.lines[idxs[0]].content == "new_line_1"
                })
            })
            .expect("find reachable +new_line_1 row in narrow fallback")
    };
    assert_ne!(del_row, add_row);
    // Stage ONLY `-old_line_1` with `1`: `new_line_1` must remain unstaged!
    sbs_app.views.diff_mut().unwrap().set_cursor(del_row, 22);
    handle_event_with_dimensions(&key(KeyCode::Char('1')), &mut sbs_app, 120, 24);
    let staged_diff =
        String::from_utf8_lossy(&run_git(&["diff", "--cached", "--", "edit.txt"]).stdout)
            .into_owned();
    assert!(
        staged_diff.contains("-old_line_1") && !staged_diff.contains("+new_line_1"),
        "narrow SBS fallback `1` must stage ONLY -old_line_1, got:\n{staged_diff}"
    );
    // Resize wide (200 cols -> diff pane >= 80) switches back to SideBySide!
    handle_event_with_dimensions(&Event::Resize(200, 24), &mut sbs_app, 200, 24);
    assert!(
        sbs_app.views.diff().unwrap().is_side_by_side_document(),
        "widening viewport past side_by_side_min_width must switch primary document back to SideBySide"
    );

    // 2. P0-4: GrepView Enter, ViewBlob (`f`), and split `Grep | Blob` read live working-tree files.
    run_ok(&["reset", "--hard", "HEAD"]);
    std::fs::write(rp.join("brand_new_staged.txt"), "WORKTREE_GREP_HIT_ONLY\n").unwrap();
    run_ok(&["add", "brand_new_staged.txt"]);
    let mut grep_app = AppState::with_engine_and_config_and_locale(
        Some(eng.clone()),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    let matches = eng.grep("WORKTREE_GREP_HIT_ONLY").unwrap();
    assert_eq!(matches.len(), 1);
    grep_app.views.open_grep(tigrs_ui::view::GrepView::new(
        "WORKTREE_GREP_HIT_ONLY".to_string(),
        matches,
    ));
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut grep_app, 100, 24);
    assert_eq!(grep_app.active_view(), Some(tigrs_ui::ViewKind::Blob));
    assert!(grep_app.views.blob().unwrap().is_worktree_backed());
    assert!(
        grep_app
            .views
            .blob()
            .unwrap()
            .raw_lines()
            .get(0)
            .is_some_and(|l| l.contains("WORKTREE_GREP_HIT_ONLY"))
    );

    // 3. P0-5: BlameView `,` follows `source_path` across rename and `source_line_number`!
    let mut blame_app = AppState::with_engine_and_config_and_locale(
        Some(eng.clone()),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    let blame_c3 = eng.blame_file(c3, "new_name.rs").unwrap();
    let mut bv =
        tigrs_ui::view::BlameView::from_result_with_options(blame_c3, &blame_app.config.options);
    let target_idx = bv
        .lines()
        .iter()
        .position(|l| l.content == "target_line_v2")
        .expect("find target_line_v2");
    bv.set_cursor(target_idx, 24);
    blame_app.views.open_blame(bv);
    handle_event_with_dimensions(&key(KeyCode::Char(',')), &mut blame_app, 100, 24);
    let parent_bv = blame_app.views.blame().unwrap();
    assert_eq!(
        parent_bv.path(),
        "old_name.rs",
        "BlameView `,` must follow source_path across file rename"
    );
    assert_eq!(
        parent_bv.cursor(),
        2,
        "BlameView `,` must jump to source_line_number - 1 (line 3 -> index 2)"
    );

    // 4. P0-8: DiffView `b` (ViewBlame) on deleted `gone.rs` in commit c3 blames parent commit c2!
    let mut del_blame_app = AppState::with_engine_and_config_and_locale(
        Some(eng.clone()),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    let c3_diff = eng.compute_commit_diff(c3).unwrap();
    let mut c3_dv = del_blame_app.create_diff_view(c3_diff);
    let gone_row = (0..c3_dv.line_count())
        .find(|&i| {
            c3_dv.set_cursor(i, 24);
            c3_dv.current_file() == Some("gone.rs")
        })
        .expect("find gone.rs row");
    c3_dv.set_cursor(gone_row, 24);
    del_blame_app.views.open_diff(c3_dv);
    handle_event_with_dimensions(&key(KeyCode::Char('b')), &mut del_blame_app, 100, 24);
    assert_eq!(del_blame_app.active_view(), Some(tigrs_ui::ViewKind::Blame));
    assert_ne!(
        del_blame_app.views.blame().unwrap().commit_oid(),
        c3,
        "blaming deleted file in commit diff must target parent commit, not deleting commit"
    );

    // 5. P0-7: StatusView `u` on Unmerged conflict stages and resolves it!
    run_ok(&["reset", "--hard", "HEAD"]);
    run_ok(&["checkout", "-b", "conflict-side"]);
    std::fs::write(rp.join("edit.txt"), "side_version\n").unwrap();
    run_ok(&["add", "edit.txt"]);
    run_ok(&["commit", "-m", "side"]);
    run_ok(&["checkout", "main"]);
    std::fs::write(rp.join("edit.txt"), "main_version\n").unwrap();
    run_ok(&["add", "edit.txt"]);
    run_ok(&["commit", "-m", "main_edit"]);
    assert!(!run_git(&["merge", "conflict-side"]).status.success());
    std::fs::write(rp.join("edit.txt"), "resolved_version\n").unwrap();
    let (_cs2, tok2) = tigrs_core::cancel::CancellationToken::new();
    let conf_rep = eng.load_status(&tok2).unwrap();
    assert_eq!(conf_rep.unmerged.len(), 1);
    let mut conf_app = AppState::with_engine_and_config_and_locale(
        Some(eng.clone()),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    conf_app.views.open_status(StatusView::new(conf_rep));
    handle_event_with_dimensions(&key(KeyCode::Char('u')), &mut conf_app, 100, 24);
    assert!(
        conf_app
            .views
            .status()
            .unwrap()
            .report()
            .unmerged
            .is_empty(),
        "StatusView `u` must stage resolved Unmerged file"
    );
    assert_eq!(conf_app.views.status().unwrap().report().staged.len(), 1);
    run_ok(&["merge", "--abort"]);

    // 6. P1-2 (StatusView header anchor) & P1-3 (0-hunk DiffView `u` and `!` on empty untracked file).
    std::fs::write(rp.join("empty_untr.txt"), "").unwrap();
    let (_cs3, tok3) = tigrs_core::cancel::CancellationToken::new();
    let rep_empty = eng.load_status(&tok3).unwrap();
    let mut sv_hdr = StatusView::new(rep_empty.clone());
    sv_hdr.set_cursor(0, 24);
    assert_eq!(sv_hdr.selected_section(), Some(StatusSection::Untracked));
    // Add a staged file above Untracked -> refresh must keep cursor on Untracked header!
    std::fs::write(rp.join("edit.txt"), "staged_above\n").unwrap();
    run_ok(&["add", "edit.txt"]);
    let rep_with_staged = eng.load_status(&tok3).unwrap();
    sv_hdr.refresh(rep_with_staged);
    assert_eq!(
        sv_hdr.selected_section(),
        Some(StatusSection::Untracked),
        "StatusView::refresh must keep header selection anchored on Untracked when Staged appears above"
    );
    assert!(sv_hdr.selected_item().is_none());

    // Open 0-hunk `empty_untr.txt` in DiffView and press `!` -> must delete it!
    let empty_item = rep_empty.untracked[0].clone();
    let empty_diff = eng.compute_status_item_diff(&empty_item).unwrap();
    let mut zero_app = AppState::with_engine_and_config_and_locale(
        Some(eng),
        None,
        LocaleContext::uniform(Locale::En),
        &[],
    );
    zero_app
        .views
        .open_diff(zero_app.create_status_diff_view(empty_diff, empty_item));
    handle_event_with_dimensions(&key(KeyCode::Char('!')), &mut zero_app, 100, 24);
    assert!(
        !rp.join("empty_untr.txt").exists(),
        "DiffView `!` on 0-hunk untracked file must remove the file"
    );

    // 7. P1-5 & P1-6 & P1-7: Side-by-Side yank prefers new side, renders `\ No newline` on Del/Add,
    //    and subdirectory `.gitattributes` only applies inside its directory!
    let sbs_diff = CommitDiff {
        commit_id: make_oid(0x45),
        parent_ids: Vec::new(),
        author_name: Arc::from("Tester"),
        author_email: Arc::from("tester@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Tester"),
        committer_email: Arc::from("tester@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("sbs polish"),
        body: None,
        files: vec![
            FileDiff {
                path: "docs/.gitattributes".to_string(),
                status: FileChangeStatus::Added,
                additions: 1,
                deletions: 0,
                hunks: vec![DiffHunk {
                    old_start: 0,
                    old_len: 0,
                    new_start: 1,
                    new_len: 1,
                    lines: vec![HunkLine {
                        kind: DiffLineKind::Add,
                        content: "*.json linguist-generated".into(),
                        no_newline_at_eof: false,
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            },
            FileDiff {
                path: "docs/gen.json".to_string(),
                status: FileChangeStatus::Modified,
                additions: 1,
                deletions: 1,
                ..Default::default()
            },
            FileDiff {
                path: "src/config.json".to_string(),
                status: FileChangeStatus::Modified,
                additions: 1,
                deletions: 1,
                hunks: vec![DiffHunk {
                    old_start: 1,
                    old_len: 1,
                    new_start: 1,
                    new_len: 1,
                    lines: vec![
                        HunkLine {
                            kind: DiffLineKind::Remove,
                            content: "let value = old_val;".into(),
                            no_newline_at_eof: true,
                        },
                        HunkLine {
                            kind: DiffLineKind::Add,
                            content: "let value = new_val;".into(),
                            no_newline_at_eof: true,
                        },
                    ],
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        stats: DiffSummaryStats {
            files_changed: 3,
            insertions: 3,
            deletions: 2,
        },
        is_shallow: false,
        synthetic_kind: None,
    };
    let sbs_opts = ViewOptions {
        diff_layout: tigrs_ui::options::DiffLayout::SideBySide,
        diff_collapse_generated: true,
        ..ViewOptions::default()
    };
    let mut sbs_dv = DiffView::new_with_options(sbs_diff, &sbs_opts, None);
    assert!(
        sbs_dv.is_file_folded(1) && !sbs_dv.is_file_folded(2),
        "docs/.gitattributes must auto-fold docs/gen.json (1) without folding src/config.json (2)"
    );
    let paired_row = (0..sbs_dv.line_count())
        .find(|&i| {
            let r = &sbs_dv.document_arc().rows[i];
            r.left
                .as_ref()
                .is_some_and(|c| c.text.as_ref() == "let value = old_val;")
                && r.right
                    .as_ref()
                    .is_some_and(|c| c.text.as_ref() == "let value = new_val;")
        })
        .expect("find paired old_val | new_val row");
    sbs_dv.set_cursor(paired_row, 24);
    assert_eq!(
        sbs_dv.yank_text_at_cursor().as_deref(),
        Some("let value = new_val;"),
        "Side-by-Side yank on paired row must prefer right-side new text"
    );
    assert!(
        sbs_dv
            .document_arc()
            .rows
            .iter()
            .any(|r| r.search_text.contains("\\ No newline at end of file")),
        "Side-by-Side layout must emit \\ No newline at end of file delimiter for Del/Add lines"
    );
}
