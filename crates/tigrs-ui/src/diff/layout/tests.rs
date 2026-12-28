// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

use super::*;

#[test]
fn test_is_commit_trailer() {
    assert!(is_commit_trailer(
        "Signed-off-by: Alice <alice@example.com>"
    ));
    assert!(is_commit_trailer(
        "signed-off-by: Alice <alice@example.com>"
    ));
    assert!(is_commit_trailer(
        "    Signed-off-by: Alice <alice@example.com>"
    ));
    assert!(is_commit_trailer("Reviewed-by: Bob <bob@example.com>"));
    assert!(is_commit_trailer("Acked-by: Charlie <charlie@example.com>"));
    assert!(is_commit_trailer("Co-authored-by: Dave <dave@example.com>"));
    assert!(is_commit_trailer("Cc: Eve <eve@example.com>"));
    assert!(is_commit_trailer("Fixes: #1234"));
    assert!(is_commit_trailer("Change-Id: I1234567890abcdef"));
    assert!(is_commit_trailer("Bug: 98765"));
    assert!(is_commit_trailer("Tested: cargo test --workspace"));
    assert!(is_commit_trailer("Tested:"));
    assert!(is_commit_trailer("Test: manual verification"));
    assert!(is_commit_trailer("Tracker-Bug-Id: 123456"));
    assert!(is_commit_trailer(
        "Reviewed-on: https://gerrit.example.com/c/project/+/42"
    ));
    assert!(is_commit_trailer(
        "(cherry picked from commit 0123456789abcdef0123456789abcdef01234567)"
    ));

    // Non-trailers
    assert!(!is_commit_trailer("This is just normal text"));
    assert!(!is_commit_trailer("Note: this is not a git trailer"));
    assert!(!is_commit_trailer(
        "Step-1: do not highlight numbered steps"
    ));
    assert!(!is_commit_trailer("UTF-8: support non-ascii characters"));
    assert!(!is_commit_trailer("https://example.com/path"));
    assert!(!is_commit_trailer("Fixes in this commit were verified"));
    assert!(!is_commit_trailer("Line mentioning Signed-off-by: later"));
    assert!(!is_commit_trailer(""));
}

#[test]
fn test_classify_commit_body_lines_trailer_block_and_continuations() {
    let lines = vec![
        "Explain why the change is needed.",
        "Note: this prose line in an earlier paragraph is not a trailer.",
        "",
        "Tested:",
        "  - unit tests",
        "  - integration tests",
        "",
        "Tracker-Bug-Id: 424242",
        "CustomTag: custom-trailer-in-final-block",
        "Change-Id: I1234567890abcdef",
        "Signed-off-by: Alice Developer <alice@example.com>",
    ];
    let flags = classify_commit_body_lines(&lines);
    assert_eq!(
        flags,
        vec![
            false, // Explain why...
            false, // Note: this prose line...
            false, // blank
            true,  // Tested:
            true,  //   - unit tests (indented continuation)
            true,  //   - integration tests (indented continuation)
            false, // blank
            true,  // Tracker-Bug-Id: 424242
            true,  // CustomTag: promoted by trailing trailer block
            true,  // Change-Id: ...
            true,  // Signed-off-by: ...
        ]
    );
}

#[test]
fn test_format_rename_brace_diff_comprehensive() {
    // Identical paths return the path unchanged
    assert_eq!(
        format_rename_brace_diff("src/lib.rs", "src/lib.rs", false),
        "src/lib.rs"
    );

    // Disjoint paths with no shared delimiter prefix/suffix
    assert_eq!(
        format_rename_brace_diff("alpha.txt", "beta.md", false),
        "alpha.txt \u{2192} beta.md"
    );
    assert_eq!(
        format_rename_brace_diff("alpha.txt", "beta.md", true),
        "alpha.txt -> beta.md"
    );

    // Shared prefix and suffix snapping to token delimiters ('/', '-', '_', '.')
    assert_eq!(
        format_rename_brace_diff(
            "sound/soc/amd/acp/acp-sdw-mach.c",
            "sound/soc/amd/acp/acp-sdw-sof-mach.c",
            false
        ),
        "sound/soc/amd/acp/acp-sdw-{mach \u{2192} sof-mach}.c"
    );
    assert_eq!(
        format_rename_brace_diff(
            "sound/soc/amd/acp/acp-sdw-mach.c",
            "sound/soc/amd/acp/acp-sdw-sof-mach.c",
            true
        ),
        "sound/soc/amd/acp/acp-sdw-{mach -> sof-mach}.c"
    );

    // Multi-byte UTF-8 characters in paths must never panic on byte boundaries
    assert_eq!(
        format_rename_brace_diff("docs/café_old.md", "docs/café_new.md", false),
        "docs/café_{old \u{2192} new}.md"
    );
}

#[test]
fn test_elide_middle_path_comprehensive() {
    // Path within max_width is untouched
    assert_eq!(elide_middle_path("src/main.rs", 20, false), "src/main.rs");

    // <= 2 segments are never middle-elided even if max_width is tiny
    assert_eq!(
        elide_middle_path("src/very_long_filename.rs", 5, false),
        "src/very_long_filename.rs"
    );

    // Deep path preserving first segment, second-last segment, and filename when it fits
    let deep = "drivers/gpu/drm/amd/display/dc/dml2/dml21/src/dml2_core/dml2_core_dcn4.c";
    assert_eq!(
        elide_middle_path(deep, 42, false),
        "drivers/…/dml2_core/dml2_core_dcn4.c"
    );
    assert_eq!(
        elide_middle_path(deep, 44, true),
        "drivers/.../dml2_core/dml2_core_dcn4.c"
    );

    // Falls back to first/…/last when tighter max_width is given
    assert_eq!(
        elide_middle_path(deep, 30, false),
        "drivers/…/dml2_core_dcn4.c"
    );
    assert_eq!(
        elide_middle_path(deep, 30, true),
        "drivers/.../dml2_core_dcn4.c"
    );
}

#[test]
fn test_format_magnitude_sparkline_all_buckets() {
    // UTF-8 buckets: 0, 1..=5, 6..=25, 26..=100, 101..=300, >300
    assert_eq!(format_magnitude_sparkline(0, 0, false), "▏ ▏");
    assert_eq!(format_magnitude_sparkline(3, 2, false), "▏\u{2581}▏");
    assert_eq!(format_magnitude_sparkline(10, 15, false), "▏\u{2583}▏");
    assert_eq!(format_magnitude_sparkline(50, 50, false), "▏\u{2585}▏");
    assert_eq!(format_magnitude_sparkline(200, 100, false), "▏\u{2587}▏");
    assert_eq!(
        format_magnitude_sparkline(201, 100, false),
        "▏\u{2588}\u{2589}▏"
    );
    assert_eq!(
        format_magnitude_sparkline(usize::MAX, 10, false),
        "▏\u{2588}\u{2589}▏"
    );

    // ASCII fallback buckets
    assert_eq!(format_magnitude_sparkline(0, 0, true), "[   ]");
    assert_eq!(format_magnitude_sparkline(1, 4, true), "[.  ]");
    assert_eq!(format_magnitude_sparkline(12, 13, true), "[#  ]");
    assert_eq!(format_magnitude_sparkline(60, 40, true), "[## ]");
    assert_eq!(format_magnitude_sparkline(101, 0, true), "[###]");
}

#[test]
fn test_detect_invisible_change_badges_all_cases() {
    use tigrs_git::{DiffHunk, DiffLineKind, FileChangeStatus, FileDiff, HunkLine};

    // 1. Mode-only change with 0 content lines
    let mode_only = FileDiff {
        status: FileChangeStatus::Modified,
        path: "run.sh".to_string(),
        old_mode: Some(0o100_644),
        new_mode: Some(0o100_755),
        is_binary: false,
        hunks: vec![],
        old_id: None,
        new_id: None,
        additions: 0,
        deletions: 0,
        ..Default::default()
    };
    assert_eq!(
        detect_invisible_change_badges(&mode_only, false),
        vec!["mode 100644 \u{2192} 100755 \u{00b7} no content change"]
    );
    assert_eq!(
        detect_invisible_change_badges(&mode_only, true),
        vec!["mode 100644 -> 100755 | no content change"]
    );

    // 2. Line-ending flip CRLF -> LF
    let crlf_to_lf = FileDiff {
        status: FileChangeStatus::Modified,
        path: "win.txt".to_string(),
        old_mode: Some(0o100_644),
        new_mode: Some(0o100_644),
        is_binary: false,
        old_id: None,
        new_id: None,
        additions: 1,
        deletions: 1,
        hunks: vec![DiffHunk {
            old_start: 1,
            old_len: 1,
            new_start: 1,
            new_len: 1,
            func_context: None,
            lines: vec![
                HunkLine {
                    kind: DiffLineKind::Remove,
                    content: "hello world\r".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "hello world".to_string(),
                    no_newline_at_eof: false,
                },
            ],
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(
        detect_invisible_change_badges(&crlf_to_lf, false),
        vec!["line endings CRLF \u{2192} LF"]
    );

    // 3. Line-ending flip LF -> CRLF
    let lf_to_crlf = FileDiff {
        hunks: vec![DiffHunk {
            old_start: 1,
            old_len: 1,
            new_start: 1,
            new_len: 1,
            func_context: None,
            lines: vec![
                HunkLine {
                    kind: DiffLineKind::Remove,
                    content: "hello world".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "hello world\r".to_string(),
                    no_newline_at_eof: false,
                },
            ],
            ..Default::default()
        }],
        ..crlf_to_lf.clone()
    };
    assert_eq!(
        detect_invisible_change_badges(&lf_to_crlf, true),
        vec!["line endings LF -> CRLF"]
    );

    // 4. Whitespace-only edit
    let ws_only = FileDiff {
        hunks: vec![DiffHunk {
            old_start: 1,
            old_len: 1,
            new_start: 1,
            new_len: 1,
            func_context: None,
            lines: vec![
                HunkLine {
                    kind: DiffLineKind::Remove,
                    content: "fn  compute( x: i32 ) {".to_string(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "    fn compute(x: i32) {".to_string(),
                    no_newline_at_eof: false,
                },
            ],
            ..Default::default()
        }],
        ..crlf_to_lf
    };
    assert_eq!(
        detect_invisible_change_badges(&ws_only, false),
        vec!["whitespace only"]
    );
}

#[test]
fn test_detect_file_language_badge_and_enclosing_symbol() {
    assert_eq!(detect_file_language_badge("Makefile"), Some("Make"));
    assert_eq!(detect_file_language_badge("sub/Dockerfile"), Some("Docker"));
    assert_eq!(detect_file_language_badge("Cargo.toml"), Some("TOML"));
    assert_eq!(detect_file_language_badge("src/main.rs"), Some("Rust"));
    assert_eq!(detect_file_language_badge("driver.c"), Some("C"));
    assert_eq!(detect_file_language_badge("schema.proto"), Some("Proto"));
    assert_eq!(detect_file_language_badge("UNKNOWN"), None);
    assert_eq!(detect_file_language_badge("file.unknown_ext"), None);

    assert_eq!(format_enclosing_symbol("   "), "");
    assert_eq!(format_enclosing_symbol("fn short_sig()"), "fn short_sig()");
    assert_eq!(
        format_enclosing_symbol(
            "static const struct drm_crtc_helper_funcs *amdgpu_dm_crtc_get_helper_funcs(struct drm_crtc *crtc, int idx)"
        ),
        "amdgpu_dm_crtc_get_helper_funcs()"
    );
}

#[test]
fn test_format_real_file_and_hunk_headers_all_statuses() {
    use tigrs_git::{DiffHunk, FileChangeStatus, FileDiff, ObjectId};

    let oid1 = ObjectId::from_bytes_or_panic(&[0xaa; 20]);
    let oid2 = ObjectId::from_bytes_or_panic(&[0xbb; 20]);

    let added = FileDiff {
        status: FileChangeStatus::Added,
        path: "src/new.rs".to_string(),
        old_mode: None,
        new_mode: Some(0o100_644),
        is_binary: false,
        hunks: vec![],
        old_id: None,
        new_id: Some(oid2),
        additions: 5,
        deletions: 0,
        ..Default::default()
    };
    let added_hdr = format_real_file_header(&added);
    assert!(added_hdr.contains("diff --git /dev/null b/src/new.rs"));
    assert!(added_hdr.contains("new file mode 100644"));

    let copied = FileDiff {
        status: FileChangeStatus::Copied {
            source_path: "src/orig.rs".to_string(),
            similarity_pct: 92,
        },
        path: "src/copy.rs".to_string(),
        old_mode: Some(0o100_644),
        new_mode: Some(0o100_644),
        is_binary: false,
        hunks: vec![],
        old_id: Some(oid1),
        new_id: Some(oid2),
        additions: 2,
        deletions: 0,
        ..Default::default()
    };
    let copied_hdr = format_real_file_header(&copied);
    assert!(copied_hdr.contains("similarity index 92%"));
    assert!(copied_hdr.contains("copy from src/orig.rs"));
    assert!(copied_hdr.contains("copy to src/copy.rs"));

    let hunk_no_ctx = DiffHunk {
        old_start: 10,
        old_len: 4,
        new_start: 12,
        new_len: 6,
        func_context: None,
        lines: vec![],
        ..Default::default()
    };
    assert_eq!(format_real_hunk_header(&hunk_no_ctx), "@@ -10,4 +12,6 @@");
}

#[test]
fn test_build_unified_lines_advances_old_highlighter_across_context_lines() {
    use tigrs_git::{DiffSummaryStats, HunkLine};
    let oid1 = ObjectId::from_bytes_or_panic(&[1u8; 20]);
    let oid2 = ObjectId::from_bytes_or_panic(&[2u8; 20]);
    // Hunk where a deleted line opens a block comment, a context line closes it (`*/`),
    // and a subsequent deleted line contains real Rust code (`fn real_code() -> i32 { 42 }`).
    // If `build_unified_lines` only advances `new_hl` on context lines instead of calling
    // `highlight_context`, `old_hl` stays stuck in block-comment state and mis-highlights
    // `fn real_code() -> i32 { 42 }` differently from side-by-side mode.
    let diff = CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: oid2,
        parent_ids: vec![oid1],
        author_name: Arc::from("Alice Developer"),
        author_email: Arc::from("alice@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Alice Developer"),
        committer_email: Arc::from("alice@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("Block comment context test"),
        body: None,
        files: vec![FileDiff {
            path: "src/lib.rs".to_string(),
            status: FileChangeStatus::Modified,
            old_id: Some(oid1),
            new_id: Some(oid2),
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_644),
            is_binary: false,
            additions: 2,
            deletions: 2,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 3,
                new_start: 1,
                new_len: 3,
                func_context: None,
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "/* old block comment".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "/* new block comment".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "*/".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "fn real_code() -> i32 { 42 }".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "fn real_code() -> i32 { 99 }".to_string(),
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
            deletions: 2,
        },
    };

    let caps = TerminalCapabilities {
        color_profile: crate::ColorProfile::TrueColor,
        ..Default::default()
    };
    let unified_opts = ViewOptions {
        syntax_highlighting: true,
        diff_layout: crate::options::DiffLayout::Unified,
        ..Default::default()
    };
    let sbs_opts = ViewOptions {
        syntax_highlighting: true,
        diff_layout: crate::options::DiffLayout::SideBySide,
        ..Default::default()
    };

    let unified_doc = build_diff_document(&diff, &unified_opts, &caps, None);
    let sbs_doc = build_diff_document(&diff, &sbs_opts, &caps, None);

    let unified_del = unified_doc
        .rows
        .iter()
        .find_map(|r| {
            r.left
                .as_ref()
                .filter(|c| c.text.as_ref() == "fn real_code() -> i32 { 42 }")
        })
        .expect("unified deleted code line");
    let sbs_del = sbs_doc
        .rows
        .iter()
        .find_map(|r| {
            r.left
                .as_ref()
                .filter(|c| c.text.as_ref() == "fn real_code() -> i32 { 42 }")
        })
        .expect("sbs deleted code line");

    assert_eq!(
        unified_del.syntax_spans, sbs_del.syntax_spans,
        "build_unified_lines must advance old_hl across context lines via highlight_context"
    );
}

#[test]
fn test_expand_tabs_ansi_zero_tab_size_and_wide_chars() {
    // No tab fast-path
    assert_eq!(expand_tabs("plain", 4), "plain");
    // tab_size == 0 defaults to 8
    assert_eq!(expand_tabs("ab\tc", 0), "ab      c");
    // ANSI CSI escape codes do not advance display column width
    assert_eq!(
        expand_tabs("\x1b[31mab\x1b[0m\tc", 4),
        "\x1b[31mab\x1b[0m  c"
    );
    // Wide CJK char occupies 2 columns, so tab to multiple of 4 inserts 2 spaces
    assert_eq!(expand_tabs("界\tx", 4), "界  x");
}

#[test]
fn test_gitattributes_glob_and_generated_attribute_parsing() {
    // Comments, blank lines, and non-matching patterns
    assert_eq!(gitattributes_line_marks_generated("", "foo.lock"), None);
    assert_eq!(
        gitattributes_line_marks_generated("# *.lock linguist-generated", "foo.lock"),
        None
    );
    assert_eq!(
        gitattributes_line_marks_generated("*.rs linguist-generated", "foo.lock"),
        None
    );

    // Positive forms: bare, =true, =1
    assert_eq!(
        gitattributes_line_marks_generated("*.lock linguist-generated", "Cargo.lock"),
        Some(true)
    );
    assert_eq!(
        gitattributes_line_marks_generated("/vendor/** linguist-generated=true", "vendor/sub/a.rs"),
        Some(true)
    );
    assert_eq!(
        gitattributes_line_marks_generated("gen/* linguist-generated=1", "gen/out.rs"),
        Some(true)
    );
    assert_eq!(
        gitattributes_line_marks_generated("gen/* linguist-generated=1", "gen/nested/out.rs"),
        None
    );

    // Negations override earlier positive tokens on the same line
    assert_eq!(
        gitattributes_line_marks_generated(
            "*.lock linguist-generated -linguist-generated",
            "Cargo.lock"
        ),
        Some(false)
    );
    assert_eq!(
        gitattributes_line_marks_generated(
            "*.lock linguist-generated=true !linguist-generated",
            "Cargo.lock"
        ),
        Some(false)
    );
    assert_eq!(
        gitattributes_line_marks_generated(
            "*.lock linguist-generated=true linguist-generated=false",
            "Cargo.lock"
        ),
        Some(false)
    );

    // Exact path & basename matching
    assert!(simple_gitattr_glob_matches("src/gen.rs", "src/gen.rs"));
    assert!(simple_gitattr_glob_matches("gen.rs", "deep/dir/gen.rs"));
    assert!(simple_gitattr_glob_matches("vendor/**", "vendor"));
    assert!(!simple_gitattr_glob_matches("vendor/**", "vendor2/a.rs"));
}

#[test]
fn test_build_diff_document_with_state_folding_and_scoped_gitattributes() {
    use tigrs_git::{DiffSummaryStats, HunkLine};

    let diff = CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: ObjectId::from_bytes_or_panic(&[0x11; 20]),
        parent_ids: vec![],
        author_name: Arc::from("Dev"),
        author_email: Arc::from("dev@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Dev"),
        committer_email: Arc::from("dev@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("Scoped gitattributes & explicit fold"),
        body: None,
        files: vec![
            FileDiff {
                path: "sub/.gitattributes".to_string(),
                status: FileChangeStatus::Added,
                hunks: vec![DiffHunk {
                    old_start: 0,
                    old_len: 0,
                    new_start: 1,
                    new_len: 1,
                    lines: vec![HunkLine {
                        kind: DiffLineKind::Add,
                        content: "*.pb.rs linguist-generated=1".to_string(),
                        no_newline_at_eof: false,
                    }],
                    ..Default::default()
                }],
                additions: 1,
                ..Default::default()
            },
            FileDiff {
                path: "sub/api.pb.rs".to_string(),
                status: FileChangeStatus::Modified,
                hunks: vec![DiffHunk {
                    old_start: 1,
                    old_len: 1,
                    new_start: 1,
                    new_len: 1,
                    lines: vec![
                        HunkLine {
                            kind: DiffLineKind::Remove,
                            content: "old".to_string(),
                            no_newline_at_eof: false,
                        },
                        HunkLine {
                            kind: DiffLineKind::Add,
                            content: "new".to_string(),
                            no_newline_at_eof: false,
                        },
                    ],
                    ..Default::default()
                }],
                additions: 1,
                deletions: 1,
                ..Default::default()
            },
        ],
        stats: DiffSummaryStats {
            files_changed: 2,
            insertions: 2,
            deletions: 1,
        },
    };

    let opts = ViewOptions {
        diff_collapse_generated: true,
        ..Default::default()
    };
    let defaults = default_folded_files(&diff, &opts);
    assert!(
        defaults.contains(&1) && !defaults.contains(&0),
        "sub/.gitattributes must auto-fold sub/api.pb.rs only"
    );

    let caps = TerminalCapabilities::default();
    let mut explicit_folds = BTreeSet::new();
    explicit_folds.insert(0);
    let doc = build_diff_document_with_state(
        &diff,
        &opts,
        &caps,
        None,
        &explicit_folds,
        &BTreeMap::new(),
    );
    // File 0 folded => its hunk add line is omitted; file 1 unfolded => its add line appears.
    assert!(
        !doc.rows.iter().any(|r| r
            .left
            .as_ref()
            .is_some_and(|c| c.text.contains("linguist-generated"))),
        "folded file 0 lines must be omitted"
    );
    assert!(
        doc.rows
            .iter()
            .any(|r| r.left.as_ref().is_some_and(|c| c.text.as_ref() == "new")),
        "unfolded file 1 lines must be rendered"
    );
}

#[test]
fn test_apply_ignore_space_filter_lookahead_and_modes() {
    assert_eq!(
        normalize_space_for_ignore("a  b ", IgnoreSpace::No),
        "a  b "
    );
    assert_eq!(
        normalize_space_for_ignore("a  b \t\r", IgnoreSpace::AtEol),
        "a  b"
    );
    assert_eq!(
        normalize_space_for_ignore("a\t  b  ", IgnoreSpace::Some),
        "a b"
    );
    assert_eq!(
        normalize_space_for_ignore(" a \t b\r", IgnoreSpace::All),
        "ab"
    );

    let mk = |marker: LineMarker, s: &str, old: Option<u32>, new: Option<u32>| ExpandedLine {
        marker,
        content: Arc::from(s),
        old_lineno: old,
        new_lineno: new,
        anchor: None,
        no_newline_at_eof: false,
    };

    // Exercise all lookahead arms:
    // 1. (Some(nd), Some(na)) with nd - d_idx <= na - a_idx (skip del first)
    // 2. (Some(nd), Some(na)) with nd - d_idx > na - a_idx (skip add first)
    // 3. (Some(nd), None)
    // 4. (None, Some(na))
    // 5. (None, None) unmatched pair + trailing dels/adds
    let mut lines = vec![
        mk(LineMarker::Del, "del_skip_1", Some(1), None),
        mk(LineMarker::Del, "shared_a  ", Some(2), None),
        mk(LineMarker::Del, "shared_b", Some(3), None),
        mk(LineMarker::Del, "del_only_before_c", Some(4), None),
        mk(LineMarker::Del, "shared_c", Some(5), None),
        mk(LineMarker::Del, "unmatched_old", Some(6), None),
        mk(LineMarker::Del, "trailing_del", Some(7), None),
        mk(LineMarker::Add, "shared_a", None, Some(1)),
        mk(LineMarker::Add, "add_skip_1", None, Some(2)),
        mk(LineMarker::Add, "shared_b  ", None, Some(3)),
        mk(LineMarker::Add, "shared_c\t", None, Some(4)),
        mk(LineMarker::Add, "unmatched_new", None, Some(5)),
    ];
    apply_ignore_space_filter(&mut lines, IgnoreSpace::AtEol);

    let summary: Vec<(LineMarker, &str)> = lines
        .iter()
        .map(|l| (l.marker, l.content.as_ref()))
        .collect();
    assert_eq!(
        summary,
        vec![
            (LineMarker::Del, "del_skip_1"),
            (LineMarker::Context, "shared_a"),
            (LineMarker::Add, "add_skip_1"),
            (LineMarker::Context, "shared_b  "),
            (LineMarker::Del, "del_only_before_c"),
            (LineMarker::Context, "shared_c\t"),
            (LineMarker::Del, "unmatched_old"),
            (LineMarker::Del, "trailing_del"),
            (LineMarker::Add, "unmatched_new"),
        ]
    );

    // Also test (None, Some(na)) and trailing adds
    let mut lines2 = vec![
        mk(LineMarker::Del, "keep_me  ", Some(1), None),
        mk(LineMarker::Add, "prefix_add", None, Some(1)),
        mk(LineMarker::Add, "keep_me", None, Some(2)),
        mk(LineMarker::Add, "trailing_add", None, Some(3)),
    ];
    apply_ignore_space_filter(&mut lines2, IgnoreSpace::AtEol);
    let summary2: Vec<(LineMarker, &str)> = lines2
        .iter()
        .map(|l| (l.marker, l.content.as_ref()))
        .collect();
    assert_eq!(
        summary2,
        vec![
            (LineMarker::Add, "prefix_add"),
            (LineMarker::Context, "keep_me"),
            (LineMarker::Add, "trailing_add"),
        ]
    );
}

#[test]
fn test_moved_block_markers_in_unified_and_side_by_side_layouts() {
    use tigrs_git::{DiffSummaryStats, HunkLine};

    let moved_lines = [
        "fn compute_checksum_value(input: &[u8]) -> u32 {",
        "    let mut acc = 0u32;",
        "    for &byte in input { acc = acc.wrapping_add(byte as u32); }",
        "    acc",
        "}",
    ];
    let diff = CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: ObjectId::from_bytes_or_panic(&[0x22; 20]),
        parent_ids: vec![],
        author_name: Arc::from("Dev"),
        author_email: Arc::from("dev@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Dev"),
        committer_email: Arc::from("dev@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("Move helper block between files"),
        body: None,
        files: vec![
            FileDiff {
                path: "src/old.rs".to_string(),
                status: FileChangeStatus::Modified,
                deletions: moved_lines.len(),
                hunks: vec![DiffHunk {
                    old_start: 1,
                    old_len: moved_lines.len() as u32,
                    new_start: 1,
                    new_len: 0,
                    lines: moved_lines
                        .iter()
                        .map(|s| HunkLine {
                            kind: DiffLineKind::Remove,
                            content: (*s).to_string(),
                            no_newline_at_eof: false,
                        })
                        .collect(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FileDiff {
                path: "src/new.rs".to_string(),
                status: FileChangeStatus::Modified,
                additions: moved_lines.len(),
                hunks: vec![DiffHunk {
                    old_start: 1,
                    old_len: 0,
                    new_start: 1,
                    new_len: moved_lines.len() as u32,
                    lines: moved_lines
                        .iter()
                        .map(|s| HunkLine {
                            kind: DiffLineKind::Add,
                            content: (*s).to_string(),
                            no_newline_at_eof: false,
                        })
                        .collect(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        stats: DiffSummaryStats {
            files_changed: 2,
            insertions: moved_lines.len(),
            deletions: moved_lines.len(),
        },
    };

    let caps = TerminalCapabilities::default();
    let unified_doc = build_diff_document(&diff, &ViewOptions::default(), &caps, None);
    let moved_unified_count = unified_doc
        .rows
        .iter()
        .filter(|r| r.left.as_ref().is_some_and(|c| c.is_moved))
        .count();
    assert_eq!(moved_unified_count, moved_lines.len() * 2);

    let sbs_opts = ViewOptions {
        diff_layout: DiffLayout::SideBySide,
        ..Default::default()
    };
    let sbs_doc = build_diff_document(&diff, &sbs_opts, &caps, None);
    let moved_sbs_left = sbs_doc
        .rows
        .iter()
        .filter(|r| r.left.as_ref().is_some_and(|c| c.is_moved))
        .count();
    let moved_sbs_right = sbs_doc
        .rows
        .iter()
        .filter(|r| r.right.as_ref().is_some_and(|c| c.is_moved))
        .count();
    assert_eq!(moved_sbs_left, moved_lines.len());
    assert_eq!(moved_sbs_right, moved_lines.len());
}

#[test]
fn test_side_by_side_no_newline_at_eof_markers_all_positions() {
    use tigrs_git::{DiffSummaryStats, HunkLine};

    let diff = CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: ObjectId::from_bytes_or_panic(&[0x33; 20]),
        parent_ids: vec![],
        author_name: Arc::from("Dev"),
        author_email: Arc::from("dev@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Dev"),
        committer_email: Arc::from("dev@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("No newline markers in side-by-side"),
        body: None,
        files: vec![
            // Context line without trailing newline
            FileDiff {
                path: "ctx.txt".to_string(),
                status: FileChangeStatus::Modified,
                hunks: vec![DiffHunk {
                    old_start: 1,
                    old_len: 1,
                    new_start: 1,
                    new_len: 1,
                    lines: vec![HunkLine {
                        kind: DiffLineKind::Context,
                        content: "context_eof".to_string(),
                        no_newline_at_eof: true,
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            },
            // Paired modification where old had no newline and new has newline
            FileDiff {
                path: "paired.txt".to_string(),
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
                            content: "old_value".to_string(),
                            no_newline_at_eof: true,
                        },
                        HunkLine {
                            kind: DiffLineKind::Add,
                            content: "old_value_fixed".to_string(),
                            no_newline_at_eof: false,
                        },
                    ],
                    ..Default::default()
                }],
                ..Default::default()
            },
            // Pure delete without trailing newline
            FileDiff {
                path: "del.txt".to_string(),
                status: FileChangeStatus::Deleted,
                old_mode: Some(0o100_644),
                deletions: 1,
                hunks: vec![DiffHunk {
                    old_start: 1,
                    old_len: 1,
                    new_start: 0,
                    new_len: 0,
                    lines: vec![HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "gone".to_string(),
                        no_newline_at_eof: true,
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            },
            // Pure add without trailing newline + TypeChanged header coverage
            FileDiff {
                path: "add.txt".to_string(),
                status: FileChangeStatus::TypeChanged,
                old_mode: Some(0o100_644),
                new_mode: Some(0o120_000),
                old_id: Some(ObjectId::from_bytes_or_panic(&[0xaa; 20])),
                new_id: Some(ObjectId::from_bytes_or_panic(&[0xbb; 20])),
                additions: 1,
                hunks: vec![DiffHunk {
                    old_start: 0,
                    old_len: 0,
                    new_start: 1,
                    new_len: 1,
                    lines: vec![HunkLine {
                        kind: DiffLineKind::Add,
                        content: "added_eof".to_string(),
                        no_newline_at_eof: true,
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        stats: DiffSummaryStats {
            files_changed: 4,
            insertions: 2,
            deletions: 2,
        },
    };

    let caps = TerminalCapabilities::default();
    let sbs_opts = ViewOptions {
        diff_layout: DiffLayout::SideBySide,
        diff_presentation: crate::options::DiffPresentation::Fancy,
        line_graphics: tigrs_core::LineGraphics::Ascii,
        ..Default::default()
    };
    let doc = build_diff_document(&diff, &sbs_opts, &caps, None);
    let eof_rows: Vec<(bool, bool)> = doc
        .rows
        .iter()
        .filter(|r| {
            r.row_type == DiffLineType::Delimiter
                && (r
                    .left
                    .as_ref()
                    .is_some_and(|c| c.text.contains("No newline"))
                    || r.right
                        .as_ref()
                        .is_some_and(|c| c.text.contains("No newline")))
        })
        .map(|r| (r.left.is_some(), r.right.is_some()))
        .collect();
    // 1. context => (true, true), 2. paired old-only => (true, false),
    // 3. pure del => (true, false), 4. pure add => (false, true)
    assert_eq!(
        eof_rows,
        vec![(true, true), (true, false), (true, false), (false, true)]
    );

    // Also exercise format_real_file_header on Deleted and TypeChanged files
    let del_hdr = format_real_file_header(&diff.files[2]);
    assert!(del_hdr.lines().any(|l| l.starts_with("deleted file mode")));
    assert!(del_hdr.lines().any(|l| l == "+++ /dev/null"));

    let tc_hdr = format_real_file_header(&diff.files[3]);
    assert!(tc_hdr.lines().any(|l| l == "old mode 100644"));
    assert!(tc_hdr.lines().any(|l| l == "new mode 120000"));
    assert!(
        tc_hdr
            .lines()
            .any(|l| l.starts_with("index aaaaaaa..bbbbbbb"))
    );

    // Long enclosing symbol truncation without parens
    let long_sym = "namespace_very_long_identifier_without_any_parentheses_at_all_12345";
    assert_eq!(format_enclosing_symbol(long_sym).chars().count(), 48);
}

#[test]
fn test_round1_d3_d17_d18_syntax_fork_gitattributes_negation_and_zero_len_hunk_headers() {
    use tigrs_git::{DiffSummaryStats, HunkLine};

    // D3: Preceding context opens a `/*` block comment; the first deleted line inside that block
    // comment must inherit comment state (matching the added line's comment foreground), and an
    // unclosed `/*` on old-only must not corrupt new-side context spans in SBS mode.
    let oid1 = ObjectId::from_bytes_or_panic(&[0x11; 20]);
    let oid2 = ObjectId::from_bytes_or_panic(&[0x22; 20]);
    let comment_diff = CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: oid2,
        parent_ids: vec![oid1],
        author_name: Arc::from("Dev"),
        author_email: Arc::from("dev@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Dev"),
        committer_email: Arc::from("dev@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("Block comment fork"),
        body: None,
        files: vec![FileDiff {
            path: "src/comment.rs".to_string(),
            status: FileChangeStatus::Modified,
            old_id: Some(oid1),
            new_id: Some(oid2),
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_644),
            is_binary: false,
            additions: 2,
            deletions: 2,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 5,
                new_start: 1,
                new_len: 5,
                func_context: None,
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "/* open comment".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "fn old_still_comment() {}".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "fn new_still_comment() {}".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "*/".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "/* only old opens comment".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "let x = 1;".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "fn after_diverge() -> i32 { 7 }".to_string(),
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
            deletions: 2,
        },
    };
    let caps = TerminalCapabilities::default();
    let sbs_opts = ViewOptions {
        diff_layout: DiffLayout::SideBySide,
        syntax_highlighting: true,
        ..Default::default()
    };
    let sbs_doc = build_diff_document(&comment_diff, &sbs_opts, &caps, None);
    let old_comment_row = sbs_doc
        .rows
        .iter()
        .find(|r| {
            r.left
                .as_ref()
                .is_some_and(|c| c.text.contains("old_still_comment"))
        })
        .expect("old inside comment row");
    let new_comment_row = sbs_doc
        .rows
        .iter()
        .find(|r| {
            r.right
                .as_ref()
                .is_some_and(|c| c.text.contains("new_still_comment"))
        })
        .expect("new inside comment row");
    let old_fg = old_comment_row
        .left
        .as_ref()
        .unwrap()
        .syntax_spans
        .first()
        .expect("old span")
        .fg;
    let new_fg = new_comment_row
        .right
        .as_ref()
        .unwrap()
        .syntax_spans
        .first()
        .expect("new span")
        .fg;
    assert_eq!(
        old_fg, new_fg,
        "deleted line inside block comment opened by preceding context must inherit comment syntax color"
    );

    let after_diverge_row = sbs_doc
        .rows
        .iter()
        .find(|r| {
            r.right
                .as_ref()
                .is_some_and(|c| c.text.contains("after_diverge"))
        })
        .expect("after diverge context row");
    assert_ne!(
        after_diverge_row.left.as_ref().unwrap().syntax_spans,
        after_diverge_row.right.as_ref().unwrap().syntax_spans,
        "SBS context row after old-only unclosed block comment must keep independent old/new syntax spans"
    );

    // D17: Later negation and deeper `.gitattributes` override earlier `linguist-generated=true`.
    assert_eq!(
        gitattributes_line_marks_generated("*.rs linguist-generated=true", "src/a.rs"),
        Some(true)
    );
    assert_eq!(
        gitattributes_line_marks_generated("src/keep.rs -linguist-generated", "src/keep.rs"),
        Some(false)
    );
    assert_eq!(
        gitattributes_line_marks_generated("*.rs linguist-generated=false", "src/a.rs"),
        Some(false)
    );
    let attr_diff = CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: oid2,
        parent_ids: vec![],
        author_name: Arc::from("Dev"),
        author_email: Arc::from("dev@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Dev"),
        committer_email: Arc::from("dev@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("Gitattributes negation precedence"),
        body: None,
        files: vec![
            FileDiff {
                path: ".gitattributes".to_string(),
                status: FileChangeStatus::Added,
                hunks: vec![DiffHunk {
                    old_start: 1,
                    old_len: 0,
                    new_start: 1,
                    new_len: 2,
                    lines: vec![
                        HunkLine {
                            kind: DiffLineKind::Add,
                            content: "*.rs linguist-generated=true".to_string(),
                            no_newline_at_eof: false,
                        },
                        HunkLine {
                            kind: DiffLineKind::Add,
                            content: "keep.rs -linguist-generated".to_string(),
                            no_newline_at_eof: false,
                        },
                    ],
                    ..Default::default()
                }],
                ..Default::default()
            },
            FileDiff {
                path: "sub/.gitattributes".to_string(),
                status: FileChangeStatus::Added,
                hunks: vec![DiffHunk {
                    old_start: 1,
                    old_len: 0,
                    new_start: 1,
                    new_len: 1,
                    lines: vec![HunkLine {
                        kind: DiffLineKind::Add,
                        content: "*.rs linguist-generated=false".to_string(),
                        no_newline_at_eof: false,
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            },
            FileDiff {
                path: "gen.rs".to_string(),
                status: FileChangeStatus::Added,
                ..Default::default()
            },
            FileDiff {
                path: "keep.rs".to_string(),
                status: FileChangeStatus::Added,
                ..Default::default()
            },
            FileDiff {
                path: "sub/manual.rs".to_string(),
                status: FileChangeStatus::Added,
                ..Default::default()
            },
        ],
        stats: DiffSummaryStats::default(),
    };
    assert!(is_file_linguist_generated(&attr_diff.files[2], &attr_diff));
    assert!(
        !is_file_linguist_generated(&attr_diff.files[3], &attr_diff),
        "later `-linguist-generated` in same file must negate earlier positive rule"
    );
    assert!(
        !is_file_linguist_generated(&attr_diff.files[4], &attr_diff),
        "deeper `sub/.gitattributes` must override parent `linguist-generated=true`"
    );

    // D18: Zero-length hunk ranges format canonical `0,0` (and `N-1,0` for mid-file empty ranges).
    let added_hunk = DiffHunk {
        old_start: 1,
        old_len: 0,
        new_start: 1,
        new_len: 3,
        ..Default::default()
    };
    assert_eq!(format_real_hunk_header(&added_hunk), "@@ -0,0 +1,3 @@");
    let deleted_hunk = DiffHunk {
        old_start: 1,
        old_len: 4,
        new_start: 1,
        new_len: 0,
        ..Default::default()
    };
    assert_eq!(format_real_hunk_header(&deleted_hunk), "@@ -1,4 +0,0 @@");
    let mid_empty_hunk = DiffHunk {
        old_start: 6,
        old_len: 0,
        new_start: 6,
        new_len: 2,
        ..Default::default()
    };
    assert_eq!(format_real_hunk_header(&mid_empty_hunk), "@@ -5,0 +6,2 @@");

    let classic_opts = ViewOptions {
        diff_presentation: crate::options::DiffPresentation::Classic,
        ..Default::default()
    };
    let added_diff = CommitDiff {
        files: vec![FileDiff {
            path: "new.rs".to_string(),
            status: FileChangeStatus::Added,
            hunks: vec![added_hunk],
            ..Default::default()
        }],
        ..attr_diff
    };
    let classic_doc = build_diff_document(&added_diff, &classic_opts, &caps, None);
    let classic_hdr = classic_doc
        .rows
        .iter()
        .find(|r| r.row_type == DiffLineType::HunkHeader)
        .and_then(|r| r.left.as_ref())
        .map(|c| c.text.as_ref());
    assert_eq!(classic_hdr, Some("@@ -0,0 +1,3 @@"));
}

#[test]
fn test_round2_c5_root_anchored_gitattributes_patterns_do_not_match_nested_dirs() {
    assert!(simple_gitattr_glob_matches("/generated.rs", "generated.rs"));
    assert!(
        !simple_gitattr_glob_matches("/generated.rs", "src/generated.rs"),
        "root-anchored `/generated.rs` must not match nested `src/generated.rs`"
    );
    assert!(simple_gitattr_glob_matches("/*.pb.go", "api.pb.go"));
    assert!(
        !simple_gitattr_glob_matches("/*.pb.go", "pkg/api.pb.go"),
        "root-anchored `/*.pb.go` must not match nested `pkg/api.pb.go`"
    );
    // Unanchored patterns continue to match in subdirectories.
    assert!(simple_gitattr_glob_matches(
        "generated.rs",
        "src/generated.rs"
    ));
    assert!(simple_gitattr_glob_matches("*.pb.go", "pkg/api.pb.go"));
}

#[test]
fn test_layout_ignore_space_ties_moved_blocks_cancel_syntax_budget_and_headers() {
    use crate::options::DiffPresentation;
    use tigrs_core::cancel::CancellationToken;
    use tigrs_core::{DiffHintsMode, LineGraphics};
    use tigrs_git::{DiffSummaryStats, HunkLine};

    let oid1 = ObjectId::from_bytes_or_panic(&[0x41; 20]);
    let oid2 = ObjectId::from_bytes_or_panic(&[0x42; 20]);
    let make_exp = |marker: LineMarker, s: &str, ln: u32| ExpandedLine {
        marker,
        content: Arc::from(s),
        old_lineno: (marker != LineMarker::Add).then_some(ln),
        new_lineno: (marker != LineMarker::Del).then_some(ln),
        anchor: None,
        no_newline_at_eof: false,
    };

    // 1. `apply_ignore_space_filter`: equal-distance tie (`<=`), shorter `next_add`,
    //    and stale `VecDeque` index popping across duplicate normalized lines.
    let mut tie_lines = vec![
        make_exp(LineMarker::Del, "a", 1),
        make_exp(LineMarker::Del, "b", 2),
        make_exp(LineMarker::Del, "c", 3),
        make_exp(LineMarker::Add, "b ", 1),
        make_exp(LineMarker::Add, "a ", 2),
        make_exp(LineMarker::Add, "c ", 3),
    ];
    apply_ignore_space_filter(&mut tie_lines, IgnoreSpace::All);
    assert!(tie_lines.iter().any(|l| l.marker == LineMarker::Context));

    let mut add_nearer = vec![
        make_exp(LineMarker::Del, "a", 1),
        make_exp(LineMarker::Del, "x", 2),
        make_exp(LineMarker::Del, "b", 3),
        make_exp(LineMarker::Add, "b  ", 1),
        make_exp(LineMarker::Add, "a  ", 2),
    ];
    apply_ignore_space_filter(&mut add_nearer, IgnoreSpace::Some);
    assert!(add_nearer.iter().any(|l| l.marker == LineMarker::Context));

    let mut dup_lines = vec![
        make_exp(LineMarker::Del, "dup", 1),
        make_exp(LineMarker::Del, "dup", 2),
        make_exp(LineMarker::Del, "x", 3),
        make_exp(LineMarker::Add, "dup ", 1),
        make_exp(LineMarker::Add, "y", 2),
        make_exp(LineMarker::Add, "dup ", 3),
    ];
    apply_ignore_space_filter(&mut dup_lines, IgnoreSpace::AtEol);
    let ctx_count = dup_lines
        .iter()
        .filter(|l| l.marker == LineMarker::Context)
        .count();
    assert_eq!(ctx_count, 2);

    // 2. `detect_moved_blocks_cancellable`: cancellation, binary skip, same-group suppression,
    //    `MIN_MOVED_ALNUM_CHARS`, asymmetric uniform-run left-extension, and SBS paired deletion.
    let mk_line = |kind: DiffLineKind, s: &str| HunkLine {
        kind,
        content: s.to_string(),
        no_newline_at_eof: false,
    };
    let moved_diff = CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: oid2,
        parent_ids: vec![oid1],
        author_name: Arc::from("Alice"),
        author_email: Arc::from("alice@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Alice"),
        committer_email: Arc::from("alice@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("Moved blocks"),
        body: None,
        files: vec![
            FileDiff {
                path: "bin.dat".to_string(),
                status: FileChangeStatus::Modified,
                is_binary: true,
                ..Default::default()
            },
            FileDiff {
                path: "src/from.rs".to_string(),
                status: FileChangeStatus::Modified,
                old_mode: Some(0o100_644),
                new_mode: Some(0o100_755),
                old_id: Some(oid1),
                new_id: Some(oid2),
                deletions: 10,
                additions: 6,
                hunks: vec![
                    DiffHunk {
                        old_start: 1,
                        old_len: 10,
                        new_start: 1,
                        new_len: 7,
                        func_context: Some("fn alpha()".to_string()),
                        lines: vec![
                            mk_line(DiffLineKind::Remove, "const same_group_alpha = 1;"),
                            mk_line(DiffLineKind::Remove, "const same_group_beta = 2;"),
                            mk_line(DiffLineKind::Remove, "const same_group_gamma = 3;"),
                            mk_line(DiffLineKind::Add, "const same_group_alpha = 1;"),
                            mk_line(DiffLineKind::Add, "const same_group_beta = 2;"),
                            mk_line(DiffLineKind::Add, "const same_group_gamma = 3;"),
                            mk_line(DiffLineKind::Context, "let sep = 0;"),
                            mk_line(DiffLineKind::Remove, "const alpha_value = 1;"),
                            mk_line(DiffLineKind::Remove, "const alpha_value = 1;"),
                            mk_line(DiffLineKind::Remove, "const alpha_value = 1;"),
                            mk_line(DiffLineKind::Remove, "const alpha_value = 1;"),
                            mk_line(DiffLineKind::Remove, "const beta_marker = 2;"),
                            mk_line(DiffLineKind::Add, "const unrelated_one = 91;"),
                            mk_line(DiffLineKind::Add, "const unrelated_two = 92;"),
                            mk_line(DiffLineKind::Add, "const unrelated_three = 93;"),
                        ],
                        ..Default::default()
                    },
                    DiffHunk {
                        old_start: 30,
                        old_len: 1,
                        new_start: 30,
                        new_len: 1,
                        func_context: None,
                        lines: vec![mk_line(DiffLineKind::Context, "let tail = 1;")],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            FileDiff {
                path: "src/to.rs".to_string(),
                status: FileChangeStatus::Renamed {
                    source_path: "src/old.rs".to_string(),
                    similarity_pct: 90,
                },
                additions: 4,
                hunks: vec![DiffHunk {
                    old_start: 1,
                    old_len: 0,
                    new_start: 1,
                    new_len: 4,
                    func_context: Some("fn beta()".to_string()),
                    lines: vec![
                        mk_line(DiffLineKind::Add, "const alpha_value = 1;"),
                        mk_line(DiffLineKind::Add, "const alpha_value = 1;"),
                        mk_line(DiffLineKind::Add, "const alpha_value = 1;"),
                        mk_line(DiffLineKind::Add, "const beta_marker = 2;"),
                    ],
                    ..Default::default()
                }],
                ..Default::default()
            },
            FileDiff {
                path: "plain_no_ext".to_string(),
                status: FileChangeStatus::Copied {
                    source_path: "orig_no_ext".to_string(),
                    similarity_pct: 95,
                },
                hunks: vec![DiffHunk {
                    old_start: 10,
                    old_len: 1,
                    new_start: 10,
                    new_len: 1,
                    func_context: Some("section_one".to_string()),
                    lines: vec![mk_line(DiffLineKind::Context, "keep")],
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        stats: DiffSummaryStats::default(),
    };

    let (src, tok) = CancellationToken::new();
    src.cancel();
    assert!(detect_moved_blocks_cancellable(&moved_diff, Some(&tok)).is_none());

    let caps = TerminalCapabilities::default();
    let mut sbs_opts = ViewOptions {
        diff_layout: DiffLayout::SideBySide,
        color_moved: true,
        diff_hints: DiffHintsMode::Never,
        line_graphics: LineGraphics::Ascii,
        ..Default::default()
    };
    let sbs_doc = build_diff_document_cancellable_with_state_and_worktree(
        &moved_diff,
        &sbs_opts,
        &caps,
        None,
        None,
        &BTreeSet::new(),
        &BTreeMap::new(),
        None,
    )
    .expect("sbs doc builds");
    assert!(
        sbs_doc
            .rows
            .iter()
            .any(|r| r.left.as_ref().is_some_and(|c| c.is_moved))
    );
    assert!(
        build_diff_document_cancellable_with_state_and_worktree(
            &moved_diff,
            &sbs_opts,
            &caps,
            None,
            None,
            &BTreeSet::new(),
            &BTreeMap::new(),
            Some(&tok),
        )
        .is_none()
    );

    // Same-group-only identical lines must not be marked moved; `apply_moved_block_markers` false on cancel.
    let mut empty_rows = Vec::new();
    assert!(!apply_moved_block_markers(
        &moved_diff,
        &mut empty_rows,
        Some(&tok)
    ));

    // 3. `FileSyntaxHighlighter` zero-budget short-circuits and whitespace budget preservation.
    let mut hl =
        FileSyntaxHighlighter::new("src/lib.rs", crate::highlight::DEFAULT_SYNTAX_THEME).unwrap();
    let mut zero = 0usize;
    assert!(
        FileSyntaxHighlighter::highlight_with(&mut hl.new_hl, "let a = 1;", &mut zero).is_empty()
    );
    assert!(hl.highlight_old("let a = 1;", &mut zero).is_empty());
    assert!(hl.highlight_new("let a = 1;", &mut zero).is_empty());
    let (co, cn) = hl.highlight_context("let a = 1;", &mut zero);
    assert!(co.is_empty() && cn.is_empty());
    let mut one = 1usize;
    let _ = hl.highlight_context("   ", &mut one);
    assert_eq!(one, 1);

    // 4. `headers.rs` uncovered branches: UTF-8 boundary brace diff, mode-change `index`,
    //    `Fancy` / `Classic` folded headers, RFC822 trailer without space, empty body lines.
    let _ = format_rename_brace_diff("src/\u{03b2}.rs", "src/\u{03b3}.rs", false);
    let _ = format_rename_brace_diff("a\u{0410}", "a\u{0450}", false);
    let real_hdr = format_real_file_header(&moved_diff.files[1]);
    assert!(real_hdr.contains("index "));
    assert!(!is_commit_trailer("Signed-off-by:nospace"));
    assert!(classify_commit_body_lines(&[]).is_empty());

    let folded = BTreeSet::from([0usize, 1, 2, 3]);
    sbs_opts.diff_layout = DiffLayout::Unified;
    sbs_opts.diff_presentation = DiffPresentation::Fancy;
    let _ = build_diff_document_cancellable_with_state_and_worktree(
        &moved_diff,
        &sbs_opts,
        &caps,
        None,
        None,
        &folded,
        &BTreeMap::new(),
        None,
    );
    sbs_opts.diff_presentation = DiffPresentation::Classic;
    let _ = build_diff_document_cancellable_with_state_and_worktree(
        &moved_diff,
        &sbs_opts,
        &caps,
        None,
        None,
        &BTreeSet::new(),
        &BTreeMap::new(),
        None,
    );
    let _ = build_diff_document_cancellable_with_state_and_worktree(
        &moved_diff,
        &sbs_opts,
        &caps,
        None,
        None,
        &folded,
        &BTreeMap::new(),
        None,
    );
}
