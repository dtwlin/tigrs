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
