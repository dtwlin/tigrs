# AI Coding Agent Guide (`tigrs`)

This document provides context, architectural invariants, security boundaries, and implementation guidelines for AI coding agents working on **`tigrs`**—a **secure** and **blazing fast** Git front end for the text terminal written in 100% safe Rust.

---

## 1. Core Project Invariants

1. **100% Safe Rust (`#![forbid(unsafe_code)]`)**:
   - Every crate in the workspace enforces `#![forbid(unsafe_code)]`.
   - Never introduce `unsafe` blocks or raw `libc` FFI calls. Use `rustix` and `signal-hook` for POSIX terminal, signal, pipe, and process operations.
2. **Zero C Dependencies**:
   - Default builds must compile with zero C dependencies (no `libgit2`, `ncurses`, `openssl`, or `libmimalloc-sys`).
3. **100% Public Documentation (`missing_docs = "warn"`)**:
   - Every public struct, enum, variant, struct field, trait, constant, and function must have clear, active-voice Rustdoc comments.
   - Verify with `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`.
4. **SPDX & Copyright Attribution**:
   - Every `.rs` source file must begin with the two-line header:
     ```rust
     // SPDX-License-Identifier: MIT OR Apache-2.0
     // Copyright (C) 2026 David Lin <dtwlin@gmail.com>
     ```
5. **Open-Source Data Hygiene**:
   - Never include proprietary or internal company paths, hostnames, URLs, bug IDs, or real employee names/emails in code, comments, or tests.
   - Always use RFC 2606 synthetic test data (e.g., `Alice Developer <alice@example.com>`, `https://ci.example.com/...`, `Issue-Id: 100200`).

---

## 2. Workspace Architecture

The Cargo workspace consists of four crates with strict unidirectional dependencies (`tigrs-core` ← `tigrs-git` ← `tigrs-ui` ← `tigrs-cli`):

```
tigrs/
├── crates/
│   ├── tigrs-core/   # Arena allocators, ANSI/shell sanitizers, cancellation, TOML config
│   ├── tigrs-git/    # Two-tier hybrid Git engine (in-process gix + hardened git CLI boundary)
│   ├── tigrs-ui/     # 13 interactive views, double-buffered cell renderer, diff layout engine
│   └── tigrs-cli/    # CLI entry point, crossbeam event loop, background worker orchestration
├── assets/           # Generated shell completions and UNIX man page (tigrs.1)
├── docs/screenshots/ # Headless-rendered SVG and GIF terminal demonstrations
└── config.toml.example
```

### 2.1 `tigrs-core` (`crates/tigrs-core`)
- **`APP_VERSION`** (`lib.rs`): Single source of truth for the release version (`env!("CARGO_PKG_VERSION")`).
- **ANSI & Control Character Sanitization** (`ansi.rs`):
  - `strip_control_chars`: Strips all CSI/OSC escape sequences, C0/C1 control codes (`U+0080..=U+009F`), `\r`, and Unicode BiDi overrides (`U+202A..=U+202E`, `U+2066..=U+2069`).
  - `filter_sgr_only`: Preserves only safe SGR color sequences (`\x1b[...m`) when consuming piped colored output.
- **Context-Aware Shell Quoting** (`quote.rs`, `macro_ctx.rs`):
  - `ShellLexer` tracks unquoted, single-quoted (`'`), double-quoted (`"`), ANSI-C (`$'...'`), `${...}`, `#` comments, backticks (`` ` ``), and nested `$()` command-substitution contexts when expanding runtime macros (`%(commit)`, `%(file)`, `%(lineno)`, `%(prompt)`), failing closed on ambiguous shell constructs and preventing command injection.
- **Configuration, Localization, Persistent History & Bounded I/O** (`config.rs`, `config_enums.rs`, `i18n/`, `history.rs`, `fs.rs`, `pool.rs`):
  - Strictly typed `[general]`/`[view]`/`[performance]` config fields (`Config::default()` is the single source of truth), enforcing absolute path checks (`path.is_absolute()`) on `HOME` / `XDG_CONFIG_HOME` / `TIGRS_CONFIG`, with surgical TOML persistence via `fs.rs` (`resolve_symlink_target`, `read_bounded_file`, `atomic_write_private`).
  - `i18n/{mod.rs, time.rs}` defines `Locale` (8 LTR + CJK languages: `En`, `ZhCn`, `ZhTw`, `Es`, `Ja`, `Fr`, `De`, `PtBr`), `LocaleSource` (`Config`, `Cli`, `Env`), `Language` (`Auto` + 8 locales), UTF-8 charset-gated POSIX locale detection (`LC_ALL`/`LC_CTYPE`/`LC_MESSAGES`/`LANGUAGE`/`LANG` + Linux VT CJK guard), and per-locale relative timestamp formatting (`format_relative_date_localized`). `[general].language` is parsed leniently (recording non-fatal `Config::startup_warnings`).
  - `HistoryManager` persists command/search history to `$TIGRS_HISTORY` → `$XDG_DATA_HOME/tigrs/history` → `~/.local/share/tigrs/history` (`0700` parent dirs, sanitized on `add` and `load`, skipped in read-only mode).
  - `ComputePool::spawn` catches unexpected background panics via `catch_unwind` and notifies the UI event loop instead of tearing down the terminal.

### 2.2 `tigrs-git` (`crates/tigrs-git`)
Implements a **Two-Tier Hybrid Git Architecture** with zero unkeyed process-wide mutable caches:
  - **Read-Only Enforcement & Modular Engine (`engine.rs`, `refs.rs`, `pack_stats.rs`, `grep.rs`, `cache.rs`)**:
    - `GitEngine` holds `read_only: Arc<AtomicBool>` (default `false`), exposing `is_read_only()`, `set_read_only(bool)`, and `ensure_writable(&str)` across all 10 mutating methods, plus bounded `inspect_worktree_target_fingerprint_os` (non-blocking `WorktreeSafePath` stat/blob-hash + all 4 index stages for context-menu preflight revalidation); delegates ref listing/reflog to `refs.rs`, pack commit estimation to `pack_stats.rs`, and repository search to `grep.rs`, backed by byte-budgeted `GitLruCache`, unified `SharedBlobCache`, and generation-tagged worker repo pools.
- **Tier 1 — In-Process `gix` + `imara-diff` (~95% of operations)**:
  - **Repository Discovery (`discovery.rs`)**: Opens via `gix::ThreadSafeRepository::discover_opts` with `filter_config_section` rejecting `filter`, `diff`, and `merge` driver sections from all sources and `verify_untrusted_core_worktree` preventing out-of-tree `core.worktree` escapes.
  - **Revwalk, Graph Table & Pack Commit Estimator** (`revwalk.rs`, `graph_table.rs`, `pack_stats.rs`): Streams commits across all five `CommitOrder` modes (`Default`, `Date`, `AuthorDate`, `Topo`, `Reverse`) with cooperative cancellation (including `count_commits_for_spec_cancellable`), zero-copy `gix-commitgraph` mmap traversal, sub-millisecond `fast_commit_count_estimate()`, and Merkle tree-diff pathspec pruning.
  - **Diff Engine & Gitattributes** (`diff.rs`, `userdiff.rs`, `userdiff_table.rs`, `worddiff.rs`): Computes commit, range, and working-tree diffs in-process with all 28 builtin Git `userdiff` language drivers, intra-line token diffing, and in-process `.gitattributes` scanning for `linguist-generated` / `generated` (`FileDiff::is_generated`, sparse `DiffHunk::raw_lines` preserving CRLF/raw bytes with zero global mutexes).
  - **Blame, Tree & Blob** (`blame.rs`, `tree.rs`): In-process file annotation and commit tree/blob inspection with cooperative cancellation and byte-accurate LRU caches.
- **Tier 2 — Hardened Subprocess Boundary (~5% of operations)**:
  - **Untrusted Repo Sandbox & Typed Paths** (`path_security/`): Modularized into focused submodules (`paths`, `io_helpers`, `git_discovery`, `refs_and_objects`, `index_guard`, `worktree_guard`, `tree_dag`, `config_scanner`, `submodule_probe`, `command`). All external `git` calls (`status.rs`, `stage.rs`, `reftable.rs`, `refs.rs`, `grep.rs`, `revwalk.rs`) **must** use `safe_git_command` (or `safe_git_command_metadata_only` for read-only metadata/plumbing queries that never read the worktree, `.gitignore`, worktree `.gitattributes`, submodules, or `HEAD^{tree}` expansion), requiring Git `2.32+` via a lazy `GIT_CONFIG_COUNT` capability probe, injecting overrides exclusively via `GIT_CONFIG_COUNT`, stripping `GIT_CONFIG_PARAMETERS`, and pinning output-shaping flags like `-U3`/`-uall`. Every repo-supplied path passes through checked types (`RepoRelPath`, `RepoRelOsPath`, `WorktreeSafePath`).
  - **Interactive Staging & Patch Generation** (`stage.rs`, `patch.rs`): Generates byte-exact Git patches for file, hunk (`u`), and single-line (`1`) staging/unstaging via `git apply --cached`.
  - **Reftable Support** (`reftable.rs`): Automatically detects `extensions.refstorage = reftable` and routes ref resolution to the hardened Tier-2 CLI while keeping object/diff/revwalk reads in `gix`.

### 2.3 `tigrs-ui` (`crates/tigrs-ui`)
- **Decomposed State, Unified Launch & Read-Only Guard** (`app/mod.rs`, `app/view_manager.rs`, `app/session_config.rs`, `app/tasks.rs`, `app/ui_session.rs`, `app/dispatch.rs`, `app/commands.rs`, `app/layout.rs`, `prompt.rs`, `options/`):
  - Single TUI entry point: `AppLaunchSpec` + `InitialView` → `tigrs_ui::run_app`.
  - `AppState` is decomposed into `ViewManager` (all 13 canonical view slots private with per-secondary split ownership `diff_owner`/`pager_owner`/`blob_owner`), `SessionConfig`, `ModalState` (`Prompt` / `OptionMenu` / `Confirm` / `ContextMenu`), `TaskCoordinator` (monotonic `AsyncTaskSlot`s for diff/blame/log/grep/refresh/refs, single-in-flight `BlobPreviewSlot` and `ContextMenuTaskSlot`, dedicated `prefetch_tx`, bounded `CLruCache`s), and `UiSession` (scope-aware keymap with `KeymapScope::Stage`, multi-modifier chord parsing, ~250 ms ambiguous prefix timeout, persistent `HistoryManager`, `MouseSessionState` with ephemeral `session_split_width`/`session_split_height`, and OSC 52 clipboard yank queue).
  - **Mouse Pipeline, Presented Hit-Map & Context Menus** (`tty/input.rs`, `app/mouse.rs`, `context_menu.rs`, `app/actions/staging.rs`):
    - `tty/input.rs` owns the dedicated `tigrs-input` reader thread (`InputReader`), `MouseCaptureGate` (`MouseCaptureMode`: `Disabled`, `Normal` = `?1000h ?1002h ?1006h`, `WithHover` = `+ ?1003h` strictly while `ModalState::ContextMenu` is in `Browse` phase), and read-side coalescing of consecutive wheel ticks, drags, and hover moves while preserving `InputReader::receiver()`, `handle_event`, and `handle_event_with_dimensions` signatures.
    - `app/render.rs` builds a `PresentedHitMap` (pane bounds, painted row identities, `DrawerLayout`, `ContextMenuLayout`) that is committed **only after** a successful terminal flush (`commit_presented_hits`); failed writes or zero-size renders invalidate hit targets so stale coordinates cannot act on unpresented rows.
    - Split-divider dragging renders a 1-cell guide overlay (`paint_divider_drag_guide`) without live reflow and commits session-only `session_split_*` sizes on release (`config.toml` is never mutated).
    - Right-click context menus (`context_menu.rs`) emit only typed `ContextMenuPayload` actions (never shell strings), resolve live shortcuts from `KeymapEngine`, dismiss on any outside left/right click without click-through, and route all staging/discard operations through `CheckedMutationOp` + `resolve_context_menu_staging_capabilities` with open-time `WorktreeTargetFingerprint`, reviewed-diff revalidation, and an unclipped `ConfirmDiscard` overlay before any destructive Git write.
  - Option metadata is declared once via the `define_options!` macro (`options/registry.rs`); `HelpView::from_keymap_with_locale` derives shortcut labels dynamically from `KeymapEngine` (including generated rows for every bound option toggle).
  - **Startup-Frozen UI Localization (`i18n/`)**: `tigrs-ui/src/i18n/{mod,catalog,fmt,en,zh_cn,zh_tw,es,ja,fr,de,pt_br}.rs` stores plain per-locale `static Catalog` structs using positional `{0}`..`{9}` templates. The active `Locale` is resolved once at startup and frozen on `ViewOptions` (`active_locale`, `active_locale_source`, `startup_config_locale`), completely separated from the editable/persisted `options.language` so `--lang` / `TIGRS_LANG` never leak into `config.toml` on save. Changing `language` in-app uses `OptionEffect::None` and applies after restart.
  - **Contributor i18n Invariant**: Every new non-error user-facing UI string **must** be added to `Catalog` across all 8 locales in the same change (error messages, raw `git` stderr, commit/patch headers, view prefix tags `[main]`/`[status]`/`[diff]`/..., `[RO]`, `:set`/`:toggle` syntax, CLI flags, and `config.toml` keys remain canonical English). Adding a field to `Catalog` without registering it in `Catalog::iter_fields` and all 8 locale modules is a compile error, and unit tests enforce control-char hygiene, placeholder parity, CJK width safety, and column budgets.
  - `AppState::check_read_only_blocked` blocks all mutating actions when Read-Only Mode is active and synchronizes state via `AppState::sync_read_only_state`.
- **Direct `Canvas` Cell Renderer, Extended Graphemes & Uniform 13-View Chrome** (`canvas.rs`, `app/render.rs`, `view/chrome.rs`, `term_cap.rs`, `ui_theme.rs`):
  - All 13 views, `diff/paint.rs`, and bottom overlays draw directly onto `Canvas`/`ScreenGrid` (16-byte `Copy` `Cell` + single renderer-owned `GraphemeTable` via `unicode-segmentation`, with explicit cursor re-positioning after multi-codepoint clusters). `HeadlessTerminal` is restricted strictly to `headless.rs`, re-exports, and tests.
  - `view/chrome.rs` standardizes Row 0 title bars (active/inactive styles + `[RO]` badge) and Row `height - 1` status bars across all 13 views. `present_frame_to_spool` diffs rows against `back_grid` through a single differential `PenState` SGR encoder inside DEC 2026 synchronized output framing (`\x1b[?2026h` / `\x1b[?2026l`), flushing bounded (64 KiB) OSC 52 clipboard sequences outside sync framing.
- **Main View & Diff Pipeline** (`view/main_view/{mod,highlight_meta,render,tests}.rs`, `diff/layout/{mod,headers,unified,side_by_side,tests}.rs`, `diff/paint.rs`, `diff/align.rs`, `view/log_view.rs`):
  - `MainView` provides `P0`–`P11` highlighting with `u32` interned author IDs, $O(A+C)$ `set_current_user`, zero-clone `ancestry_lineage_set` cache borrowing, and `prefix16` shortest unique SHA lookup.
  - `LogView` stores commits in per-commit blocks (`blocks: Vec<Vec<LogLine>>`) avoiding flat-buffer splicing; `diff/align.rs` caches pre-tokenized line similarity matrices; `diff/paint.rs` shares side-by-side geometry and pane rendering (`SbsGeometry` + `paint_sbs_pane`); `BlobView` and `BlameView` share budgeted `LazySyntaxCache`.
- **TTY & Editor Handover** (`tty.rs`, `editor.rs`, `signal.rs`):
  - `SignalCoordinator` coalesces OS signals via `AtomicU8` + `bounded(1)` wakeup; external shell commands always execute via `/bin/sh -c`; `resolve_edit_target` / `view-blob` / `view-blame` / `view-tree` dispatch polymorphically via `View::selected_file_target()`.

### 2.4 `tigrs-cli` (`crates/tigrs-cli`)
- **Unified Clap Subcommands & Launch Pipeline** (`args.rs`, `main.rs`):
  - Real Clap `#[command(subcommand)]` (`CliCommand`) with bare rev-arg fallback (`tigrs HEAD~5..HEAD`, `tigrs +42`), explicit `--` pathspec/literal preservation (`tigrs -- <path>`, `tigrs main -- <path>`, `tigrs grep -- +10`), `allow_hyphen_values` on `main`/`log`/`grep`, `-s/--shell` scoped under `completions`, non-global top-level `--lang <LANG>`, and top-level mutually exclusive `--read-only`/`--update-mode` and `--mouse`/`--no-mouse` (isolated from `config.toml` saves until explicitly edited in-session).
  - All repository views and piped stdin (`PagerView`) launch through the single `AppLaunchSpec` → `tigrs_ui::run_app` entry point, with cooperatively cancellable commit counting on `tigrs_core::global_compute_pool()`.
  - `test_committed_assets_match_clap_definition` enforces exact synchronization between `CliArgs` and `assets/completions/*` + `assets/man/tigrs.1`.

---

## 3. Security Boundaries (Protecting Users from Malicious Repos)

When modifying `tigrs-git` or `tigrs-ui`, preserve these defenses tested in `crates/tigrs-ui/tests/security_rce_prevention.rs` and `crates/tigrs-ui/tests/security_coverage_matrix.rs`:
1. **Untrusted by Default, Zero Allowlists & Read-Only Mode Guard (`--read-only` / `[RO]`)**:
   - Every repository is unconditionally untrusted by default; never introduce a `trusted_repos` allowlist.
   - All mutating UI actions must check `app.check_read_only_blocked()` and all mutating `GitEngine` methods must call `self.ensure_writable(...)`.
2. **Always use `safe_git_command` / `safe_git_command_metadata_only` (`crates/tigrs-git/src/path_security/`)**:
   - Never call `std::process::Command::new("git")` in production code.
   - `safe_git_command` strips dangerous environment variables (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_EXTERNAL_DIFF`, `GIT_INDEX_FILE`), sets `--no-optional-locks`, `GIT_LITERAL_PATHSPECS=1`, and `GIT_ATTR_SOURCE` (empty tree), pins `core.fsmonitor=false`, `core.hooksPath=/dev/null`, `gc.auto=0`, `maintenance.auto=false`, and `protocol.allow=never`, and dynamically scans `.git/info/attributes` + `.git/config` to neutralize all `filter.*`, `diff.*`, and `merge.*` drivers via `GIT_CONFIG_COUNT`.
3. **Enforce Worktree & Symlink Bounds**:
   - Validate all repository-relative paths with `verify_relative_path` (rejecting `\0`, absolute paths, `..` escapes, pathspec magic, and `.git` components) and `verify_worktree_path_safety` (recursive component-by-component symlink check preventing symlink-before-directory escapes when staging, discarding, or editing files).
   - Always pass file/path arguments after `--` when invoking subprocesses.
4. **Never Trust Repository `core.editor` or `.tigrc`**:
   - Editor resolution in `crates/tigrs-ui/src/editor.rs` skips repository-local `.git/config` (`git config --global` only) so a cloned repository cannot hijack `e` (`edit`) to execute arbitrary commands.

---

## 4. Critical Implementation Gotchas

1. **Commit Message Parsing (`commit.message_raw()`, NOT `commit.message().body()`)**:
   - In `gix`, `MessageRef::body(&self)` returns a `BodyRef` whose `Deref`/`as_bytes()` returns `self.body_without_trailer`—silently stripping the entire trailing paragraph if it contains `Key: Value` or `Key=Value` trailers (`Signed-off-by:`, `Change-Id:`, `Tested:`, etc.)—and `MessageRef.title` splits at `\n\n` rather than `\n`.
   - Always use `parse_commit_title_and_body(commit.message_raw()?.as_ref())` in `crates/tigrs-git/src/diff.rs` so `title` is strictly line 1 and `body` preserves 100% of the commit message and trailers.
2. **CRLF Preservation in Diff Tokenization**:
   - `gix`'s default `ByteLinesWithoutTerminator` strips `\r` along with `\n`, masking pure LF↔CRLF line-ending commits. Always build `InternedInput` by splitting on `\n` only (`crates/tigrs-git/src/diff.rs`).
3. **Syntax Highlighting & Full-Context Expansion Budgets on Multi-File Diffs**:
   - `build_diff_document_cancellable_with_state` (`crates/tigrs-ui/src/diff/layout/mod.rs`) enforces a commit-wide highlight budget (`UiMemoryBudget::for_profile(...).max_diff_highlight_total_lines = 2,500` lines at standard context `<= 3`, scaling up to `MAX_HIGHLIGHT_LINES = 10,000` in `crates/tigrs-ui/src/highlight.rs` when context is expanded) and bounds full-file (`DIFF_CONTEXT_FULL`) blob splicing by a commit-wide `diff_context_full_max_lines` (`50,000` lines, falling back to `20` context lines around each hunk on larger files) so `syntect` regex tokenization never stalls the UI thread on large commits or continuous `]` / `[` presses.
4. **CLI Asset Synchronization**:
   - Whenever CLI flags or version strings in `crates/tigrs-cli/src/args.rs` change, regenerate `assets/completions/*` (`tigrs completions <shell>`) and `assets/man/tigrs.1` (`tigrs man`).

---

## 5. Standard Verification Workflow

Before committing any change, run all five checks from the workspace root:

```bash
# 1. Check formatting
cargo fmt --all -- --check

# 2. Run Clippy with all warnings denied across all targets
cargo clippy --workspace --all-targets -- -D warnings

# 3. Verify 100% public Rustdoc coverage and intra-doc links
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# 4. Run the full unit, differential, PTY, security, and doc test suites
cargo test --workspace --all-targets
cargo test --workspace --doc

# 5. Run Loom concurrency model checking for cooperative cancellation
cargo test -p tigrs-core --features loom --test loom_cancel
```

> **CI Lint Toolchain Parity (Rust `1.100.0`):** `.github/workflows/ci.yml` pins the `check` job (`rustfmt`, `clippy -D warnings`, `rustdoc -D warnings`) to Rust `1.100.0` while `test` and `build-release` track `stable`. When developing on an older local compiler (e.g. `1.97.x`), avoid patterns flagged by Clippy `1.100.0`: prefer `.iter().enumerate()` over `0..N` slice-indexing loops (`needless_range_loop`), `.as_chunks::<N>().0` over constant `.chunks_exact(N)` (`chunks_exact_to_as_chunks`), and `.is_ok_and(...)` over `.ok().is_some_and(...)` (`manual_is_variant_and`).
