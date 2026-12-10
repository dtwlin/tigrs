# Changelog

All notable changes to `tigrs` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **CLI & Piped Mode (`tigrs-cli`)**: Handle `BrokenPipe` cleanly in `tigrs version`, avoid entering piped mode when an explicit subcommand such as `tigrs log` is invoked with redirected stdin, route piped stdin to `PagerView` with lossy UTF-8 decoding and oversized-line draining instead of silent truncation, apply `performance.memory_profile` to `GitEngine` at startup, and return a non-zero exit code when the background revwalk reports an error.
- **Diff Cancellation (`tigrs-git`)**: Propagate `TigError::Cancelled` instead of swallowing `Interrupted` during unified hunk collection or mapping tree-diff cancellation to `TigError::Git`, preventing partial/0-hunk diffs from being cached.
- **Status Diff & Hunk Patching (`tigrs-git`)**: Pin `-U3` on subprocess `git diff` commands and normalize non-zero empty-range hunk anchors once during parsing so hunk patching cannot double-decrement (`-5,0` → `-4,0`).
- **Path Security & Discovery (`tigrs-git`)**: Add strict repository-relative path validation rejecting `.`/`..` components, ensure all `status` and `stage` callers use the validated path rather than discarding it, scope `.git` component checks to paths inside the worktree root so repos under `.git` ancestor directories work, and remove the stray `safe_git_command` crawl during repository discovery.
- **Cache Invalidation & Watcher (`tigrs-git`)**: Replace no-op `clear_namespace()` in `CacheInvalidator::purge_caches` with packed-ref refresh and in-place `gix::Repository::reload()` (preserving cache budgets); scope `RepoWatcher` path classification/ignore rules to `git_dir`/`common_dir`-relative paths, detect heartbeat file creation/deletion and active branch loose-ref updates, dynamically watch newly created `refs/` subdirectories within the 512-dir non-symlink cap, and coalesce events over an `O(1)` `AtomicU8` + `bounded(1)` channel.
- **External Commands & Async Diff Workers (`tigrs-ui`)**: Execute foreground `RunFlags::EXIT` (`<`) handovers before exiting, always run external shell commands via `/bin/sh -c` for POSIX quoting safety regardless of `$SHELL`, validate `(request_id, render_key, generation)` in `on_diff_result`, cancel in-flight diff/prefetch workers on option changes and debounce re-arming, and pass the worktree fallback blob provider to async diff workers.
- **Options & Prompt (`tigrs-ui`)**: Reconcile `ViewOptions::default()` with `Config::default()`, reassign the four shadowed `OptionMenu` hotkeys (`CommitTitleGraph` → `b`, `CommitOrder` → `I`, `ColorMoved` → `V`, `DiffCollapseGenerated` → `E`) with cross-tab selection switching, prevent `Ctrl`/`Alt` chords from leaking characters into prompt buffers, prefill Save-As (`P`) from the active `--config` path, and preserve `author_colors`, `custom_subject_rules`, and `no_color` on `ResetAll`.
- **Core Quoting, Cgroup & Text Sanitization (`tigrs-core`)**: Preserve backslash escape state inside `$(...)` command substitutions in `verify_shell_safety`, fall back to `/proc/meminfo` when cgroup v2 `memory.max` is `max`, walk cgroup v1 hierarchy paths while ignoring `PAGE_COUNTER_MAX` unlimited sentinels, align `\t`/`\n` width handling and overflow-safe sizing in `truncate_visible_width`, and sanitize embedded newlines in `LineBuffer::from_lines`.
- **Diff & Blob Handling (`tigrs-git`)**: Classify permission-only changes (`100644` ↔ `100755`) as `Modified` instead of `TypeChanged`, split file ↔ submodule (`160000`) swaps into full deletion + addition entries matching Git, and check object headers before inflating oversized blobs in `diff` and `tree`.
- **Status Scanning & Cancellation (`tigrs-git`)**: Preserve `TigError::Cancelled` without wrapping it into `TigError::Git` during status item diffs, pass `-uall` in Tier-2 `git status` so untracked subdirectories expand consistently with Tier-1 `gix`, and avoid copying staged rename `orig_path` onto unstaged `2 RM` entries.
- **Engine Revisions, Refs, Reflog & Pack Estimator (`tigrs-git`)**: Exclude all merge bases for `A...B` symmetric difference ranges (including criss-cross merges), populate annotated tag tagger names and timestamps in `list_refs`, report genuine `old_id` values in `read_reflog` across both `files` and `reftable` repositories, and follow `OBJ_REF_DELTA` (`type == 7`) chains in the pack commit estimator.
- **Blame & Epoch Dates (`tigrs-git`)**: Sanitize control characters in Tier-1 blame `source_path` (with rename tracking enabled), propagate cooperative cancellation directly into `gix::blame::file` ODB lookups, require an explicit repository directory and pass `-c core.quotePath=false` in Tier-2 `git blame`, and use `div_euclid(86_400)` in `format_epoch_date_buf` for pre-1970 timestamps.
- **Diff View Safety & Macros (`tigrs-ui`)**: Block external `diff_formatter` execution in `DiffView::new_cancellable_with_caps` when `--read-only` is active, populate `%(lineno)` in `DiffView::populate_macro_context` from the actual 1-based file line number (`selected_file_and_lineno`) rather than hunk-relative offset, and honor `diff_collapse_generated` in `DiffView::from_arc_and_document` and `refresh_diff_view`.

## [0.2.0] - 2026-11-28

### Changed
- **Workspace Dependency Sync**: Upgraded workspace dependencies to their latest stable releases, including `gix` `0.91.0`, `gix-commitgraph` `0.43.0`, `notify` `9.0.0`, `parking_lot` `0.13.0`, `hashbrown` `0.17.2`, `toml` `1.2.3`, `toml_edit` `0.25.21`, and `two-face` `0.5.3+bat-0.27.0` (with native Catppuccin themes and expanded syntax support).
- **Minimum Supported Rust Version**: Raised MSRV to Rust `1.95` (Rust 2024 Edition) with zero C dependencies.
- **Hardened `gix 0.91` Integration**: Migrated repository discovery to the `discover_opts` open-options callback, `HeadOwned`, `Change::Rewrite` similarity scoring, and filtered `Source::EnvOverride` from `core_editor` so `$GIT_EDITOR` precedence stays explicit.
- **Manifest & Theme Hygiene**: Aligned workspace package metadata inheritance, updated `THIRD_PARTY.md` license attributions, and mapped the removed `Visual Studio Dark+` theme to `DarkNeon` with backwards-compatible aliases.

## [0.1.0] - 2026-09-27

### Added
- **Two-Tier Hybrid Git Engine (`tigrs-git`)**: In-process `gix` object graph traversal, tree/blob diffing (`imara-diff`), and blame combined with hardened, sandboxed Git CLI plumbing for index/worktree mutations and `reftable` repositories.
- **Non-Blocking Streaming TUI (`tigrs-ui`)**: Damage-tracked terminal renderer (`HeadlessTerminal` + `ScreenGrid` cell diffing with DEC 2026 synchronized output), dual-pane horizontal/vertical split views, and curved Unicode box-drawing revision graph DAG (`CompactGraphRow`).
- **Complete 14-View Ecosystem**: `MainView`, `DiffView` (unified & side-by-side), `StatusView`, `StageView`, `LogView`, `BlobView`, `BlameView`, `TreeView`, `RefsView`, `StashView`, `ReflogView`, `GrepView`, `PagerView`, and `HelpView`, plus the interactive `[o]` Options Panel and `[t]` UI Theme Picker.
- **Interactive Staging & Worktree Operations**: File, hunk, and single/multi-line staging, unstaging, and discarding (`u`, `!`) preserving CRLF line endings and raw non-UTF-8 OS paths.
- **Untrusted Repository RCE Sandboxing & Read-Only Mode (`[RO]`)**: Neutralization of repository-local `core.fsmonitor`, `core.hooksPath`, `core.editor`, `core.pager`, `diff.external`, `filter.*`, `textconv`, and path-traversal symlinks, plus one-key Read-Only lock (`--read-only` / `:ro`).
- **TOML Configuration (`tigrs-core`)**: Configurable keybindings, view options, custom user commands with shell-quoted `%(commit)`/`%(file)`/`%(branch)` macros, and 6 built-in UI color schemes (`default`, `calm-dark`, `high-contrast`, `solarized-dark`, `light`, `mono`).
