<div align="center">

# 🐯 tigrs

**A fast, modern Git terminal UI built in Rust.**

Explore history, review side-by-side diffs, and stage individual lines.<br>
Built-in protection for untrusted repositories.

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Platform: Linux & macOS](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS-informational.svg)](#install)
[![Rust: 100% Safe (#![forbid(unsafe_code)])](https://img.shields.io/badge/Rust-100%25%20Safe%20(%23!%5Bforbid(unsafe__code)%5D)-brightgreen.svg)](#security-by-default)

[**Features**](#features) · [**Install**](#install) · [**Quick Start**](#quick-start) · [**Screenshots**](#screenshots) · [**Benchmarks**](#benchmarks) · [**Security**](#security-by-default)

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/hero-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/hero-dark.png">
  <img alt="tigrs split view showing commit graph, synced branch badge, unpushed indicator, and syntax-highlighted diff with word-level changes" src="docs/screenshots/hero-dark.png" width="880">
</picture>

</div>

---

<a id="features"></a>
## ✨ Features

* **Fast startup.** Browse 1.5M Linux kernel commits in **63 ms** to first populated history ([benchmarks](#benchmarks)).
* **Visual history.** Follow branches, spotlight authors, spot synced remotes (`⇄`), and see unpushed commits (`↑`).
* **Code review.** Compare changes side-by-side or unified with syntax highlighting and word-level diffs.
* **Precise staging.** Stage entire files, individual hunks, or single lines via keyboard or right-click context menus.
* **Full mouse support.** Click to focus/select, double-click to open or fold, drag split dividers, scroll pointed panes, and right-click for contextual actions—with zero idle pointer overhead (`--no-mouse` to disable).
* **Personalization.** Choose from 14 built-in themes and 8 interface languages in a live settings drawer.
* **Safe by default.** Inspect unfamiliar repos with automatic sandboxing, pure-Rust `gix` (SHA-1/SHA-256 `files`), and Git 2.45+ CLI fallback for `reftable`.

<a id="install"></a>
## 📦 Install

Requires [Rust](https://rustup.rs/) `1.95+` and `git` `2.32+` (`2.45+` for `reftable`). No additional native library dependencies.

```bash
cargo install --git https://github.com/dtwlin/tigrs.git tigrs
```

Or build from source:

```bash
git clone https://github.com/dtwlin/tigrs.git && cd tigrs
cargo build --release
mkdir -p ~/.local/bin && install -m 755 ./target/release/tigrs ~/.local/bin/tigrs
```

> **Coming from `tig`?** `tigrs` keeps familiar single-key navigation and subcommands (`status`, `blame`, `show`, `log`, `grep`, `refs`, `stash`)—add `alias tig="tigrs"` to keep your muscle memory.

<details>
<summary><strong>Shell completions &amp; man page</strong></summary>

```bash
# Bash
source <(tigrs completions bash)

# Zsh (ensure ~/.zsh/completion is in $fpath)
mkdir -p ~/.zsh/completion && tigrs completions zsh > ~/.zsh/completion/_tigrs

# Fish
mkdir -p ~/.config/fish/completions && tigrs completions fish > ~/.config/fish/completions/tigrs.fish

# Man page
sudo mkdir -p /usr/local/share/man/man1
tigrs man | sudo tee /usr/local/share/man/man1/tigrs.1 > /dev/null
sudo mandb  # Linux only (not needed on macOS)
```

</details>

<a id="quick-start"></a>
## 🚀 Quick Start

```bash
tigrs                     # Browse commit history and branch graph
tigrs status              # Stage, unstage, or discard working tree changes
tigrs show HEAD           # Inspect the latest commit diff
tigrs blame README.md     # Trace line-by-line authorship and time-travel
tigrs grep "TODO"         # Search across all tracked files
tigrs --read-only         # Open locked in read-only mode [RO]
tigrs --no-mouse          # Disable mouse capture for this session
```

| Key | Action |
| :--- | :--- |
| `j` / `k` *(or `↓` / `↑`)* | Move down / up |
| `Enter` / `O` | Open split pane / maximize pane |
| `v` / `F` | Toggle Unified ↔ Side-by-Side diff / cycle header style |
| `u` / `1` / `!` | Stage file or hunk / stage 1 line / discard changes |
| `za` / `+` / `_` | Fold file / expand or shrink context (±10 lines) |
| `/` *(then `n` / `N`)* | Search in any view |
| `o` *(then `p`)* | Open Options drawer / save changes to `config.toml` |
| `h` · `q` / `Q` | Open Help · close pane / quit |

<details>
<summary><strong>More shortcuts &amp; configuration</strong></summary>

| Key | View | Action |
| :--- | :--- | :--- |
| `s` / `m` / `b` / `t` / `r` | Any view | Switch to Status, Main, Blame, Tree, or Refs |
| `J` / `K` / `Tab` | Split views | Step next/previous item / switch pane focus |
| `*` / `&` / `a` / `U` | Main | Spotlight (`Author` → `Ancestry` → `Off`) / dim others / author colors / `↑` |
| `}` / `{` · `)` / `(` | Diff / Stage | Jump to next/previous file · hunk |
| `i` / `M` / `zM` / `zR` / `zW` | Diff / Stage | File info / moved code / fold/unfold all / soft wrap |
| `y` | Diff / Stage | Copy via OSC 52 (64 KiB cap; opens Stash in other views) |
| `e` / `,` | Diff / Blame | Open `$EDITOR` at line / jump to parent commit |
| `:ro` / `:rw` | Prompt (`:`) | Enable or disable read-only mode (`[RO]`) |

Saved config lives at `~/.config/tigrs/config.toml` (history at `$TIGRS_HISTORY`, `$XDG_DATA_HOME/tigrs/history`, or `~/.local/share/tigrs/history`). See [`config.toml.example`](config.toml.example).

</details>

<details>
<summary><strong>Mouse support &amp; context menus</strong></summary>

Mouse support is **enabled by default** (`mouse = true`, `mouse_scroll = 3`) using SGR button/drag reporting (`?1000h` + `?1002h` + `?1006h`) with **no idle pointer motion reporting** (`?1003h` is enabled only while a right-click context menu is open for hover highlighting).

| Gesture | Action |
| :--- | :--- |
| **Left-click** | Focus pane, select row, and sync an open split preview (in Options drawer: click tabs, options, `<`/`>`, or footer controls) |
| **Drag in Diff view** | Drag across code (single or multiple lines; drag in the line-number gutter for whole lines) to highlight and auto-copy clean source code via OSC 52 without line numbers, `+`/`-` markers, wrap markers, or the opposite side-by-side pane (`y` or right-click → **Copy selection** re-copies; `Esc` clears) |
| **Double-click** | Open commit/diff/file/directory or toggle file fold |
| **Right-click** | Open a typed context menu (navigation, copy SHA/path/line, file/hunk/line staging, confirmation-gated discard, pane controls, and Options); clicking anywhere outside dismisses without click-through |
| **Wheel / Shift+Wheel** | Scroll the pane under the pointer (`mouse_scroll` = `1..=20` lines per notch); Shift+wheel or horizontal wheel pans horizontally |
| **Drag split divider** | Drag the vertical separator or lower pane title bar to preview and resize split panes for the current session (`config.toml` is never modified) |

**Disabling mouse / native terminal text selection:** Most terminals let you hold `Shift` (or `Option`/`Fn` on macOS) to select text natively while mouse reporting is active. To turn mouse capture off completely, pass `--no-mouse` (or `--mouse` to force on), run `:set mouse = off`, set `[general].mouse = false` in `config.toml`, or toggle **Mouse Support** in `o` → `1 Theme & UI`. Flag precedence: `--mouse`/`--no-mouse` → `[general].mouse` → default `true` (CLI flags never overwrite `config.toml` unless you explicitly edit `mouse` in-session).

</details>

<details>
<summary><strong>All 14 built-in color themes</strong></summary>

Cycle live in `o` → `1 Theme & UI` or run `:set ui-theme = <name>`:
**Adaptive:** `default` · **Dark:** `catppuccin-mocha`, `dracula`, `tokyo-night`, `gruvbox-dark`, `nord`, `solarized-dark`, `github-dark` · **Light:** `catppuccin-latte`, `github-light`, `solarized-light`, `gruvbox-light` · **High-Contrast:** `high-contrast-dark`, `high-contrast-light`

</details>

<details>
<summary><strong>Languages &amp; localization (8 languages — beta)</strong></summary>

`en` (English), `zh-CN` (简体中文), `zh-TW` (繁體中文), `es` (Español), `ja` (日本語), `fr` (Français), `de` (Deutsch), `pt-BR` (Português; `pt_PT` maps to `pt-BR`). Non-English translations are beta; PRs are welcome.

Precedence: `--lang` → `TIGRS_LANG` → `[general].language` (default `"auto"`) → UTF-8 system locale → `en`. Language changes take effect on restart; `--lang` and `TIGRS_LANG` do not overwrite `config.toml`. Diagnostics, raw `git` stderr, view tags, `[RO]`, CLI flags, and config keys remain English.

</details>

<a id="screenshots"></a>
## 📸 Screenshots

**Side-by-Side Code Review** — `Enter` split · `v` side-by-side · `F` header · `+` expand context · `za` fold
![tigrs side-by-side diff view in Catppuccin Mocha showing banner headers and intraline word highlights](docs/screenshots/side-by-side-diff.png)

**Status & Single-Line Staging** — `s` status · `Enter` inspect · `u` stage file/hunk · `1` stage line · `!` discard · `e` `$EDITOR`
![tigrs split status view in Tokyo Night showing staged, unstaged, and untracked files with hunk staging diff](docs/screenshots/status-staging.png)

**Live Options Drawer & 14 Themes** — `o` drawer · `1` Theme & UI · `←` / `→` themes · `/` filter → `Enter` · `Space` toggle · `p` save
![Animated demo cycling six built-in tigrs themes live, filtering for wrap, toggling Soft Wrap Lines, and saving config.toml](docs/screenshots/options-and-themes-demo.gif)

**Blame Time-Travel** — `b` blame · `Enter` split commit patch · `Tab` focus blame · `,` jump to parent commit
![Animated demo opening blame on src/cache.rs, previewing the commit patch in a split pane, and stepping back to the parent commit](docs/screenshots/blame-timetravel-demo.gif)

<a id="benchmarks"></a>
## ⚡ Benchmarks

| Linux kernel · 1.5M commits | `tigrs` | `tig` | `lazygit` | `gitui` |
| :--- | ---: | ---: | ---: | ---: |
| **Commit history** | **63 ms** | 327 ms | 110 ms\* | 190 ms |
| **Commit diff** | **86 ms** | 174 ms | — | — |
| **Working tree status** | 446 ms | 407 ms | **335 ms**\* | 392 ms\* |

*Median of 10 runs (+ 2 warmups), `120×40` PTY, `files` backend + `commit-graph`. \*Measured via built-in debug/trace logs.*

<details>
<summary><strong>Methodology, RSS, small repo &amp; interactive latency</strong></summary>

Measured on `Intel Xeon Gold 6154 @ 3.00 GHz` with isolated `GIT_CONFIG_GLOBAL=/dev/null` (`tigrs 0.3.0`, `tig 2.6.1`, `lazygit 0.57.0`, `gitui 0.28.1`, `git 2.98`) on the Linux kernel (`1,509,947` commits) and a clean 8-commit clone of `tigrs` (`files` backend).

* **Linux kernel RSS & render:** Commit history reaches first frame in `41.4 ms` (`35.5 MB`, `234 µs` render) and populated commits in `63.1 ms` (`113.1 MB` vs `gitui` `294.9 MB`); `show HEAD` is `86.3 ms` (`70.5 MB`, `184 µs` render); `status` is `445.6 ms` (`83.4 MB`, `157 µs` render) while sandboxing hooks, filters, and `core.fsmonitor`.
* **Blame omitted from headline table:** The harness measures different milestones—`tigrs` stops at the initial syntax-highlighted viewport (`480.8 ms` on Linux `Makefile`; `55.5 ms` on 8-commit `Cargo.toml`), while `tig` stops at the `[blame]` header (`1,109.8 ms`; `34.9 ms`), before annotations finish loading.

| Operation | `tigrs` | `tig` | `lazygit` | `gitui` |
| :--- | ---: | ---: | ---: | ---: |
| Commit history (8-commit repo) | 43.8 ms | **22.2 ms** | 54.8 ms\* | 29.5 ms |
| Commit diff (8-commit repo) | 115.2 ms | **33.8 ms** | — | — |
| Working tree status (8-commit repo) | 77.0 ms | **34.8 ms** | 48.5 ms\* | 48.4 ms\* |
| Scroll history (`20× j`, Linux) | **0.68 ms/step** | 3.88 ms/step | — | — |
| Split step (`10× J`, Linux) | **0.80 ms/step** | 6.95 ms/step | — | — |
| Toggle diff layout (`v`) / header (`F`) | **0.96 / 0.95 ms/step** | — | — | — |

Run on a disposable clone (the harness preserves and restores any existing `.git/gitui` file):

```bash
cargo build --release
python3 scripts/bench_side_by_side.py /path/to/disposable/repo-clone
```

</details>

<a id="security-by-default"></a>
## 🛡️ Security by Default

* **Zero-click hook & driver sandboxing** — Neutralizes `core.fsmonitor`, `core.hooksPath`, `core.pager`, `core.editor`, `diff.*.textconv`, `diff.*.command`, and `filter.*.clean/smudge` before Git runs.
* **Terminal escape & Trojan Source defense** — Strips raw control sequences, OSC-52 spoofs, and Unicode `BiDi` overrides across commits, authors, refs, paths, and diffs.
* **Read-only mode (`[RO]`)** — Launch with `tigrs --read-only` (`--ro`) or run `:ro` to block staging, discards, and external edits.
* **100% memory-safe Rust** — `#![forbid(unsafe_code)]` across every workspace crate with no non-system C library dependencies.

See [`SECURITY.md`](SECURITY.md) for the full threat model and vulnerability reporting.

---

<a id="license"></a>
[Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [Architecture](AGENT.md) · Licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT) ([Third-Party Attributions](THIRD_PARTY.md)) · Assisted by [Google Antigravity](https://antigravity.google)
