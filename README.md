<div align="center">

# 🐯 tigrs

**Browse history, review diffs side-by-side, and stage changes—right in your terminal.**

A blazing-fast, security-hardened Git TUI inspired by [**tig**](https://jonas.github.io/tig/), built in 100% safe Rust for effortless code review, surgical staging, and instant startup on repositories of any size.

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](#more-resources)
[![Platform: Linux & macOS](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS-informational.svg)](#install)
[![Memory Safety: #![forbid(unsafe_code)]](https://img.shields.io/badge/Rust-100%25%20Safe%20(%23!%5Bforbid(unsafe__code)%5D)-brightgreen.svg)](#built-for-untrusted-code)
[![Security: Untrusted Repo Sandboxing](https://img.shields.io/badge/Security-Untrusted%20Repo%20Sandboxed-success.svg)](#built-for-untrusted-code)

[**Highlights**](#highlights) · [**Security**](#built-for-untrusted-code) · [**Visual Tour**](#see-it-in-action) · [**Benchmarks**](#how-fast-is-it) · [**Workflows**](#everyday-workflows) · [**Install**](#install) · [**Cheat Sheet**](#60-second-cheat-sheet)

</div>

---

## About

`tigrs` is a terminal UI (TUI) for `git`.

<p align="center">
  <img src="docs/screenshots/diff-and-themes-demo.gif" alt="tigrs Side-by-Side Diff View and Live Theme Switcher" width="100%" />
  <br />
  <em>Side-by-side diff review (<code>v</code>), sticky file &amp; function banners, inline word-diff highlights, and live theme switching (<code>o</code> &rarr; <code>t</code>).</em>
</p>

---

<a id="highlights"></a>
## ✨ Highlights

* **Instant on Any Repository**: Opens a 1.5-million-commit monorepo (like the Linux kernel) to its first interactive frame in **~41 ms** and renders the first populated commits in **~80 ms**—streaming the remaining history in the background with live `%` progress.
* **Spot History Patterns at a Glance**: Automatically color-codes authors (**`a`**), marks your own commits (**`●`**) and unpushed local commits (**`↑`**), merges synced branch badges (**`[main ⇄ origin]`**), and lets you press **`*`** on any commit to **spotlight every commit by that author or along that branch's ancestry**.
* **Side-by-Side & Unified Code Review in the Terminal**: Press **`v`** to switch between **Unified** and **Side-by-Side** diffs with sticky file banners and intraline word-change highlights. Press **`+`** to reveal more surrounding code on the fly, **`za`** to fold reviewed or generated files, **`M`** to highlight moved code blocks, **`i`** to inspect file metadata, or **`y`** to copy commit SHAs, raw Git headers, or diff lines to your system clipboard via OSC 52.
* **Commit Only What You Intend**: Stage an entire file (**`u`**), a single hunk (**`u`**), or **one individual line** (**`1`**) so stray debug edits never sneak into your commits. Spot an issue while reviewing? Press **`e`** to jump straight to that exact file and line in your `$EDITOR`.
* **Live Settings & Theme Drawer (`o`)**: Press **`o`** from any screen to open the interactive Settings Menu. Preview **14 built-in color themes** (*Tokyo Night*, *Dracula*, *Catppuccin*, *GitHub Dark/Light*, *Solarized*, *Gruvbox*, *Nord*, and more), filter 45 options live with **`/`**, and press **`p`** to save your setup to `~/.config/tigrs/config.toml`.
* **Multi-Language Interface (`--lang`, Beta)**: Speaks **8 languages** out of the box—English (`en`), 简体中文 (`zh-CN`), 繁體中文 (`zh-TW`), Español (`es`), 日本語 (`ja`), Français (`fr`), Deutsch (`de`), and Português (`pt-BR`)—auto-detected from your UTF-8 system locale or selected via `--lang`, `TIGRS_LANG`, or `o` → **Language** (applied on restart for zero runtime overhead).
* **Safe by Default on Cloned Code**: Automatically neutralizes repository-local hooks, custom diff/filter drivers, and malicious terminal escape sequences so inspecting an unfamiliar repo never executes untrusted code.

---

<a id="built-for-untrusted-code"></a>
## 🛡️ Built for Untrusted Code

Developers constantly `git clone` unfamiliar open-source projects, pull-request branches, bug reproductions, and security PoCs. In many Git setups, simply inspecting status or diffs inside a freshly cloned repository can trigger shell commands hidden in `.git/config` or `.gitattributes`, or inject deceptive control sequences into your terminal emulator.

`tigrs` treats **every repository as untrusted by default**, protecting your machine across four layers without slowing down your workflow:

| Security Layer | What `tigrs` Protects Against | How It Works |
| :--- | :--- | :--- |
| **Zero-Click Hook & Driver Sandboxing** | Arbitrary command execution hidden in a cloned repo's `.git/config` or `.gitattributes` | Neutralizes `core.fsmonitor`, `core.hooksPath`, `core.pager`, `core.editor`, `diff.*.textconv`, `diff.*.command`, and `filter.*.clean/smudge` before any Git operation runs |
| **Terminal Escape & Trojan Source Defense** | Clipboard hijacking (`OSC-52`), terminal title spoofing, and invisible Unicode `BiDi` source attacks | Sanitizes raw control characters and bidirectional override sequences across commit messages, author names, ref names, diff lines, and file paths |
| **One-Key Read-Only Lock (`[RO]`)** | Accidental staging, file discards, or edits while auditing sensitive or production code | Launch with `tigrs --read-only` (`--ro`) or run `:ro` at any time to block all repository mutations and display a persistent **`[RO]`** badge in the title bar |
| **100% Memory-Safe Rust** | Buffer overflows and memory corruption from malformed packfiles, trees, or patches | Enforces `#![forbid(unsafe_code)]` across every crate in the workspace with zero non-system C library dependencies |

---

<a id="see-it-in-action"></a>
## 🎬 See It in Action

### 1. Live Settings Drawer (`o`), Theme Picker (`t`) & Read-Only Lock (`[RO]`)

Press **`o`** from any screen to adjust settings with **`←` / `→` / `Space`**, search options with **`/`**, and watch the interface update immediately behind the drawer. Press **`p`** to persist your changes to disk, or lock the repository into **Read-Only Mode (`[RO]`)** when auditing code:

![tigrs Options Menu, Live Themes, and Read-Only Mode](docs/screenshots/options-and-readonly-demo.gif)

### 2. Blame Time-Travel (`b`), File Tree (`t`) & Split Patch Preview (`Enter`)

Press **`b`** on any file to see who wrote each line and why. Press **`Enter`** to inspect the commit's full patch in a split pane, or press **`,`** to step backward in time to the parent commit *before* that line was changed:

![tigrs Blame Time-Travel and File Browser](docs/screenshots/blame-and-navigation-demo.gif)

---

<a id="how-fast-is-it"></a>
## ⚡ How Fast Is It?

### 1. Large Monorepo Performance (Linux Kernel — 1,510,144 Commits)

The following benchmarks measure medians across 10 runs (+ 2 warmups, `120×40` PTY, `files` ref backend with `commit-graph`, isolated `GIT_CONFIG_GLOBAL=/dev/null`) on the same 1.51-million-commit Linux kernel checkout (`tigrs 0.3.0`, `tig 2.6.1`, `lazygit 0.57.0`, `gitui 0.28.1`, `git 2.55.0`; Intel Xeon W-2135 @ 3.70 GHz):

| Aspect | `tigrs` | `tig` | `lazygit` | `gitui` | Speedup & Behavior |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **Open Commit History (`tigrs`)** | **80 ms** *(41 ms first frame)* | 158 ms | 187 ms\* | 191 ms | **~2.0× faster** than `tig` (**~2.3×** vs `lazygit`, **~2.4×** vs `gitui`) to first populated commits (162 MB RSS at populated commits vs `gitui`'s 969 MB; 28 MB / `119 µs` render at the 41 ms initial frame) |
| **Open Commit Diff (`tigrs show HEAD`)** | **87 ms** | 129 ms | — | — | **~1.5× faster** than `tig`; in-process `gix` + `imara-diff` layout with direct `Canvas` rendering (`150 µs` frame render, 80 MB RSS) |
| **Open Working Tree Status (`tigrs status`)** | **291 ms** | 307 ms | 211 ms\* | 296 ms\* | On par with `tig` (280–312 ms) and `gitui` (280–316 ms) at 275–314 ms (`239 µs` frame render, 88 MB RSS) while neutralizing untrusted hooks, filters, and `core.fsmonitor`; `lazygit` is faster via unsandboxed `git status` |
| **Open File Blame (`tigrs blame Makefile`)** | **430 ms** | 652 ms | — | — | **~1.5× faster** than `tig`; renders syntax-highlighted file immediately (`212 µs` frame render, 81 MB RSS) while blame annotations load in the background |

*\* `tigrs`, `tig`, and `gitui` Log timings measure PTY output reaching populated content; `gitui` Status (`--logfile`) and `lazygit` Status/Commits (`--debug`) measure completion via their built-in trace/debug logs because clean-repo UI frames do not emit a distinct completion sentinel.*

### 2. Everyday Repository Speed & Interactive Latency

The following metrics compare median startup latency on a clean clone of the `tigrs` repository (168 tracked files, 2 commits, `files` backend) alongside steady-state interactive navigation and diff rendering on the 1.51M-commit Linux kernel (`120×40` PTY):

| Aspect | `tigrs` | `tig` | Performance Impact |
| :--- | ---: | ---: | :--- |
| **Open Commit History (Standard Repo)** | **17 ms** | 30 ms | **~1.8× faster** startup to first populated commits (13 MB RSS) |
| **Open Commit Diff (`show HEAD`, Standard Repo)** | **21 ms** | 40 ms | **~1.9× faster** in-process diff startup (14 MB RSS) |
| **Open Working Tree Status (Standard Repo)** | **26 ms** | 46 ms | **~1.7× faster** status view initialization (14 MB RSS) |
| **Open File Blame (`Cargo.toml`, Standard Repo)** | **35 ms** | 44 ms | **~1.2× faster** initial syntax-highlighted blame viewport render |
| **Scroll Commit History (`20× j`, Linux Kernel)** | **0.61 ms** *(349 µs render)* | 4.48 ms | **~7.3× faster**; direct `Canvas` differential rendering on the 1.51M-commit Linux kernel |
| **Step Between Commits in Split View (`J`, Linux Kernel)** | **0.75 ms** *(383 µs render)* | 11.6 ms | **~15.6× faster**; pre-computes and syntax-highlights nearby diffs in the background |
| **Toggle Diff Layout (`v`) or Header Style (`F`)** | **0.81–0.88 ms** *(362–418 µs render)* | — | Swaps cached in-memory diff layouts without re-running `git diff` |

<details>
<summary><strong>Reproduce These Benchmarks on Your Machine</strong></summary>

<br>

Run the included PTY benchmark harness against any local Git repository:

```bash
cargo build --release
python3 scripts/bench_side_by_side.py /path/to/any/git/repo
```

</details>

---

<a id="everyday-workflows"></a>
## 🧭 Everyday Workflows

### Review a Pull Request or Commit
1. Press **`*`** on a commit in Main view to spotlight all commits by that author (or press **`*`** again to trace its branch ancestry), then press **`Enter`** to open its diff in a split pane (**`O`** maximizes).
2. Press **`v`** to switch to **Side-by-Side** view, or **`F`** to switch between **Banner**, **Fancy**, and **Classic** file headers.
3. Press **`+`** on any change block to see **10 more lines of surrounding code**, **`i`** to inspect file modes/SHAs, or **`za`** to collapse files you've finished reading.

### Clean Up & Stage Changes Before Committing
1. Run `tigrs status` (or press **`s`**).
2. Press **`Enter`** on a modified file to inspect your changes.
3. Press **`u`** to stage a block of changes, **`1`** to stage a single line, or **`!`** to discard unwanted edits.
4. Spot a typo? Press **`e`** to open your editor right at that line.

### Find Out Why a Line of Code Exists
1. Press **`t`** to browse files (or **`g`** to search text across the repo) and press **`b`** to open **Blame**.
2. Move to the line you're curious about and press **`Enter`** to read the full commit message and diff.
3. Press **`,`** to jump back to the parent commit and trace the line's earlier history.

### Audit an Unfamiliar Repository Safely
1. Launch with `tigrs --read-only` (or type `:ro` inside `tigrs`) to activate the **`[RO]`** lock.
2. Browse commits, search with **`g`**, and inspect diffs knowing that repository hooks, custom filters, and accidental edits are completely blocked.

---

<a id="install"></a>
## 📦 Install

### Build from Source (Linux & macOS)

Requires [Rust](https://rustup.rs/) (`1.95+`) and `git` (`2.32+`, or `2.45+` for `reftable` repositories). No C compiler or system libraries are needed:

```bash
git clone https://github.com/dtwlin/tigrs.git
cd tigrs
cargo build --release
install -m 755 ./target/release/tigrs ~/.local/bin/tigrs
```

> 💡 **Tip for `tig` users:** `tigrs` preserves `tig`'s single-key navigation and subcommands (`status`, `blame`, `show`, `log`, `grep`, `refs`, `stash`), so you can alias `alias tig="tigrs"` in your shell profile without relearning muscle memory.

<details>
<summary><strong>Optional: Enable Shell Tab-Completions &amp; Man Page</strong></summary>

```bash
# Bash
source <(tigrs completions bash)

# Zsh
tigrs completions zsh > ~/.zsh/completion/_tigrs

# Fish
tigrs completions fish > ~/.config/fish/completions/tigrs.fish

# Man page
tigrs man | sudo tee /usr/local/share/man/man1/tigrs.1 > /dev/null && sudo mandb
```

</details>

---

<a id="60-second-cheat-sheet"></a>
## ⌨️ 60-Second Cheat Sheet

### Launch Commands

```bash
tigrs                     # Browse commit history and branches
tigrs status              # Stage, unstage, or discard local changes
tigrs show HEAD           # Inspect the latest commit diff
tigrs blame src/main.rs   # See who changed each line of a file
tigrs grep "TODO"         # Search across all tracked files
tigrs --read-only         # Open in Read-Only Mode [RO] (blocks all edits)
tigrs --lang zh-CN        # Launch in Simplified Chinese for this session
```

### The 10 Keys You'll Use Every Day

| Key | What It Does |
| :--- | :--- |
| **`j` / `k`** *(or `↓` / `↑`)* | Move down / up |
| **`Enter`** | Open the selected commit or file in a split pane (**`O`** maximizes) |
| **`*` / `a`** | Spotlight commits by the same author or branch ancestry (**`*`**), or cycle author colors (**`a`**) |
| **`v` / `F`** | Switch diff between **Unified** and **Side-by-Side** (**`v`**) or cycle header styles (**`F`**) |
| **`u` / `1` / `!`** | Stage a file or hunk (**`u`**), stage **1 line** (**`1`**), or discard changes (**`!`**) |
| **`za` / `+` / `_`** | Fold a file (**`za`**), or show ±10 more lines of code around a change (**`+`** / **`_`**) |
| **`/`** *(then `n` / `N`)* | Search for text in any view |
| **`o`** *(then `p` to save)* | Open the **Settings & Theme Menu** (`←`/`→`/`Space` changes values, **`p`** saves) |
| **`s` / `m` / `b` / `t` / `r`** | Switch to **S**tatus, **M**ain history, **B**lame, file **T**ree, or branches (**R**efs) |
| **`q` / `Q`** | Close the current pane (**`q`**) or quit `tigrs` (**`Q`**) |

<details>
<summary><strong>Languages &amp; Localization (8 Languages — Translations Beta)</strong></summary>

<br>

`tigrs` supports **8 UI languages**: `en` (English), `zh-CN` (简体中文), `zh-TW` (繁體中文), `es` (Español), `ja` (日本語), `fr` (Français), `de` (Deutsch), and `pt-BR` (Português; `pt_PT` locales map to `pt-BR`). Non-English translations are currently **beta** pending native-speaker review—feedback and PRs improving phrasing are welcome.

* **Precedence:** `--lang <LANG>` → `TIGRS_LANG=<LANG>` → `[general].language` in `config.toml` (default `"auto"`) → system locale (`LC_ALL`, `LC_MESSAGES`, `LANGUAGE`, `LANG`, gated on a UTF-8 locale and non-VT100 console for CJK) → `en`.
* **Startup-Frozen Locale:** Changing **Language** inside `o` (`1:Theme & UI` → `Language [i]`, or `:set language = <code|auto>`) persists your preference without hot-swapping mid-session and takes effect on the next `tigrs` launch. Session overrides (`--lang` / `TIGRS_LANG`) never overwrite your saved `config.toml` language when saving unrelated options.
* **Canonical English Layer:** Error diagnostics, raw `git` stderr output, commit/patch headers, view tags (`[main]`, `[status]`, `[diff]`, …), `[RO]`, CLI flags, `:set`/`:toggle` command names, and `config.toml` keys remain English for searchability and script stability.

</details>

<details>
<summary><strong>View All 14 Built-In Color Themes</strong></summary>

<br>

Press **`o`** and hit **`t`** (or run `:set ui-theme = <name>`) to switch themes live:

* **Adaptive (Terminal Native)**: `default`
* **Dark Themes**: `tokyo-night`, `dracula`, `catppuccin-mocha`, `gruvbox-dark`, `nord`, `solarized-dark`, `github-dark`
* **Light Themes**: `github-light`, `solarized-light`, `catppuccin-latte`, `gruvbox-light`
* **High-Contrast (Accessibility)**: `high-contrast-dark`, `high-contrast-light`

</details>

<details>
<summary><strong>View Complete Keybinding &amp; Config File Reference</strong></summary>

<br>

| Key | Where | Action |
| :--- | :--- | :--- |
| `J` / `K` | Any split view | Step to the next / previous commit or file without leaving the diff pane |
| `Tab` | Split view | Switch keyboard focus between the top/left and bottom/right panes |
| `*` / `&` | Main | Cycle commit spotlight (`Off` → `Same Author` → `Branch Ancestry`) / toggle dimming (`&`) |
| `a` / `U` | Main | Cycle author color palette (`Hash` → `Me Only` → `Off`) / toggle unpushed `↑` indicator (`U`) |
| `}` / `{` | Diff / Stage | Jump to the next / previous file in a commit |
| `)` / `(` | Diff / Stage | Jump to the next / previous change hunk (`@@`) |
| `F` / `i` | Diff / Stage | Cycle header style (`Banner` → `Fancy` → `Classic`) / toggle file details card (`i`) |
| `zM` / `zR` | Diff / Stage | Fold all files (`zM`) or unfold all files (`zR`) |
| `zW` | Diff / Stage | Toggle soft line wrapping for long lines |
| `M` | Diff / Stage | Highlight moved or refactored blocks of code |
| `y` | Main / Diff | Copy commit SHA, raw `git diff` commit/file/hunk header, or selected diff line to the system clipboard via OSC 52 (bounded to 64 KiB) |
| `e` | Any file view | Open the current file and line in your `$EDITOR` |
| `,` | Blame / Diff | Step backward to the parent commit |
| `:ro` / `:rw` | Command prompt (`:`) | Lock into Read-Only Mode (`[RO]`) or unlock into Update Mode |

Settings saved with **`p`** inside the **`o`** menu are stored in `~/.config/tigrs/config.toml` (and command/search history in `~/.local/share/tigrs/history`, or `$TIGRS_HISTORY` / `$XDG_DATA_HOME/tigrs/history`). See [`config.toml.example`](config.toml.example) for a commented template.

</details>

---

<a id="more-resources"></a>
## 📚 More Resources

* [**Contributing (`CONTRIBUTING.md`)**](CONTRIBUTING.md) · [**Security Policy (`SECURITY.md`)**](SECURITY.md) · [**Architecture (`AGENT.md`)**](AGENT.md)
* Licensed under [**Apache-2.0**](LICENSE-APACHE) or [**MIT**](LICENSE-MIT). See [`THIRD_PARTY.md`](THIRD_PARTY.md) for attributions.
