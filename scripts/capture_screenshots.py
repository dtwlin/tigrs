#!/usr/bin/env python3
"""Re-runnable screenshot & demo-GIF capture pipeline for tigrs.

Renders a curated synthetic Rust repository inside an isolated 100x30 PTY,
parses tigrs's ANSI/VT output with a stdlib cell-grid parser, places every
glyph on a fixed cell grid in a single font (DejaVu Sans Mono), rasterizes
via headless google-chrome (2x HiDPI PNGs, 1x GIF frames), and encodes GIFs
with ffmpeg per-frame palettes (stats_mode=single / paletteuse=new=1).

Timestamps are computed relative to capture time so relative dates and the
6-bucket age heatmap reflect real usage.

Usage:
    cargo build --release
    python3 scripts/capture_screenshots.py
    python3 scripts/capture_screenshots.py --keep-frames /tmp/tigrs-frames
"""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import html
import os
import pty
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unicodedata

ROWS = 30
COLS = 100
FONT_FAMILY = "DejaVu Sans Mono"
FONT_SIZE = 14
CELL_W = 8.43
CELL_H = 19.0
PAD_X = 10
PAD_Y = 8
TITLEBAR_H = 34
MAX_CODE_LINE_LEN = 44

DEMO_ROOT = "/tmp/tigrs-demo"

ANSI16 = [
    "#15161e", "#f7768e", "#9ece6a", "#e0af68",
    "#7aa2f7", "#bb9af7", "#7dcfff", "#a9b1d6",
    "#414868", "#f7768e", "#9ece6a", "#e0af68",
    "#7aa2f7", "#bb9af7", "#7dcfff", "#c0caf5",
]

PAIRED_SYNTAX = {
    "tokyo-night": "Nord",
    "catppuccin-latte": "Solarized (light)",
    "catppuccin-mocha": "base16-mocha.dark",
}


def xterm256_hex(n: int) -> str:
    if n < 16:
        return ANSI16[n]
    if n < 232:
        n -= 16
        r = n // 36
        g = (n % 36) // 6
        b = n % 6
        levels = (0, 95, 135, 175, 215, 255)
        return f"#{levels[r]:02x}{levels[g]:02x}{levels[b]:02x}"
    v = 8 + (n - 232) * 10
    return f"#{v:02x}{v:02x}{v:02x}"


def char_width(ch: str) -> int:
    if not ch or ord(ch) < 32:
        return 0
    if unicodedata.combining(ch):
        return 0
    if unicodedata.east_asian_width(ch) in ("F", "W"):
        return 2
    return 1


class VTScreen:
    """Minimal stdlib VT100/ANSI screen grid covering tigrs's protocol surface."""

    def __init__(self, rows: int, cols: int, default_fg="#c0caf5", default_bg="#1a1b26"):
        self.rows = rows
        self.cols = cols
        self.default_fg = default_fg
        self.default_bg = default_bg
        self.r = 0
        self.c = 0
        self.fg: str | None = None
        self.bg: str | None = None
        self.bold = False
        self.dim = False
        self.italic = False
        self.underline = False
        self.reverse = False
        self.strike = False
        self.scroll_top = 0
        self.scroll_bottom = rows - 1
        self.grid = [self._blank_row() for _ in range(rows)]
        self.alt_grid = None
        self._buf = bytearray()

    def _clear_cell(self):
        return (" ", None, self.bg, False, False, False, False, False, False)

    def _blank_row(self):
        return [
            (" ", None, None, False, False, False, False, False, False)
            for _ in range(self.cols)
        ]

    def _clear_row(self, r: int):
        self.grid[r] = [self._clear_cell() for _ in range(self.cols)]

    def feed(self, data: bytes):
        self._buf.extend(data)
        s = bytes(self._buf)
        n = len(s)
        i = 0
        while i < n:
            b = s[i]
            if b == 0x1B:
                if i + 1 >= n:
                    break
                nxt = s[i + 1]
                if nxt == ord("["):
                    j = i + 2
                    while j < n and not (0x40 <= s[j] <= 0x7E):
                        j += 1
                    if j >= n:
                        break
                    raw = s[i + 2 : j].decode("ascii", "ignore")
                    self._handle_csi(raw, chr(s[j]))
                    i = j + 1
                    continue
                if nxt == ord("]"):
                    bel = s.find(b"\x07", i + 2)
                    st = s.find(b"\x1b\\", i + 2)
                    if bel == -1 and st == -1:
                        break
                    i = bel + 1 if (bel != -1 and (st == -1 or bel < st)) else st + 2
                    continue
                if nxt in (ord("("), ord(")"), ord("*"), ord("+")):
                    if i + 2 >= n:
                        break
                    i += 3
                    continue
                if nxt in (ord("P"), ord("X"), ord("^"), ord("_")):
                    st = s.find(b"\x1b\\", i + 2)
                    if st == -1:
                        break
                    i = st + 2
                    continue
                i += 2
                continue
            if b == 0x0D:
                self.c = 0
                i += 1
            elif b in (0x0A, 0x0B, 0x0C):
                if self.r == self.scroll_bottom:
                    self.grid.pop(self.scroll_top)
                    self.grid.insert(self.scroll_bottom, self._blank_row())
                else:
                    self.r = min(self.rows - 1, self.r + 1)
                i += 1
            elif b == 0x08:
                self.c = max(0, self.c - 1)
                i += 1
            elif b == 0x09:
                self.c = min(self.cols - 1, (self.c // 8 + 1) * 8)
                i += 1
            elif b < 0x20 or b == 0x7F:
                i += 1
            else:
                if b < 0x80:
                    ch = chr(b)
                    i += 1
                else:
                    if b & 0xE0 == 0xC0:
                        need = 2
                    elif b & 0xF0 == 0xE0:
                        need = 3
                    elif b & 0xF8 == 0xF0:
                        need = 4
                    else:
                        i += 1
                        continue
                    if i + need > n:
                        break
                    try:
                        ch = s[i : i + need].decode("utf-8")
                    except UnicodeDecodeError:
                        i += 1
                        continue
                    i += need
                self._put_char(ch)
        self._buf = bytearray(s[i:])

    def _put_char(self, ch: str):
        w = char_width(ch)
        if w == 0:
            return
        if self.c >= self.cols:
            self.c = 0
            if self.r < self.rows - 1:
                self.r += 1
        self.grid[self.r][self.c] = (
            ch, self.fg, self.bg,
            self.bold, self.dim, self.italic,
            self.underline, self.reverse, self.strike,
        )
        if w == 2 and self.c + 1 < self.cols:
            self.grid[self.r][self.c + 1] = (
                "", self.fg, self.bg,
                self.bold, self.dim, self.italic,
                self.underline, self.reverse, self.strike,
            )
        self.c += w

    def _handle_csi(self, raw: str, final: str):
        private = raw.startswith("?")
        if private:
            raw = raw[1:]
        if final == "m":
            self._handle_sgr(raw)
            return
        parts = [int(p) if p.isdigit() else 0 for p in raw.split(";")] if raw else []
        p0 = parts[0] if parts else 0
        if private and final in ("h", "l"):
            if 1049 in parts:
                if final == "h":
                    self.alt_grid = [row[:] for row in self.grid]
                    self.grid = [self._blank_row() for _ in range(self.rows)]
                    self.r = 0
                    self.c = 0
                elif self.alt_grid is not None:
                    self.grid = self.alt_grid
                    self.alt_grid = None
            return
        if final in ("H", "f"):
            row = (parts[0] if len(parts) >= 1 and parts[0] > 0 else 1) - 1
            col = (parts[1] if len(parts) >= 2 and parts[1] > 0 else 1) - 1
            self.r = max(0, min(self.rows - 1, row))
            self.c = max(0, min(self.cols - 1, col))
        elif final == "A":
            self.r = max(0, self.r - (p0 or 1))
        elif final == "B":
            self.r = min(self.rows - 1, self.r + (p0 or 1))
        elif final == "C":
            self.c = min(self.cols - 1, self.c + (p0 or 1))
        elif final == "D":
            self.c = max(0, self.c - (p0 or 1))
        elif final == "G":
            self.c = max(0, min(self.cols - 1, (p0 or 1) - 1))
        elif final == "d":
            self.r = max(0, min(self.rows - 1, (p0 or 1) - 1))
        elif final == "J":
            if p0 == 0:
                for c in range(self.c, self.cols):
                    self.grid[self.r][c] = self._clear_cell()
                for r in range(self.r + 1, self.rows):
                    self._clear_row(r)
            elif p0 == 1:
                for r in range(0, self.r):
                    self._clear_row(r)
                for c in range(0, self.c + 1):
                    self.grid[self.r][c] = self._clear_cell()
            elif p0 in (2, 3):
                for r in range(self.rows):
                    self._clear_row(r)
        elif final == "K":
            if p0 == 0:
                for c in range(self.c, self.cols):
                    self.grid[self.r][c] = self._clear_cell()
            elif p0 == 1:
                for c in range(0, self.c + 1):
                    self.grid[self.r][c] = self._clear_cell()
            elif p0 == 2:
                self._clear_row(self.r)
        elif final == "X":
            cnt = p0 or 1
            for c in range(self.c, min(self.cols, self.c + cnt)):
                self.grid[self.r][c] = self._clear_cell()
        elif final == "r":
            top = (parts[0] if len(parts) >= 1 and parts[0] > 0 else 1) - 1
            bot = (parts[1] if len(parts) >= 2 and parts[1] > 0 else self.rows) - 1
            self.scroll_top = max(0, min(self.rows - 1, top))
            self.scroll_bottom = max(self.scroll_top, min(self.rows - 1, bot))

    def _handle_sgr(self, raw: str):
        if not raw:
            self._reset_sgr()
            return
        tokens = raw.replace(":", ";").split(";")
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            p = int(tok) if tok.isdigit() else 0
            if p == 0:
                self._reset_sgr()
            elif p == 1:
                self.bold = True
            elif p == 2:
                self.dim = True
            elif p == 3:
                self.italic = True
            elif p == 4:
                self.underline = True
            elif p == 7:
                self.reverse = True
            elif p == 9:
                self.strike = True
            elif p == 21:
                self.bold = False
            elif p == 22:
                self.bold = False
                self.dim = False
            elif p == 23:
                self.italic = False
            elif p == 24:
                self.underline = False
            elif p == 27:
                self.reverse = False
            elif p == 29:
                self.strike = False
            elif 30 <= p <= 37:
                self.fg = ANSI16[p - 30]
            elif 90 <= p <= 97:
                self.fg = ANSI16[p - 90 + 8]
            elif p == 39:
                self.fg = None
            elif 40 <= p <= 47:
                self.bg = ANSI16[p - 40]
            elif 100 <= p <= 107:
                self.bg = ANSI16[p - 100 + 8]
            elif p == 49:
                self.bg = None
            elif p in (38, 48):
                is_fg = p == 38
                if i + 1 < len(tokens):
                    mode = int(tokens[i + 1]) if tokens[i + 1].isdigit() else -1
                    if mode == 5 and i + 2 < len(tokens):
                        idx = int(tokens[i + 2]) if tokens[i + 2].isdigit() else 0
                        col = xterm256_hex(max(0, min(255, idx)))
                        if is_fg:
                            self.fg = col
                        else:
                            self.bg = col
                        i += 2
                    elif mode == 2 and i + 4 < len(tokens):
                        if tokens[i + 2] == "" and i + 5 < len(tokens):
                            ri, gi, bi = i + 3, i + 4, i + 5
                            i += 5
                        else:
                            ri, gi, bi = i + 2, i + 3, i + 4
                            i += 4
                        r = max(0, min(255, int(tokens[ri] or 0)))
                        g = max(0, min(255, int(tokens[gi] or 0)))
                        b = max(0, min(255, int(tokens[bi] or 0)))
                        col = f"#{r:02x}{g:02x}{b:02x}"
                        if is_fg:
                            self.fg = col
                        else:
                            self.bg = col
            i += 1

    def _reset_sgr(self):
        self.fg = None
        self.bg = None
        self.bold = False
        self.dim = False
        self.italic = False
        self.underline = False
        self.reverse = False
        self.strike = False

    def text(self) -> str:
        return "\n".join("".join(cell[0] for cell in row) for row in self.grid)

    def dominant_bg(self) -> str:
        counts: dict[str, int] = {}
        for row in self.grid:
            for cell in row:
                bg = cell[2] or self.default_bg
                counts[bg] = counts.get(bg, 0) + 1
        return max(counts, key=counts.get)


def is_light_hex(hx: str) -> bool:
    r = int(hx[1:3], 16)
    g = int(hx[3:5], 16)
    b = int(hx[5:7], 16)
    return (0.299 * r + 0.587 * g + 0.114 * b) > 140


def render_html(screen: VTScreen, title: str) -> tuple[str, int, int]:
    term_bg = screen.dominant_bg()
    light = is_light_hex(term_bg)
    frame_bg = "#e6e9ef" if light else "#16161e"
    border_col = "#ccd0da" if light else "#292e42"
    title_col = "#4c4f69" if light else "#a9b1d6"
    default_fg = "#4c4f69" if light else "#c0caf5"

    term_w = COLS * CELL_W
    term_h = ROWS * CELL_H
    win_w = int(round(term_w + PAD_X * 2))
    win_h = int(round(term_h + TITLEBAR_H + PAD_Y))

    rects: list[str] = []
    texts: list[str] = []
    lines: list[str] = []

    for r in range(ROWS):
        y = r * CELL_H
        run_bg: str | None = None
        run_start = 0
        for c in range(COLS):
            ch, fg, bg, bold, dim, italic, underline, reverse, strike = screen.grid[r][c]
            eff_fg = fg or default_fg
            eff_bg = bg or term_bg
            if reverse:
                eff_fg, eff_bg = eff_bg, eff_fg
            if eff_bg != term_bg:
                if run_bg != eff_bg:
                    if run_bg is not None:
                        rects.append(
                            f'<rect x="{run_start * CELL_W:.2f}" y="{y:.2f}" '
                            f'width="{(c - run_start) * CELL_W:.2f}" height="{CELL_H:.2f}" '
                            f'fill="{run_bg}" shape-rendering="crispEdges"/>'
                        )
                    run_bg = eff_bg
                    run_start = c
            elif run_bg is not None:
                rects.append(
                    f'<rect x="{run_start * CELL_W:.2f}" y="{y:.2f}" '
                    f'width="{(c - run_start) * CELL_W:.2f}" height="{CELL_H:.2f}" '
                    f'fill="{run_bg}" shape-rendering="crispEdges"/>'
                )
                run_bg = None

            if underline:
                lines.append(
                    f'<line x1="{c * CELL_W:.2f}" y1="{y + CELL_H - 2.0:.2f}" '
                    f'x2="{(c + 1) * CELL_W:.2f}" y2="{y + CELL_H - 2.0:.2f}" '
                    f'stroke="{eff_fg}" stroke-width="1"/>'
                )
            if strike:
                lines.append(
                    f'<line x1="{c * CELL_W:.2f}" y1="{y + CELL_H * 0.52:.2f}" '
                    f'x2="{(c + 1) * CELL_W:.2f}" y2="{y + CELL_H * 0.52:.2f}" '
                    f'stroke="{eff_fg}" stroke-width="1"/>'
                )
            if ch and ch != " ":
                opacity = ' fill-opacity="0.58"' if dim else ""
                weight = ' font-weight="700"' if bold else ""
                style = ' font-style="italic"' if italic else ""
                cx = c * CELL_W
                cy = y + CELL_H * 0.76
                texts.append(
                    f'<text x="{cx:.2f}" y="{cy:.2f}" fill="{eff_fg}"{opacity}{weight}{style}>'
                    f"{html.escape(ch)}</text>"
                )
        if run_bg is not None:
            rects.append(
                f'<rect x="{run_start * CELL_W:.2f}" y="{y:.2f}" '
                f'width="{(COLS - run_start) * CELL_W:.2f}" height="{CELL_H:.2f}" '
                f'fill="{run_bg}" shape-rendering="crispEdges"/>'
            )

    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{term_w:.2f}" height="{term_h:.2f}" '
        f'viewBox="0 0 {term_w:.2f} {term_h:.2f}" '
        f'style="display:block;font-family:\'{FONT_FAMILY}\';font-size:{FONT_SIZE}px;">'
        f'<rect width="100%" height="100%" fill="{term_bg}"/>'
        + "".join(rects)
        + "".join(lines)
        + "".join(texts)
        + "</svg>"
    )

    page = f"""<!doctype html>
<html>
<head><meta charset="utf-8"><style>
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
html, body {{
  width: {win_w}px;
  height: {win_h}px;
  overflow: hidden;
  background: {term_bg};
  font-family: '{FONT_FAMILY}';
}}
.win {{
  width: {win_w}px;
  height: {win_h}px;
  background: {term_bg};
  border: 1px solid {border_col};
  overflow: hidden;
  display: flex;
  flex-direction: column;
}}
.bar {{
  height: {TITLEBAR_H}px;
  background: {frame_bg};
  border-bottom: 1px solid {border_col};
  display: flex;
  align-items: center;
  padding: 0 14px;
  position: relative;
}}
.dots {{ display: flex; gap: 8px; }}
.dot {{ width: 12px; height: 12px; border-radius: 50%; }}
.r {{ background: #ff5f56; }}
.y {{ background: #ffbd2e; }}
.g {{ background: #27c93f; }}
.title {{
  position: absolute;
  left: 0; right: 0;
  text-align: center;
  font-size: 12px;
  color: {title_col};
  letter-spacing: 0.2px;
}}
.term {{
  padding: 0 {PAD_X}px {PAD_Y}px {PAD_X}px;
  background: {term_bg};
  flex: 1;
}}
</style></head>
<body>
<div class="win">
  <div class="bar">
    <div class="dots"><span class="dot r"></span><span class="dot y"></span><span class="dot g"></span></div>
    <div class="title">{html.escape(title)}</div>
  </div>
  <div class="term">{svg}</div>
</div>
</body>
</html>"""
    return page, win_w, win_h


def render_png(screen: VTScreen, title: str, out_png: str, scale: int = 2) -> None:
    page, win_w, win_h = render_html(screen, title)
    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8") as f:
        f.write(page)
        html_path = f.name
    try:
        cmd = [
            "google-chrome",
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--hide-scrollbars",
            f"--window-size={win_w},{win_h}",
            f"--force-device-scale-factor={scale}",
            f"--screenshot={out_png}",
            f"file://{html_path}",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if res.returncode != 0 or not os.path.exists(out_png):
            raise RuntimeError(f"google-chrome failed ({res.returncode}): {res.stderr}")
    finally:
        if os.path.exists(html_path):
            os.remove(html_path)


def encode_gif(frames: list[tuple[str, float]], out_gif: str) -> None:
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
        for path, dur in frames:
            f.write(f"file '{path}'\nduration {dur:.3f}\n")
        # ffmpeg concat demuxer requires repeating the final file without duration.
        f.write(f"file '{frames[-1][0]}'\n")
        concat_path = f.name
    try:
        subprocess.run(
            [
                "ffmpeg", "-y",
                "-f", "concat", "-safe", "0", "-i", concat_path,
                "-vf",
                "split[s0][s1];"
                "[s0]palettegen=stats_mode=single[p];"
                "[s1][p]paletteuse=new=1:dither=bayer:bayer_scale=3",
                "-loop", "0", out_gif,
            ],
            check=True,
            capture_output=True,
        )
    finally:
        if os.path.exists(concat_path):
            os.remove(concat_path)


def write_checked(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if path.endswith(".rs"):
        for idx, line in enumerate(content.splitlines(), 1):
            if len(line) > MAX_CODE_LINE_LEN:
                raise ValueError(
                    f"{path}:{idx} exceeds {MAX_CODE_LINE_LEN} cols ({len(line)}): {line!r}"
                )
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def git_run(repo: str, args: list[str], env: dict[str, str] | None = None) -> str:
    full_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": DEMO_ROOT,
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "LC_ALL": "C.UTF-8",
    }
    if env:
        full_env.update(env)
    return subprocess.check_output(
        ["git", "-C", repo] + args, text=True, stderr=subprocess.PIPE, env=full_env
    ).strip()


def make_commit(
    repo: str,
    author: tuple[str, str],
    ts: dt.datetime,
    message: str,
    files: dict[str, str],
) -> None:
    for rel, content in files.items():
        write_checked(os.path.join(repo, rel), content)
        git_run(repo, ["add", rel])
    iso = ts.strftime("%Y-%m-%dT%H:%M:%S+00:00")
    env = {
        "GIT_AUTHOR_NAME": author[0],
        "GIT_AUTHOR_EMAIL": author[1],
        "GIT_COMMITTER_NAME": author[0],
        "GIT_COMMITTER_EMAIL": author[1],
        "GIT_AUTHOR_DATE": iso,
        "GIT_COMMITTER_DATE": iso,
    }
    git_run(repo, ["commit", "-m", message], env=env)


def build_demo_repo(base_dir: str) -> tuple[str, str]:
    """Builds a clean synthetic Rust repo + dirty clone for status capture."""
    repo = os.path.join(base_dir, "diff-cache")
    origin = os.path.join(base_dir, "origin.git")
    dirty = os.path.join(base_dir, "diff-cache-work")
    for p in (repo, origin, dirty):
        shutil.rmtree(p, ignore_errors=True)
    os.makedirs(repo, exist_ok=True)
    os.makedirs(origin, exist_ok=True)

    now = dt.datetime.now(dt.timezone.utc)
    maya = ("Maya Lin", "maya@example.com")
    alex = ("Alex Chen", "alex@example.com")
    sam = ("Sam Patel", "sam@example.com")

    git_run(origin, ["init", "--bare", "-b", "main"])
    git_run(repo, ["init", "-b", "main"])
    git_run(repo, ["remote", "add", "origin", origin])

    # c1: Initial scaffold
    make_commit(
        repo,
        maya,
        now - dt.timedelta(days=142),
        "feat: scaffold diff-cache crate",
        {
            "Cargo.toml": (
                '[package]\n'
                'name = "diff-cache"\n'
                'version = "0.3.0"\n'
                'edition = "2024"\n'
            ),
            "src/lib.rs": (
                "pub mod cache;\n"
                "pub mod diff;\n"
            ),
            "src/cache.rs": (
                "use std::collections::HashMap;\n"
                "\n"
                "pub struct DiffCache {\n"
                "    entries: HashMap<String, Vec<u8>>,\n"
                "}\n"
                "\n"
                "impl DiffCache {\n"
                "    pub fn new() -> Self {\n"
                "        Self { entries: HashMap::new() }\n"
                "    }\n"
                "\n"
                "    pub fn get(&self, k: &str) -> bool {\n"
                "        self.entries.contains_key(k)\n"
                "    }\n"
                "\n"
                "    pub fn insert(&mut self, k: String,\n"
                "                  v: Vec<u8>) {\n"
                "        self.entries.insert(k, v);\n"
                "    }\n"
                "}\n"
            ),
            "src/diff.rs": (
                "#[derive(Debug, PartialEq, Eq)]\n"
                "pub struct Hunk {\n"
                "    pub start: usize,\n"
                "    pub lines: Vec<String>,\n"
                "}\n"
                "\n"
                "pub fn format_hdr(path: &str) -> String {\n"
                '    format!("--- {path}")\n'
                "}\n"
                "\n"
                "pub fn scan_hunks(src: &[Hunk]) -> usize {\n"
                "    let mut total = 0;\n"
                "    for h in src {\n"
                "        total += h.lines.len();\n"
                "    }\n"
                "    total\n"
                "}\n"
                "\n"
                "pub fn has_changes(src: &[Hunk]) -> bool {\n"
                "    !src.is_empty()\n"
                "}\n"
            ),
        },
    )

    # c2: Track hits and misses
    make_commit(
        repo,
        alex,
        now - dt.timedelta(days=64),
        "feat(cache): track hit and miss counters",
        {
            "src/cache.rs": (
                "use std::collections::HashMap;\n"
                "\n"
                "pub struct DiffCache {\n"
                "    entries: HashMap<String, Vec<u8>>,\n"
                "    pub hits: usize,\n"
                "    pub misses: usize,\n"
                "}\n"
                "\n"
                "impl DiffCache {\n"
                "    pub fn new() -> Self {\n"
                "        Self {\n"
                "            entries: HashMap::new(),\n"
                "            hits: 0,\n"
                "            misses: 0,\n"
                "        }\n"
                "    }\n"
                "\n"
                "    pub fn get(&mut self, k: &str) -> bool {\n"
                "        if self.entries.contains_key(k) {\n"
                "            self.hits += 1;\n"
                "            true\n"
                "        } else {\n"
                "            self.misses += 1;\n"
                "            false\n"
                "        }\n"
                "    }\n"
                "\n"
                "    pub fn insert(&mut self, k: String,\n"
                "                  v: Vec<u8>) {\n"
                "        self.entries.insert(k, v);\n"
                "    }\n"
                "}\n"
            ),
        },
    )

    # c3: Guard empty hunk bounds
    make_commit(
        repo,
        sam,
        now - dt.timedelta(days=18),
        "fix(diff): guard empty hunk bounds",
        {
            "src/diff.rs": (
                "#[derive(Debug, PartialEq, Eq)]\n"
                "pub struct Hunk {\n"
                "    pub start: usize,\n"
                "    pub lines: Vec<String>,\n"
                "}\n"
                "\n"
                "pub fn format_hdr(path: &str) -> String {\n"
                '    format!("--- {path}")\n'
                "}\n"
                "\n"
                "pub fn scan_hunks(src: &[Hunk]) -> usize {\n"
                "    if src.is_empty() {\n"
                "        return 0;\n"
                "    }\n"
                "    let mut total = 0;\n"
                "    for h in src {\n"
                "        total += h.lines.len();\n"
                "    }\n"
                "    total\n"
                "}\n"
                "\n"
                "pub fn has_changes(src: &[Hunk]) -> bool {\n"
                "    src.iter().any(|h| !h.lines.is_empty())\n"
                "}\n"
            ),
        },
    )

    # Feature branch: feat/diff-cache (synced with origin)
    git_run(repo, ["checkout", "-b", "feat/diff-cache"])
    make_commit(
        repo,
        alex,
        now - dt.timedelta(days=5),
        "feat(cache): bound entry capacity",
        {
            "src/cache.rs": (
                "use std::collections::HashMap;\n"
                "\n"
                "pub struct DiffCache {\n"
                "    entries: HashMap<String, Vec<u8>>,\n"
                "    limit: usize,\n"
                "    pub hits: usize,\n"
                "    pub misses: usize,\n"
                "}\n"
                "\n"
                "impl DiffCache {\n"
                "    pub fn new(limit: usize) -> Self {\n"
                "        Self {\n"
                "            entries: HashMap::new(),\n"
                "            limit: limit.max(1),\n"
                "            hits: 0,\n"
                "            misses: 0,\n"
                "        }\n"
                "    }\n"
                "\n"
                "    pub fn get(&mut self, k: &str) -> bool {\n"
                "        if self.entries.contains_key(k) {\n"
                "            self.hits += 1;\n"
                "            true\n"
                "        } else {\n"
                "            self.misses += 1;\n"
                "            false\n"
                "        }\n"
                "    }\n"
                "\n"
                "    pub fn insert(&mut self, k: String,\n"
                "                  v: Vec<u8>) {\n"
                "        if self.entries.len() < self.limit {\n"
                "            self.entries.insert(k, v);\n"
                "        }\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    make_commit(
        repo,
        alex,
        now - dt.timedelta(days=3),
        "feat(cache): evict oldest key on full",
        {
            "src/cache.rs": (
                "use std::collections::HashMap;\n"
                "\n"
                "pub struct DiffCache {\n"
                "    entries: HashMap<String, Vec<u8>>,\n"
                "    limit: usize,\n"
                "    pub hits: usize,\n"
                "    pub misses: usize,\n"
                "}\n"
                "\n"
                "impl DiffCache {\n"
                "    pub fn new(limit: usize) -> Self {\n"
                "        Self {\n"
                "            entries: HashMap::new(),\n"
                "            limit: limit.max(1),\n"
                "            hits: 0,\n"
                "            misses: 0,\n"
                "        }\n"
                "    }\n"
                "\n"
                "    pub fn len(&self) -> usize {\n"
                "        self.entries.len()\n"
                "    }\n"
                "\n"
                "    pub fn get(&mut self, k: &str) -> bool {\n"
                "        if self.entries.contains_key(k) {\n"
                "            self.hits += 1;\n"
                "            true\n"
                "        } else {\n"
                "            self.misses += 1;\n"
                "            false\n"
                "        }\n"
                "    }\n"
                "\n"
                "    pub fn insert(&mut self, k: String,\n"
                "                  v: Vec<u8>) {\n"
                "        if self.len() >= self.limit {\n"
                "            if let Some(old) =\n"
                "                self.entries.keys().next()\n"
                "                    .cloned()\n"
                "            {\n"
                "                self.entries.remove(&old);\n"
                "            }\n"
                "        }\n"
                "        self.entries.insert(k, v);\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    git_run(repo, ["push", "-u", "origin", "feat/diff-cache"])

    # Parallel commit on main before merge
    git_run(repo, ["checkout", "main"])
    make_commit(
        repo,
        maya,
        now - dt.timedelta(days=4),
        "refactor(diff): split header formatter",
        {
            "src/diff.rs": (
                "#[derive(Debug, PartialEq, Eq)]\n"
                "pub struct Hunk {\n"
                "    pub start: usize,\n"
                "    pub lines: Vec<String>,\n"
                "}\n"
                "\n"
                "pub fn format_hdr(path: &str) -> String {\n"
                '    format!("diff --git a/{path}")\n'
                "}\n"
                "\n"
                "pub fn scan_hunks(src: &[Hunk]) -> usize {\n"
                "    if src.is_empty() {\n"
                "        return 0;\n"
                "    }\n"
                "    let mut total = 0;\n"
                "    for h in src {\n"
                "        total += h.lines.len();\n"
                "    }\n"
                "    total\n"
                "}\n"
                "\n"
                "pub fn has_changes(src: &[Hunk]) -> bool {\n"
                "    src.iter().any(|h| !h.lines.is_empty())\n"
                "}\n"
            ),
        },
    )

    # Merge feat/diff-cache into main
    merge_ts = (now - dt.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    git_run(
        repo,
        ["merge", "--no-ff", "feat/diff-cache", "-m", "Merge branch 'feat/diff-cache'"],
        env={
            "GIT_AUTHOR_NAME": maya[0],
            "GIT_AUTHOR_EMAIL": maya[1],
            "GIT_COMMITTER_NAME": maya[0],
            "GIT_COMMITTER_EMAIL": maya[1],
            "GIT_AUTHOR_DATE": merge_ts,
            "GIT_COMMITTER_DATE": merge_ts,
        },
    )

    # Release tag v0.4.0 (pushed to origin/main)
    make_commit(
        repo,
        maya,
        now - dt.timedelta(days=1),
        "chore(release): prepare v0.4.0",
        {
            "Cargo.toml": (
                '[package]\n'
                'name = "diff-cache"\n'
                'version = "0.4.0"\n'
                'edition = "2024"\n'
            ),
        },
    )
    tag_ts = (now - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    git_run(
        repo,
        ["tag", "-a", "v0.4.0", "-m", "Release v0.4.0"],
        env={
            "GIT_COMMITTER_NAME": maya[0],
            "GIT_COMMITTER_EMAIL": maya[1],
            "GIT_COMMITTER_DATE": tag_ts,
        },
    )
    git_run(repo, ["push", "-u", "origin", "main", "--tags"])

    # Unpushed HEAD commit on main with crisp intraline word-diff edits
    make_commit(
        repo,
        sam,
        now - dt.timedelta(minutes=18),
        "perf(diff): skip empty hunk scan",
        {
            "src/diff.rs": (
                "#[derive(Debug, PartialEq, Eq)]\n"
                "pub struct Hunk {\n"
                "    pub start: usize,\n"
                "    pub lines: Vec<String>,\n"
                "}\n"
                "\n"
                "pub fn format_hdr(path: &str) -> String {\n"
                '    format!("=== {path} ===")\n'
                "}\n"
                "\n"
                "pub fn count_lines(src: &[Hunk]) -> usize {\n"
                "    src.iter()\n"
                "        .map(|h| h.lines.len())\n"
                "        .filter(|&n| n > 0)\n"
                "        .sum()\n"
                "}\n"
                "\n"
                "pub fn has_changes(src: &[Hunk]) -> bool {\n"
                "    count_lines(src) > 0\n"
                "}\n"
            ),
            "src/cache.rs": (
                "use std::collections::HashMap;\n"
                "\n"
                "pub struct DiffCache {\n"
                "    entries: HashMap<String, Vec<u8>>,\n"
                "    limit: usize,\n"
                "    pub hits: usize,\n"
                "    pub misses: usize,\n"
                "}\n"
                "\n"
                "impl DiffCache {\n"
                "    pub fn new(limit: usize) -> Self {\n"
                "        Self {\n"
                "            entries: HashMap::new(),\n"
                "            limit: limit.max(8),\n"
                "            hits: 0,\n"
                "            misses: 0,\n"
                "        }\n"
                "    }\n"
                "\n"
                "    pub fn len(&self) -> usize {\n"
                "        self.entries.len()\n"
                "    }\n"
                "\n"
                "    pub fn get(&mut self, k: &str) -> bool {\n"
                "        if self.entries.contains_key(k) {\n"
                "            self.hits += 1;\n"
                "            true\n"
                "        } else {\n"
                "            self.misses += 1;\n"
                "            false\n"
                "        }\n"
                "    }\n"
                "\n"
                "    pub fn insert(&mut self, k: String,\n"
                "                  v: Vec<u8>) {\n"
                "        if self.len() >= self.limit {\n"
                "            if let Some(old) =\n"
                "                self.entries.keys().next()\n"
                "                    .cloned()\n"
                "            {\n"
                "                self.entries.remove(&old);\n"
                "            }\n"
                "        }\n"
                "        self.entries.insert(k, v);\n"
                "    }\n"
                "}\n"
            ),
        },
    )

    # Create a separate dirty clone for status-staging.png
    shutil.copytree(repo, dirty)
    # 1. Staged modification in src/cache.rs
    with open(os.path.join(dirty, "src/cache.rs"), "r", encoding="utf-8") as f:
        cache_txt = f.read()
    cache_txt = cache_txt.replace(
        "    pub fn len(&self) -> usize {\n        self.entries.len()\n    }\n",
        "    pub fn len(&self) -> usize {\n        self.entries.len()\n    }\n"
        "\n"
        "    pub fn is_empty(&self) -> bool {\n"
        "        self.entries.is_empty()\n"
        "    }\n",
    )
    write_checked(os.path.join(dirty, "src/cache.rs"), cache_txt)
    git_run(dirty, ["add", "src/cache.rs"])

    # 2. Unstaged multi-hunk modification in src/diff.rs
    write_checked(
        os.path.join(dirty, "src/diff.rs"),
        "#[derive(Debug, PartialEq, Eq)]\n"
        "pub struct Hunk {\n"
        "    pub start: usize,\n"
        "    pub lines: Vec<String>,\n"
        "}\n"
        "\n"
        "pub fn format_hdr(path: &str) -> String {\n"
        '    format!(">>> {path}")\n'
        "}\n"
        "\n"
        "pub fn count_lines(src: &[Hunk]) -> usize {\n"
        "    src.iter()\n"
        "        .map(|h| h.lines.len())\n"
        "        .filter(|&n| n > 0)\n"
        "        .sum()\n"
        "}\n"
        "\n"
        "pub fn has_changes(src: &[Hunk]) -> bool {\n"
        "    count_lines(src) > 0\n"
        "}\n"
        "\n"
        "pub fn is_empty_hunk(h: &Hunk) -> bool {\n"
        "    h.lines.is_empty()\n"
        "}\n",
    )

    # 3. Untracked file src/metrics.rs
    write_checked(
        os.path.join(dirty, "src/metrics.rs"),
        "#[derive(Default, Debug)]\n"
        "pub struct Metrics {\n"
        "    pub cache_hits: u64,\n"
        "    pub cache_misses: u64,\n"
        "}\n",
    )
    return repo, dirty


def write_config(theme: str, cfg_path: str) -> None:
    syntax = PAIRED_SYNTAX[theme]
    with open(cfg_path, "w", encoding="utf-8") as f:
        f.write(
            "[view]\n"
            f'ui_theme = "{theme}"\n'
            f'syntax_theme = "{syntax}"\n'
        )


class TigrsSession:
    """Isolated 100x30 PTY session driving tigrs deterministically."""

    def __init__(self, tigrs_bin: str, cwd: str, args: list[str], theme: str):
        self.cfg_dir = DEMO_ROOT
        self.cfg_path = os.path.join(self.cfg_dir, "config.toml")
        os.makedirs(self.cfg_dir, exist_ok=True)
        write_config(theme, self.cfg_path)

        env = os.environ.copy()
        for k in (
            "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "LANGUAGE",
            "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL",
            "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL",
        ):
            env.pop(k, None)
        env.update(
            {
                "HOME": self.cfg_dir,
                "XDG_CONFIG_HOME": self.cfg_dir,
                "XDG_DATA_HOME": self.cfg_dir,
                "XDG_CACHE_HOME": self.cfg_dir,
                "XDG_STATE_HOME": self.cfg_dir,
                "TIGRS_HISTORY": os.path.join(self.cfg_dir, "history"),
                "TERM": "xterm-256color",
                "COLORTERM": "truecolor",
                "LANG": "en_US.UTF-8",
                "TIGRS_LANG": "en",
                "TIGRC_USER": "/dev/null",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1",
            }
        )

        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))

        def _pre():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        self.proc = subprocess.Popen(
            [tigrs_bin, "-c", self.cfg_path] + args,
            cwd=cwd,
            stdin=slave,
            stdout=slave,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            env=env,
            preexec_fn=_pre,
        )
        os.close(slave)
        self.screen = VTScreen(ROWS, COLS)

    def drain(self, wait_s: float = 0.25) -> None:
        end = time.monotonic() + wait_s
        while time.monotonic() < end:
            rem = max(0.0, end - time.monotonic())
            r, _, _ = select.select([self.master], [], [], min(rem, 0.04))
            if r:
                try:
                    data = os.read(self.master, 65536)
                except OSError:
                    break
                if not data:
                    break
                self.screen.feed(data)

    def wait_for(self, needle: str, timeout: float = 5.0, settle: float = 0.2) -> None:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            r, _, _ = select.select([self.master], [], [], 0.04)
            if r:
                try:
                    data = os.read(self.master, 65536)
                except OSError:
                    break
                if not data:
                    break
                self.screen.feed(data)
            if needle in self.screen.text():
                self.drain(settle)
                return
        raise TimeoutError(f"timed out waiting for {needle!r}:\n{self.screen.text()}")

    def send(self, keys: bytes, wait_s: float = 0.35) -> None:
        os.write(self.master, keys)
        self.drain(wait_s)

    def close(self) -> None:
        try:
            os.write(self.master, b"\x1bQ")
            self.proc.wait(timeout=1.5)
        except Exception:
            self.proc.kill()
            self.proc.wait()
        os.close(self.master)


def capture_hero(tigrs_bin: str, repo: str, out_dir: str, theme: str, filename: str) -> None:
    sess = TigrsSession(tigrs_bin, repo, [], theme=theme)
    try:
        sess.wait_for("perf(diff): skip empty hunk scan", settle=0.35)
        sess.send(b"\r", wait_s=0.1)
        sess.wait_for("src/cache.rs", settle=0.35)
        # Scroll the split diff pane past commit metadata so red/green code changes are visible.
        sess.send(b"j" * 30, wait_s=0.3)
        render_png(sess.screen, f"tigrs — diff-cache ({theme})", os.path.join(out_dir, filename), scale=2)
    finally:
        sess.close()


def capture_side_by_side(tigrs_bin: str, repo: str, out_dir: str) -> None:
    sess = TigrsSession(tigrs_bin, repo, ["show", "HEAD"], theme="catppuccin-mocha")
    try:
        sess.wait_for("perf(diff): skip empty hunk scan", settle=0.35)
        sess.send(b"v", wait_s=0.1)
        sess.wait_for("src/diff.rs", settle=0.35)
        # Scroll past commit metadata so both modified files display cleanly side-by-side.
        sess.send(b"j" * 35, wait_s=0.35)
        render_png(
            sess.screen,
            "tigrs show HEAD — side-by-side (catppuccin-mocha)",
            os.path.join(out_dir, "side-by-side-diff.png"),
            scale=2,
        )
    finally:
        sess.close()


def capture_status_staging(tigrs_bin: str, dirty_repo: str, out_dir: str) -> None:
    sess = TigrsSession(tigrs_bin, dirty_repo, ["status"], theme="tokyo-night")
    try:
        sess.wait_for("src/diff.rs", settle=0.35)
        # Step down until the status bar targets src/diff.rs, then open its split diff.
        for _ in range(10):
            if "src/diff.rs" in sess.screen.text().splitlines()[-1]:
                break
            sess.send(b"j", wait_s=0.15)
        if "src/diff.rs" not in sess.screen.text().splitlines()[-1]:
            raise RuntimeError(f"could not select src/diff.rs:\n{sess.screen.text()}")
        sess.send(b"\r", wait_s=0.2)
        sess.wait_for("Changes not staged for commit: src/diff.rs", settle=0.35)
        # Focus is already on [status-diff]; scroll down to show changed lines + staging hints.
        sess.send(b"j" * 24, wait_s=0.3)
        render_png(
            sess.screen,
            "tigrs status — interactive staging (tokyo-night)",
            os.path.join(out_dir, "status-staging.png"),
            scale=2,
        )
    finally:
        sess.close()


def capture_options_gif(
    tigrs_bin: str, repo: str, out_dir: str, keep_frames_dir: str | None
) -> None:
    fdir = (
        os.path.join(keep_frames_dir, "options-and-themes-demo")
        if keep_frames_dir
        else tempfile.mkdtemp(prefix="tigrs-opt-frames-")
    )
    os.makedirs(fdir, exist_ok=True)
    frames: list[tuple[str, float]] = []
    sess = TigrsSession(tigrs_bin, repo, [], theme="tokyo-night")
    try:
        sess.wait_for("perf(diff): skip empty hunk scan", settle=0.35)

        def snap(idx: int, label: str, dur: float) -> None:
            p = os.path.join(fdir, f"{idx:02d}-{label}.png")
            render_png(sess.screen, f"tigrs — {label}", p, scale=1)
            frames.append((p, dur))

        # Frame 1: Main view (tokyo-night)
        snap(1, "tokyo-night", 1.2)
        # Open Options drawer -> tab 1 Theme & UI (row 0 = UI Color Theme)
        sess.send(b"o1", wait_s=0.35)
        sess.wait_for("UI Color Theme", settle=0.2)
        snap(2, "drawer-tokyo-night", 1.3)

        # Cycle 5x right arrow in real UiThemeId::ALL order
        steps = [
            ("gruvbox-dark", 1.0),
            ("nord", 1.0),
            ("solarized-dark", 1.0),
            ("github-dark", 1.0),
            ("catppuccin-latte", 1.4),
        ]
        for i, (theme_name, dur) in enumerate(steps, start=3):
            sess.send(b"\x1b[C", wait_s=0.25)
            sess.wait_for(theme_name, settle=0.25)
            snap(i, theme_name, dur)

        # Filter for "wrap" and toggle Wrap Lines on
        sess.send(b"/wrap\r", wait_s=0.35)
        sess.wait_for("Wrap Lines", settle=0.2)
        snap(8, "filter-wrap", 1.3)

        sess.send(b" ", wait_s=0.35)
        sess.wait_for("3 unsaved", settle=0.2)
        snap(9, "toggle-wrap-on", 1.3)

        # Save to /tmp/tigrs-demo/config.toml
        sess.send(b"p", wait_s=0.45)
        sess.wait_for("/tmp/tigrs-demo/config.toml", settle=0.25)
        snap(10, "saved-notice", 2.0)

        encode_gif(frames, os.path.join(out_dir, "options-and-themes-demo.gif"))
    finally:
        sess.close()
        if not keep_frames_dir:
            shutil.rmtree(fdir, ignore_errors=True)


def capture_blame_gif(
    tigrs_bin: str, repo: str, out_dir: str, keep_frames_dir: str | None
) -> None:
    fdir = (
        os.path.join(keep_frames_dir, "blame-timetravel-demo")
        if keep_frames_dir
        else tempfile.mkdtemp(prefix="tigrs-blame-frames-")
    )
    os.makedirs(fdir, exist_ok=True)
    frames: list[tuple[str, float]] = []
    sess = TigrsSession(tigrs_bin, repo, ["blame", "src/cache.rs"], theme="tokyo-night")
    try:
        sess.wait_for("limit: limit.max(8)", settle=0.45)

        def snap(idx: int, label: str, dur: float) -> None:
            p = os.path.join(fdir, f"{idx:02d}-{label}.png")
            render_png(sess.screen, f"tigrs blame src/cache.rs — {label}", p, scale=1)
            frames.append((p, dur))

        # Frame 1: Clean Blame view
        snap(1, "blame-view", 1.5)

        # Move to line 14 ("limit: limit.max(8),") modified by Sam Patel in HEAD
        for _ in range(20):
            if "14/46" in sess.screen.text() or "14/" in sess.screen.text():
                break
            sess.send(b"j", wait_s=0.08)
        if "14/" not in sess.screen.text():
            raise RuntimeError(f"could not select line 14 in blame:\n{sess.screen.text()}")
        sess.drain(0.25)
        snap(2, "select-line", 1.2)

        # Enter -> Split commit patch for HEAD
        sess.send(b"\r", wait_s=0.35)
        sess.wait_for("perf(diff): skip empty hunk scan", settle=0.35)
        snap(3, "split-patch", 2.0)

        # Focus blame pane if Enter shifted focus, then ',' -> Time-travel to parent commit
        if "[blame]" not in sess.screen.text().splitlines()[-1]:
            sess.send(b"\t", wait_s=0.15)
        sess.send(b",", wait_s=0.35)
        sess.wait_for("limit.max(1)", settle=0.45)
        snap(4, "parent-commit", 2.5)

        encode_gif(frames, os.path.join(out_dir, "blame-timetravel-demo.gif"))
    finally:
        sess.close()
        if not keep_frames_dir:
            shutil.rmtree(fdir, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tigrs-bin", default="./target/release/tigrs")
    parser.add_argument("--out-dir", default="docs/screenshots")
    parser.add_argument("--keep-frames", default=None)
    parser.add_argument("--only", default=None)
    args = parser.parse_args()

    tigrs_bin = os.path.abspath(args.tigrs_bin)
    out_dir = os.path.abspath(args.out_dir)
    if not os.path.isfile(tigrs_bin):
        sys.exit(f"error: tigrs binary not found at {tigrs_bin} (run cargo build --release)")
    os.makedirs(out_dir, exist_ok=True)
    if args.keep_frames:
        os.makedirs(args.keep_frames, exist_ok=True)

    shutil.rmtree(DEMO_ROOT, ignore_errors=True)
    os.makedirs(DEMO_ROOT, exist_ok=True)
    try:
        repo, dirty = build_demo_repo(DEMO_ROOT)
        jobs = [
            ("hero-dark", lambda: capture_hero(tigrs_bin, repo, out_dir, "tokyo-night", "hero-dark.png")),
            ("hero-light", lambda: capture_hero(tigrs_bin, repo, out_dir, "catppuccin-latte", "hero-light.png")),
            ("side-by-side-diff", lambda: capture_side_by_side(tigrs_bin, repo, out_dir)),
            ("status-staging", lambda: capture_status_staging(tigrs_bin, dirty, out_dir)),
            ("options-and-themes-demo", lambda: capture_options_gif(tigrs_bin, repo, out_dir, args.keep_frames)),
            ("blame-timetravel-demo", lambda: capture_blame_gif(tigrs_bin, repo, out_dir, args.keep_frames)),
        ]
        selected = set(args.only.split(",")) if args.only else None
        for name, fn in jobs:
            if selected and name not in selected:
                continue
            print(f"Capturing {name} ...", flush=True)
            fn()
        print("Done.")
    finally:
        shutil.rmtree(DEMO_ROOT, ignore_errors=True)


if __name__ == "__main__":
    main()
