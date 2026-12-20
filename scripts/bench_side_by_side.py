#!/usr/bin/env python3
"""Reproducible side-by-side PTY performance benchmark for `tigrs` vs `tig`
(plus optional `lazygit` and `gitui` when available on PATH or via env vars).

Methodology:
- Fixed 120x40 PTY with controlling terminal (`setsid` + `TIOCSCTTY`).
- Isolated `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`, and temporary
  `HOME`/`XDG_*` so host Git/TUI config does not skew results.
- Preserves system `/etc/tigrc` (override via `TIGRC_SYSTEM`) while isolating
  `TIGRC_USER=/dev/null` so `tig` renders real commit columns.
- Reports medians across 10 runs (+ 2 warmups) for startup views and 5 runs
  (+ 1 warmup) for interactive navigation/toggles.
- Startup sentinels wait for populated content (e.g., HEAD commit subject / SHA),
  while also recording `tigrs`'s initial interactive frame and `TIGRS_FRAME_STATS`
  render times.
"""

import contextlib
import fcntl
import os
import platform
import pty
import re
import select
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import termios
import time

TIGRS_BIN = os.environ.get("TIGRS_BIN", os.path.abspath("./target/release/tigrs"))
TIG_BIN = os.environ.get("TIG_BIN", shutil.which("tig") or "")
LAZYGIT_BIN = os.environ.get("LAZYGIT_BIN", shutil.which("lazygit") or "")
GITUI_BIN = os.environ.get("GITUI_BIN", shutil.which("gitui") or "")
TIGRC_SYSTEM = os.environ.get("TIGRC_SYSTEM", "")
DEFAULT_REPO = os.environ.get("BENCH_REPO", os.path.abspath("."))
PTY_ROWS = 40
PTY_COLS = 120

ANSI_RE = re.compile(
    rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|\([0-9A-Za-z]|[@-Z\\-_])"
)
FRAME_RE = re.compile(
    r"\[tigrs frame\] render: ([0-9.]+)(ns|µs|us|ms|s), bytes: (\d+), size: (\d+x\d+)"
)


def strip_ansi(data: bytes) -> str:
    return ANSI_RE.sub(b"", data).decode("utf-8", "replace")


def parse_dur_us(val: str, unit: str) -> float:
    v = float(val)
    if unit == "ns":
        return v / 1000.0
    if unit in ("µs", "us"):
        return v
    if unit == "ms":
        return v * 1000.0
    if unit == "s":
        return v * 1_000_000.0
    return v


def read_rss_mb(pid: int) -> float:
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    return 0.0


def make_preexec(slave_fd: int):
    def _preexec():
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

    return _preexec


def build_env(fake_home: str, frame_stats: bool = False) -> dict[str, str]:
    os.makedirs(f"{fake_home}/.config/lazygit", exist_ok=True)
    os.makedirs(f"{fake_home}/.cache", exist_ok=True)
    os.makedirs(f"{fake_home}/.local/share", exist_ok=True)
    os.makedirs(f"{fake_home}/.local/state", exist_ok=True)
    with open(f"{fake_home}/.config/lazygit/config.yml", "w", encoding="utf-8") as f:
        f.write(
            "disableStartupPopups: true\n"
            "notARepository: quit\n"
            "git:\n"
            "  autoFetch: false\n"
            "  autoRefresh: false\n"
            "update:\n"
            "  method: never\n"
        )
    env = os.environ.copy()
    for locale_key in ("LC_ALL", "LC_CTYPE", "LC_MESSAGES", "LANGUAGE"):
        env.pop(locale_key, None)
    env.update(
        {
            "HOME": fake_home,
            "XDG_CONFIG_HOME": f"{fake_home}/.config",
            "XDG_CACHE_HOME": f"{fake_home}/.cache",
            "XDG_DATA_HOME": f"{fake_home}/.local/share",
            "XDG_STATE_HOME": f"{fake_home}/.local/state",
            "TERM": "xterm-256color",
            "LANG": "en_US.UTF-8",
            "TIGRS_LANG": os.environ.get("TIGRS_LANG") or "en",
            "TIGRC_USER": "/dev/null",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )
    if TIGRC_SYSTEM:
        env["TIGRC_SYSTEM"] = TIGRC_SYSTEM
    else:
        env.pop("TIGRC_SYSTEM", None)
    if frame_stats:
        env["TIGRS_FRAME_STATS"] = "1"
    else:
        env.pop("TIGRS_FRAME_STATS", None)
    return env


def git_output(repo: str, args: list[str]) -> str:
    env = os.environ.copy()
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return subprocess.check_output(
        ["git", "-C", repo] + args, text=True, env=env
    ).strip()


def tool_version(binary: str, args: list[str] | None = None) -> str:
    if not binary or not os.path.exists(binary):
        return "not installed"
    try:
        out = subprocess.check_output(
            [binary] + (args or ["--version"]),
            text=True,
            stderr=subprocess.STDOUT,
            timeout=5.0,
        )
        return out.splitlines()[0].strip()
    except Exception:
        return "unknown"


def run_ttff_once(
    cmd: list[str],
    cwd: str,
    fake_home: str,
    sentinels: dict[str, str],
    quit_key: bytes = b"q",
    timeout: float = 15.0,
    frame_stats: bool = False,
    pre_fn=None,
):
    if pre_fn:
        pre_fn()
    master, slave = pty.openpty()
    fcntl.ioctl(
        slave, termios.TIOCSWINSZ, struct.pack("HHHH", PTY_ROWS, PTY_COLS, 0, 0)
    )
    env = build_env(fake_home, frame_stats=frame_stats)
    stderr_target = subprocess.PIPE if frame_stats else slave
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdin=slave,
        stdout=slave,
        stderr=stderr_target,
        close_fds=True,
        env=env,
        preexec_fn=make_preexec(slave),
    )
    os.close(slave)

    buf = b""
    hit: dict[str, float] = {}
    rss: dict[str, float] = {}
    deadline = t0 + timeout
    while time.perf_counter() < deadline:
        r, _, _ = select.select([master], [], [], 0.002)
        if r:
            try:
                chunk = os.read(master, 65536)
            except OSError:
                break
            if not chunk:
                break
            dt = (time.perf_counter() - t0) * 1000.0
            buf += chunk
            text = strip_ansi(buf)
            for name, needle in sentinels.items():
                if name not in hit and needle in text:
                    hit[name] = dt
                    rss[name] = read_rss_mb(proc.pid)
            if len(hit) == len(sentinels):
                break

    try:
        os.write(master, quit_key)
        if frame_stats:
            _, err = proc.communicate(timeout=2.0)
        else:
            proc.wait(timeout=2.0)
            err = b""
    except Exception:
        proc.kill()
        if frame_stats:
            _, err = proc.communicate()
        else:
            proc.wait()
            err = b""
    os.close(master)

    frames: list[tuple[float, int]] = []
    if frame_stats and err:
        for line in err.decode("utf-8", "replace").splitlines():
            m = FRAME_RE.search(line)
            if m:
                frames.append((parse_dur_us(m.group(1), m.group(2)), int(m.group(3))))
    return hit, rss, frames


def bench_ttff(
    label: str,
    cmd: list[str],
    cwd: str,
    fake_home: str,
    sentinels: dict[str, str],
    runs: int = 10,
    warmups: int = 2,
    quit_key: bytes = b"q",
    pre_fn=None,
    also_frame_stats: bool = False,
):
    for _ in range(warmups):
        run_ttff_once(cmd, cwd, fake_home, sentinels, quit_key=quit_key, pre_fn=pre_fn)

    hits: dict[str, list[float]] = {k: [] for k in sentinels}
    rsss: dict[str, list[float]] = {k: [] for k in sentinels}
    for _ in range(runs):
        h, r, _ = run_ttff_once(
            cmd, cwd, fake_home, sentinels, quit_key=quit_key, pre_fn=pre_fn
        )
        for k in sentinels:
            if k in h:
                hits[k].append(h[k])
            if k in r:
                rsss[k].append(r[k])

    summary: dict[str, dict[str, float | int | None]] = {}
    for k in sentinels:
        vals = hits[k]
        rv = rsss[k]
        summary[k] = {
            "median_ms": statistics.median(vals) if vals else None,
            "min_ms": min(vals) if vals else None,
            "max_ms": max(vals) if vals else None,
            "rss_mb": statistics.median(rv) if rv else None,
            "n": len(vals),
        }

    frame_us = None
    if also_frame_stats:
        f0: list[float] = []
        for _ in range(runs):
            _, _, fr = run_ttff_once(
                cmd,
                cwd,
                fake_home,
                sentinels,
                quit_key=quit_key,
                frame_stats=True,
                pre_fn=pre_fn,
            )
            if fr:
                f0.append(fr[0][0])
        if f0:
            frame_us = statistics.median(f0)

    parts = []
    for k, s in summary.items():
        if s["median_ms"] is not None:
            parts.append(
                f"{k}={s['median_ms']:.1f} ms [{s['min_ms']:.1f}-{s['max_ms']:.1f}] "
                f"({s['rss_mb']:.1f} MB)"
            )
        else:
            parts.append(f"{k}=TIMEOUT")
    if frame_us is not None:
        parts.append(f"render0={frame_us:.0f} us")
    print(f"  {label:<32} | " + " | ".join(parts), flush=True)
    return summary, frame_us


def run_interactive_once(
    cmd: list[str],
    cwd: str,
    fake_home: str,
    ready_needle: str,
    setup_keys: list[bytes],
    step_key: bytes,
    steps: int,
    step_delay: float = 0.015,
    quit_key: bytes = b"q",
    frame_stats: bool = False,
    post_setup_wait: float = 0.35,
):
    master, slave = pty.openpty()
    fcntl.ioctl(
        slave, termios.TIOCSWINSZ, struct.pack("HHHH", PTY_ROWS, PTY_COLS, 0, 0)
    )
    env = build_env(fake_home, frame_stats=frame_stats)
    stderr_target = subprocess.PIPE if frame_stats else slave
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdin=slave,
        stdout=slave,
        stderr=stderr_target,
        close_fds=True,
        env=env,
        preexec_fn=make_preexec(slave),
    )
    os.close(slave)

    buf = b""
    deadline = t0 + 15.0
    while time.perf_counter() < deadline:
        r, _, _ = select.select([master], [], [], 0.002)
        if r:
            try:
                chunk = os.read(master, 65536)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            if ready_needle in strip_ansi(buf):
                break

    t_settle = time.perf_counter() + 0.25
    while time.perf_counter() < t_settle:
        r, _, _ = select.select([master], [], [], 0.01)
        if r:
            try:
                os.read(master, 65536)
            except OSError:
                break

    for key in setup_keys:
        os.write(master, key)
        t_wait = time.perf_counter() + post_setup_wait
        while time.perf_counter() < t_wait:
            r, _, _ = select.select([master], [], [], 0.01)
            if r:
                try:
                    os.read(master, 65536)
                except OSError:
                    break

    lats: list[float] = []
    step_bytes: list[int] = []
    for _ in range(steps):
        if step_delay > 0:
            time.sleep(step_delay)
            while True:
                r, _, _ = select.select([master], [], [], 0.0)
                if not r:
                    break
                try:
                    os.read(master, 65536)
                except OSError:
                    break
        tk = time.perf_counter()
        os.write(master, step_key)
        got = False
        bcount = 0
        k_end = tk + 0.5
        while time.perf_counter() < k_end:
            r, _, _ = select.select([master], [], [], 0.002 if not got else 0.008)
            if r:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                if not got:
                    lats.append((time.perf_counter() - tk) * 1000.0)
                    got = True
                bcount += len(chunk)
            elif got:
                break
        step_bytes.append(bcount)

    try:
        os.write(master, quit_key)
        if frame_stats:
            _, err = proc.communicate(timeout=2.0)
        else:
            proc.wait(timeout=2.0)
            err = b""
    except Exception:
        proc.kill()
        if frame_stats:
            _, err = proc.communicate()
        else:
            proc.wait()
            err = b""
    os.close(master)

    frames: list[tuple[float, int]] = []
    if frame_stats and err:
        for line in err.decode("utf-8", "replace").splitlines():
            m = FRAME_RE.search(line)
            if m:
                frames.append((parse_dur_us(m.group(1), m.group(2)), int(m.group(3))))
    return lats, step_bytes, frames


def bench_interactive(
    label: str,
    cmd: list[str],
    cwd: str,
    fake_home: str,
    ready_needle: str,
    setup_keys: list[bytes],
    step_key: bytes,
    steps: int,
    step_delay: float = 0.015,
    quit_key: bytes = b"q",
    runs: int = 5,
    frame_stats: bool = False,
):
    run_interactive_once(
        cmd,
        cwd,
        fake_home,
        ready_needle,
        setup_keys,
        step_key,
        steps,
        step_delay=step_delay,
        quit_key=quit_key,
    )
    all_lats: list[float] = []
    all_bytes: list[int] = []
    render_us: list[float] = []
    for _ in range(runs):
        lats, sb, fr = run_interactive_once(
            cmd,
            cwd,
            fake_home,
            ready_needle,
            setup_keys,
            step_key,
            steps,
            step_delay=step_delay,
            quit_key=quit_key,
            frame_stats=frame_stats,
        )
        all_lats.extend(lats)
        all_bytes.extend(sb)
        if frame_stats and len(fr) >= steps:
            render_us.extend(u for u, _ in fr[-steps:])

    med_ms = statistics.median(all_lats) if all_lats else None
    med_b = int(statistics.median(all_bytes)) if all_bytes else None
    med_us = statistics.median(render_us) if render_us else None
    extras = []
    if med_us is not None:
        extras.append(f"render={med_us:.0f} us")
    if med_b is not None:
        extras.append(f"{med_b} B/step")
    val_str = f"{med_ms:.2f} ms/step" if med_ms is not None else "TIMEOUT"
    print(f"  {label:<32} | {val_str:<14} | " + " | ".join(extras), flush=True)
    return med_ms, med_us, med_b


@contextlib.contextmanager
def preserve_gitui_state(state_file: str):
    """Backs up an existing regular `.git/gitui` file and restores it on exit."""
    existed = os.path.lexists(state_file)
    backup_bytes: bytes | None = None
    backup_mode: int | None = None
    if existed:
        if os.path.isfile(state_file) and not os.path.islink(state_file):
            with open(state_file, "rb") as f:
                backup_bytes = f.read()
            backup_mode = os.stat(state_file).st_mode & 0o777
        else:
            raise RuntimeError(
                f"refusing to overwrite non-regular gitui state path: {state_file}"
            )
    try:
        yield
    finally:
        if existed and backup_bytes is not None:
            with open(state_file, "wb") as f:
                f.write(backup_bytes)
            if backup_mode is not None:
                os.chmod(state_file, backup_mode)
        elif not existed and os.path.lexists(state_file):
            os.remove(state_file)


def bench_gitui_status_log(cwd: str, fake_home: str, runs: int = 10, warmups: int = 2):
    state_file = os.path.join(cwd, ".git", "gitui")
    log_file = os.path.join(fake_home, "gitui-status.log")

    def one():
        for p in (state_file, log_file):
            if os.path.exists(p):
                os.remove(p)
        master, slave = pty.openpty()
        fcntl.ioctl(
            slave, termios.TIOCSWINSZ, struct.pack("HHHH", PTY_ROWS, PTY_COLS, 0, 0)
        )
        t0 = time.perf_counter()
        proc = subprocess.Popen(
            [GITUI_BIN, "--logfile", log_file],
            cwd=cwd,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            close_fds=True,
            env=build_env(fake_home),
            preexec_fn=make_preexec(slave),
        )
        os.close(slave)
        dt_done = None
        rss_done = 0.0
        deadline = t0 + 15.0
        while time.perf_counter() < deadline:
            r, _, _ = select.select([master], [], [], 0.005)
            if r:
                try:
                    os.read(master, 65536)
                except OSError:
                    break
            if os.path.exists(log_file):
                txt = open(log_file, encoding="utf-8", errors="replace").read()
                if txt.count("status fetched:") >= 2:
                    dt_done = (time.perf_counter() - t0) * 1000.0
                    rss_done = read_rss_mb(proc.pid)
                    break
        try:
            os.write(master, b"\x03")
            proc.wait(timeout=2.0)
        except Exception:
            proc.kill()
            proc.wait()
        os.close(master)
        if os.path.exists(state_file):
            os.remove(state_file)
        return dt_done, rss_done

    with preserve_gitui_state(state_file):
        for _ in range(warmups):
            one()
        ts, rs = [], []
        for _ in range(runs):
            t, r = one()
            if t is not None:
                ts.append(t)
                rs.append(r)
    med = statistics.median(ts) if ts else None
    rmed = statistics.median(rs) if rs else None
    if med is not None:
        print(
            f"  {'gitui status (logfile)':<32} | status={med:.1f} ms "
            f"[{min(ts):.1f}-{max(ts):.1f}] ({rmed:.1f} MB)",
            flush=True,
        )
    return med


def bench_lazygit_debug(cwd: str, fake_home: str, runs: int = 10, warmups: int = 2):
    log_file = os.path.join(fake_home, ".local/state/lazygit/development.log")

    def one():
        if os.path.exists(log_file):
            os.remove(log_file)
        master, slave = pty.openpty()
        fcntl.ioctl(
            slave, termios.TIOCSWINSZ, struct.pack("HHHH", PTY_ROWS, PTY_COLS, 0, 0)
        )
        t0 = time.perf_counter()
        proc = subprocess.Popen(
            [LAZYGIT_BIN, "--debug"],
            cwd=cwd,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            close_fds=True,
            env=build_env(fake_home),
            preexec_fn=make_preexec(slave),
        )
        os.close(slave)
        t_files = None
        t_commits = None
        deadline = t0 + 15.0
        while time.perf_counter() < deadline:
            r, _, _ = select.select([master], [], [], 0.005)
            if r:
                try:
                    os.read(master, 65536)
                except OSError:
                    break
            if os.path.exists(log_file):
                txt = open(log_file, encoding="utf-8", errors="replace").read()
                if t_files is None and "postRefreshUpdate for files" in txt:
                    t_files = (time.perf_counter() - t0) * 1000.0
                if t_commits is None and "postRefreshUpdate for commits" in txt:
                    t_commits = (time.perf_counter() - t0) * 1000.0
                if t_files is not None and t_commits is not None:
                    break
        try:
            os.write(master, b"q")
            proc.wait(timeout=2.0)
        except Exception:
            proc.kill()
            proc.wait()
        os.close(master)
        return t_files, t_commits

    for _ in range(warmups):
        one()
    fs, cs = [], []
    for _ in range(runs):
        tf, tc = one()
        if tf is not None:
            fs.append(tf)
        if tc is not None:
            cs.append(tc)
    f_med = statistics.median(fs) if fs else None
    c_med = statistics.median(cs) if cs else None
    print(
        f"  {'lazygit (--debug log)':<32} | commits={c_med or -1:.1f} ms | "
        f"status={f_med or -1:.1f} ms",
        flush=True,
    )
    return c_med, f_med


def pick_blame_file(repo: str) -> tuple[str, str]:
    for candidate in ("Makefile", "Cargo.toml", "README.md"):
        full = os.path.join(repo, candidate)
        if os.path.isfile(full):
            first_line = ""
            with open(full, encoding="utf-8", errors="replace") as f:
                for line in f:
                    s = line.strip()
                    if len(s) >= 6:
                        first_line = s[:24]
                        break
            return candidate, first_line or candidate
    tracked = git_output(repo, ["ls-files"]).splitlines()
    target = tracked[0] if tracked else "README.md"
    return target, target


def main():
    repo = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_REPO)
    if not os.path.exists(TIGRS_BIN):
        sys.exit(f"error: tigrs binary not found at {TIGRS_BIN} (run `cargo build --release`)")

    head_short = git_output(repo, ["rev-parse", "--short=7", "HEAD"])
    head_subj = git_output(repo, ["log", "-1", "--format=%s"])
    commit_needle = head_subj[:20] if len(head_subj) >= 8 else head_short
    blame_file, blame_needle = pick_blame_file(repo)
    commits_str = git_output(repo, ["rev-list", "--count", "HEAD"])
    commit_count = int(commits_str)

    print("=" * 84)
    print(" TIGRS SIDE-BY-SIDE BENCHMARK HARNESS (120x40 PTY, median of 10 runs + 2 warmups)")
    print(f" Repository: {repo} ({commit_count} commits)")
    print(f" Host:       {platform.node()} ({platform.system()} {platform.machine()})")
    print(f" git:        {tool_version(shutil.which('git') or 'git')}")
    print(f" tigrs:      {tool_version(TIGRS_BIN)}")
    print(f" tig:        {tool_version(TIG_BIN)}")
    if LAZYGIT_BIN:
        print(f" lazygit:    {tool_version(LAZYGIT_BIN)}")
    if GITUI_BIN:
        print(f" gitui:      {tool_version(GITUI_BIN)}")
    print("=" * 84)

    with tempfile.TemporaryDirectory(prefix="tigrs-bench-") as fake_home:
        print("\n--- Startup Benchmarks (median ms, [min-max], RSS MB) ---")
        bench_ttff(
            "tigrs main",
            [TIGRS_BIN],
            repo,
            fake_home,
            {"first_frame": "[main]", "commits": commit_needle},
            also_frame_stats=True,
        )
        if TIG_BIN:
            bench_ttff("tig main", [TIG_BIN], repo, fake_home, {"commits": commit_needle})
        if LAZYGIT_BIN:
            bench_lazygit_debug(repo, fake_home)
        if GITUI_BIN:
            gitui_state = os.path.join(repo, ".git", "gitui")

            def _set_log_tab():
                with open(gitui_state, "w", encoding="utf-8") as f:
                    f.write(
                        "(\n"
                        "    tab: 1,\n"
                        "    diff: (\n"
                        "        ignore_whitespace: false,\n"
                        "        context: 3,\n"
                        "        interhunk_lines: 0,\n"
                        "    ),\n"
                        "    status_show_untracked: None,\n"
                        "    commit_msgs: [],\n"
                        ")\n"
                    )

            with preserve_gitui_state(gitui_state):
                bench_ttff(
                    "gitui log",
                    [GITUI_BIN],
                    repo,
                    fake_home,
                    {"commits": commit_needle},
                    quit_key=b"\x03",
                    pre_fn=_set_log_tab,
                )
            bench_gitui_status_log(repo, fake_home)

        bench_ttff(
            "tigrs show HEAD",
            [TIGRS_BIN, "show", "HEAD"],
            repo,
            fake_home,
            {"diff": commit_needle},
            also_frame_stats=True,
        )
        if TIG_BIN:
            bench_ttff(
                "tig show HEAD",
                [TIG_BIN, "show", "HEAD"],
                repo,
                fake_home,
                {"diff": head_short},
            )

        bench_ttff(
            "tigrs status",
            [TIGRS_BIN, "status"],
            repo,
            fake_home,
            {"status": "[status]"},
            also_frame_stats=True,
        )
        if TIG_BIN:
            bench_ttff(
                "tig status", [TIG_BIN, "status"], repo, fake_home, {"status": "[status]"}
            )

        bench_ttff(
            f"tigrs blame {blame_file}",
            [TIGRS_BIN, "blame", blame_file],
            repo,
            fake_home,
            {"viewport": blame_needle},
            also_frame_stats=True,
        )
        if TIG_BIN:
            bench_ttff(
                f"tig blame {blame_file}",
                [TIG_BIN, "blame", blame_file],
                repo,
                fake_home,
                {"blame": "[blame]"},
            )

        print("\n--- Interactive Latency (median ms/step) ---")
        scroll_steps = min(20, max(0, commit_count - 1))
        split_steps = min(10, max(0, commit_count - 1))
        if scroll_steps > 0:
            bench_interactive(
                f"tigrs scroll ({scroll_steps}x j)",
                [TIGRS_BIN],
                repo,
                fake_home,
                commit_needle,
                [],
                b"j",
                scroll_steps,
                step_delay=0.015,
                frame_stats=True,
            )
            if TIG_BIN:
                bench_interactive(
                    f"tig scroll ({scroll_steps}x j)",
                    [TIG_BIN],
                    repo,
                    fake_home,
                    commit_needle,
                    [],
                    b"j",
                    scroll_steps,
                    step_delay=0.015,
                )
        if split_steps > 0:
            bench_interactive(
                f"tigrs split step ({split_steps}x J)",
                [TIGRS_BIN],
                repo,
                fake_home,
                commit_needle,
                [b"\r"],
                b"J",
                split_steps,
                step_delay=0.05,
                quit_key=b"Q",
                frame_stats=True,
            )
            if TIG_BIN:
                bench_interactive(
                    f"tig split step ({split_steps}x J)",
                    [TIG_BIN],
                    repo,
                    fake_home,
                    commit_needle,
                    [b"\r"],
                    b"J",
                    split_steps,
                    step_delay=0.05,
                    quit_key=b"Q",
                )
        bench_interactive(
            "tigrs diff layout toggle (v)",
            [TIGRS_BIN, "show", "HEAD"],
            repo,
            fake_home,
            commit_needle,
            [],
            b"v",
            10,
            step_delay=0.02,
            frame_stats=True,
        )
        bench_interactive(
            "tigrs diff header toggle (F)",
            [TIGRS_BIN, "show", "HEAD"],
            repo,
            fake_home,
            commit_needle,
            [],
            b"F",
            9,
            step_delay=0.02,
            frame_stats=True,
        )


if __name__ == "__main__":
    main()
