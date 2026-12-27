// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Non-blocking validation for refs, symrefs, refspecs, reftables, loose objects, packs, MIDX, and alternates.

use super::MAX_GIT_CONFIG_OVERRIDES;
use super::config_scanner::ConfigSanitizationScanner;
use super::git_discovery::{
    discover_git_metadata_dirs_with_watched, is_forbidden_magic_include_path,
};
use super::index_guard::resolve_common_dir_candidates_for_index;
use super::io_helpers::{
    ConfigReadOutcome, MAX_CONFIG_FILE_BYTES, expand_with_precomposed_paths,
    is_git_fsmonitor_ipc_socket, is_same_existing_path, latin1_to_bytes, open_readonly_nonblocking,
    os_eq_ignore_ascii_case, os_starts_with_ignore_ascii_case, raw_bytes_to_path_buf,
    read_raw_bytes_checked, record_metadata_pre_read, verify_regular_git_metadata_file,
};
use super::paths::normalize_lexical_path;
use std::path::{Path, PathBuf};
use tigrs_core::error::{Result, TigError};

/// Checks whether raw ref target bytes are syntactically safe to join onto a Git directory
/// (accepting `refs/...`, pseudo-refs like `ORIG_HEAD`, `main-worktree/...`, `worktrees/...`,
/// arbitrary relative ref names, non-UTF-8 bytes, and `.git` segments, while forbidding empty
/// paths, NUL, backslashes, leading `/`, and `.` / `..` traversal components).
pub(super) fn is_safe_raw_ref_rel_bytes(raw: &[u8]) -> bool {
    if raw.is_empty() || raw.contains(&0) || raw.starts_with(b"/") || raw.contains(&b'\\') {
        return false;
    }
    !raw.split(|&b| b == b'/')
        .any(|seg| seg.is_empty() || seg == b"." || seg == b"..")
}

pub(super) type WatchedPreReads<'a> = (&'a mut Vec<PathBuf>, &'a mut Vec<(PathBuf, u64)>);

/// Pushes all loose ref paths `gix-ref` / Git may probe for `rel_bytes` (exact `git_dir` /
/// `common_dir` paths, NFC-precomposed variants for `core.precomposeUnicode = true`,
/// `main-worktree/` & `worktrees/<wt>/` shared rewrites, and `gix-ref` DWIM search prefixes
/// `tags/`, `heads/`, `remotes/`, `remotes/.../HEAD`, plus `refs/...` variants when `rel_bytes`
/// does not start with `refs/`).
pub(super) fn push_dwim_ref_candidates(
    git_dir: &Path,
    common_dir: &Path,
    rel_bytes: &[u8],
    out: &mut Vec<PathBuf>,
) {
    let mut rel_variants: Vec<Vec<u8>> = Vec::with_capacity(16);
    let mut push_rel = |v: Vec<u8>| {
        if !rel_variants.contains(&v) {
            rel_variants.push(v);
        }
    };
    let mut seed_inputs: Vec<Vec<u8>> = vec![rel_bytes.to_vec()];
    let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(gix::bstr::BStr::new(
        rel_bytes,
    )));
    let pre_bytes: Vec<u8> = pre.as_ref().to_vec();
    if pre_bytes.as_slice() != rel_bytes && is_safe_raw_ref_rel_bytes(&pre_bytes) {
        seed_inputs.push(pre_bytes);
    }
    for seed in &seed_inputs {
        let seed_sl = seed.as_slice();
        push_rel(seed.clone());
        // `gix-ref` strips `main-worktree/` and `worktrees/<wt>/` to look up shared refs in `common_dir`.
        if let Some(stripped) = seed_sl.strip_prefix(b"main-worktree/")
            && is_safe_raw_ref_rel_bytes(stripped)
        {
            push_rel(stripped.to_vec());
        }
        if let Some(after_wt) = seed_sl.strip_prefix(b"worktrees/")
            && let Some(slash) = after_wt.iter().position(|&b| b == b'/')
        {
            let rest = &after_wt[slash + 1..];
            if is_safe_raw_ref_rel_bytes(rest) {
                push_rel(rest.to_vec());
            }
        }
        // `gix-ref`'s `construct_full_name_ref` DWIM expansion: even when `looks_like_full_name(true)`
        // is true (e.g. unborn `refs/heads/main`), it still probes `tags/<n>`, `heads/<n>`,
        // `remotes/<n>`, and `remotes/<n>/HEAD`; for non-`refs/` names it also probes `refs/...`.
        for prefix in [
            b"tags/".as_slice(),
            b"heads/".as_slice(),
            b"remotes/".as_slice(),
        ] {
            let mut buf = Vec::with_capacity(prefix.len() + seed_sl.len());
            buf.extend_from_slice(prefix);
            buf.extend_from_slice(seed_sl);
            push_rel(buf);
        }
        {
            let mut buf = Vec::with_capacity(b"remotes/".len() + seed_sl.len() + b"/HEAD".len());
            buf.extend_from_slice(b"remotes/");
            buf.extend_from_slice(seed_sl);
            buf.extend_from_slice(b"/HEAD");
            push_rel(buf);
        }
        if !seed_sl.starts_with(b"refs/") {
            for prefix in [
                b"refs/".as_slice(),
                b"refs/tags/".as_slice(),
                b"refs/heads/".as_slice(),
                b"refs/remotes/".as_slice(),
            ] {
                let mut buf = Vec::with_capacity(prefix.len() + seed_sl.len());
                buf.extend_from_slice(prefix);
                buf.extend_from_slice(seed_sl);
                push_rel(buf);
            }
            let mut buf =
                Vec::with_capacity(b"refs/remotes/".len() + seed_sl.len() + b"/HEAD".len());
            buf.extend_from_slice(b"refs/remotes/");
            buf.extend_from_slice(seed_sl);
            buf.extend_from_slice(b"/HEAD");
            push_rel(buf);
        }
    }

    for rv in rel_variants {
        let rel_path = raw_bytes_to_path_buf(&rv);
        let git_cand = git_dir.join(&rel_path);
        if !out.contains(&git_cand) {
            out.push(git_cand);
        }
        if common_dir != git_dir {
            let common_cand = common_dir.join(&rel_path);
            if !out.contains(&common_cand) {
                out.push(common_cand);
            }
        }
    }
}

/// Validates `HEAD` and every symbolic ref target reachable from it (including legacy symlinks,
/// `ref:` text chains, `main-worktree/`, `worktrees/<wt>/`, `HEAD/` directory fallbacks, and
/// `gix-ref` DWIM search probes across BOTH `git_dir` and `common_dir`) using a bounded BFS
/// with non-blocking regular-file checks so planted FIFOs or procfs symlinks fail closed before
/// `gix` or Git opens them.
pub(super) fn verify_head_symref_chain_nonblocking(
    git_dir: &Path,
    common_dir: &Path,
    mut watched_out: Option<WatchedPreReads<'_>>,
) -> std::result::Result<(), String> {
    const MAX_SYMREF_HOPS: usize = 16;
    const MAX_SYMREF_VISITS: usize = 64;

    let mut queue: std::collections::VecDeque<(PathBuf, usize)> = std::collections::VecDeque::new();
    let mut visited: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    queue.push_back((git_dir.join("HEAD"), 0));

    while let Some((cur_path, hop)) = queue.pop_front() {
        if hop > MAX_SYMREF_HOPS || visited.len() >= MAX_SYMREF_VISITS {
            return Err(format!(
                "Untrusted repository '{}' symbolic ref chain from HEAD exceeds maximum safe depth/count",
                git_dir.display()
            ));
        }
        if !visited.insert(cur_path.clone()) {
            continue;
        }
        if let Some((ref mut w, ref mut pr)) = watched_out {
            record_metadata_pre_read(cur_path.clone(), w, pr);
        }
        let Ok(lmeta) = std::fs::symlink_metadata(&cur_path) else {
            continue;
        };
        if is_forbidden_magic_include_path("", &cur_path) {
            return Err(format!(
                "Untrusted repository ref path '{}' resolves through forbidden procfs/fd path",
                cur_path.display()
            ));
        }

        let mut next_targets: Vec<Vec<u8>> = Vec::new();
        // If `HEAD` itself is a directory (e.g. `HEAD/`), `gix-discover` -> `gix-ref` sees EISDIR
        // and falls back to probing `refs/HEAD`, `refs/tags/HEAD`, `refs/heads/HEAD`, `refs/remotes/HEAD`.
        if hop == 0
            && (lmeta.file_type().is_dir()
                || std::fs::metadata(&cur_path).is_ok_and(|m| m.is_dir()))
        {
            next_targets.push(b"HEAD".to_vec());
        }
        if lmeta.file_type().is_symlink() {
            let target = std::fs::read_link(&cur_path).map_err(|e| {
                format!(
                    "Failed to read symbolic ref symlink '{}': {e}",
                    cur_path.display()
                )
            })?;
            #[cfg(unix)]
            let raw_bytes = {
                use std::os::unix::ffi::OsStrExt;
                target.as_os_str().as_bytes().to_vec()
            };
            #[cfg(not(unix))]
            let raw_bytes = target.to_string_lossy().into_owned().into_bytes();
            if raw_bytes.starts_with(b"refs/") && is_safe_raw_ref_rel_bytes(&raw_bytes) {
                next_targets.push(raw_bytes);
            }
        }

        // Always validate and inspect `cur_path` non-blockingly (even for symlinks whose target
        // is a regular file containing a `ref:` pointer, matching `gix-ref`'s `File::open`).
        verify_regular_git_metadata_file(&cur_path, Some(MAX_CONFIG_FILE_BYTES))?;
        match read_raw_bytes_checked(&cur_path) {
            ConfigReadOutcome::Bytes(raw) => {
                let c_str = raw.split(|&b| b == 0).next().unwrap_or(&raw);
                if let Some(mut rest) = c_str.strip_prefix(b"ref:") {
                    while let Some((&b, tail)) = rest.split_first() {
                        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                            rest = tail;
                        } else {
                            break;
                        }
                    }
                    let line = rest
                        .split(|&b| b == b'\r' || b == b'\n')
                        .next()
                        .unwrap_or(rest);
                    let mut end_trimmed = line;
                    while end_trimmed.last().is_some_and(|&b| b == b' ' || b == b'\t') {
                        end_trimmed = &end_trimmed[..end_trimmed.len() - 1];
                    }
                    if end_trimmed != b"refs/heads/.invalid"
                        && is_safe_raw_ref_rel_bytes(end_trimmed)
                    {
                        next_targets.push(end_trimmed.to_vec());
                    }
                }
            }
            ConfigReadOutcome::SecurityViolation(msg) => return Err(msg),
            ConfigReadOutcome::MissingOrSkipped => {}
        }

        for rel_bytes in next_targets {
            let mut candidates = Vec::new();
            push_dwim_ref_candidates(git_dir, common_dir, &rel_bytes, &mut candidates);
            for cand in candidates {
                if let Some((ref mut w, ref mut pr)) = watched_out {
                    record_metadata_pre_read(cand.clone(), w, pr);
                }
                if cand.symlink_metadata().is_ok() {
                    verify_regular_git_metadata_file(&cand, Some(MAX_CONFIG_FILE_BYTES))?;
                    queue.push_back((cand, hop + 1));
                }
            }
        }
    }
    Ok(())
}

/// Validates every `PNAM` pack-index entry recorded in a `multi-pack-index` file using a direct
/// binary `MIDX` parser matching C `git`'s `midx.c` (supporting both SHA-1 and SHA-256, ignoring
/// non-zero padding bytes and trailing bytes after the checksum, and failing closed on malformed
/// `MIDX`-magic files). Rejects absolute paths, path traversal (`..`, `/`, `\`), or NUL bytes so
/// neither `gix-odb` nor C `git` can be redirected to open arbitrary FIFOs/files outside
/// `objects/pack/`.
pub(super) fn verify_midx_pnam_nonblocking(
    midx_path: &Path,
    pack_dir: &Path,
) -> std::result::Result<(), String> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    const MAX_PNAM_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_MIDX_PACKS: usize = 16_384;

    let mut file = open_readonly_nonblocking(midx_path).map_err(|e| {
        format!(
            "Failed to open multi-pack-index '{}': {e}",
            midx_path.display()
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        format!(
            "Failed to stat multi-pack-index '{}': {e}",
            midx_path.display()
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "Untrusted repository multi-pack-index '{}' is not a regular file",
            midx_path.display()
        ));
    }
    let file_len = meta.len();
    let is_named_midx = midx_path
        .file_name()
        .is_some_and(|n| os_eq_ignore_ascii_case(n, "multi-pack-index"))
        || midx_path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("midx"));
    if file_len < 12 {
        return if is_named_midx {
            Err(format!(
                "Untrusted repository multi-pack-index '{}' is truncated",
                midx_path.display()
            ))
        } else {
            Ok(())
        };
    }

    let mut hdr = [0u8; 12];
    file.read_exact(&mut hdr).map_err(|e| {
        format!(
            "Failed to read multi-pack-index header '{}': {e}",
            midx_path.display()
        )
    })?;
    if &hdr[0..4] != b"MIDX" {
        return if is_named_midx {
            Err(format!(
                "Untrusted repository multi-pack-index '{}' has invalid MIDX magic",
                midx_path.display()
            ))
        } else {
            Ok(())
        };
    }
    let num_chunks = usize::from(hdr[6]);
    let num_packs = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if num_packs > MAX_MIDX_PACKS {
        return Err(format!(
            "Untrusted repository multi-pack-index '{}' pack count ({num_packs}) exceeds safe cap ({MAX_MIDX_PACKS})",
            midx_path.display()
        ));
    }

    let toc_entries = num_chunks + 1;
    let toc_bytes_len = toc_entries * 12;
    if (12 + toc_bytes_len) as u64 > file_len {
        return Err(format!(
            "Untrusted repository multi-pack-index '{}' chunk table is truncated",
            midx_path.display()
        ));
    }
    let mut toc = vec![0u8; toc_bytes_len];
    file.read_exact(&mut toc).map_err(|e| {
        format!(
            "Failed to read multi-pack-index chunk table '{}': {e}",
            midx_path.display()
        )
    })?;

    let mut pnam_range: Option<(u64, u64)> = None;
    for idx in 0..num_chunks {
        let entry = &toc[idx * 12..(idx + 1) * 12];
        if &entry[0..4] == b"PNAM" {
            if pnam_range.is_some() {
                return Err(format!(
                    "Untrusted repository multi-pack-index '{}' contains duplicate PNAM chunks",
                    midx_path.display()
                ));
            }
            let start = u64::from_be_bytes(entry[4..12].try_into().unwrap_or([0; 8]));
            let next_entry = &toc[(idx + 1) * 12..(idx + 2) * 12];
            let end = u64::from_be_bytes(next_entry[4..12].try_into().unwrap_or([0; 8]));
            pnam_range = Some((start, end));
        }
    }
    let Some((pnam_start, pnam_end)) = pnam_range else {
        if num_packs > 0 {
            return Err(format!(
                "Untrusted repository multi-pack-index '{}' omits required PNAM chunk",
                midx_path.display()
            ));
        }
        return Ok(());
    };
    if pnam_start > pnam_end || pnam_end > file_len || pnam_end - pnam_start > MAX_PNAM_CHUNK_BYTES
    {
        return Err(format!(
            "Untrusted repository multi-pack-index '{}' has out-of-bounds or oversized PNAM chunk",
            midx_path.display()
        ));
    }

    let pnam_len = (pnam_end - pnam_start) as usize;
    let mut pnam_buf = vec![0u8; pnam_len];
    file.seek(SeekFrom::Start(pnam_start)).map_err(|e| {
        format!(
            "Failed to seek multi-pack-index PNAM chunk '{}': {e}",
            midx_path.display()
        )
    })?;
    file.read_exact(&mut pnam_buf).map_err(|e| {
        format!(
            "Failed to read multi-pack-index PNAM chunk '{}': {e}",
            midx_path.display()
        )
    })?;

    let mut pos = 0usize;
    let mut parsed_count = 0usize;
    while parsed_count < num_packs && pos < pnam_buf.len() {
        let Some(rel_nul) = pnam_buf[pos..].iter().position(|&b| b == 0) else {
            return Err(format!(
                "Untrusted repository multi-pack-index '{}' PNAM chunk is missing NUL terminator",
                midx_path.display()
            ));
        };
        let raw_name = &pnam_buf[pos..pos + rel_nul];
        pos += rel_nul + 1;
        parsed_count += 1;

        let idx_name = raw_bytes_to_path_buf(raw_name);
        let single_normal = idx_name.components().count() == 1
            && matches!(
                idx_name.components().next(),
                Some(std::path::Component::Normal(_))
            );
        if raw_name.is_empty()
            || idx_name.is_absolute()
            || !single_normal
            || raw_name == b"."
            || raw_name == b".."
            || raw_name.contains(&b'/')
            || raw_name.contains(&b'\\')
        {
            return Err(format!(
                "Untrusted repository multi-pack-index '{}' contains forbidden pack index path '{}'",
                midx_path.display(),
                idx_name.display()
            ));
        }
        verify_regular_git_metadata_file(&pack_dir.join(&idx_name), Some(2 * 1024 * 1024 * 1024))?;
        verify_regular_git_metadata_file(&pack_dir.join(idx_name.with_extension("pack")), None)?;
    }
    if parsed_count < num_packs {
        return Err(format!(
            "Untrusted repository multi-pack-index '{}' PNAM chunk ended before expected pack count ({parsed_count} < {num_packs})",
            midx_path.display()
        ));
    }
    Ok(())
}

fn path_contains_nul(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        path.as_os_str().as_bytes().contains(&0)
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().as_bytes().contains(&0)
    }
}

/// Validates `objects/pack/*` (including Git 2.47+ `multi-pack-index.d/*` and `PNAM` entries),
/// `objects/info/*`, and recursive `objects/info/alternates` chains (supporting ANSI-C quoting,
/// raw/CR-stripped lines, and both C-Git immediate-relative and `gix-odb` root-relative alternate
/// paths up to depth 5 / 32 alternates / 256 entries) non-blockingly and returns all reachable
/// `objects/` dirs for per-OID loose-object FIFO validation.
pub(crate) fn verify_objects_and_alternates_nonblocking(
    git_dir: &Path,
    common_dir: &Path,
) -> std::result::Result<Vec<PathBuf>, String> {
    const MAX_PACK_FILES: usize = 4_096;
    const MAX_MIDX_D_FILES: usize = 256;
    const MAX_COMMIT_GRAPH_FILES: usize = 256;
    const MAX_ALTERNATE_DEPTH: usize = 5;
    const MAX_ALTERNATES: usize = 32;
    const MAX_ALTERNATE_ENTRIES: usize = 256;
    const MAX_LOOSE_OBJECTS_SCAN: usize = 200_000;

    let mut visited: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    let mut obj_dirs: Vec<PathBuf> = Vec::new();
    let mut queue: std::collections::VecDeque<(PathBuf, PathBuf, usize)> =
        std::collections::VecDeque::new();
    let mut gix_alt_entries: usize = 0;
    let mut cgit_alt_entries: usize = 0;

    for base in [common_dir, git_dir] {
        let obj_dir = base.join("objects");
        if obj_dir.symlink_metadata().is_ok() {
            queue.push_back((obj_dir.clone(), obj_dir, 0));
        }
    }

    while let Some((obj_dir, root_obj_dir, alt_depth)) = queue.pop_front() {
        if alt_depth > MAX_ALTERNATE_DEPTH || obj_dirs.len() >= MAX_ALTERNATES {
            return Err(
                "Untrusted repository objects/info/alternates exceeds maximum safe depth/count"
                    .to_string(),
            );
        }
        if is_forbidden_magic_include_path("", &obj_dir) {
            return Err(format!(
                "Untrusted repository objects directory '{}' resolves through forbidden procfs/fd path",
                obj_dir.display()
            ));
        }
        if !obj_dir.is_dir() {
            continue;
        }
        let canon = obj_dir
            .canonicalize()
            .unwrap_or_else(|_| normalize_lexical_path(&obj_dir));
        if !visited.insert(canon) {
            continue;
        }
        obj_dirs.push(obj_dir.clone());

        let info_dir = obj_dir.join("info");
        verify_regular_git_metadata_file(&info_dir.join("packs"), Some(MAX_CONFIG_FILE_BYTES))?;
        verify_regular_git_metadata_file(&info_dir.join("commit-graph"), Some(256 * 1024 * 1024))?;
        let cg_dir = info_dir.join("commit-graphs");
        if cg_dir.symlink_metadata().is_ok() {
            if is_forbidden_magic_include_path("", &cg_dir) {
                return Err(format!(
                    "Untrusted repository commit-graphs directory '{}' resolves through forbidden procfs/fd path",
                    cg_dir.display()
                ));
            }
            if cg_dir.is_dir() {
                let entries = std::fs::read_dir(&cg_dir).map_err(|e| {
                    format!(
                        "Failed to inspect commit-graphs directory '{}': {e}",
                        cg_dir.display()
                    )
                })?;
                let mut count = 0usize;
                for entry_res in entries {
                    let entry = entry_res.map_err(|e| {
                        format!(
                            "Failed to read commit-graphs entry under '{}': {e}",
                            cg_dir.display()
                        )
                    })?;
                    count += 1;
                    if count > MAX_COMMIT_GRAPH_FILES {
                        return Err(format!(
                            "Repository commit-graphs directory '{}' exceeds maximum safe entry count",
                            cg_dir.display()
                        ));
                    }
                    verify_regular_git_metadata_file(&entry.path(), Some(256 * 1024 * 1024))?;
                }
            }
        }

        let pack_dir = obj_dir.join("pack");
        if pack_dir.symlink_metadata().is_ok() {
            if is_forbidden_magic_include_path("", &pack_dir) {
                return Err(format!(
                    "Untrusted repository pack directory '{}' resolves through forbidden procfs/fd path",
                    pack_dir.display()
                ));
            }
            if pack_dir.is_dir() {
                let entries = std::fs::read_dir(&pack_dir).map_err(|e| {
                    format!(
                        "Failed to inspect pack directory '{}': {e}",
                        pack_dir.display()
                    )
                })?;
                let mut count = 0usize;
                for entry_res in entries {
                    let entry = entry_res.map_err(|e| {
                        format!(
                            "Failed to read pack directory entry under '{}': {e}",
                            pack_dir.display()
                        )
                    })?;
                    count += 1;
                    if count > MAX_PACK_FILES {
                        return Err(format!(
                            "Repository pack directory '{}' exceeds maximum safe entry count",
                            pack_dir.display()
                        ));
                    }
                    let ep = entry.path();
                    // `.pack` data files can exceed 5 GiB (e.g. Linux kernel) and are memory-mapped;
                    // `.idx`/`.rev`/`.bitmap`/`.mtimes`/`multi-pack-index` are also memory-mapped
                    // (~400 MiB on Linux kernel), so cap them at 2 GiB while rejecting FIFOs/devices
                    // and inspecting `multi-pack-index` PNAM paths.
                    let max_bytes = if ep
                        .extension()
                        .is_some_and(|ext| os_eq_ignore_ascii_case(ext, "pack"))
                    {
                        None
                    } else {
                        Some(2 * 1024 * 1024 * 1024)
                    };
                    verify_regular_git_metadata_file(&ep, max_bytes)?;
                    let entry_name = entry.file_name();
                    if os_eq_ignore_ascii_case(&entry_name, "multi-pack-index") && ep.is_file() {
                        verify_midx_pnam_nonblocking(&ep, &pack_dir)?;
                    }
                    // Also inspect Git 2.47+ incremental `multi-pack-index.d/` directory entries.
                    if os_eq_ignore_ascii_case(&entry_name, "multi-pack-index.d") && ep.is_dir() {
                        if is_forbidden_magic_include_path("", &ep) {
                            return Err(format!(
                                "Untrusted repository multi-pack-index.d '{}' resolves through forbidden procfs/fd path",
                                ep.display()
                            ));
                        }
                        let midx_entries = std::fs::read_dir(&ep).map_err(|e| {
                            format!(
                                "Failed to inspect multi-pack-index.d '{}': {e}",
                                ep.display()
                            )
                        })?;
                        let mut midx_count = 0usize;
                        for me_res in midx_entries {
                            let me = me_res.map_err(|e| {
                                format!(
                                    "Failed to read multi-pack-index.d entry under '{}': {e}",
                                    ep.display()
                                )
                            })?;
                            midx_count += 1;
                            if midx_count > MAX_MIDX_D_FILES {
                                return Err(format!(
                                    "Repository multi-pack-index.d '{}' exceeds maximum safe entry count",
                                    ep.display()
                                ));
                            }
                            let me_path = me.path();
                            verify_regular_git_metadata_file(
                                &me_path,
                                Some(2 * 1024 * 1024 * 1024),
                            )?;
                            if me_path.is_file() {
                                verify_midx_pnam_nonblocking(&me_path, &pack_dir)?;
                            }
                        }
                    }
                }
            }
        }

        // Validate loose-object fanout directories `objects/[0-9a-f][0-9a-f]/*` using zero-lstat
        // `DirEntry::file_type()` (`d_type`) so planted FIFOs, devices, sockets, or procfs
        // symlinks on non-HEAD commits/trees/blobs cannot hang in-process reads or C `git`
        // subprocesses. Fail closed on unreadable (e.g. `chmod 0111`) `objects/` directories.
        let mut loose_scanned = 0usize;
        let obj_entries = std::fs::read_dir(&obj_dir).map_err(|e| {
            format!(
                "Failed to inspect objects directory '{}': {e}",
                obj_dir.display()
            )
        })?;
        for oe_res in obj_entries {
            let oe = oe_res.map_err(|e| {
                format!(
                    "Failed to read objects directory entry under '{}': {e}",
                    obj_dir.display()
                )
            })?;
            let fname = oe.file_name();
            let is_two_hex = fname
                .to_str()
                .is_some_and(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()));
            if !is_two_hex {
                // `info/` and `pack/` are validated explicitly above; inspect any other direct
                // entry under `objects/` so FIFO/device/symlink traps (e.g. `objects/trap`
                // reachable via wildcard refspec `+refs/heads/*:*`) fail closed non-blockingly.
                if !os_eq_ignore_ascii_case(&fname, "info")
                    && !os_eq_ignore_ascii_case(&fname, "pack")
                {
                    let entry_path = oe.path();
                    if is_forbidden_magic_include_path("", &entry_path) {
                        return Err(format!(
                            "Untrusted repository objects entry '{}' resolves through forbidden procfs/fd path",
                            entry_path.display()
                        ));
                    }
                    let ft = oe.file_type().map_err(|e| {
                        format!(
                            "Failed to inspect objects directory entry '{}': {e}",
                            entry_path.display()
                        )
                    })?;
                    if ft.is_symlink() {
                        verify_regular_git_metadata_file(&entry_path, Some(64 * 1024 * 1024))?;
                    } else if !ft.is_file() && !ft.is_dir() {
                        return Err(format!(
                            "Untrusted repository objects entry '{}' is not a regular file or directory (FIFO/device/socket rejected)",
                            entry_path.display()
                        ));
                    }
                }
                continue;
            }
            let fanout_path = oe.path();
            if is_forbidden_magic_include_path("", &fanout_path) {
                return Err(format!(
                    "Untrusted repository loose-object directory '{}' resolves through forbidden procfs/fd path",
                    fanout_path.display()
                ));
            }
            let ft = oe.file_type().map_err(|e| {
                format!(
                    "Failed to inspect objects fanout entry '{}': {e}",
                    fanout_path.display()
                )
            })?;
            if ft.is_symlink() && !fanout_path.is_dir() {
                verify_regular_git_metadata_file(&fanout_path, Some(64 * 1024 * 1024))?;
                continue;
            }
            if !ft.is_dir() && !ft.is_symlink() {
                if !ft.is_file() {
                    return Err(format!(
                        "Untrusted repository objects entry '{}' is not a regular file or directory",
                        fanout_path.display()
                    ));
                }
                continue;
            }
            if fanout_path.is_dir() {
                let fan_entries = std::fs::read_dir(&fanout_path).map_err(|e| {
                    format!(
                        "Failed to inspect loose-object directory '{}': {e}",
                        fanout_path.display()
                    )
                })?;
                for fe_res in fan_entries {
                    let fe = fe_res.map_err(|e| {
                        format!(
                            "Failed to read loose-object entry under '{}': {e}",
                            fanout_path.display()
                        )
                    })?;
                    loose_scanned += 1;
                    if loose_scanned > MAX_LOOSE_OBJECTS_SCAN {
                        return Err(format!(
                            "Repository loose objects under '{}' exceed maximum safe scan count ({MAX_LOOSE_OBJECTS_SCAN})",
                            obj_dir.display()
                        ));
                    }
                    let eft = fe.file_type().map_err(|e| {
                        format!(
                            "Failed to inspect loose-object entry type under '{}': {e}",
                            fanout_path.display()
                        )
                    })?;
                    if eft.is_file() {
                        continue;
                    }
                    let fp = fe.path();
                    if eft.is_symlink() {
                        verify_regular_git_metadata_file(&fp, Some(64 * 1024 * 1024))?;
                    } else if !eft.is_dir() {
                        return Err(format!(
                            "Untrusted repository loose object '{}' is not a regular file (FIFO/device/socket rejected)",
                            fp.display()
                        ));
                    }
                }
            }
        }

        let alternates_file = info_dir.join("alternates");
        if alternates_file.symlink_metadata().is_ok() {
            match read_raw_bytes_checked(&alternates_file) {
                ConfigReadOutcome::Bytes(raw) => {
                    if raw.contains(&0) {
                        return Err(format!(
                            "Untrusted repository alternates file '{}' contains NUL byte",
                            alternates_file.display()
                        ));
                    }
                    let mut parsed_paths: Vec<PathBuf> = Vec::new();
                    let mut seen_alt: std::collections::BTreeSet<PathBuf> =
                        std::collections::BTreeSet::new();
                    // 1. Exact `gix-odb` parser (ANSI-C unquoting, literal newlines in quotes,
                    //    preserving trailing `\r`).
                    if let Ok(gix_paths) = gix::odb::alternate::parse(&raw) {
                        for alt_path in gix_paths {
                            if path_contains_nul(&alt_path) {
                                return Err(format!(
                                    "Untrusted repository alternates entry in '{}' decodes to forbidden NUL byte",
                                    alternates_file.display()
                                ));
                            }
                            gix_alt_entries += 1;
                            if gix_alt_entries > MAX_ALTERNATE_ENTRIES {
                                return Err(format!(
                                    "Untrusted repository alternates exceeds maximum safe entry count ({MAX_ALTERNATE_ENTRIES})"
                                ));
                            }
                            if seen_alt.insert(alt_path.clone()) {
                                parsed_paths.push(alt_path);
                            }
                        }
                    }
                    // 2. C-Git `\r`-stripped line fallback (including ANSI-C unquoting so
                    //    `\000` NUL escapes fail closed even if another line breaks `gix` parsing).
                    for line in raw.split(|&b| b == b'\n') {
                        let line_cr = line.strip_suffix(b"\r").unwrap_or(line);
                        if line_cr.is_empty() || line_cr.starts_with(b"#") {
                            continue;
                        }
                        cgit_alt_entries += 1;
                        if cgit_alt_entries > MAX_ALTERNATE_ENTRIES {
                            return Err(format!(
                                "Untrusted repository alternates exceeds maximum safe entry count ({MAX_ALTERNATE_ENTRIES})"
                            ));
                        }
                        if line_cr.starts_with(b"\"")
                            && let Ok((unquoted, _)) =
                                gix::quote::ansi_c::undo(gix::bstr::BStr::new(line_cr))
                        {
                            if unquoted.as_ref().contains(&0) {
                                return Err(format!(
                                    "Untrusted repository alternates entry in '{}' decodes to forbidden NUL byte",
                                    alternates_file.display()
                                ));
                            }
                            let unquoted_path = raw_bytes_to_path_buf(unquoted.as_ref());
                            if path_contains_nul(&unquoted_path) {
                                return Err(format!(
                                    "Untrusted repository alternates entry in '{}' decodes to forbidden NUL byte",
                                    alternates_file.display()
                                ));
                            }
                            if seen_alt.insert(unquoted_path.clone()) {
                                parsed_paths.push(unquoted_path);
                            }
                        }
                        let stripped = if line_cr.len() >= 2
                            && line_cr[0] == b'"'
                            && line_cr[line_cr.len() - 1] == b'"'
                        {
                            &line_cr[1..line_cr.len() - 1]
                        } else {
                            line_cr
                        };
                        let alt_path = raw_bytes_to_path_buf(stripped);
                        if path_contains_nul(&alt_path) {
                            return Err(format!(
                                "Untrusted repository alternates entry in '{}' decodes to forbidden NUL byte",
                                alternates_file.display()
                            ));
                        }
                        if seen_alt.insert(alt_path.clone()) {
                            parsed_paths.push(alt_path);
                        }
                    }

                    for alt_path in parsed_paths {
                        let mut resolved_candidates = Vec::new();
                        if alt_path.is_absolute() {
                            resolved_candidates.push(alt_path);
                        } else {
                            // C Git resolves nested relative alternates against `obj_dir`;
                            // `gix-odb` resolves them against `root_obj_dir`. Validate BOTH.
                            resolved_candidates.push(obj_dir.join(&alt_path));
                            if obj_dir != root_obj_dir {
                                resolved_candidates.push(root_obj_dir.join(&alt_path));
                            }
                        }
                        for resolved in resolved_candidates {
                            if is_forbidden_magic_include_path("", &resolved) {
                                return Err(format!(
                                    "Untrusted repository alternate object directory '{}' resolves through forbidden procfs/fd path",
                                    resolved.display()
                                ));
                            }
                            queue.push_back((resolved, root_obj_dir.clone(), alt_depth + 1));
                        }
                    }
                }
                ConfigReadOutcome::SecurityViolation(msg) => return Err(msg),
                ConfigReadOutcome::MissingOrSkipped => {}
            }
        }
    }

    Ok(obj_dirs)
}

/// Returns `true` if `oid` exists as a loose object file in any of `obj_dirs`.
pub(super) fn has_loose_object(obj_dirs: &[PathBuf], oid: gix::ObjectId) -> bool {
    let mut hex_buf = [0u8; 64];
    let hex_str = oid.hex_to_buf(&mut hex_buf);
    let (prefix, rest) = hex_str.split_at(2);
    obj_dirs
        .iter()
        .any(|d| d.join(prefix).join(rest).symlink_metadata().is_ok())
}

/// Validates the loose-object file path (`objects/XX/YYYY...`) for `oid` across all reachable
/// `obj_dirs` non-blockingly BEFORE `gix` opens it so a planted FIFO or `/dev/zero` symlink
/// fails closed immediately instead of hanging in-process.
pub(crate) fn verify_loose_object_nonblocking(
    obj_dirs: &[PathBuf],
    oid: gix::ObjectId,
) -> std::result::Result<(), String> {
    const MAX_LOOSE_OBJ_BYTES: u64 = 64 * 1024 * 1024;
    let mut hex_buf = [0u8; 64];
    let hex_str = oid.hex_to_buf(&mut hex_buf);
    let (prefix, rest) = hex_str.split_at(2);
    for obj_dir in obj_dirs {
        let loose = obj_dir.join(prefix).join(rest);
        if loose.symlink_metadata().is_ok() {
            verify_regular_git_metadata_file(&loose, Some(MAX_LOOSE_OBJ_BYTES))?;
        }
    }
    Ok(())
}

/// Lightweight single-OID loose-object check against `repo.common_dir()/objects` (and
/// `repo.git_dir()/objects`) for hot-path callers like `revwalk` before `repo.find_object`.
pub(crate) fn verify_loose_object_in_repo_nonblocking(
    repo: &gix::Repository,
    oid: gix::ObjectId,
) -> std::result::Result<(), String> {
    const MAX_LOOSE_OBJ_BYTES: u64 = 64 * 1024 * 1024;
    let mut hex_buf = [0u8; 64];
    let hex_str = oid.hex_to_buf(&mut hex_buf);
    let (prefix, rest) = hex_str.split_at(2);
    for base in [repo.common_dir(), repo.git_dir()] {
        let loose = base.join("objects").join(prefix).join(rest);
        if loose.symlink_metadata().is_ok() {
            verify_regular_git_metadata_file(&loose, Some(MAX_LOOSE_OBJ_BYTES))?;
        }
    }
    Ok(())
}

fn resolve_ref_lookup_paths(
    ref_bytes: &[u8],
    git_dir: &Path,
    common_dir: &Path,
) -> Result<(PathBuf, Vec<u8>)> {
    if let Some(rest) = ref_bytes.strip_prefix(b"main-worktree/") {
        if !is_safe_raw_ref_rel_bytes(rest) {
            return Err(TigError::Security(
                "Untrusted main-worktree symbolic ref target".to_string(),
            ));
        }
        Ok((common_dir.join(raw_bytes_to_path_buf(rest)), rest.to_vec()))
    } else if let Some(after_wt) = ref_bytes.strip_prefix(b"worktrees/")
        && let Some(slash) = after_wt.iter().position(|&b| b == b'/')
    {
        let rest = &after_wt[slash + 1..];
        if !is_safe_raw_ref_rel_bytes(rest) {
            return Err(TigError::Security(
                "Untrusted linked-worktree symbolic ref target".to_string(),
            ));
        }
        let is_shared = rest.starts_with(b"refs/")
            && !rest.starts_with(b"refs/worktree/")
            && !rest.starts_with(b"refs/bisect/")
            && !rest.starts_with(b"refs/rewritten/");
        if is_shared {
            Ok((common_dir.join(raw_bytes_to_path_buf(rest)), rest.to_vec()))
        } else {
            Ok((
                common_dir.join(raw_bytes_to_path_buf(ref_bytes)),
                ref_bytes.to_vec(),
            ))
        }
    } else {
        let is_shared = ref_bytes.starts_with(b"refs/")
            && !ref_bytes.starts_with(b"refs/worktree/")
            && !ref_bytes.starts_with(b"refs/bisect/")
            && !ref_bytes.starts_with(b"refs/rewritten/");
        let base = if is_shared { common_dir } else { git_dir };
        Ok((
            base.join(raw_bytes_to_path_buf(ref_bytes)),
            ref_bytes.to_vec(),
        ))
    }
}

/// Resolves `HEAD` to its raw target OID using ONLY exact non-blocking loose-ref reads and
/// non-DWIM `packed-refs` lookups (never opening `repo.objects` or calling DWIM `try_find`).
pub(super) fn resolve_head_raw_oid_nonblocking(
    repo: &gix::Repository,
) -> Result<Option<gix::ObjectId>> {
    let git_dir = repo.git_dir();
    let common_dir = repo.common_dir();
    let precompose_unicode = repo
        .config_snapshot()
        .boolean("core.precomposeUnicode")
        .unwrap_or(false);
    let mut cur_path = git_dir.join("HEAD");

    for _hop in 0..16 {
        if is_forbidden_magic_include_path("", &cur_path) {
            return Err(TigError::Security(format!(
                "Untrusted repository ref path '{}' resolves through forbidden procfs/fd path",
                cur_path.display()
            )));
        }
        // Check legacy symlink `HEAD -> refs/heads/main` whose loose target may live in packed-refs.
        let legacy_symlink_ref: Option<Vec<u8>> = if cur_path
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            std::fs::read_link(&cur_path).ok().and_then(|t| {
                #[cfg(unix)]
                let raw = {
                    use std::os::unix::ffi::OsStrExt;
                    t.as_os_str().as_bytes().to_vec()
                };
                #[cfg(not(unix))]
                let raw = t.to_string_lossy().into_owned().into_bytes();
                (raw.starts_with(b"refs/") && is_safe_raw_ref_rel_bytes(&raw)).then_some(raw)
            })
        } else {
            None
        };

        let raw_opt = match read_raw_bytes_checked(&cur_path) {
            ConfigReadOutcome::Bytes(b) => Some(b),
            ConfigReadOutcome::SecurityViolation(msg) => return Err(TigError::Security(msg)),
            ConfigReadOutcome::MissingOrSkipped => None,
        };

        let next_ref_bytes: Option<Vec<u8>> = if let Some(raw) = raw_opt {
            let trimmed = raw.trim_ascii();
            if let Some(mut rest) = trimmed.strip_prefix(b"ref:") {
                while let Some((&b, tail)) = rest.split_first() {
                    if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                        rest = tail;
                    } else {
                        break;
                    }
                }
                let line = rest
                    .split(|&b| b == b'\r' || b == b'\n')
                    .next()
                    .unwrap_or(rest)
                    .trim_ascii_end();
                if line == b"refs/heads/.invalid" {
                    return Err(TigError::Git(
                        "Reftable HEAD placeholder requires git CLI fallback".to_string(),
                    ));
                }
                if !is_safe_raw_ref_rel_bytes(line) {
                    return Err(TigError::Security(format!(
                        "Untrusted repository HEAD symbolic ref target '{}' is unsafe",
                        String::from_utf8_lossy(line)
                    )));
                }
                Some(line.to_vec())
            } else {
                let hex = trimmed
                    .split(|&b| b == b'\r' || b == b'\n')
                    .next()
                    .unwrap_or(trimmed)
                    .trim_ascii();
                let oid = gix::ObjectId::from_hex(hex).map_err(|e| {
                    TigError::Git(format!(
                        "Failed to parse HEAD object ID '{}': {e}",
                        String::from_utf8_lossy(hex)
                    ))
                })?;
                return Ok(Some(oid));
            }
        } else {
            legacy_symlink_ref
        };

        let Some(ref_bytes) = next_ref_bytes else {
            return Ok(None);
        };

        // Determine exact loose path (non-DWIM) and packed-refs full name.
        let (raw_loose, raw_packed) = resolve_ref_lookup_paths(&ref_bytes, git_dir, common_dir)?;
        let raw_loose_exists = raw_loose.symlink_metadata().is_ok();

        if precompose_unicode {
            let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(
                gix::bstr::BStr::new(&ref_bytes),
            ));
            if pre.as_ref() != ref_bytes.as_slice() {
                if !is_safe_raw_ref_rel_bytes(pre.as_ref()) {
                    return Err(TigError::Security(format!(
                        "Untrusted repository precomposed symbolic ref target '{}' is unsafe",
                        String::from_utf8_lossy(pre.as_ref())
                    )));
                }
                let (pre_loose, pre_packed) =
                    resolve_ref_lookup_paths(pre.as_ref(), git_dir, common_dir)?;
                let pre_loose_exists = pre_loose.symlink_metadata().is_ok();
                if raw_loose_exists
                    && pre_loose_exists
                    && !is_same_existing_path(&raw_loose, &pre_loose)
                {
                    return Err(TigError::Security(
                        "Untrusted repository contains conflicting raw and Unicode-precomposed loose refs"
                            .to_string(),
                    ));
                }

                let packed_buf = repo.refs.open_packed_buffer().ok().flatten();
                let raw_packed_target = if raw_packed.starts_with(b"refs/") {
                    packed_buf
                        .as_ref()
                        .and_then(|p| p.try_find(gix::bstr::BStr::new(&raw_packed)).ok().flatten())
                        .map(|r| r.target())
                } else {
                    None
                };
                let pre_packed_target = if pre_packed.starts_with(b"refs/") {
                    packed_buf
                        .as_ref()
                        .and_then(|p| p.try_find(gix::bstr::BStr::new(&pre_packed)).ok().flatten())
                        .map(|r| r.target())
                } else {
                    None
                };

                // Detect raw-vs-precomposed split-brain conflicts between loose refs and
                // `packed-refs` (on normalization-sensitive filesystems such as Linux, `gix-ref`
                // queries `pre_loose`/`pre_packed` whenever `packed-refs` exists while C Git
                // reads `raw_loose`/`raw_packed`).
                if (raw_loose_exists && !pre_loose_exists && pre_packed_target.is_some())
                    || (pre_loose_exists && !raw_loose_exists && raw_packed_target.is_some())
                    || (raw_packed_target.is_some()
                        && pre_packed_target.is_some()
                        && raw_packed_target != pre_packed_target)
                {
                    return Err(TigError::Security(
                        "Untrusted repository contains conflicting raw and Unicode-precomposed ref targets"
                            .to_string(),
                    ));
                }

                if pre_loose_exists && (packed_buf.is_some() || !raw_loose_exists) {
                    verify_regular_git_metadata_file(&pre_loose, Some(MAX_CONFIG_FILE_BYTES))
                        .map_err(TigError::Security)?;
                    cur_path = pre_loose;
                    continue;
                }
                if raw_loose_exists {
                    verify_regular_git_metadata_file(&raw_loose, Some(MAX_CONFIG_FILE_BYTES))
                        .map_err(TigError::Security)?;
                    cur_path = raw_loose;
                    continue;
                }
                if let Some(oid) = raw_packed_target.or(pre_packed_target) {
                    return Ok(Some(oid));
                }
                return Ok(None);
            }
        }

        if raw_loose_exists {
            verify_regular_git_metadata_file(&raw_loose, Some(MAX_CONFIG_FILE_BYTES))
                .map_err(TigError::Security)?;
            cur_path = raw_loose;
            continue;
        }

        // Not present as a loose ref: look up exact `refs/...` name in in-memory `packed-refs`
        // (zero loose filesystem I/O, zero DWIM).
        if raw_packed.starts_with(b"refs/")
            && let Ok(Some(packed)) = repo.refs.open_packed_buffer()
            && let Ok(Some(packed_ref)) = packed.try_find(gix::bstr::BStr::new(&raw_packed))
        {
            return Ok(Some(packed_ref.target()));
        }
        return Ok(None);
    }

    Err(TigError::Security(
        "Untrusted repository symbolic ref chain from HEAD exceeds maximum safe depth (16)"
            .to_string(),
    ))
}

/// Resolves `HEAD` to a peeled commit OID using exact non-blocking loose-ref reads and
/// non-DWIM `packed-refs` lookups (never calling DWIM `try_find` and never touching `repo.objects`
/// before validation), then manually peels annotated tag hops while validating every loose
/// object path and header size non-blockingly BEFORE `gix` inflates it.
///
/// Returns `Ok(None)` for unborn `HEAD`, `Err(TigError::Security(_))` if a planted FIFO,
/// device, procfs symlink, oversized commit/tag, or excessive symref/tag chain is detected, and
/// `Err(TigError::Git(_))` for ordinary missing/unreadable/reftable refs or objects.
pub(crate) fn resolve_head_commit_oid_nonblocking(
    repo: &gix::Repository,
    obj_dirs: &[PathBuf],
) -> Result<Option<gix::ObjectId>> {
    let Some(mut cur_oid) = resolve_head_raw_oid_nonblocking(repo)? else {
        return Ok(None);
    };

    for _hop in 0..16 {
        verify_loose_object_nonblocking(obj_dirs, cur_oid).map_err(TigError::Security)?;
        let hdr = repo
            .find_header(cur_oid)
            .map_err(|e| TigError::Git(format!("Failed to inspect HEAD object header: {e}")))?;
        if hdr.kind() == gix::object::Kind::Commit {
            if hdr.size() > MAX_CONFIG_FILE_BYTES {
                return Err(TigError::Security(format!(
                    "Repository HEAD commit object exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)"
                )));
            }
            return Ok(Some(cur_oid));
        }
        if hdr.kind() == gix::object::Kind::Tag {
            if hdr.size() > MAX_CONFIG_FILE_BYTES {
                return Err(TigError::Security(format!(
                    "Repository HEAD tag object exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)"
                )));
            }
            let tag = repo
                .find_tag(cur_oid)
                .map_err(|e| TigError::Git(format!("Failed to inspect HEAD tag object: {e}")))?;
            cur_oid = tag
                .target_id()
                .map_err(|e| TigError::Git(format!("Failed to decode HEAD tag target: {e}")))?
                .detach();
            continue;
        }
        return Err(TigError::Git(format!(
            "Repository HEAD resolves to non-commit object kind {:?}",
            hdr.kind()
        )));
    }
    Err(TigError::Security(
        "Untrusted repository HEAD tag peel chain exceeds maximum safe depth (16)".to_string(),
    ))
}

/// Returns `true` if `name` is an actual Git root ref or pseudoref name that Git can dereference
/// as a loose ref or symbolic ref (`HEAD`, `*_HEAD`, `AUTO_MERGE`, `BISECT_EXPECTED_REV`,
/// `NOTES_MERGE_REF`, `NOTES_MERGE_PARTIAL`, `MERGE_AUTOSTASH`), excluding free-form message and
/// state files like `COMMIT_EDITMSG`, `MERGE_MSG`, `SQUASH_MSG`, `BISECT_LOG`, or `MERGE_MODE`.
pub(super) fn is_git_root_ref_name(name: &std::ffi::OsStr) -> bool {
    let bytes = {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            name.as_bytes()
        }
        #[cfg(not(unix))]
        {
            name.to_str().map_or(&[][..], str::as_bytes)
        }
    };
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
        && (bytes == b"HEAD"
            || bytes.ends_with(b"_HEAD")
            || matches!(
                bytes,
                b"AUTO_MERGE"
                    | b"BISECT_EXPECTED_REV"
                    | b"NOTES_MERGE_REF"
                    | b"NOTES_MERGE_PARTIAL"
                    | b"MERGE_AUTOSTASH"
            ))
}

/// Returns `true` if any object directory in `obj_dirs` contains a `.promisor` pack marker file,
/// indicating a partial clone where missing local blobs/trees are expected under `GIT_NO_LAZY_FETCH`.
pub(super) fn obj_dirs_have_promisor_pack(obj_dirs: &[PathBuf]) -> bool {
    for dir in obj_dirs {
        let pack_dir = dir.join("pack");
        let Ok(entries) = std::fs::read_dir(&pack_dir) else {
            continue;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            if entry
                .path()
                .extension()
                .is_some_and(|ext| os_eq_ignore_ascii_case(ext, "promisor"))
            {
                return true;
            }
        }
    }
    false
}

/// Reads up to 4 bytes non-blockingly from a regular loose ref file to check if it is a
/// symbolic ref (`ref: <target>`), returning the trimmed raw target bytes if so.
pub(super) fn read_symref_target_if_symref(
    path: &Path,
) -> std::result::Result<Option<Vec<u8>>, String> {
    use std::io::Read as _;
    let Ok(mut file) = open_readonly_nonblocking(path) else {
        return Ok(None);
    };
    let Ok(fd_meta) = file.metadata() else {
        return Ok(None);
    };
    if !fd_meta.is_file() {
        return Ok(None);
    }
    let mut prefix = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < prefix.len() {
        match file.read(&mut prefix[read_so_far..]) {
            Ok(0) => return Ok(None),
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Ok(None),
        }
    }
    if &prefix != b"ref:" {
        return Ok(None);
    }
    if fd_meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(format!(
            "Repository reference file '{}' exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)",
            path.display()
        ));
    }
    let mut rest = Vec::with_capacity(128);
    if file
        .take(MAX_CONFIG_FILE_BYTES)
        .read_to_end(&mut rest)
        .is_err()
    {
        return Err(format!(
            "Failed to read symbolic reference target from '{}'",
            path.display()
        ));
    }
    let first_line = rest
        .split(|&b| matches!(b, b'\0' | b'\r' | b'\n'))
        .next()
        .unwrap_or(&rest);
    let trimmed = first_line
        .iter()
        .copied()
        .skip_while(|b| matches!(b, b' ' | b'\t'))
        .collect::<Vec<u8>>();
    let end = trimmed
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t'))
        .map_or(0, |i| i + 1);
    Ok(Some(trimmed[..end].to_vec()))
}

/// Validates a queue of raw symbolic reference target names (from loose refs, root pseudorefs,
/// legacy `refs/...` symlinks, or user-supplied ref/rev specs) up to depth 16, rejecting
/// traversal, procfs/fd symlinks, FIFOs/devices (including under unwalked `.git/` subdirs or
/// symlinked dirs), oversized targets, and unsafe corresponding `logs/` files.
pub(super) fn verify_symref_targets_nonblocking(
    initial_targets: Vec<Vec<u8>>,
    git_dir: &Path,
    common_dir: &Path,
) -> std::result::Result<(), String> {
    const MAX_SYMREF_DEPTH: usize = 16;
    const MAX_SYMREF_TARGETS: usize = 64;
    const MAX_PACKED_REFS_BYTES: u64 = 64 * 1024 * 1024;

    let mut base_dirs = Vec::with_capacity(2);
    base_dirs.push(common_dir.to_path_buf());
    if git_dir != common_dir {
        base_dirs.push(git_dir.to_path_buf());
    }
    let base_candidates = expand_with_precomposed_paths(&base_dirs);

    let mut queue: std::collections::VecDeque<(Vec<u8>, usize)> =
        initial_targets.into_iter().map(|t| (t, 0)).collect();
    let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();

    while let Some((raw_target, depth)) = queue.pop_front() {
        if depth > MAX_SYMREF_DEPTH {
            return Err(format!(
                "Untrusted repository symbolic reference chain exceeds maximum safe depth ({MAX_SYMREF_DEPTH})"
            ));
        }
        if !seen.insert(raw_target.clone()) {
            continue;
        }
        if seen.len() > MAX_SYMREF_TARGETS {
            return Err(format!(
                "Untrusted repository symbolic reference fan-out exceeds maximum safe limit ({MAX_SYMREF_TARGETS})"
            ));
        }
        if raw_target.is_empty()
            || raw_target.iter().any(|&b| b < 0x20 || b == 0x7f)
            || raw_target.contains(&b'\\')
            || raw_target.starts_with(b"/")
            || raw_target
                .split(|&b| b == b'/')
                .any(|seg| seg == b"." || seg == b"..")
        {
            return Err(format!(
                "Untrusted repository symbolic reference target '{}' contains forbidden control characters or traversal",
                String::from_utf8_lossy(&raw_target)
            ));
        }

        let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(
            gix::bstr::BStr::new(&raw_target),
        ));
        let mut target_variants: Vec<&[u8]> = Vec::with_capacity(2);
        target_variants.push(&raw_target);
        if pre.as_ref() != raw_target.as_slice() {
            target_variants.push(pre.as_ref());
        }

        for t_bytes in target_variants {
            let rel = raw_bytes_to_path_buf(t_bytes);
            for base in &base_candidates {
                let mut ref_probes: Vec<PathBuf> = Vec::with_capacity(8);
                ref_probes.push(base.join(&rel));
                if !t_bytes.starts_with(b"refs/") {
                    ref_probes.push(base.join("refs").join(&rel));
                    ref_probes.push(base.join("refs/tags").join(&rel));
                    ref_probes.push(base.join("refs/heads").join(&rel));
                    ref_probes.push(base.join("refs/remotes").join(&rel));
                    ref_probes.push(base.join("refs/remotes").join(&rel).join("HEAD"));
                    ref_probes.push(base.join("tags").join(&rel));
                    ref_probes.push(base.join("heads").join(&rel));
                    ref_probes.push(base.join("remotes").join(&rel));
                }

                let mut log_probes: Vec<PathBuf> = Vec::with_capacity(4);
                log_probes.push(base.join("logs").join(&rel));
                if !t_bytes.starts_with(b"refs/") {
                    log_probes.push(base.join("logs/refs/heads").join(&rel));
                    log_probes.push(base.join("logs/refs/remotes").join(&rel));
                    log_probes.push(base.join("logs/refs/tags").join(&rel));
                }
                if let Some(after_wt) = t_bytes.strip_prefix(b"worktrees/")
                    && let Some(slash) = after_wt.iter().position(|&b| b == b'/')
                {
                    let wt_name = raw_bytes_to_path_buf(&after_wt[..slash]);
                    let wt_rest = raw_bytes_to_path_buf(&after_wt[slash + 1..]);
                    log_probes.push(
                        base.join("worktrees")
                            .join(wt_name)
                            .join("logs")
                            .join(wt_rest),
                    );
                }

                for lp in log_probes {
                    if is_forbidden_magic_include_path("", &lp) {
                        return Err(format!(
                            "Untrusted repository reflog path '{}' resolves through forbidden procfs/fd path",
                            lp.display()
                        ));
                    }
                    verify_regular_git_metadata_file(&lp, Some(MAX_PACKED_REFS_BYTES))?;
                }

                for rp in ref_probes {
                    if is_forbidden_magic_include_path("", &rp) {
                        return Err(format!(
                            "Untrusted repository symbolic reference path '{}' resolves through forbidden procfs/fd path",
                            rp.display()
                        ));
                    }
                    verify_regular_git_metadata_file(&rp, Some(MAX_CONFIG_FILE_BYTES))?;
                    if let Ok(lmeta) = std::fs::symlink_metadata(&rp) {
                        if lmeta.is_symlink()
                            && let Ok(link_target) = std::fs::read_link(&rp)
                        {
                            #[cfg(unix)]
                            let link_bytes = {
                                use std::os::unix::ffi::OsStrExt as _;
                                link_target.as_os_str().as_bytes().to_vec()
                            };
                            #[cfg(not(unix))]
                            let link_bytes = link_target.to_string_lossy().as_bytes().to_vec();
                            if link_bytes.starts_with(b"refs/") {
                                queue.push_back((link_bytes, depth + 1));
                            }
                        }
                        if let Some(next_target) = read_symref_target_if_symref(&rp)? {
                            queue.push_back((next_target, depth + 1));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Non-blocking loose-object check for a batch of 40- or 64-char hex OID strings resolved
/// against `work_dir`'s object directories and alternates (used before `git cat-file --batch-check`
/// in CLI status/diff rename pre-checks so planted loose-object FIFOs fail closed immediately).
pub(crate) fn verify_loose_object_hexes_for_dir_nonblocking(
    work_dir: &Path,
    hexes: &[&str],
) -> Result<()> {
    if hexes.is_empty() {
        return Ok(());
    }
    let mut sec_err = None;
    let meta = discover_git_metadata_dirs_with_watched(work_dir, &mut sec_err);
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    let Some(git_dir) = meta.dirs.last().cloned().or(meta.primary_repo_dir.clone()) else {
        return Ok(());
    };
    let mut common_dirs =
        resolve_common_dir_candidates_for_index(&git_dir).map_err(TigError::Security)?;
    if let Some(ref primary) = meta.primary_repo_dir
        && !common_dirs.contains(primary)
    {
        common_dirs.push(primary.clone());
    }
    let mut obj_dirs = Vec::new();
    for common_dir in expand_with_precomposed_paths(&common_dirs) {
        for od in verify_objects_and_alternates_nonblocking(&git_dir, &common_dir)
            .map_err(TigError::Security)?
        {
            if !obj_dirs.contains(&od) {
                obj_dirs.push(od);
            }
        }
    }
    for &hex in hexes {
        verify_loose_object_hex_nonblocking(&obj_dirs, hex).map_err(TigError::Security)?;
    }
    Ok(())
}

/// Non-blocking loose-object check for an arbitrary 40- or 64-char hex OID string.
pub(super) fn verify_loose_object_hex_nonblocking(
    obj_dirs: &[PathBuf],
    hex: &str,
) -> std::result::Result<(), String> {
    const MAX_LOOSE_OBJ_BYTES: u64 = 64 * 1024 * 1024;
    if hex.len() < 4 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "Untrusted repository object identifier '{hex}' is not valid hex"
        ));
    }
    let (prefix, rest) = hex.split_at(2);
    for dir in obj_dirs {
        let loose = dir.join(prefix).join(rest);
        if loose.symlink_metadata().is_ok() {
            verify_regular_git_metadata_file(&loose, Some(MAX_LOOSE_OBJ_BYTES))?;
        }
    }
    Ok(())
}

/// Validates `packed-refs`, `shallow`, `refs/**`, `logs/**`, and `reftable/tables.list` +
/// referenced `.ref` table files under `base` non-blockingly before any `gix` or C Git probe
/// (`cat-file --batch-check`, etc.) can open them.
pub(super) fn verify_refs_and_reftable_files_nonblocking(
    base: &Path,
    common_dir: &Path,
    watched_out: &mut Option<WatchedPreReads<'_>>,
) -> std::result::Result<(), String> {
    const MAX_INDEX_OR_TABLE_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_PACKED_REFS_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_REFTABLE_ENTRIES: usize = 4_096;

    let mut watch_path = |p: &Path| {
        if let Some((w, pr)) = watched_out.as_mut() {
            record_metadata_pre_read(p.to_path_buf(), w, pr);
        }
    };
    let packed_refs = base.join("packed-refs");
    let shallow = base.join("shallow");
    let merge_head = base.join("MERGE_HEAD");
    watch_path(&packed_refs);
    watch_path(&shallow);
    watch_path(&merge_head);
    verify_regular_git_metadata_file(&packed_refs, Some(MAX_PACKED_REFS_BYTES))?;
    verify_regular_git_metadata_file(&shallow, Some(MAX_PACKED_REFS_BYTES))?;
    verify_regular_git_metadata_file(&merge_head, Some(MAX_CONFIG_FILE_BYTES))?;
    // Defense-in-depth: validate `.gitattributes` / `.gitignore` directly inside `.git/` so
    // no `WorktreeThenIdMapping` lookup traversing `.git/` can ever block on a planted FIFO.
    verify_regular_git_metadata_file(&base.join(".gitattributes"), Some(MAX_CONFIG_FILE_BYTES))?;
    verify_regular_git_metadata_file(&base.join(".gitignore"), Some(MAX_CONFIG_FILE_BYTES))?;
    if let Some((w, pr)) = watched_out {
        verify_git_refs_and_logs_for_dir_nonblocking(base, common_dir, true, Some((w, pr)))?;
    } else {
        verify_git_refs_and_logs_for_dir_nonblocking(base, common_dir, true, None)?;
    }
    let info_dir = base.join("info");
    for name in ["exclude", "attributes", "grafts", "sparse-checkout"] {
        let p = info_dir.join(name);
        if let Some((w, pr)) = watched_out.as_mut() {
            record_metadata_pre_read(p.clone(), w, pr);
        }
        verify_regular_git_metadata_file(&p, Some(MAX_CONFIG_FILE_BYTES))?;
    }
    let rt_dir = base.join("reftable");
    let tables_list = rt_dir.join("tables.list");
    if let Some((w, pr)) = watched_out.as_mut() {
        record_metadata_pre_read(rt_dir.clone(), w, pr);
        record_metadata_pre_read(tables_list.clone(), w, pr);
    }
    if tables_list.symlink_metadata().is_ok() {
        match read_raw_bytes_checked(&tables_list) {
            ConfigReadOutcome::Bytes(raw) => {
                // Match Git's `reftable/stack.c:parse_names`: split raw bytes on `\n`
                // without stripping spaces or requiring UTF-8, bounded to MAX_REFTABLE_ENTRIES.
                let mut table_count = 0usize;
                for line in raw.split(|&b| b == b'\n') {
                    if line.is_empty() {
                        continue;
                    }
                    table_count += 1;
                    if table_count > MAX_REFTABLE_ENTRIES {
                        return Err(format!(
                            "Untrusted reftable tables.list exceeds maximum safe entry count ({MAX_REFTABLE_ENTRIES})"
                        ));
                    }
                    if line.contains(&0)
                        || line.contains(&b'/')
                        || line.contains(&b'\\')
                        || line == b"."
                        || line == b".."
                    {
                        return Err(format!(
                            "Untrusted reftable tables.list entry '{}' contains forbidden path characters",
                            String::from_utf8_lossy(line)
                        ));
                    }
                    let table_path = rt_dir.join(raw_bytes_to_path_buf(line));
                    if let Some((w, pr)) = watched_out.as_mut() {
                        record_metadata_pre_read(table_path.clone(), w, pr);
                    }
                    verify_regular_git_metadata_file(&table_path, Some(MAX_INDEX_OR_TABLE_BYTES))?;
                }
            }
            ConfigReadOutcome::SecurityViolation(msg) => return Err(msg),
            ConfigReadOutcome::MissingOrSkipped => {}
        }
    }
    Ok(())
}

/// Validates `checkout: moving from <ref> to ...` targets recorded inside `<base>/logs/HEAD`
/// so `@{-N}` lookups in `gix` or C Git cannot be redirected to unvalidated FIFOs/devices.
pub(super) fn verify_head_reflog_checkout_targets_nonblocking(
    git_dir: &Path,
    common_dir: &Path,
) -> std::result::Result<(), String> {
    use std::io::Read as _;
    const MAX_LOG_HEAD_SCAN_BYTES: u64 = 64 * 1024 * 1024;
    const PREFIX: &[u8] = b"checkout: moving from ";
    const SEP: &[u8] = b" to ";

    let mut dirs = Vec::with_capacity(2);
    dirs.push(git_dir.to_path_buf());
    if common_dir != git_dir {
        dirs.push(common_dir.to_path_buf());
    }
    let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    let sep_finder = memchr::memmem::Finder::new(SEP);
    for base in expand_with_precomposed_paths(&dirs) {
        let log_head = base.join("logs/HEAD");
        verify_regular_git_metadata_file(&log_head, Some(64 * 1024 * 1024))?;
        let Ok(file) = open_readonly_nonblocking(&log_head) else {
            continue;
        };
        let Ok(fd_meta) = file.metadata() else {
            continue;
        };
        if !fd_meta.is_file() {
            continue;
        }
        let mut buf = Vec::with_capacity(fd_meta.len().min(64 * 1024) as usize);
        if file
            .take(MAX_LOG_HEAD_SCAN_BYTES)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        for line in buf.split(|&b| b == b'\n') {
            // Inspect EVERY `\t` offset on the line so both `gix` (first `\t`) and C Git
            // (first `\t` after `<email> <ts> <tz>`, even when committer name/email contains `\t`)
            // have their `checkout: moving from <ref> to ...` target validated.
            //
            // Maintain a monotonically advancing `next_sep` index so each byte of `line` is
            // scanned at most once by `sep_finder`, guaranteeing strict O(N) time even if a
            // crafted 64 MiB line repeats `\tcheckout: moving from ` without ` to `.
            let mut next_sep: Option<usize> = None;
            for tab_pos in memchr::memchr_iter(b'\t', line) {
                let msg = &line[tab_pos + 1..];
                if !msg.starts_with(PREFIX) {
                    continue;
                }
                let after_start = tab_pos + 1 + PREFIX.len();
                let sep_pos = match next_sep {
                    Some(pos) if pos >= after_start => pos,
                    _ => match sep_finder.find(&line[after_start..]) {
                        Some(rel) => {
                            let abs = after_start + rel;
                            next_sep = Some(abs);
                            abs
                        }
                        None => break,
                    },
                };
                let from_ref = &line[after_start..sep_pos];
                if from_ref.is_empty() {
                    continue;
                }
                if from_ref.iter().any(|&b| b < 0x20 || b == 0x7f) {
                    return Err(
                        "Untrusted repository reflog checkout target contains forbidden control characters"
                            .to_string(),
                    );
                }
                if seen.insert(from_ref.to_vec()) {
                    verify_symref_targets_nonblocking(
                        vec![from_ref.to_vec()],
                        git_dir,
                        common_dir,
                    )?;
                }
            }
        }
    }
    Ok(())
}

pub(super) fn trim_git_config_ws_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some(&b) = bytes.first() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0b' | b'\x0c') {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = bytes.last() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0b' | b'\x0c') {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Validates raw OS-byte ref/refspec values configured under `branch.<name>.merge`,
/// `remote.<name>.fetch`, `remote.<name>.push`, or legacy `.git/remotes/*` `Pull:`/`Push:` lines
/// against `git_dir` and `common_dir` so `@{u}` / `@{push}` lookups cannot open FIFOs, devices,
/// or unwalked `.git/` subdirs.
pub(super) fn verify_config_refspec_bytes_nonblocking(
    raw_val: &[u8],
    git_dir: &Path,
    common_dir: &Path,
) -> std::result::Result<(), String> {
    let before_nul = raw_val.split(|&b| b == 0).next().unwrap_or(raw_val);
    let val = trim_git_config_ws_bytes(before_nul);
    if val.is_empty() {
        return Ok(());
    }
    let val_disp = String::from_utf8_lossy(val);
    for side in val.split(|&b| b == b':') {
        let mut side = side;
        while let Some(&b) = side.first() {
            if b == b'+' || b == b'^' {
                side = &side[1..];
            } else {
                break;
            }
        }
        if side.is_empty() {
            continue;
        }
        let has_wildcard = side.contains(&b'*');
        let before_star = side.split(|&b| b == b'*').next().unwrap_or(side);
        if has_wildcard {
            if !before_star.starts_with(b"refs/") {
                // For non-`refs/` root wildcards (e.g. `*` or `h*`), validate matching direct entries
                // and subdirectories under `common_dir`/`git_dir` (and `logs/`) so planted FIFOs
                // in e.g. `.git/hooks/` fail closed while valid wildcards like `*:*` work cleanly.
                if let Some(last_slash) = before_star.iter().rposition(|&b| b == b'/') {
                    let dir_prefix = &before_star[..last_slash];
                    if dir_prefix.is_empty()
                        || dir_prefix.iter().any(|&b| b < 0x20 || b == 0x7f)
                        || dir_prefix.starts_with(b"/")
                        || dir_prefix.contains(&b'\\')
                        || dir_prefix
                            .split(|&b| b == b'/')
                            .any(|seg| seg == b"." || seg == b"..")
                    {
                        return Err(format!(
                            "Untrusted repository refspec '{val_disp}' contains forbidden wildcard path prefix"
                        ));
                    }
                    let rel = raw_bytes_to_path_buf(dir_prefix);
                    for base in [common_dir, git_dir] {
                        for target_dir in [base.join(&rel), base.join("logs").join(&rel)] {
                            if is_forbidden_magic_include_path("", &target_dir) {
                                return Err(format!(
                                    "Untrusted repository refspec target '{}' resolves through forbidden procfs/fd path",
                                    target_dir.display()
                                ));
                            }
                            if let Ok(canon) = target_dir.canonicalize()
                                && ((canon.starts_with("/dev") && !canon.starts_with("/dev/shm"))
                                    || canon.starts_with("/proc")
                                    || canon.starts_with("/sys"))
                            {
                                return Err(format!(
                                    "Untrusted repository refspec target '{}' resolves into forbidden device/procfs root '{}'",
                                    target_dir.display(),
                                    canon.display()
                                ));
                            }
                            verify_git_tree_files_nonblocking(
                                &target_dir,
                                "refspec",
                                MAX_CONFIG_FILE_BYTES,
                                Some((base, common_dir)),
                                None,
                            )?;
                        }
                    }
                } else {
                    if before_star.iter().any(|&b| b < 0x20 || b == 0x7f)
                        || before_star.contains(&b'\\')
                        || before_star == b"."
                        || before_star == b".."
                    {
                        return Err(format!(
                            "Untrusted repository refspec '{val_disp}' contains forbidden wildcard path prefix"
                        ));
                    }
                    for base in [common_dir, git_dir] {
                        for search_dir in [base.to_path_buf(), base.join("logs")] {
                            let Ok(rd) = std::fs::read_dir(&search_dir) else {
                                continue;
                            };
                            for entry_res in rd {
                                let entry = entry_res.map_err(|e| {
                                    format!(
                                        "Failed to inspect refspec directory '{}': {e}",
                                        search_dir.display()
                                    )
                                })?;
                                let fname = entry.file_name();
                                #[cfg(unix)]
                                let name_bytes = {
                                    use std::os::unix::ffi::OsStrExt as _;
                                    fname.as_bytes().to_vec()
                                };
                                #[cfg(not(unix))]
                                let name_bytes = fname.to_string_lossy().as_bytes().to_vec();
                                if !name_bytes.starts_with(before_star) {
                                    continue;
                                }
                                let ep = entry.path();
                                if is_forbidden_magic_include_path("", &ep) {
                                    return Err(format!(
                                        "Untrusted repository refspec target '{}' resolves through forbidden procfs/fd path",
                                        ep.display()
                                    ));
                                }
                                let Ok(lmeta) = std::fs::symlink_metadata(&ep) else {
                                    continue;
                                };
                                if lmeta.file_type().is_symlink()
                                    && let Ok(canon) = ep.canonicalize()
                                    && ((canon.starts_with("/dev")
                                        && !canon.starts_with("/dev/shm"))
                                        || canon.starts_with("/proc")
                                        || canon.starts_with("/sys"))
                                {
                                    return Err(format!(
                                        "Untrusted repository refspec target '{}' resolves into forbidden device/procfs root '{}'",
                                        ep.display(),
                                        canon.display()
                                    ));
                                }
                                if lmeta.is_dir()
                                    || (lmeta.file_type().is_symlink()
                                        && std::fs::metadata(&ep).is_ok_and(|m| m.is_dir()))
                                {
                                    if os_eq_ignore_ascii_case(&fname, "objects")
                                        || os_eq_ignore_ascii_case(&fname, "modules")
                                        || os_eq_ignore_ascii_case(&fname, "lfs")
                                    {
                                        continue;
                                    }
                                    verify_git_tree_files_nonblocking(
                                        &ep,
                                        "refspec",
                                        MAX_CONFIG_FILE_BYTES,
                                        Some((base, common_dir)),
                                        None,
                                    )?;
                                } else if !is_git_fsmonitor_ipc_socket(&fname, lmeta.file_type()) {
                                    verify_regular_git_metadata_file(&ep, None)?;
                                }
                            }
                        }
                    }
                }
            }
            continue;
        }
        let mut cleaned = before_star;
        while cleaned.last() == Some(&b'/') {
            cleaned = &cleaned[..cleaned.len() - 1];
        }
        if cleaned.is_empty() {
            continue;
        }
        verify_symref_targets_nonblocking(vec![cleaned.to_vec()], git_dir, common_dir)?;
    }
    Ok(())
}

/// Validates Latin-1-encoded ref/refspec values stored in `ConfigSanitizationScanner::config_ref_targets`
/// by decoding back to raw OS bytes before probing `git_dir` and `common_dir`.
pub(super) fn verify_config_refspec_value_nonblocking(
    raw_latin1_val: &str,
    git_dir: &Path,
    common_dir: &Path,
) -> std::result::Result<(), String> {
    let raw_bytes = latin1_to_bytes(raw_latin1_val);
    verify_config_refspec_bytes_nonblocking(&raw_bytes, git_dir, common_dir)
}

/// Validates legacy `.git/remotes/<name>` `Pull:` and `Push:` refspec lines under
/// `remotes_parent/remotes` directly on raw bytes so C Git `@{u}` / `@{push}` queries cannot
/// redirect through legacy remote definitions to FIFOs or trigger non-ASCII slicing panics.
pub(super) fn verify_legacy_remotes_dir_refspecs_nonblocking(
    remotes_parent: &Path,
    git_dir: &Path,
    common_dir: &Path,
) -> std::result::Result<(), String> {
    verify_legacy_remotes_dir_refspecs_inner(remotes_parent, git_dir, common_dir, None)
}

fn verify_legacy_remotes_dir_refspecs_inner(
    remotes_parent: &Path,
    git_dir: &Path,
    common_dir: &Path,
    mut out_specs: Option<&mut Vec<Vec<u8>>>,
) -> std::result::Result<(), String> {
    use std::io::Read as _;
    const MAX_LEGACY_REMOTE_FILES: usize = 256;
    const MAX_LEGACY_REMOTE_DIRS: usize = 256;
    const MAX_LEGACY_REMOTE_ENTRIES: usize = 4_096;

    let remotes_dir = remotes_parent.join("remotes");
    let root_meta = match std::fs::symlink_metadata(&remotes_dir) {
        Ok(m) if m.is_dir() => m,
        Ok(m) if m.is_symlink() => match std::fs::metadata(&remotes_dir) {
            Ok(t) if t.is_dir() => t,
            _ => return Ok(()),
        },
        _ => return Ok(()),
    };

    #[cfg(unix)]
    let mut visited_dirs: std::collections::HashSet<(u64, u64)> = std::collections::HashSet::new();
    #[cfg(not(unix))]
    let mut visited_dirs: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        visited_dirs.insert((root_meta.dev(), root_meta.ino()));
    }
    #[cfg(not(unix))]
    {
        let _ = root_meta;
        visited_dirs.insert(
            remotes_dir
                .canonicalize()
                .unwrap_or_else(|_| normalize_lexical_path(&remotes_dir)),
        );
    }

    let mut queue = std::collections::VecDeque::new();
    queue.push_back((remotes_dir, 0usize));
    let mut dirs_visited = 0usize;
    let mut entries_seen = 0usize;
    let mut files_read = 0usize;
    while let Some((dir, depth)) = queue.pop_front() {
        if depth > 16 {
            return Err(
                "Untrusted repository legacy remotes/ directory exceeds maximum safe depth (16)"
                    .to_string(),
            );
        }
        dirs_visited += 1;
        if dirs_visited > MAX_LEGACY_REMOTE_DIRS {
            return Err(format!(
                "Untrusted repository legacy remotes/ directory exceeds maximum safe directory count ({MAX_LEGACY_REMOTE_DIRS})"
            ));
        }
        if is_forbidden_magic_include_path("", &dir) {
            return Err(format!(
                "Untrusted repository legacy remotes directory '{}' resolves through forbidden procfs/fd path",
                dir.display()
            ));
        }
        if let Ok(canon) = dir.canonicalize()
            && ((canon.starts_with("/dev") && !canon.starts_with("/dev/shm"))
                || canon.starts_with("/proc")
                || canon.starts_with("/sys"))
        {
            return Err(format!(
                "Untrusted repository legacy remotes directory '{}' resolves into forbidden device/procfs root '{}'",
                dir.display(),
                canon.display()
            ));
        }
        let entries = std::fs::read_dir(&dir).map_err(|e| {
            format!(
                "Failed to read repository legacy remotes directory '{}': {e}",
                dir.display()
            )
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                format!(
                    "Failed to read repository legacy remotes entry under '{}': {e}",
                    dir.display()
                )
            })?;
            entries_seen += 1;
            if entries_seen > MAX_LEGACY_REMOTE_ENTRIES {
                return Err(format!(
                    "Untrusted repository legacy remotes/ directory exceeds maximum safe entry count ({MAX_LEGACY_REMOTE_ENTRIES})"
                ));
            }
            let ep = entry.path();
            verify_regular_git_metadata_file(&ep, Some(MAX_CONFIG_FILE_BYTES))?;
            let Ok(meta) = std::fs::metadata(&ep) else {
                continue;
            };
            if meta.is_dir() {
                #[cfg(unix)]
                let is_new_dir = {
                    use std::os::unix::fs::MetadataExt as _;
                    visited_dirs.insert((meta.dev(), meta.ino()))
                };
                #[cfg(not(unix))]
                let is_new_dir = visited_dirs.insert(
                    ep.canonicalize()
                        .unwrap_or_else(|_| normalize_lexical_path(&ep)),
                );
                if is_new_dir {
                    queue.push_back((ep, depth + 1));
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            files_read += 1;
            if files_read > MAX_LEGACY_REMOTE_FILES {
                return Err(format!(
                    "Untrusted repository legacy remotes/ directory exceeds maximum safe file count ({MAX_LEGACY_REMOTE_FILES})"
                ));
            }
            let Ok(file) = open_readonly_nonblocking(&ep) else {
                continue;
            };
            let mut raw = Vec::new();
            if file
                .take(MAX_CONFIG_FILE_BYTES + 1)
                .read_to_end(&mut raw)
                .is_err()
            {
                continue;
            }
            if raw.len() as u64 > MAX_CONFIG_FILE_BYTES {
                return Err(format!(
                    "Repository legacy remote file '{}' exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)",
                    ep.display()
                ));
            }
            for line in raw.split(|&b| b == b'\n') {
                let trimmed = trim_git_config_ws_bytes(line);
                let refspec = if trimmed.len() >= 5
                    && (trimmed[..5].eq_ignore_ascii_case(b"pull:")
                        || trimmed[..5].eq_ignore_ascii_case(b"push:"))
                {
                    Some(trim_git_config_ws_bytes(&trimmed[5..]))
                } else {
                    None
                };
                if let Some(spec) = refspec {
                    verify_config_refspec_bytes_nonblocking(spec, git_dir, common_dir)?;
                    if let Some(out) = out_specs.as_deref_mut()
                        && !spec.is_empty()
                    {
                        out.push(spec.to_vec());
                    }
                }
            }
        }
    }
    Ok(())
}

struct WildcardRefspec {
    lhs_pre: Vec<u8>,
    lhs_suf: Vec<u8>,
    rhs_pre: Vec<u8>,
    rhs_suf: Vec<u8>,
}

fn parse_refspec_wildcards_and_seeds(
    raw_val: &[u8],
    wildcards: &mut Vec<WildcardRefspec>,
    concrete_seeds: &mut Vec<Vec<u8>>,
) {
    fn strip_prefix_ops(mut s: &[u8]) -> &[u8] {
        while let Some(&b) = s.first() {
            if b == b'+' || b == b'^' {
                s = &s[1..];
            } else {
                break;
            }
        }
        s
    }

    let before_nul = raw_val.split(|&b| b == 0).next().unwrap_or(raw_val);
    let val = trim_git_config_ws_bytes(before_nul);
    if val.is_empty() {
        return;
    }
    let mut push_seed = |s: &[u8]| {
        let mut cleaned = s;
        while cleaned.last() == Some(&b'/') {
            cleaned = &cleaned[..cleaned.len() - 1];
        }
        if !cleaned.is_empty()
            && !cleaned.contains(&b'*')
            && !concrete_seeds.iter().any(|existing| existing == cleaned)
        {
            concrete_seeds.push(cleaned.to_vec());
        }
    };

    if let Some(colon) = val.iter().position(|&b| b == b':') {
        let lhs = strip_prefix_ops(&val[..colon]);
        let rhs = strip_prefix_ops(&val[colon + 1..]);
        if let Some(l_star) = lhs.iter().position(|&b| b == b'*')
            && let Some(r_star) = rhs.iter().position(|&b| b == b'*')
        {
            let lhs_suf = &lhs[l_star + 1..];
            let rhs_suf = &rhs[r_star + 1..];
            if !lhs_suf.contains(&b'*') && !rhs_suf.contains(&b'*') {
                wildcards.push(WildcardRefspec {
                    lhs_pre: lhs[..l_star].to_vec(),
                    lhs_suf: lhs_suf.to_vec(),
                    rhs_pre: rhs[..r_star].to_vec(),
                    rhs_suf: rhs_suf.to_vec(),
                });
            }
        } else {
            push_seed(lhs);
            push_seed(rhs);
        }
    } else {
        push_seed(strip_prefix_ops(val));
    }
}

fn map_seed_through_wildcard(rs: &WildcardRefspec, seed: &[u8]) -> Option<Vec<u8>> {
    if seed.len() < rs.lhs_pre.len() + rs.lhs_suf.len()
        || !seed.starts_with(&rs.lhs_pre)
        || !seed.ends_with(&rs.lhs_suf)
    {
        return None;
    }
    let cap = &seed[rs.lhs_pre.len()..seed.len() - rs.lhs_suf.len()];
    let mut mapped = Vec::with_capacity(rs.rhs_pre.len() + cap.len() + rs.rhs_suf.len());
    mapped.extend_from_slice(&rs.rhs_pre);
    mapped.extend_from_slice(cap);
    mapped.extend_from_slice(&rs.rhs_suf);
    while mapped.last() == Some(&b'/') {
        mapped.pop();
    }
    (!mapped.is_empty()).then_some(mapped)
}

/// Collects bounded loose `refs/heads/**` ref names (up to `MAX_LOOSE_HEAD_SEEDS`), returning
/// `true` if the cap was exceeded so non-`refs/` wildcard refspecs can fail closed.
fn collect_loose_head_seeds_bounded(
    git_dir: &Path,
    common_dir: &Path,
    out: &mut Vec<Vec<u8>>,
) -> bool {
    const MAX_LOOSE_HEAD_SEEDS: usize = 4_096;
    const MAX_LOOSE_HEAD_DEPTH: usize = 32;

    let mut roots = vec![common_dir.join("refs/heads")];
    if git_dir != common_dir {
        roots.push(git_dir.join("refs/heads"));
    }
    let mut visited_dirs: std::collections::HashSet<DirVisitKey> = std::collections::HashSet::new();
    let mut seen_refs: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    let mut queue: std::collections::VecDeque<(PathBuf, Vec<u8>, usize)> =
        std::collections::VecDeque::new();

    for root in expand_with_precomposed_paths(&roots) {
        if let Some(k) = dir_visit_key(&root)
            && visited_dirs.insert(k)
        {
            queue.push_back((root, b"refs/heads".to_vec(), 0));
        }
    }

    while let Some((dir, prefix, depth)) = queue.pop_front() {
        if depth > MAX_LOOSE_HEAD_DEPTH {
            return true;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let fname = entry.file_name();
            #[cfg(unix)]
            let name_bytes = {
                use std::os::unix::ffi::OsStrExt as _;
                fname.as_bytes()
            };
            #[cfg(not(unix))]
            let name_str = fname.to_string_lossy();
            #[cfg(not(unix))]
            let name_bytes = name_str.as_bytes();

            let mut full_ref = Vec::with_capacity(prefix.len() + 1 + name_bytes.len());
            full_ref.extend_from_slice(&prefix);
            full_ref.push(b'/');
            full_ref.extend_from_slice(name_bytes);

            let ep = entry.path();
            if ep.is_dir() {
                if let Some(k) = dir_visit_key(&ep)
                    && visited_dirs.insert(k)
                {
                    queue.push_back((ep, full_ref, depth + 1));
                }
            } else if seen_refs.insert(full_ref.clone()) {
                if out.len() >= MAX_LOOSE_HEAD_SEEDS {
                    return true;
                }
                out.push(full_ref);
            }
        }
    }
    false
}

/// Validates every configured ref/refspec value AND every concrete target produced by applying
/// wildcard refspecs (from `.git/config` and legacy `.git/remotes/*`) to known branch/ref seeds
/// (`targets`, `HEAD` symref, `extra_branch_seeds`, and bounded loose `refs/heads/**`), closing
/// wildcard exemptions for `objects/`, `modules/`, and `lfs/`.
pub(super) fn verify_config_refspec_targets_nonblocking<I, S>(
    targets: I,
    extra_branch_seeds: &[Vec<u8>],
    git_dir: &Path,
    common_dir: &Path,
) -> std::result::Result<(), String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    const MAX_SECOND_HOP_SEEDS: usize = 512;

    let mut raw_specs: Vec<Vec<u8>> = Vec::new();
    for target in targets {
        let target_str = target.as_ref();
        verify_config_refspec_value_nonblocking(target_str, git_dir, common_dir)?;
        raw_specs.push(latin1_to_bytes(target_str));
    }
    verify_legacy_remotes_dir_refspecs_inner(
        common_dir,
        git_dir,
        common_dir,
        Some(&mut raw_specs),
    )?;
    if git_dir != common_dir {
        verify_legacy_remotes_dir_refspecs_inner(
            git_dir,
            git_dir,
            common_dir,
            Some(&mut raw_specs),
        )?;
    }

    let mut wildcards: Vec<WildcardRefspec> = Vec::new();
    let mut priority_seeds: Vec<Vec<u8>> = Vec::new();
    for spec in &raw_specs {
        parse_refspec_wildcards_and_seeds(spec, &mut wildcards, &mut priority_seeds);
    }
    if wildcards.is_empty() {
        return Ok(());
    }

    // Add extra caller-supplied branch seeds (e.g. `<branch>` prefix before `@{u}` / `@{push}`).
    for seed in extra_branch_seeds {
        if !seed.is_empty() && !priority_seeds.iter().any(|s| s == seed) {
            priority_seeds.push(seed.clone());
        }
    }

    // Add `HEAD` symref target (both `ref:` text files and legacy `HEAD -> refs/...` symlinks).
    let head_path = git_dir.join("HEAD");
    if let Ok(lmeta) = std::fs::symlink_metadata(&head_path) {
        if lmeta.file_type().is_symlink()
            && let Ok(link_target) = std::fs::read_link(&head_path)
        {
            #[cfg(unix)]
            let link_bytes = {
                use std::os::unix::ffi::OsStrExt as _;
                link_target.as_os_str().as_bytes().to_vec()
            };
            #[cfg(not(unix))]
            let link_bytes = link_target.to_string_lossy().as_bytes().to_vec();
            if link_bytes.starts_with(b"refs/") && !priority_seeds.contains(&link_bytes) {
                priority_seeds.push(link_bytes);
            }
        }
        if let Some(head_target) = read_symref_target_if_symref(&head_path)?
            && !head_target.is_empty()
            && !priority_seeds.contains(&head_target)
        {
            priority_seeds.push(head_target);
        }
    }

    let has_non_refs_wildcard = wildcards.iter().any(|rs| !rs.rhs_pre.starts_with(b"refs/"));
    let mut loose_head_seeds: Vec<Vec<u8>> = Vec::new();
    let loose_cap_exceeded =
        collect_loose_head_seeds_bounded(git_dir, common_dir, &mut loose_head_seeds);
    if loose_cap_exceeded && has_non_refs_wildcard {
        return Err(
            "Untrusted repository with non-refs wildcard refspec exceeds maximum safe loose branch count (4096)"
                .to_string(),
        );
    }

    let mut checked_mapped: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    let mut second_hop_seeds: Vec<Vec<u8>> = Vec::new();
    let mut apply_seed = |seed: &[u8],
                          is_priority: bool,
                          collect_next_hop: bool,
                          next_hop_out: &mut Vec<Vec<u8>>|
     -> std::result::Result<(), String> {
        let mut seed_forms: Vec<Vec<u8>> = Vec::with_capacity(2);
        seed_forms.push(seed.to_vec());
        if !seed.starts_with(b"refs/") {
            let mut full = Vec::with_capacity(b"refs/heads/".len() + seed.len());
            full.extend_from_slice(b"refs/heads/");
            full.extend_from_slice(seed);
            seed_forms.push(full);
        }
        for form in &seed_forms {
            for rs in &wildcards {
                if let Some(mapped) = map_seed_through_wildcard(rs, form) {
                    if collect_next_hop
                        && next_hop_out.len() < MAX_SECOND_HOP_SEEDS
                        && !next_hop_out.contains(&mapped)
                    {
                        next_hop_out.push(mapped.clone());
                    }
                    if !checked_mapped.insert(mapped.clone()) {
                        continue;
                    }
                    let must_verify = if is_priority || !mapped.starts_with(b"refs/") {
                        true
                    } else {
                        let rel = raw_bytes_to_path_buf(&mapped);
                        [common_dir, git_dir].iter().any(|base| {
                            base.join(&rel).symlink_metadata().is_ok()
                                || base.join("logs").join(&rel).symlink_metadata().is_ok()
                        })
                    };
                    if must_verify {
                        verify_symref_targets_nonblocking(vec![mapped], git_dir, common_dir)?;
                    }
                }
            }
        }
        Ok(())
    };

    let want_second_hop = wildcards.len() > 1;
    for seed in &priority_seeds {
        apply_seed(seed, true, want_second_hop, &mut second_hop_seeds)?;
    }
    for seed in &loose_head_seeds {
        apply_seed(seed, false, want_second_hop, &mut second_hop_seeds)?;
    }
    let mut ignored = Vec::new();
    for seed in &second_hop_seeds {
        apply_seed(seed, true, false, &mut ignored)?;
    }
    Ok(())
}

/// Strips Git revision suffixes (`~`, `^`, `:`, and `@{`), preserving bare `@` characters
/// embedded inside valid reference names (e.g., `hooks/a@b^0` -> `hooks/a@b`).
pub(super) fn strip_revspec_suffix(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut cut = bytes.len();
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(b, b'~' | b'^' | b':') || (b == b'@' && bytes.get(i + 1) == Some(&b'{')) {
            cut = i;
            break;
        }
    }
    &s[..cut]
}

/// Matches `gix-revision-0.53.0/src/spec/parse/function.rs:419-453`: cuts at `~`, `^`, `:`, or
/// `@` whenever the next byte is `{`, `~`, `^`, `:`, or `.` (excluding `@..`).
pub(super) fn strip_gix_revspec_suffix(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut cut = bytes.len();
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(b, b'~' | b'^' | b':') {
            cut = i;
            break;
        }
        if b == b'@'
            && let Some(&next) = bytes.get(i + 1)
            && (matches!(next, b'{' | b'~' | b'^' | b':')
                || (next == b'.' && bytes.get(i + 2) != Some(&b'.')))
        {
            cut = i;
            break;
        }
    }
    &s[..cut]
}

/// Validates a single user-supplied ref or revision specification (`rev_spec`) against
/// `git_dir` and `common_dir` before in-process `gix` or CLI lookup (`resolve_revision` /
/// `read_reflog`), covering `^`-prefixed exclusions, direct `.git/<name>` probes, DWIM paths,
/// `logs/` paths, ref names containing `@` (including `gix-revision` `@`+separator cuts),
/// `@{-N}` checkout history targets, and `@{u}`/`@{push}` config & legacy `remotes/` targets.
pub(crate) fn verify_single_ref_spec_nonblocking(
    git_dir: &Path,
    common_dir: &Path,
    rev_spec: &str,
) -> Result<()> {
    let mut candidates: Vec<Vec<u8>> = Vec::with_capacity(6);
    let mut push_candidate = |s: &str| {
        let trimmed = s.trim().trim_start_matches('^');
        let trimmed = if trimmed == "@" { "HEAD" } else { trimmed };
        if !trimmed.is_empty()
            && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
            && !trimmed.starts_with('/')
            && !trimmed.contains('\\')
            && !trimmed.split('/').any(|seg| seg == "." || seg == "..")
        {
            let b = trimmed.as_bytes().to_vec();
            if !candidates.contains(&b) {
                candidates.push(b);
            }
        }
    };
    push_candidate(rev_spec);
    for part in rev_spec.split("..") {
        let part = part
            .strip_prefix('.')
            .unwrap_or(part)
            .trim_start_matches('^');
        push_candidate(strip_revspec_suffix(part));
        push_candidate(strip_gix_revspec_suffix(part));
        // Also probe every prefix before `@` to cover multi-`@` ref names followed by
        // `gix-revision` separators (e.g. `hooks/a@b@.x` -> `hooks/a@b` and `hooks/a`).
        for (at_pos, ch) in part.char_indices() {
            if ch == '@' && at_pos > 0 {
                push_candidate(&part[..at_pos]);
            }
        }
    }
    for cand in candidates {
        verify_symref_targets_nonblocking(vec![cand], git_dir, common_dir)
            .map_err(TigError::Security)?;
    }
    if rev_spec.contains("@{") {
        verify_head_reflog_checkout_targets_nonblocking(git_dir, common_dir)
            .map_err(TigError::Security)?;
        let mut scanner = ConfigSanitizationScanner::default();
        if common_dir != git_dir {
            scanner.scan_git_dir(common_dir, git_dir, true, false);
        }
        scanner.scan_git_dir(git_dir, git_dir, common_dir == git_dir, false);
        if let Some(msg) = scanner.security_error {
            return Err(TigError::Security(msg));
        }
        if scanner.override_budget_exceeded {
            return Err(TigError::Security(format!(
                "Repository configuration exceeds maximum safe Git config override cap ({MAX_GIT_CONFIG_OVERRIDES})"
            )));
        }
        let mut extra_branch_seeds: Vec<Vec<u8>> = Vec::new();
        for part in rev_spec.split("..") {
            let part = part
                .strip_prefix('.')
                .unwrap_or(part)
                .trim_start_matches('^');
            if let Some(at_pos) = part.find("@{") {
                let prefix = part[..at_pos].trim();
                if !prefix.is_empty() {
                    let b = prefix.as_bytes().to_vec();
                    if !extra_branch_seeds.contains(&b) {
                        extra_branch_seeds.push(b);
                    }
                }
            }
        }
        verify_config_refspec_targets_nonblocking(
            &scanner.config_ref_targets,
            &extra_branch_seeds,
            git_dir,
            common_dir,
        )
        .map_err(TigError::Security)?;
    }
    Ok(())
}

#[cfg(unix)]
pub(super) type DirVisitKey = (u64, u64);
#[cfg(not(unix))]
pub(super) type DirVisitKey = PathBuf;

/// Returns a canonical directory identity key (`(dev, ino)` on Unix, canonical path elsewhere)
/// for pre-enqueue BFS cycle deduplication.
pub(super) fn dir_visit_key(path: &Path) -> Option<DirVisitKey> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(path)
            .ok()
            .filter(std::fs::Metadata::is_dir)
            .map(|m| (m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        std::fs::metadata(path)
            .ok()
            .filter(std::fs::Metadata::is_dir)
            .map(|_| {
                path.canonicalize()
                    .unwrap_or_else(|_| normalize_lexical_path(path))
            })
    }
}

/// Recursively validates every file under a Git metadata tree (`refs/`, `logs/`, `tags/`,
/// `heads/`, `remotes/`), failing closed on unreadable/`chmod 0111` directories, FIFOs/devices,
/// procfs/fd symlinks, oversized files, excessive depth/count, and (when `follow_symrefs` is
/// set) unsafe `ref: <target>` or legacy `refs/...` symlink chains.
pub(super) fn verify_git_tree_files_nonblocking(
    root: &Path,
    label: &str,
    max_file_bytes: u64,
    follow_symrefs: Option<(&Path, &Path)>,
    mut watched_out: Option<WatchedPreReads<'_>>,
) -> std::result::Result<(), String> {
    const MAX_META_TREE_DIRS: usize = 4_096;
    const MAX_META_TREE_FILES: usize = 65_536;
    const MAX_META_TREE_ENTRIES: usize = 65_536;
    const MAX_META_TREE_DEPTH: usize = 32;

    let lmeta = match std::fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "Failed to inspect repository {label} root '{}': {e}",
                root.display()
            ));
        }
    };
    if is_forbidden_magic_include_path("", root) {
        return Err(format!(
            "Untrusted repository {label} root '{}' resolves through forbidden procfs/fd path",
            root.display()
        ));
    }
    if lmeta.is_symlink() {
        match std::fs::metadata(root) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return verify_regular_git_metadata_file(root, Some(max_file_bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(format!(
                    "Failed to resolve repository {label} symlink '{}': {e}",
                    root.display()
                ));
            }
        }
    } else if !lmeta.is_dir() {
        return verify_regular_git_metadata_file(root, Some(max_file_bytes));
    }

    let mut visited_dirs: std::collections::HashSet<DirVisitKey> = std::collections::HashSet::new();
    if let Some(root_key) = dir_visit_key(root) {
        visited_dirs.insert(root_key);
    }

    let mut queue: std::collections::VecDeque<(PathBuf, usize)> = std::collections::VecDeque::new();
    queue.push_back((root.to_path_buf(), 0));
    let mut dirs_visited = 0usize;
    let mut entries_seen = 0usize;
    let mut files_checked = 0usize;

    while let Some((dir, depth)) = queue.pop_front() {
        if depth > MAX_META_TREE_DEPTH {
            return Err(format!(
                "Untrusted repository {label} directory depth exceeds maximum safe limit ({MAX_META_TREE_DEPTH})"
            ));
        }
        match std::fs::metadata(&dir) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "Failed to inspect repository {label} directory '{}': {e}",
                    dir.display()
                ));
            }
        }
        dirs_visited += 1;
        if dirs_visited > MAX_META_TREE_DIRS {
            return Err(format!(
                "Untrusted repository {label} directory count exceeds maximum safe limit ({MAX_META_TREE_DIRS})"
            ));
        }
        if let Some((ref mut w, ref mut pr)) = watched_out {
            record_metadata_pre_read(dir.clone(), w, pr);
        }
        let entries = std::fs::read_dir(&dir).map_err(|e| {
            format!(
                "Failed to read repository {label} directory '{}' (possible chmod 0111 evasion): {e}",
                dir.display()
            )
        })?;
        for entry_res in entries {
            entries_seen += 1;
            if entries_seen > MAX_META_TREE_ENTRIES {
                return Err(format!(
                    "Untrusted repository {label} entry count exceeds maximum safe limit ({MAX_META_TREE_ENTRIES})"
                ));
            }
            let entry = entry_res.map_err(|e| {
                format!(
                    "Failed to read repository {label} entry under '{}': {e}",
                    dir.display()
                )
            })?;
            let ep = entry.path();
            if is_forbidden_magic_include_path("", &ep) {
                return Err(format!(
                    "Untrusted repository {label} path '{}' resolves through forbidden procfs/fd path",
                    ep.display()
                ));
            }
            let entry_lmeta = std::fs::symlink_metadata(&ep).map_err(|e| {
                format!(
                    "Failed to inspect repository {label} entry '{}': {e}",
                    ep.display()
                )
            })?;
            if entry_lmeta.is_symlink() {
                match std::fs::metadata(&ep) {
                    Ok(tmeta) if tmeta.is_dir() => {
                        if let Some(k) = dir_visit_key(&ep)
                            && visited_dirs.insert(k)
                        {
                            queue.push_back((ep, depth + 1));
                        }
                    }
                    Ok(tmeta) => {
                        files_checked += 1;
                        if files_checked > MAX_META_TREE_FILES {
                            return Err(format!(
                                "Untrusted repository {label} file count exceeds maximum safe limit ({MAX_META_TREE_FILES})"
                            ));
                        }
                        verify_regular_git_metadata_file(&ep, Some(max_file_bytes))?;
                        if tmeta.is_file()
                            && let Some((gd, cd)) = follow_symrefs
                            && let Some(sym_target) = read_symref_target_if_symref(&ep)?
                        {
                            verify_symref_targets_nonblocking(vec![sym_target], gd, cd)?;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if let Some((gd, cd)) = follow_symrefs
                            && let Ok(link_target) = std::fs::read_link(&ep)
                        {
                            #[cfg(unix)]
                            let link_bytes = {
                                use std::os::unix::ffi::OsStrExt as _;
                                link_target.as_os_str().as_bytes().to_vec()
                            };
                            #[cfg(not(unix))]
                            let link_bytes = link_target.to_string_lossy().as_bytes().to_vec();
                            if link_bytes.starts_with(b"refs/") {
                                verify_symref_targets_nonblocking(vec![link_bytes], gd, cd)?;
                            }
                        }
                    }
                    Err(e) => {
                        return Err(format!(
                            "Failed to inspect repository {label} symlink target '{}': {e}",
                            ep.display()
                        ));
                    }
                }
            } else if entry_lmeta.is_dir() {
                if let Some(k) = dir_visit_key(&ep)
                    && visited_dirs.insert(k)
                {
                    queue.push_back((ep, depth + 1));
                }
            } else {
                files_checked += 1;
                if files_checked > MAX_META_TREE_FILES {
                    return Err(format!(
                        "Untrusted repository {label} file count exceeds maximum safe limit ({MAX_META_TREE_FILES})"
                    ));
                }
                if !(entry_lmeta.is_file() && entry_lmeta.len() <= max_file_bytes) {
                    verify_regular_git_metadata_file(&ep, Some(max_file_bytes))?;
                }
                if let Some((gd, cd)) = follow_symrefs
                    && let Some(sym_target) = read_symref_target_if_symref(&ep)?
                {
                    verify_symref_targets_nonblocking(vec![sym_target], gd, cd)?;
                }
            }
        }
    }
    Ok(())
}

/// Validates top-level pseudorefs/files, `refs/**`, `logs/**`, DWIM `tags/`/`heads/`/`remotes/`,
/// and (when `scan_worktrees` is `true`) linked `worktrees/<wt>/**` under a Git metadata
/// directory, failing closed on FIFOs, devices, procfs/fd symlinks, oversized files,
/// unreadable/`chmod 0111` directories, or unsafe symref chains.
pub(super) fn verify_git_refs_and_logs_for_dir_nonblocking(
    base: &Path,
    common_dir: &Path,
    scan_worktrees: bool,
    mut watched_out: Option<WatchedPreReads<'_>>,
) -> std::result::Result<(), String> {
    const MAX_INDEX_OR_TABLE_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_PACKED_REFS_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_WORKTREE_ENTRIES: usize = 256;

    match std::fs::symlink_metadata(base) {
        Ok(m)
            if m.is_dir()
                || (m.is_symlink() && std::fs::metadata(base).is_ok_and(|t| t.is_dir())) => {}
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "Failed to inspect git directory '{}': {e}",
                base.display()
            ));
        }
    }

    let entries = std::fs::read_dir(base).map_err(|e| {
        format!(
            "Failed to read git directory '{}' for ref/metadata validation: {e}",
            base.display()
        )
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            format!(
                "Failed to read git directory entry under '{}': {e}",
                base.display()
            )
        })?;
        let fname = entry.file_name();
        let ep = entry.path();
        if is_forbidden_magic_include_path("", &ep) {
            return Err(format!(
                "Untrusted repository metadata path '{}' resolves through forbidden procfs/fd path",
                ep.display()
            ));
        }
        let Ok(lmeta) = std::fs::symlink_metadata(&ep) else {
            continue;
        };
        if lmeta.is_dir() {
            continue;
        }
        if lmeta.is_symlink() && std::fs::metadata(&ep).is_ok_and(|m| m.is_dir()) {
            if let Ok(canon) = ep.canonicalize()
                && ((canon.starts_with("/dev") && !canon.starts_with("/dev/shm"))
                    || canon.starts_with("/proc")
                    || canon.starts_with("/sys"))
            {
                return Err(format!(
                    "Untrusted repository directory symlink '{}' targets forbidden device/procfs root '{}'",
                    ep.display(),
                    canon.display()
                ));
            }
            continue;
        }
        if is_git_fsmonitor_ipc_socket(&fname, lmeta.file_type()) {
            continue;
        }
        if os_starts_with_ignore_ascii_case(&fname, "sharedindex.")
            || os_eq_ignore_ascii_case(&fname, "index")
        {
            verify_regular_git_metadata_file(&ep, Some(MAX_INDEX_OR_TABLE_BYTES))?;
        } else if os_eq_ignore_ascii_case(&fname, "packed-refs")
            || os_eq_ignore_ascii_case(&fname, "shallow")
        {
            verify_regular_git_metadata_file(&ep, Some(MAX_PACKED_REFS_BYTES))?;
        } else if is_git_root_ref_name(&fname) {
            verify_regular_git_metadata_file(&ep, Some(MAX_PACKED_REFS_BYTES))?;
            if let Some(sym_target) = read_symref_target_if_symref(&ep)? {
                verify_symref_targets_nonblocking(vec![sym_target], base, common_dir)?;
            }
        } else {
            verify_regular_git_metadata_file(&ep, None)?;
        }
    }

    for (subdir, max_bytes, follow) in [
        ("refs", MAX_CONFIG_FILE_BYTES, Some((base, common_dir))),
        ("logs", MAX_PACKED_REFS_BYTES, None),
        ("tags", MAX_CONFIG_FILE_BYTES, Some((base, common_dir))),
        ("heads", MAX_CONFIG_FILE_BYTES, Some((base, common_dir))),
        ("remotes", MAX_CONFIG_FILE_BYTES, Some((base, common_dir))),
        ("branches", MAX_CONFIG_FILE_BYTES, Some((base, common_dir))),
    ] {
        let sub_path = base.join(subdir);
        if let Some((ref mut w, ref mut pr)) = watched_out {
            verify_git_tree_files_nonblocking(&sub_path, subdir, max_bytes, follow, Some((w, pr)))?;
        } else {
            verify_git_tree_files_nonblocking(&sub_path, subdir, max_bytes, follow, None)?;
        }
    }
    verify_legacy_remotes_dir_refspecs_nonblocking(base, base, common_dir)?;

    if scan_worktrees {
        let wt_dir = base.join("worktrees");
        match std::fs::symlink_metadata(&wt_dir) {
            Ok(m)
                if m.is_dir()
                    || (m.is_symlink() && std::fs::metadata(&wt_dir).is_ok_and(|t| t.is_dir())) =>
            {
                if is_forbidden_magic_include_path("", &wt_dir) {
                    return Err(format!(
                        "Untrusted repository worktrees directory '{}' resolves through forbidden procfs/fd path",
                        wt_dir.display()
                    ));
                }
                let wt_entries = std::fs::read_dir(&wt_dir).map_err(|e| {
                    format!(
                        "Failed to read repository worktrees directory '{}' (possible chmod 0111 evasion): {e}",
                        wt_dir.display()
                    )
                })?;
                let mut count = 0usize;
                for wt_res in wt_entries {
                    count += 1;
                    if count > MAX_WORKTREE_ENTRIES {
                        return Err(format!(
                            "Untrusted repository worktrees directory exceeds maximum safe entry count ({MAX_WORKTREE_ENTRIES})"
                        ));
                    }
                    let wt_entry = wt_res.map_err(|e| {
                        format!(
                            "Failed to read repository worktrees entry under '{}': {e}",
                            wt_dir.display()
                        )
                    })?;
                    let wt_ep = wt_entry.path();
                    if is_forbidden_magic_include_path("", &wt_ep) {
                        return Err(format!(
                            "Untrusted repository worktree entry '{}' resolves through forbidden procfs/fd path",
                            wt_ep.display()
                        ));
                    }
                    let wt_lmeta = std::fs::symlink_metadata(&wt_ep).map_err(|e| {
                        format!(
                            "Failed to inspect repository worktree entry '{}': {e}",
                            wt_ep.display()
                        )
                    })?;
                    if wt_lmeta.is_dir()
                        || (wt_lmeta.is_symlink()
                            && std::fs::metadata(&wt_ep).is_ok_and(|t| t.is_dir()))
                    {
                        if let Some((ref mut w, ref mut pr)) = watched_out {
                            verify_git_refs_and_logs_for_dir_nonblocking(
                                &wt_ep,
                                common_dir,
                                false,
                                Some((w, pr)),
                            )?;
                        } else {
                            verify_git_refs_and_logs_for_dir_nonblocking(
                                &wt_ep, common_dir, false, None,
                            )?;
                        }
                    } else {
                        verify_regular_git_metadata_file(&wt_ep, Some(MAX_PACKED_REFS_BYTES))?;
                    }
                }
            }
            Ok(_) => {
                verify_regular_git_metadata_file(&wt_dir, Some(MAX_PACKED_REFS_BYTES))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "Failed to inspect repository worktrees path '{}': {e}",
                    wt_dir.display()
                ));
            }
        }
    }
    Ok(())
}

/// Validates loose refs, reflogs, linked worktree refs, and root pseudorefs across `git_dir`
/// and `common_dir` (including NFC-precomposed siblings) before in-process `gix` or CLI
/// ref/reflog queries.
pub(crate) fn verify_git_refs_and_logs_nonblocking(
    git_dir: &Path,
    common_dir: &Path,
) -> Result<()> {
    let mut dirs = Vec::with_capacity(2);
    dirs.push(common_dir.to_path_buf());
    if git_dir != common_dir {
        dirs.push(git_dir.to_path_buf());
    }
    for dir in expand_with_precomposed_paths(&dirs) {
        verify_git_refs_and_logs_for_dir_nonblocking(&dir, common_dir, true, None)
            .map_err(TigError::Security)?;
    }
    Ok(())
}

/// Discovers active `.git` metadata directories for `work_dir` and validates their loose refs,
/// reflogs, linked worktree refs, and root pseudorefs non-blockingly before CLI ref/stash queries.
pub(crate) fn verify_work_dir_refs_and_logs_nonblocking(work_dir: &Path) -> Result<()> {
    let mut security_error = None;
    let meta = discover_git_metadata_dirs_with_watched(work_dir, &mut security_error);
    if let Some(msg) = security_error {
        return Err(TigError::Security(msg));
    }
    let common_ref = meta
        .primary_repo_dir
        .as_deref()
        .or_else(|| meta.dirs.first().map(PathBuf::as_path))
        .unwrap_or(work_dir);
    for dir in expand_with_precomposed_paths(&meta.dirs) {
        verify_git_refs_and_logs_for_dir_nonblocking(&dir, common_ref, true, None)
            .map_err(TigError::Security)?;
    }
    Ok(())
}

/// Discovers active `.git` metadata directories for `work_dir` and validates `rev` via
/// [`verify_single_ref_spec_nonblocking`] so direct callers of [`crate::reftable::resolve_rev_via_cli`]
/// cannot be blocked by arbitrary `.git/<path>` or reflog checkout-target FIFOs.
pub(crate) fn verify_work_dir_single_ref_spec_nonblocking(
    work_dir: &Path,
    rev: &str,
) -> Result<()> {
    let mut security_error = None;
    let meta = discover_git_metadata_dirs_with_watched(work_dir, &mut security_error);
    if let Some(msg) = security_error {
        return Err(TigError::Security(msg));
    }
    let common_ref = meta
        .primary_repo_dir
        .as_deref()
        .or_else(|| meta.dirs.first().map(PathBuf::as_path));
    if let Some(common_dir) = common_ref {
        for dir in expand_with_precomposed_paths(&meta.dirs) {
            verify_single_ref_spec_nonblocking(&dir, common_dir, rev)?;
        }
    }
    Ok(())
}

/// Validates a repository's loose `HEAD` commit object and root `HEAD^{tree}` object
/// non-blockingly so immediate `GitEngine` operations (`load_status`, `stream_commits`) cannot
/// hang on a planted loose object FIFO or inflate an oversized commit/tree header.
///
/// When `HEAD`'s resolved OID lives inside an already-validated `.pack` file (no loose object
/// file on disk), skips opening the pack `.idx` during discovery so commit-graph startup on
/// multi-gigabyte repositories stays zero-mmap; `scan_status_gix` and `revwalk` still perform
/// full per-OID loose-object validation before touching `HEAD^{tree}` or individual commits.
pub(crate) fn verify_repo_head_objects_nonblocking(
    repo: &gix::Repository,
    git_dir: &Path,
    common_dir: &Path,
) -> Result<()> {
    const MAX_TREE_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
    let obj_dirs = verify_objects_and_alternates_nonblocking(git_dir, common_dir)
        .map_err(TigError::Security)?;
    let raw_oid = match resolve_head_raw_oid_nonblocking(repo) {
        Ok(Some(oid)) => oid,
        Err(e @ TigError::Security(_)) => return Err(e),
        Ok(None) | Err(_) => return Ok(()),
    };
    verify_loose_object_nonblocking(&obj_dirs, raw_oid).map_err(TigError::Security)?;
    if !has_loose_object(&obj_dirs, raw_oid) {
        return Ok(());
    }
    let commit_oid = match resolve_head_commit_oid_nonblocking(repo, &obj_dirs) {
        Ok(Some(oid)) => oid,
        Err(e @ TigError::Security(_)) => return Err(e),
        Ok(None) | Err(_) => return Ok(()),
    };
    if let Ok(commit) = repo.find_commit(commit_oid)
        && let Ok(tree_id) = commit.tree_id()
    {
        let tree_oid = tree_id.detach();
        verify_loose_object_nonblocking(&obj_dirs, tree_oid).map_err(TigError::Security)?;
        if let Ok(hdr) = repo.find_header(tree_oid)
            && hdr.size() > MAX_TREE_OBJECT_BYTES
        {
            return Err(TigError::Security(format!(
                "Repository HEAD tree object exceeds maximum safe size ({MAX_TREE_OBJECT_BYTES} bytes)"
            )));
        }
    }
    Ok(())
}
