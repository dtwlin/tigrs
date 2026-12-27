// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Non-blocking binary `.git/index` and `sharedindex.*` validation, extension guards, and C-config helpers.

use super::git_discovery::{
    is_git_config_ws, resolve_commondir, trim_git_config_ws, verify_git_dir_metadata_nonblocking,
};
use super::io_helpers::{
    ConfigReadOutcome, bytes_to_latin1, encode_hex_lower, expand_with_precomposed_paths,
    open_readonly_nonblocking, os_starts_with_ignore_ascii_case, read_raw_bytes_checked,
    verify_regular_git_metadata_file,
};
use super::paths::normalize_lexical_path;
use super::refs_and_objects::verify_objects_and_alternates_nonblocking;
use super::tree_dag::{
    TreeDagMemo, open_hardened_fallback_odb, verify_sha256_trees_dag_bounded_nonblocking,
    verify_tree_diff_dag_bounded_with_odb,
};
use std::path::{Path, PathBuf};
use tigrs_core::error::{Result, TigError};

/// Decodes Git's big-endian MSB-continuation varint (`varint.c` / `gix-utils::decode::leb64`),
/// returning `(value, remaining_slice)`.
pub(super) fn decode_git_varint(data: &[u8]) -> Option<(u64, &[u8])> {
    let mut idx = 0usize;
    let first = *data.get(idx)?;
    idx += 1;
    let mut val = u64::from(first & 0x7f);
    let mut b = first;
    while (b & 0x80) != 0 {
        val = val.checked_add(1)?;
        val = val.checked_mul(128)?;
        b = *data.get(idx)?;
        idx += 1;
        val |= u64::from(b & 0x7f);
    }
    Some((val, &data[idx..]))
}

/// Iteratively validates a `TREE` (cache-tree) index extension without recursion, enforcing a
/// strict maximum nesting depth (`MAX_EXT_DEPTH = 256`) and node count so crafted deeply-nested
/// `TREE` payloads cannot overflow the call stack in `gix-index`.
pub(super) fn verify_index_tree_extension_iterative(
    mut data: &[u8],
    hash_len: usize,
) -> std::result::Result<(), String> {
    const MAX_EXT_DEPTH: usize = 256;
    const MAX_TREE_NODES: usize = 500_000;
    const MAX_TREE_ALLOC_BYTES: usize = 64 * 1024 * 1024;
    const APPROX_TREE_NODE_BYTES: usize = 88;

    let mut stack: Vec<usize> = Vec::with_capacity(32);
    stack.push(1);
    let mut nodes_seen = 0usize;
    let mut est_reserve_bytes = APPROX_TREE_NODE_BYTES;

    while let Some(rem) = stack.last_mut() {
        if *rem == 0 {
            stack.pop();
            continue;
        }
        *rem -= 1;
        nodes_seen += 1;
        if nodes_seen > MAX_TREE_NODES {
            return Err(format!(
                "Untrusted repository index TREE extension exceeds maximum safe node count ({MAX_TREE_NODES})"
            ));
        }
        let Some(nul_pos) = data.iter().position(|&b| b == 0) else {
            return Ok(());
        };
        data = &data[nul_pos + 1..];
        let Some(sp_pos) = data.iter().position(|&b| b == b' ') else {
            return Ok(());
        };
        let entry_count_bytes = &data[..sp_pos];
        data = &data[sp_pos + 1..];
        let Ok(entry_count_str) = std::str::from_utf8(entry_count_bytes) else {
            return Ok(());
        };
        let Ok(num_entries) = entry_count_str.parse::<i32>() else {
            return Ok(());
        };
        let Some(line_end) = data.iter().position(|&b| b == b'\n') else {
            return Ok(());
        };
        let subtree_bytes = &data[..line_end];
        data = &data[line_end + 1..];
        let Ok(subtree_str) = std::str::from_utf8(subtree_bytes) else {
            return Ok(());
        };
        let Ok(subtree_count) = subtree_str.parse::<usize>() else {
            return Ok(());
        };
        if num_entries >= 0 {
            if data.len() < hash_len {
                return Ok(());
            }
            data = &data[hash_len..];
        }
        if subtree_count > 0 {
            est_reserve_bytes = est_reserve_bytes
                .saturating_add(subtree_count.saturating_mul(APPROX_TREE_NODE_BYTES));
            if est_reserve_bytes > MAX_TREE_ALLOC_BYTES {
                return Err(format!(
                    "Untrusted repository index TREE extension exceeds maximum safe memory budget ({MAX_TREE_ALLOC_BYTES} bytes)"
                ));
            }
            if stack.len() >= MAX_EXT_DEPTH {
                return Err(format!(
                    "Untrusted repository index TREE extension exceeds maximum safe nesting depth ({MAX_EXT_DEPTH})"
                ));
            }
            stack.push(subtree_count);
        }
    }
    Ok(())
}

/// Iteratively validates an `UNTR` (untracked cache) index extension without recursion, enforcing
/// a strict maximum nesting depth (`MAX_EXT_DEPTH = 256`) and directory-block count so crafted
/// deeply-nested `UNTR` payloads cannot overflow the call stack in `gix-index`.
pub(super) fn verify_index_untr_extension_iterative(
    data: &[u8],
    hash_len: usize,
) -> std::result::Result<(), String> {
    const MAX_EXT_DEPTH: usize = 256;
    const MAX_UNTR_DIRS: usize = 500_000;
    const MAX_UNTR_ALLOC_BYTES: usize = 64 * 1024 * 1024;

    if data.last().is_none_or(|&b| b != 0) {
        return Ok(());
    }
    let Some((ident_len, rest)) = decode_git_varint(data) else {
        return Err(
            "Untrusted repository index UNTR extension contains malformed or overflowing identifier length varint"
                .to_string(),
        );
    };
    let Ok(ident_len) = usize::try_from(ident_len) else {
        return Ok(());
    };
    if rest.len() < ident_len {
        return Ok(());
    }
    let rest = &rest[ident_len..];
    // info_exclude_stat (36) + excludes_file_stat (36) + dir_flags (4) + 2 * hash_len
    let fixed_hdr = 36 + 36 + 4 + 2 * hash_len;
    if rest.len() < fixed_hdr {
        return Ok(());
    }
    let rest = &rest[fixed_hdr..];
    let Some(nul_pos) = rest.iter().position(|&b| b == 0) else {
        return Ok(());
    };
    let rest = &rest[nul_pos + 1..];
    let Some((num_dir_blocks, mut cursor)) = decode_git_varint(rest) else {
        return Err(
            "Untrusted repository index UNTR extension contains malformed or overflowing directory-block count varint"
                .to_string(),
        );
    };
    if num_dir_blocks == 0 {
        return Ok(());
    }
    if num_dir_blocks > MAX_UNTR_DIRS as u64 {
        return Err(format!(
            "Untrusted repository index UNTR extension exceeds maximum safe directory count ({MAX_UNTR_DIRS})"
        ));
    }

    let mut stack: Vec<usize> = Vec::with_capacity(32);
    stack.push(1);
    let mut blocks_seen = 0usize;
    let mut est_alloc_bytes = (num_dir_blocks as usize).saturating_mul(128);
    if est_alloc_bytes > MAX_UNTR_ALLOC_BYTES {
        return Err(format!(
            "Untrusted repository index UNTR extension exceeds maximum safe memory budget ({MAX_UNTR_ALLOC_BYTES} bytes)"
        ));
    }
    while let Some(rem) = stack.last_mut() {
        if *rem == 0 {
            stack.pop();
            continue;
        }
        *rem -= 1;
        blocks_seen += 1;
        if blocks_seen > MAX_UNTR_DIRS {
            return Err(format!(
                "Untrusted repository index UNTR extension exceeds maximum safe directory count ({MAX_UNTR_DIRS})"
            ));
        }
        let Some((num_untracked, r1)) = decode_git_varint(cursor) else {
            return Err(
                "Untrusted repository index UNTR extension contains malformed or overflowing untracked-entry count varint"
                    .to_string(),
            );
        };
        let Some((num_dirs, r2)) = decode_git_varint(r1) else {
            return Err(
                "Untrusted repository index UNTR extension contains malformed or overflowing subdirectory count varint"
                    .to_string(),
            );
        };
        let Some(name_nul) = r2.iter().position(|&b| b == 0) else {
            return Ok(());
        };
        cursor = &r2[name_nul + 1..];
        let Ok(num_untracked) = usize::try_from(num_untracked) else {
            return Ok(());
        };
        let Ok(num_dirs) = usize::try_from(num_dirs) else {
            return Ok(());
        };
        if num_untracked > cursor.len() / 2 || num_dirs > cursor.len() / 2 {
            return Ok(());
        }
        est_alloc_bytes = est_alloc_bytes
            .saturating_add(name_nul)
            .saturating_add(num_untracked.saturating_mul(32))
            .saturating_add(num_dirs.saturating_mul(8));
        if est_alloc_bytes > MAX_UNTR_ALLOC_BYTES {
            return Err(format!(
                "Untrusted repository index UNTR extension exceeds maximum safe memory budget ({MAX_UNTR_ALLOC_BYTES} bytes)"
            ));
        }
        for _ in 0..num_untracked {
            let Some(u_nul) = cursor.iter().position(|&b| b == 0) else {
                return Ok(());
            };
            est_alloc_bytes = est_alloc_bytes.saturating_add(u_nul);
            if est_alloc_bytes > MAX_UNTR_ALLOC_BYTES {
                return Err(format!(
                    "Untrusted repository index UNTR extension exceeds maximum safe memory budget ({MAX_UNTR_ALLOC_BYTES} bytes)"
                ));
            }
            cursor = &cursor[u_nul + 1..];
        }
        if num_dirs > 0 {
            if stack.len() >= MAX_EXT_DEPTH {
                return Err(format!(
                    "Untrusted repository index UNTR extension exceeds maximum safe nesting depth ({MAX_EXT_DEPTH})"
                ));
            }
            stack.push(num_dirs);
        }
    }
    Ok(())
}

/// Iteratively validates a `REUC` (resolve-undo) index extension to bound decoded memory usage
/// (which `gix-index`'s `resolve_undo::decode` does not enforce against `alloc_limit_bytes`).
pub(super) fn verify_index_reuc_extension_iterative(
    mut data: &[u8],
    hash_len: usize,
) -> std::result::Result<(), String> {
    const MAX_REUC_ALLOC_BYTES: usize = 64 * 1024 * 1024;
    const APPROX_RESOLVE_PATH_BYTES: usize = 144;

    let mut est_bytes = 0usize;
    while !data.is_empty() {
        let Some(path_nul) = data.iter().position(|&b| b == 0) else {
            return Ok(());
        };
        est_bytes = est_bytes
            .saturating_add(APPROX_RESOLVE_PATH_BYTES)
            .saturating_add(path_nul);
        if est_bytes > MAX_REUC_ALLOC_BYTES {
            return Err(format!(
                "Untrusted repository index REUC extension exceeds maximum safe memory budget ({MAX_REUC_ALLOC_BYTES} bytes)"
            ));
        }
        data = &data[path_nul + 1..];
        let mut modes = [0u32; 3];
        for mode in &mut modes {
            let Some(m_nul) = data.iter().position(|&b| b == 0) else {
                return Ok(());
            };
            let Ok(m_str) = std::str::from_utf8(&data[..m_nul]) else {
                return Ok(());
            };
            let Ok(m_val) = u32::from_str_radix(m_str, 8) else {
                return Ok(());
            };
            *mode = m_val;
            data = &data[m_nul + 1..];
        }
        for mode in modes {
            if mode == 0 {
                continue;
            }
            if data.len() < hash_len {
                return Ok(());
            }
            data = &data[hash_len..];
        }
    }
    Ok(())
}

/// C-Git-compatible stream tokenizer for `.git/config` files (handles optional UTF-8 BOM,
/// `\r\n` and bare `\r` whitespace, unquoted `#`/`;` comments, inline keys following `[section]`,
/// `[section "sub"]` / `[section.sub]` subsections, backslash line continuations, and `config.c`
/// quoted/escaped value parsing). Invokes `f(section_lower, has_subsection, key_trimmed, val_opt)`.
pub(super) fn for_each_c_config_entry(
    raw: &[u8],
    mut f: impl FnMut(&str, bool, &str, Option<&str>),
) {
    let raw = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    let raw_content = bytes_to_latin1(raw);
    let normalized = raw_content.replace("\r\n", "\n");
    let mut chars = normalized.chars().peekable();
    let mut section = String::new();
    let mut has_sub = false;

    while let Some(&ch) = chars.peek() {
        if is_git_config_ws(ch) {
            chars.next();
            continue;
        }
        if ch == '#' || ch == ';' {
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
            }
            continue;
        }
        if ch == '[' {
            chars.next();
            let mut sec_name = String::new();
            let mut in_quote = false;
            let mut in_dot_sub = false;
            let mut escaped = false;
            has_sub = false;

            while let Some(c) = chars.next() {
                if in_quote {
                    if escaped {
                        escaped = false;
                        continue;
                    }
                    if c == '\\' {
                        escaped = true;
                    } else if c == '"' {
                        in_quote = false;
                    }
                } else if c == '"' {
                    in_quote = true;
                    has_sub = true;
                } else if c == ']' {
                    break;
                } else if !has_sub && c == '.' {
                    in_dot_sub = true;
                    has_sub = true;
                } else if in_dot_sub {
                    // Discard characters belonging to a dot-delimited subsection name.
                } else if c == '\\' {
                    if let Some(&next_c) = chars.peek()
                        && next_c == '\n'
                    {
                        chars.next();
                        continue;
                    }
                    sec_name.push(c);
                } else {
                    sec_name.push(c);
                }
            }
            let sec_trimmed = trim_git_config_ws(sec_name.split('\0').next().unwrap_or(&sec_name));
            section = sec_trimmed.to_ascii_lowercase();
            continue;
        }

        let mut key_buf = String::new();
        let mut saw_equals = false;
        while let Some(&c) = chars.peek() {
            if c == '\\' {
                chars.next();
                if let Some(&next_c) = chars.peek()
                    && next_c == '\n'
                {
                    chars.next();
                    continue;
                }
                key_buf.push('\\');
                continue;
            } else if c == '=' {
                chars.next();
                saw_equals = true;
                break;
            } else if c == '\n' || c == '#' || c == ';' {
                break;
            }
            key_buf.push(c);
            chars.next();
        }

        let mut val_buf = String::new();
        if saw_equals {
            let mut in_quote = false;
            let mut escaped = false;
            let mut pending_spaces = String::new();
            while let Some(&c) = chars.peek() {
                if in_quote {
                    chars.next();
                    if escaped {
                        if c == '\n' {
                            escaped = false;
                            continue;
                        }
                        let decoded = match c {
                            'n' => '\n',
                            't' => '\t',
                            'b' => '\x08',
                            other => other,
                        };
                        val_buf.push(decoded);
                        escaped = false;
                    } else if c == '\\' {
                        escaped = true;
                    } else if c == '"' {
                        in_quote = false;
                    } else {
                        val_buf.push(c);
                    }
                } else if c == '"' {
                    chars.next();
                    if !val_buf.is_empty() {
                        val_buf.push_str(&pending_spaces);
                    }
                    pending_spaces.clear();
                    in_quote = true;
                } else if c == '\\' {
                    chars.next();
                    if let Some(next_c) = chars.next() {
                        if next_c == '\n' {
                            continue;
                        }
                        if !val_buf.is_empty() {
                            val_buf.push_str(&pending_spaces);
                        }
                        pending_spaces.clear();
                        let decoded = match next_c {
                            'n' => '\n',
                            't' => '\t',
                            'b' => '\x08',
                            other => other,
                        };
                        val_buf.push(decoded);
                    }
                } else if c == '\n' || c == '#' || c == ';' {
                    break;
                } else if is_git_config_ws(c) {
                    pending_spaces.push(c);
                    chars.next();
                } else {
                    if !val_buf.is_empty() {
                        val_buf.push_str(&pending_spaces);
                    }
                    pending_spaces.clear();
                    val_buf.push(c);
                    chars.next();
                }
            }
        }

        let key = trim_git_config_ws(key_buf.split('\0').next().unwrap_or(&key_buf));
        if !key.is_empty() {
            f(
                &section,
                has_sub,
                key,
                if saw_equals { Some(&val_buf) } else { None },
            );
        }
    }
}

/// Parses a Git config signed integer using Git's exact `git_parse_signed()` grammar
/// (`strtoimax(..., 0)` skipping all six leading C `isspace()` characters `' '`, `'\t'`, `'\n'`,
/// `'\r'`, `'\x0b'`, `'\x0c'`, supporting decimal, `0x` hex, `0b` binary, `0` octal, plus
/// `k`/`m`/`g` unit suffixes, while rejecting trailing whitespace).
pub(super) fn parse_git_config_int(s: &str) -> Option<i64> {
    let trimmed = s.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    gix::config::Integer::try_from(trimmed)
        .ok()
        .and_then(|i| i.to_decimal())
}

/// Minimal C-compatible Git config parser used as a fallback for `detect_git_dir_hash_len`
/// when a repository config contains C-valid bare `\r` bytes rejected by `gix-config`.
/// Strictly strips `#`/`;` comments outside quotes, ignores subsections (`[extensions "sub"]`),
/// handles inline `[section] key = val` and backslash line continuations, parses integers via
/// Git's `git_parse_signed` grammar (`0x1`, `1k`, leading C `isspace()`, etc.), and requires
/// `core.repositoryformatversion >= 1` alongside last-writer-wins
/// `extensions.objectformat = sha256`.
pub(super) fn detect_sha256_in_c_config_bytes(raw: &[u8]) -> bool {
    let mut repo_format_version: i64 = 0;
    let mut is_sha256 = false;
    for_each_c_config_entry(raw, |section, has_sub, key, val_opt| {
        if has_sub {
            return;
        }
        let Some(val) = val_opt else {
            return;
        };
        if section == "core" && key.eq_ignore_ascii_case("repositoryformatversion") {
            if let Some(parsed) = parse_git_config_int(val) {
                repo_format_version = parsed;
            }
        } else if section == "extensions" && key.eq_ignore_ascii_case("objectformat") {
            is_sha256 = trim_git_config_ws(val).eq_ignore_ascii_case("sha256");
        }
    });
    repo_format_version >= 1 && is_sha256
}

fn detect_config_bytes_hash_len(raw: &[u8]) -> usize {
    if let Ok(cfg) = gix::config::File::from_bytes_no_includes(
        raw,
        gix::config::file::Metadata::api(),
        gix::config::file::init::Options::default(),
    ) {
        let ver = cfg
            .string("core.repositoryformatversion")
            .and_then(|s| {
                std::str::from_utf8(s.as_ref())
                    .ok()
                    .and_then(parse_git_config_int)
            })
            .unwrap_or(0);
        if ver >= 1
            && cfg
                .string("extensions.objectformat")
                .is_some_and(|s| s.eq_ignore_ascii_case(b"sha256"))
        {
            return 32;
        }
    } else if detect_sha256_in_c_config_bytes(raw) {
        return 32;
    }
    20
}

/// Resolves the authoritative common directory for `git_dir` through
/// [`super::git_discovery::resolve_commondir`] (matching Git `setup.c` NUL-truncation and
/// forbidden procfs/fd checks), failing closed on planted FIFOs/devices/oversized metadata files.
#[cfg(test)]
pub(super) fn resolve_authoritative_common_dir_for_index(
    git_dir: &Path,
) -> std::result::Result<PathBuf, String> {
    let mut sec_err = None;
    let mut watched = Vec::new();
    let mut pre_reads = Vec::new();
    let common = resolve_commondir(git_dir, &mut sec_err, &mut watched, &mut pre_reads);
    if let Some(msg) = sec_err {
        return Err(msg);
    }
    Ok(common
        .authoritative
        .unwrap_or_else(|| git_dir.to_path_buf()))
}

/// Resolves all deduplicated candidate common directories for `git_dir` via
/// [`super::git_discovery::resolve_commondir`] (covering both C Git's authoritative NUL-truncated
/// `commondir` target and `gix-discover`'s trailing-whitespace-trimmed `scan_dirs`), falling back
/// to `[git_dir]` ONLY when both `authoritative` is `None` and `scan_dirs` is empty so a linked
/// worktree's stray `<git_dir>/config` can never spoof hash length or mask the real common dir.
pub(super) fn resolve_common_dir_candidates_for_index(
    git_dir: &Path,
) -> std::result::Result<Vec<PathBuf>, String> {
    let mut sec_err = None;
    let mut watched = Vec::new();
    let mut pre_reads = Vec::new();
    let common = resolve_commondir(git_dir, &mut sec_err, &mut watched, &mut pre_reads);
    if let Some(msg) = sec_err {
        return Err(msg);
    }
    let mut candidates = Vec::new();
    if let Some(auth) = common.authoritative {
        candidates.push(auth);
    }
    for dir in common.scan_dirs {
        if !candidates.contains(&dir) {
            candidates.push(dir);
        }
    }
    if candidates.is_empty() {
        candidates.push(git_dir.to_path_buf());
    }
    Ok(candidates)
}

/// Detects whether the Git directory containing an index file uses SHA-256 (`32` bytes) or
/// SHA-1 (`20` bytes) by inspecting ONLY the authoritative `<common_dir>/config` (never a
/// linked worktree's stray `<git_dir>/config`), non-blockingly and without following `[include]`.
#[cfg(test)]
pub(super) fn detect_git_dir_hash_len(
    git_dir_opt: Option<&Path>,
) -> std::result::Result<usize, String> {
    let Some(git_dir) = git_dir_opt else {
        return Ok(20);
    };
    let auth_dir = resolve_authoritative_common_dir_for_index(git_dir)?;
    let cfg_path = auth_dir.join("config");
    match read_raw_bytes_checked(&cfg_path) {
        ConfigReadOutcome::Bytes(raw) => Ok(detect_config_bytes_hash_len(&raw)),
        ConfigReadOutcome::SecurityViolation(msg) => Err(msg),
        ConfigReadOutcome::MissingOrSkipped => Ok(20),
    }
}

/// Detects all active object-hash lengths (`20` for SHA-1, `32` for SHA-256) across every
/// candidate common directory resolved from `commondir` (for both C Git and `gix-discover`
/// parity). Records `20`/`32` strictly for candidates whose `config` exists on disk, defaulting
/// to `[20]` only when no candidate `config` exists.
pub(super) fn detect_git_dir_hash_lens(
    git_dir_opt: Option<&Path>,
) -> std::result::Result<Vec<usize>, String> {
    let Some(git_dir) = git_dir_opt else {
        return Ok(vec![20]);
    };
    let candidates = resolve_common_dir_candidates_for_index(git_dir)?;
    let mut hash_lens = Vec::new();
    for cand in expand_with_precomposed_paths(&candidates) {
        let cfg_path = cand.join("config");
        match read_raw_bytes_checked(&cfg_path) {
            ConfigReadOutcome::Bytes(raw) => {
                let hl = detect_config_bytes_hash_len(&raw);
                if !hash_lens.contains(&hl) {
                    hash_lens.push(hl);
                }
            }
            ConfigReadOutcome::SecurityViolation(msg) => return Err(msg),
            ConfigReadOutcome::MissingOrSkipped => {}
        }
    }
    if hash_lens.is_empty() {
        hash_lens.push(20);
    }
    Ok(hash_lens)
}

/// Pure iterative (zero-recursion) binary pre-validator for `.git/index` and `sharedindex.*`
/// files, guarding `gix-index` against:
/// 1. Nested split-index `link` extensions and null/mismatched-checksum trailers in `sharedindex.*`
/// 2. Deeply-nested `TREE` and `UNTR` extension stack overflows (`MAX_EXT_DEPTH = 256`)
/// 3. Version 4 quadratic delta-path OOM bombs (>128 MiB expanded paths / >64 KiB single path)
/// 4. Unchecked `REUC` resolve-undo memory amplification (>64 MiB estimated allocation)
#[cfg(test)]
pub(super) fn verify_index_binary_nonblocking(
    path: &Path,
    is_shared_index: bool,
) -> std::result::Result<(), String> {
    let mut sparse_trees = Vec::new();
    verify_index_binary_with_sparse_trees(path, is_shared_index, &mut sparse_trees)
}

pub(super) fn verify_index_binary_with_sparse_trees(
    path: &Path,
    is_shared_index: bool,
    out_sparse_trees: &mut Vec<String>,
) -> std::result::Result<(), String> {
    use std::io::Read as _;
    const MAX_INDEX_OR_TABLE_BYTES: u64 = 256 * 1024 * 1024;

    verify_regular_git_metadata_file(path, Some(MAX_INDEX_OR_TABLE_BYTES))?;
    let Ok(lmeta) = std::fs::symlink_metadata(path) else {
        return Ok(());
    };
    if lmeta.is_dir() || (lmeta.is_symlink() && std::fs::metadata(path).is_ok_and(|m| m.is_dir())) {
        return Ok(());
    }
    let file = open_readonly_nonblocking(path).map_err(|e| {
        format!(
            "Failed to open index file '{}' for validation: {e}",
            path.display()
        )
    })?;
    let fd_meta = file
        .metadata()
        .map_err(|e| format!("Failed to stat index file '{}': {e}", path.display()))?;
    if !fd_meta.is_file() {
        return Ok(());
    }
    if fd_meta.len() > MAX_INDEX_OR_TABLE_BYTES {
        return Err(format!(
            "Repository index file '{}' exceeds maximum safe size ({MAX_INDEX_OR_TABLE_BYTES} bytes)",
            path.display()
        ));
    }
    let mut bytes = Vec::with_capacity(fd_meta.len().min(4 * 1024 * 1024) as usize);
    file.take(MAX_INDEX_OR_TABLE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed to read index file '{}': {e}", path.display()))?;
    if bytes.len() as u64 > MAX_INDEX_OR_TABLE_BYTES {
        return Err(format!(
            "Repository index file '{}' exceeds maximum safe size ({MAX_INDEX_OR_TABLE_BYTES} bytes)",
            path.display()
        ));
    }

    let expected_oid = if is_shared_index {
        path.file_name().and_then(|fname| {
            #[cfg(unix)]
            let raw = {
                use std::os::unix::ffi::OsStrExt as _;
                fname.as_bytes()
            };
            #[cfg(not(unix))]
            let raw = fname.to_str()?.as_bytes();
            let prefix_len = "sharedindex.".len();
            if raw.len() > prefix_len && raw[..prefix_len].eq_ignore_ascii_case(b"sharedindex.") {
                gix::ObjectId::from_hex(&raw[prefix_len..]).ok()
            } else {
                None
            }
        })
    } else {
        None
    };

    let hash_lens = match expected_oid {
        Some(oid) => vec![oid.kind().len_in_bytes()],
        None => detect_git_dir_hash_lens(path.parent())?,
    };
    for hash_len in hash_lens {
        verify_index_binary_for_hash_len(
            &bytes,
            path,
            is_shared_index,
            expected_oid,
            hash_len,
            out_sparse_trees,
        )?;
    }
    Ok(())
}

fn verify_index_binary_for_hash_len(
    bytes: &[u8],
    path: &Path,
    is_shared_index: bool,
    expected_oid: Option<gix::ObjectId>,
    hash_len: usize,
    out_sparse_trees: &mut Vec<String>,
) -> std::result::Result<(), String> {
    const MAX_INDEX_PATH_BACKING_BYTES: usize = 128 * 1024 * 1024;
    const MAX_SINGLE_INDEX_PATH_BYTES: usize = 65_536;
    const MAX_INDEX_ENTRIES: usize = 1_048_576;
    const MAX_SPARSE_INDEX_TREES: usize = 1_024;

    if bytes.len() < 12 + hash_len {
        if is_shared_index && expected_oid.is_some() {
            return Err(format!(
                "Untrusted repository sharedindex file '{}' is truncated or malformed",
                path.display()
            ));
        }
        return Ok(());
    }
    if &bytes[..4] != b"DIRC" {
        if is_shared_index && expected_oid.is_some() {
            return Err(format!(
                "Untrusted repository sharedindex file '{}' has invalid DIRC header",
                path.display()
            ));
        }
        return Ok(());
    }

    if is_shared_index {
        let trailer = &bytes[bytes.len() - hash_len..];
        if trailer.iter().all(|&b| b == 0) {
            return Err(format!(
                "Untrusted repository sharedindex file '{}' has forbidden all-zero trailing checksum",
                path.display()
            ));
        }
        if let Some(exp) = expected_oid
            && trailer != exp.as_bytes()
        {
            return Err(format!(
                "Untrusted repository sharedindex file '{}' trailing checksum does not match filename OID",
                path.display()
            ));
        }
    }

    let version = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if !(2..=4).contains(&version) {
        if is_shared_index && expected_oid.is_some() {
            return Err(format!(
                "Untrusted repository sharedindex file '{}' has unsupported index version {version}",
                path.display()
            ));
        }
        return Ok(());
    }
    let num_entries = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if num_entries > MAX_INDEX_ENTRIES {
        return Err(format!(
            "Untrusted repository index file '{}' declares excessive entry count ({num_entries} > {MAX_INDEX_ENTRIES})",
            path.display()
        ));
    }

    let body = &bytes[..bytes.len() - hash_len];
    let mut pos = 12usize;
    let mut prev_path_len = 0usize;
    let mut total_path_bytes = 0usize;
    let fixed_entry_len = 40 + hash_len + 2;

    for entry_idx in 0..num_entries {
        let entry_start = pos;
        if pos + fixed_entry_len > body.len() {
            if is_shared_index && expected_oid.is_some() {
                return Err(format!(
                    "Untrusted repository sharedindex file '{}' has truncated entry table",
                    path.display()
                ));
            }
            return Ok(());
        }
        let mode = u32::from_be_bytes([
            body[pos + 24],
            body[pos + 25],
            body[pos + 26],
            body[pos + 27],
        ]);
        if (mode & 0o170_000) == 0o040_000 {
            let sparse_hex = encode_hex_lower(&body[pos + 40..pos + 40 + hash_len]);
            if !out_sparse_trees.contains(&sparse_hex) {
                if out_sparse_trees.len() >= MAX_SPARSE_INDEX_TREES {
                    return Err(format!(
                        "Untrusted repository index file '{}' exceeds maximum safe sparse directory count ({MAX_SPARSE_INDEX_TREES})",
                        path.display()
                    ));
                }
                out_sparse_trees.push(sparse_hex);
            }
        }
        let flags = u16::from_be_bytes([body[pos + 40 + hash_len], body[pos + 40 + hash_len + 1]]);
        pos += fixed_entry_len;
        if (flags & 0x4000) != 0 {
            if pos + 2 > body.len() {
                if is_shared_index && expected_oid.is_some() {
                    return Err(format!(
                        "Untrusted repository sharedindex file '{}' has truncated extended flags",
                        path.display()
                    ));
                }
                return Ok(());
            }
            pos += 2;
        }
        if version == 4 {
            let Some((strip_len_u64, after_varint)) = decode_git_varint(&body[pos..]) else {
                return Err(format!(
                    "Untrusted repository index file '{}' has malformed or overflowing V4 strip varint",
                    path.display()
                ));
            };
            let prefix_len = if entry_idx == 0 {
                // `gix-index-0.59.0` ignores `strip_len` on Entry 0 when `prev_path` is `None`.
                // Reject non-zero `strip_len` on Entry 0 outright so it can never desync this
                // pre-validator from `gix-index`.
                if strip_len_u64 != 0 {
                    return Err(format!(
                        "Untrusted repository index '{}' V4 entry 0 has forbidden non-zero strip_len ({strip_len_u64})",
                        path.display()
                    ));
                }
                0usize
            } else {
                let Ok(strip_len) = usize::try_from(strip_len_u64) else {
                    return Err(format!(
                        "Untrusted repository index '{}' V4 strip_len overflows usize",
                        path.display()
                    ));
                };
                let Some(p) = prev_path_len.checked_sub(strip_len) else {
                    if is_shared_index {
                        return Err(format!(
                            "Untrusted repository sharedindex '{}' V4 strip_len exceeds previous path length",
                            path.display()
                        ));
                    }
                    return Ok(());
                };
                p
            };
            let Some(nul_pos) = after_varint.iter().position(|&b| b == 0) else {
                return Ok(());
            };
            let cur_path_len = prefix_len.saturating_add(nul_pos);
            let expected_flags_len = cur_path_len.min(0x0fff);
            if ((flags & 0x0fff) as usize) != expected_flags_len {
                // C Git uses `flags & 0x0fff` as the V4 entry path length (when < 0x0fff) without
                // scanning for NUL, whereas `gix-index-0.59.0` ignores `flags & 0x0fff` and scans
                // to NUL. Enforce exact parity to eliminate polyglot V4 entry/extension hiding.
                return Err(format!(
                    "Untrusted repository index '{}' V4 entry {entry_idx} flags length ({}) mismatches decoded path length ({expected_flags_len})",
                    path.display(),
                    flags & 0x0fff
                ));
            }
            if cur_path_len > MAX_SINGLE_INDEX_PATH_BYTES {
                return Err(format!(
                    "Untrusted repository index '{}' V4 entry path exceeds safe length ({cur_path_len} > {MAX_SINGLE_INDEX_PATH_BYTES})",
                    path.display()
                ));
            }
            total_path_bytes = total_path_bytes.saturating_add(cur_path_len);
            if total_path_bytes > MAX_INDEX_PATH_BACKING_BYTES {
                return Err(format!(
                    "Untrusted repository index '{}' V4 expanded path storage exceeds maximum safe budget ({MAX_INDEX_PATH_BACKING_BYTES} bytes)",
                    path.display()
                ));
            }
            prev_path_len = cur_path_len;
            pos = body.len() - after_varint.len() + nul_pos + 1;
        } else {
            let path_len_field = (flags & 0x0fff) as usize;
            if path_len_field == 0x0fff {
                // `gix-index-0.59.0` omits 8-byte padding after V2/V3 `0x0fff` entries while C Git
                // pads to an 8-byte boundary. Reject V2/V3 `0x0fff` (>=4095-byte) entries outright
                // to prevent index entry desynchronization between `gix` and C `git`.
                return Err(format!(
                    "Untrusted repository index '{}' V{version} entry uses forbidden >=4095-byte path length (0x0fff)",
                    path.display()
                ));
            }
            if pos + path_len_field > body.len() {
                return Ok(());
            }
            total_path_bytes = total_path_bytes.saturating_add(path_len_field);
            if total_path_bytes > MAX_INDEX_PATH_BACKING_BYTES {
                return Err(format!(
                    "Untrusted repository index '{}' path storage exceeds maximum safe budget ({MAX_INDEX_PATH_BACKING_BYTES} bytes)",
                    path.display()
                ));
            }
            pos += path_len_field;
            let entry_used = pos - entry_start;
            let padded = (entry_used + 8) & !7;
            let skip = padded - entry_used;
            if pos + skip > body.len() {
                return Ok(());
            }
            pos += skip;
        }
    }

    // Walk index extensions iteratively (matching `gix_index::extension::Iter` byte-for-byte).
    let mut ext_cursor = &body[pos..];
    while ext_cursor.len() >= 8 {
        let sig = &ext_cursor[..4];
        let ext_len =
            u32::from_be_bytes([ext_cursor[4], ext_cursor[5], ext_cursor[6], ext_cursor[7]])
                as usize;
        ext_cursor = &ext_cursor[8..];
        let Some(ext_data) = ext_cursor.get(..ext_len) else {
            if matches!(
                sig,
                b"TREE" | b"UNTR" | b"REUC" | b"link" | b"EOIE" | b"IEOT" | b"sdir"
            ) {
                return Err(format!(
                    "Untrusted repository index file '{}' has truncated {} extension",
                    path.display(),
                    String::from_utf8_lossy(sig)
                ));
            }
            break;
        };
        ext_cursor = &ext_cursor[ext_len..];

        match sig {
            b"link" if is_shared_index => {
                return Err(format!(
                    "Untrusted repository sharedindex file '{}' contains forbidden nested split-index 'link' extension",
                    path.display()
                ));
            }
            b"TREE" => {
                verify_index_tree_extension_iterative(ext_data, hash_len)?;
            }
            b"UNTR" => {
                verify_index_untr_extension_iterative(ext_data, hash_len)?;
            }
            b"REUC" => {
                verify_index_reuc_extension_iterative(ext_data, hash_len)?;
            }
            _ => {}
        }
    }

    Ok(())
}

/// Validates `.git/index` and all `sharedindex.*` files under `git_dir` (and NFC-precomposed
/// siblings) non-blockingly and iteratively before any in-process `gix` index open.
pub(crate) fn verify_git_index_and_shared_indexes_nonblocking(git_dir: &Path) -> Result<()> {
    const MAX_SHARED_INDEX_FILES: usize = 64;
    for gd in expand_with_precomposed_paths(&[git_dir.to_path_buf()]) {
        let mut sparse_trees: Vec<String> = Vec::new();
        verify_index_binary_with_sparse_trees(&gd.join("index"), false, &mut sparse_trees)
            .map_err(TigError::Security)?;
        match std::fs::symlink_metadata(&gd) {
            Ok(m)
                if m.is_dir()
                    || (m.is_symlink() && std::fs::metadata(&gd).is_ok_and(|t| t.is_dir())) => {}
            Ok(_) => {
                if !sparse_trees.is_empty() {
                    verify_sparse_tree_oids_for_git_dir(&gd, &sparse_trees)?;
                }
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(TigError::Security(format!(
                    "Failed to inspect git directory '{}' before opening index: {e}",
                    gd.display()
                )));
            }
        }
        let entries = std::fs::read_dir(&gd).map_err(|e| {
            TigError::Security(format!(
                "Failed to read git directory '{}' for sharedindex validation: {e}",
                gd.display()
            ))
        })?;
        let mut shared_count = 0usize;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                TigError::Security(format!(
                    "Failed to read git directory entry under '{}': {e}",
                    gd.display()
                ))
            })?;
            if os_starts_with_ignore_ascii_case(&entry.file_name(), "sharedindex.") {
                shared_count += 1;
                if shared_count > MAX_SHARED_INDEX_FILES {
                    return Err(TigError::Security(format!(
                        "Untrusted repository git directory '{}' exceeds maximum safe sharedindex file count ({MAX_SHARED_INDEX_FILES})",
                        gd.display()
                    )));
                }
                verify_index_binary_with_sparse_trees(&entry.path(), true, &mut sparse_trees)
                    .map_err(TigError::Security)?;
            }
        }
        if !sparse_trees.is_empty() {
            verify_sparse_tree_oids_for_git_dir(&gd, &sparse_trees)?;
        }
    }
    Ok(())
}

/// Validates every `040000` sparse-directory tree OID (SHA-1 40-hex or SHA-256 64-hex)
/// extracted from `.git/index` or `sharedindex.*` using a hardened, non-MIDX-masked ODB
/// before any `gix` or C Git command (`cat-file`, `ls-files`, `status`, `diff`, `grep`)
/// can call `ensure_full_index()`.
pub(super) fn verify_sparse_tree_oids_for_git_dir(
    git_dir: &Path,
    sparse_trees: &[String],
) -> Result<()> {
    let common_dirs =
        resolve_common_dir_candidates_for_index(git_dir).map_err(TigError::Security)?;
    let cancel = tigrs_core::cancel::CancellationToken::none();
    let mut sha1_oids: Vec<gix::ObjectId> = Vec::new();
    let mut sha256_hexes: Vec<&str> = Vec::new();
    for hex in sparse_trees {
        if hex.len() == 40
            && let Ok(tid) = gix::ObjectId::from_hex(hex.as_bytes())
        {
            sha1_oids.push(tid);
        } else if hex.len() == 64 {
            sha256_hexes.push(hex.as_str());
        } else {
            return Err(TigError::Security(format!(
                "Untrusted repository sparse index entry has invalid tree OID '{hex}'"
            )));
        }
    }
    let mut seen_objects_dirs: std::collections::BTreeSet<PathBuf> =
        std::collections::BTreeSet::new();
    for common_dir in expand_with_precomposed_paths(&common_dirs) {
        let objects_dir = common_dir.join("objects");
        if !objects_dir.is_dir() {
            continue;
        }
        let canon_obj = objects_dir
            .canonicalize()
            .unwrap_or_else(|_| normalize_lexical_path(&objects_dir));
        if !seen_objects_dirs.insert(canon_obj) {
            continue;
        }
        let obj_dirs = verify_objects_and_alternates_nonblocking(git_dir, &common_dir)
            .map_err(TigError::Security)?;
        if !sha1_oids.is_empty() {
            let odb = open_hardened_fallback_odb(&objects_dir, gix::hash::Kind::Sha1)?;
            let mut memo = TreeDagMemo::new();
            let mut cum_bytes = 0u64;
            for &tid in &sha1_oids {
                let _ = verify_tree_diff_dag_bounded_with_odb(
                    &odb,
                    None,
                    Some(&obj_dirs),
                    None,
                    Some(tid),
                    &mut memo,
                    &mut cum_bytes,
                    &cancel,
                )?;
            }
        }
        if !sha256_hexes.is_empty() {
            verify_sha256_trees_dag_bounded_nonblocking(
                git_dir,
                &common_dir,
                &obj_dirs,
                &sha256_hexes,
                false,
            )?;
        }
    }
    Ok(())
}

/// Validates `git_dir`/`common_dir` metadata (`index`, `sharedindex.*`, `shallow`,
/// `info/{exclude,attributes,sparse-checkout}`, `HEAD` symrefs + DWIM probes, `objects/pack/*`
/// + `multi-pack-index`, and `alternates`) non-blockingly BEFORE `repo.index_or_empty()`.
pub(crate) fn verify_status_pre_index_nonblocking(repo: &gix::Repository) -> Result<Vec<PathBuf>> {
    verify_git_dir_metadata_nonblocking(repo.git_dir(), repo.common_dir(), None)
        .map_err(TigError::Security)
}
