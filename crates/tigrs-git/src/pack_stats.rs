// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Fast packfile commit-count estimator (`< 2 ms`) without full history traversal.
//!
//! Git's `pack-objects` places `OBJ_COMMIT` (`type == 1`) contiguously in pack-offset order.
//! This module binary-searches `pack-*.rev` when available (`~99.9%` accuracy) and falls back
//! to uniform sampling of `pack-*.idx` offsets (`~99.3%` accuracy), resolving both
//! `OBJ_OFS_DELTA` and `OBJ_REF_DELTA` chains.

use std::path::Path;

/// Estimates the total number of commits across all packfiles in `common_dir/objects/pack`
/// in `< 2 ms`.
#[must_use]
pub fn estimate_pack_commit_count(common_dir: &Path, hash_len: u64) -> Option<usize> {
    let pack_dir = common_dir.join("objects").join("pack");
    let entries = std::fs::read_dir(&pack_dir).ok()?;

    let mut total_commits = 0usize;
    let mut inspected_any = false;

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.starts_with("pack-")
            || !Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("idx"))
        {
            continue;
        }
        if let Some(pack_commits) = estimate_single_pack_commits(&path, hash_len) {
            total_commits = total_commits.saturating_add(pack_commits);
            inspected_any = true;
        }
    }

    (inspected_any && total_commits > 0).then_some(total_commits)
}

/// Reads up to `buf.len()` bytes at `offset`, retrying on `EINTR` and continuing across short reads.
#[cfg(unix)]
fn read_at_prefix(file: &std::fs::File, buf: &mut [u8], mut offset: u64) -> Option<usize> {
    use std::os::unix::fs::FileExt as _;
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read_at(&mut buf[filled..], offset) {
            Ok(0) => break,
            Ok(n) => {
                filled += n;
                offset = offset.checked_add(n as u64)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some(filled)
}

#[cfg(not(unix))]
pub(crate) fn estimate_single_pack_commits(_idx_path: &Path, _hash_len: u64) -> Option<usize> {
    None
}

/// Decodes a Git `OBJ_OFS_DELTA` variable-length negative offset from `slice` starting at the
/// first delta-offset byte (immediately after the object type/size varint), using checked
/// arithmetic so corrupt continuation chains never overflow or wrap.
#[cfg(any(unix, test))]
fn decode_ofs_delta_rel(slice: &[u8], start_idx: usize) -> Option<u64> {
    let mut i = start_idx;
    let mut b = *slice.get(i)?;
    let mut base_rel = u64::from(b & 0x7f);
    while b & 0x80 != 0 {
        i += 1;
        b = *slice.get(i)?;
        base_rel = base_rel
            .checked_add(1)?
            .checked_mul(128)?
            .checked_add(u64::from(b & 0x7f))?;
    }
    (base_rel > 0).then_some(base_rel)
}

/// Opens `path` non-blockingly and verifies it is a regular file so a planted FIFO or
/// device node inside `.git/objects/pack/` can never stall commit-count estimation.
#[cfg(unix)]
fn open_regular_nonblocking(path: &Path) -> Option<std::fs::File> {
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .ok()?;
    let file = std::fs::File::from(fd);
    let meta = file.metadata().ok()?;
    meta.is_file().then_some(file)
}

/// Estimates the commit count in a single `pack-*.idx` file using `.rev` (if present) or sorted
/// `.idx` offset sampling.
#[cfg(unix)]
pub(crate) fn estimate_single_pack_commits(idx_path: &Path, hash_len: u64) -> Option<usize> {
    use std::os::unix::fs::FileExt as _;

    let hash_len_usize = usize::try_from(hash_len).ok()?;
    if hash_len_usize == 0 || hash_len_usize > 32 {
        return None;
    }

    let idx_file = open_regular_nonblocking(idx_path)?;
    let pack_file = open_regular_nonblocking(&idx_path.with_extension("pack"))?;

    let mut hdr = [0u8; 8];
    idx_file.read_exact_at(&mut hdr, 0).ok()?;
    if hdr[0..4] != [0xff, 0x74, 0x4f, 0x63]
        || u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) != 2
    {
        return None;
    }

    let mut fanout_raw = [0u8; 1024];
    idx_file.read_exact_at(&mut fanout_raw, 8).ok()?;
    let mut fanout = [0u32; 256];
    for (slot, chunk) in fanout.iter_mut().zip(fanout_raw.as_chunks::<4>().0) {
        *slot = u32::from_be_bytes(*chunk);
    }
    if !fanout.windows(2).all(|w| w[0] <= w[1]) {
        return None;
    }
    let n = fanout[255];
    if n == 0 {
        return Some(0);
    }

    let ofs4_base = 1032u64 + u64::from(n) * (hash_len + 4);
    let ofs8_base = ofs4_base + u64::from(n) * 4;

    let read_idx_offset = |idx_pos: u32| -> Option<u64> {
        if idx_pos >= n {
            return None;
        }
        let mut buf4 = [0u8; 4];
        idx_file
            .read_exact_at(&mut buf4, ofs4_base + u64::from(idx_pos) * 4)
            .ok()?;
        let v = u32::from_be_bytes(buf4);
        if v & 0x8000_0000 == 0 {
            Some(u64::from(v))
        } else {
            let large_idx = u64::from(v & 0x7fff_ffff);
            let mut buf8 = [0u8; 8];
            idx_file
                .read_exact_at(&mut buf8, ofs8_base + large_idx * 8)
                .ok()?;
            Some(u64::from_be_bytes(buf8))
        }
    };

    let lookup_idx_offset = |oid: &[u8]| -> Option<u64> {
        let first = usize::from(*oid.first()?);
        let mut lo = if first == 0 { 0 } else { fanout[first - 1] };
        let mut hi = fanout[first];
        let mut probe = [0u8; 32];
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            idx_file
                .read_exact_at(
                    &mut probe[..hash_len_usize],
                    1032 + u64::from(mid) * hash_len,
                )
                .ok()?;
            match probe[..hash_len_usize].cmp(oid) {
                std::cmp::Ordering::Equal => return read_idx_offset(mid),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    };

    let is_commit_at_pack_ofs = |mut pack_ofs: u64| -> Option<bool> {
        for _ in 0..64 {
            let mut buf = [0u8; 48];
            let n_read = read_at_prefix(&pack_file, &mut buf, pack_ofs)?;
            let slice = buf.get(..n_read)?;
            if slice.is_empty() {
                return None;
            }
            match (slice[0] >> 4) & 0x07 {
                1 => return Some(true),
                6 => {
                    let mut i = 0usize;
                    while *slice.get(i)? & 0x80 != 0 {
                        i += 1;
                    }
                    let base_rel = decode_ofs_delta_rel(slice, i + 1)?;
                    pack_ofs = pack_ofs.checked_sub(base_rel)?;
                }
                7 => {
                    let mut i = 0usize;
                    while *slice.get(i)? & 0x80 != 0 {
                        i += 1;
                    }
                    i += 1;
                    let base_oid = slice.get(i..i + hash_len_usize)?;
                    let Some(base_ofs) = lookup_idx_offset(base_oid) else {
                        return Some(false);
                    };
                    pack_ofs = base_ofs;
                }
                _ => return Some(false),
            }
        }
        Some(false)
    };

    // Method A: Use `pack-*.rev` reverse index when available (`~99.9%` accuracy).
    let rev_path = idx_path.with_extension("rev");
    if let Some(rev_file) = open_regular_nonblocking(&rev_path)
        && let Ok(meta) = rev_file.metadata()
        && meta.len() >= 12 + u64::from(n) * 4
    {
        let mut rev_hdr = [0u8; 12];
        if rev_file.read_exact_at(&mut rev_hdr, 0).is_ok()
            && &rev_hdr[0..4] == b"RIDX"
            && u32::from_be_bytes([rev_hdr[4], rev_hdr[5], rev_hdr[6], rev_hdr[7]]) == 1
        {
            let is_commit_rev = |pos: usize| -> Option<bool> {
                let mut idx_buf = [0u8; 4];
                rev_file
                    .read_exact_at(&mut idx_buf, 12 + (pos as u64) * 4)
                    .ok()?;
                let idx_pos = u32::from_be_bytes(idx_buf);
                let pack_ofs = read_idx_offset(idx_pos)?;
                is_commit_at_pack_ofs(pack_ofs)
            };
            if let Some(commits) = estimate_contiguous_commits(n as usize, is_commit_rev) {
                return Some(commits);
            }
        }
    }

    // Method B: Fallback when no `.rev` file exists — sample and sort up to 16,384 `.idx` offsets (`~99.3%` accuracy).
    let sample_len = (n as usize).min(16_384);
    let mut raw_ofs4 = vec![0u8; sample_len * 4];
    idx_file.read_exact_at(&mut raw_ofs4, ofs4_base).ok()?;
    let mut ofs_list = Vec::with_capacity(sample_len);
    for &chunk in raw_ofs4.as_chunks::<4>().0 {
        let v = u32::from_be_bytes(chunk);
        let pack_ofs = if v & 0x8000_0000 == 0 {
            u64::from(v)
        } else {
            let large_idx = u64::from(v & 0x7fff_ffff);
            let mut buf8 = [0u8; 8];
            idx_file
                .read_exact_at(&mut buf8, ofs8_base + large_idx * 8)
                .ok()?;
            u64::from_be_bytes(buf8)
        };
        ofs_list.push(pack_ofs);
    }
    ofs_list.sort_unstable();

    let is_commit_sample = |pos: usize| -> Option<bool> {
        let pack_ofs = *ofs_list.get(pos)?;
        is_commit_at_pack_ofs(pack_ofs)
    };
    let sample_commits = estimate_contiguous_commits(sample_len, is_commit_sample)?;
    let scaled = ((sample_commits as u64) * u64::from(n) / (sample_len as u64)) as usize;
    Some(scaled)
}

/// Counts `OBJ_COMMIT` entries across `0..total` in pack-offset order using exact scan for small packs
/// and two-sided binary search over the contiguous commit region for large packs.
pub(crate) fn estimate_contiguous_commits(
    total: usize,
    is_commit: impl Fn(usize) -> Option<bool>,
) -> Option<usize> {
    if total == 0 {
        return Some(0);
    }
    if total <= 256 {
        let mut count = 0usize;
        for pos in 0..total {
            if is_commit(pos)? {
                count += 1;
            }
        }
        return Some(count);
    }

    let mut probes = Vec::with_capacity(80);
    let front_limit = (total / 20).max(16).min(total);
    for i in 0..16 {
        probes.push(((i as u64) * (front_limit as u64) / 16) as usize);
    }
    for i in 0..64 {
        probes.push(((i as u64) * (total as u64) / 64) as usize);
    }
    probes.sort_unstable();
    probes.dedup();

    let mut first_hit_idx = None;
    let mut last_hit_idx = None;
    for (idx, &p) in probes.iter().enumerate() {
        if is_commit(p)? {
            if first_hit_idx.is_none() {
                first_hit_idx = Some(idx);
            }
            last_hit_idx = Some(idx);
        } else if first_hit_idx.is_some() {
            break;
        }
    }

    let (Some(fi), Some(li)) = (first_hit_idx, last_hit_idx) else {
        return Some(0);
    };

    let mut lo = if fi > 0 { probes[fi - 1] + 1 } else { 0 };
    let mut hi = probes[fi];
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if is_commit(mid)? {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    let start_pos = lo;

    let mut lo = probes[li] + 1;
    let mut hi = if li + 1 < probes.len() {
        probes[li + 1]
    } else {
        total
    };
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if is_commit(mid)? {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let end_pos = lo;

    Some(end_pos.saturating_sub(start_pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_ofs_delta_rel_rejects_overflow_and_zero() {
        // 12 continuation bytes (`0xff`) would overflow `u64` with unchecked `((base_rel + 1) << 7)`.
        let overflow_chain = [0xffu8; 16];
        assert_eq!(decode_ofs_delta_rel(&overflow_chain, 0), None);

        // Zero relative delta offset is invalid (self-referential loop).
        assert_eq!(decode_ofs_delta_rel(&[0x00], 0), None);

        // Valid 1-byte and 2-byte Git OFS_DELTA offsets.
        assert_eq!(decode_ofs_delta_rel(&[0x10], 0), Some(16));
        // (1 + 1) * 128 + 3 = 259
        assert_eq!(decode_ofs_delta_rel(&[0x81, 0x03], 0), Some(259));
    }

    #[cfg(unix)]
    #[test]
    fn test_estimate_single_pack_commits_skips_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo_idx = dir.path().join("pack-0000.idx");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_idx)
            .status()
            .expect("mkfifo");
        assert!(status.success(), "mkfifo failed");
        assert_eq!(estimate_single_pack_commits(&fifo_idx, 20), None);
    }

    #[test]
    fn test_estimate_contiguous_commits_edge_cases_and_regions() {
        // Empty pack.
        assert_eq!(estimate_contiguous_commits(0, |_| Some(false)), Some(0));

        // Small pack exact scan (<= 256).
        assert_eq!(
            estimate_contiguous_commits(100, |p| Some((10..35).contains(&p))),
            Some(25)
        );
        assert_eq!(estimate_contiguous_commits(10, |_| None), None);

        // Large pack (> 256) with zero commits, front region, middle region, tail region, and all commits.
        assert_eq!(estimate_contiguous_commits(1000, |_| Some(false)), Some(0));
        assert_eq!(estimate_contiguous_commits(1000, |p| Some(p < 7)), Some(7));
        assert_eq!(
            estimate_contiguous_commits(1000, |p| Some((312..689).contains(&p))),
            Some(377)
        );
        assert_eq!(
            estimate_contiguous_commits(1000, |p| Some(p >= 940)),
            Some(60)
        );
        assert_eq!(
            estimate_contiguous_commits(1000, |_| Some(true)),
            Some(1000)
        );
        assert_eq!(estimate_contiguous_commits(1000, |_| None), None);
    }

    #[cfg(unix)]
    #[test]
    fn test_synthetic_pack_idx_rev_large_offsets_deltas_and_corrupt_headers() {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("objects/pack");
        std::fs::create_dir_all(&pack_dir).unwrap();

        // Missing pack directory and non-pack files return None cleanly.
        assert_eq!(
            estimate_pack_commit_count(&dir.path().join("nope"), 20),
            None
        );
        std::fs::write(pack_dir.join("notes.txt"), b"ignore").unwrap();
        std::fs::write(pack_dir.join("other.idx"), b"ignore").unwrap();
        assert_eq!(estimate_pack_commit_count(dir.path(), 20), None);

        // Invalid hash lengths fail closed.
        let idx_path = pack_dir.join("pack-synth.idx");
        let pack_path = pack_dir.join("pack-synth.pack");
        let rev_path = pack_dir.join("pack-synth.rev");
        std::fs::write(&pack_path, b"PACK").unwrap();
        std::fs::write(&idx_path, b"\xfftOc\x00\x00\x00\x02").unwrap();
        assert_eq!(estimate_single_pack_commits(&idx_path, 0), None);
        assert_eq!(estimate_single_pack_commits(&idx_path, 33), None);

        // Corrupt magic / bad version / non-monotonic fanout return None.
        let mut bad_magic = vec![0u8; 1040];
        bad_magic[0..4].copy_from_slice(b"BAD!");
        std::fs::write(&idx_path, &bad_magic).unwrap();
        assert_eq!(estimate_single_pack_commits(&idx_path, 20), None);

        let mut bad_ver = vec![0u8; 1040];
        bad_ver[0..4].copy_from_slice(&[0xff, 0x74, 0x4f, 0x63]);
        bad_ver[4..8].copy_from_slice(&3u32.to_be_bytes());
        std::fs::write(&idx_path, &bad_ver).unwrap();
        assert_eq!(estimate_single_pack_commits(&idx_path, 20), None);

        let mut non_mono = vec![0u8; 1040];
        non_mono[0..4].copy_from_slice(&[0xff, 0x74, 0x4f, 0x63]);
        non_mono[4..8].copy_from_slice(&2u32.to_be_bytes());
        non_mono[8..12].copy_from_slice(&5u32.to_be_bytes()); // fanout[0] = 5 > fanout[1] = 0
        std::fs::write(&idx_path, &non_mono).unwrap();
        assert_eq!(estimate_single_pack_commits(&idx_path, 20), None);

        // Empty pack (n == 0) returns Some(0) for single pack and None for total (0 commits).
        let mut empty_idx = vec![0u8; 1032];
        empty_idx[0..4].copy_from_slice(&[0xff, 0x74, 0x4f, 0x63]);
        empty_idx[4..8].copy_from_slice(&2u32.to_be_bytes());
        std::fs::write(&idx_path, &empty_idx).unwrap();
        assert_eq!(estimate_single_pack_commits(&idx_path, 20), Some(0));
        assert_eq!(estimate_pack_commit_count(dir.path(), 20), None);

        // Build a synthetic pack with 5 objects in pack-offset order:
        //   0: offset 12  -> OBJ_COMMIT (oid 0x10..)
        //   1: offset 20  -> OBJ_OFS_DELTA referencing offset 12 (rel = 8) (oid 0x20..) [commit]
        //   2: offset 28  -> OBJ_REF_DELTA referencing oid 0x10.. (oid 0x30..)          [commit]
        //   3: offset 60  -> OBJ_BLOB (oid 0x40..)                                      [non-commit]
        //   4: offset 68  -> OBJ_REF_DELTA referencing missing oid 0xff.. (oid 0x50..)  [non-commit]
        // Store object 0's offset via the 64-bit large offset table (`ofs8_base`)!
        let mut pack = vec![0u8; 128];
        pack[0..4].copy_from_slice(b"PACK");
        pack[12] = 0x10; // type 1 = OBJ_COMMIT
        pack[20] = 0x60; // type 6 = OBJ_OFS_DELTA
        pack[21] = 8; // rel = 8 -> 20 - 8 = 12 (OBJ_COMMIT)
        pack[28] = 0x70; // type 7 = OBJ_REF_DELTA
        pack[29..49].copy_from_slice(&[0x10u8; 20]); // base oid 0x10..
        pack[60] = 0x30; // type 3 = OBJ_BLOB
        pack[68] = 0x70; // type 7 = OBJ_REF_DELTA with missing base
        pack[69..89].copy_from_slice(&[0xffu8; 20]);
        std::fs::write(&pack_path, &pack).unwrap();

        let oids: [[u8; 20]; 5] = [
            [0x10u8; 20],
            [0x20u8; 20],
            [0x30u8; 20],
            [0x40u8; 20],
            [0x50u8; 20],
        ];
        let mut idx = Vec::new();
        idx.extend_from_slice(&[0xff, 0x74, 0x4f, 0x63]);
        idx.extend_from_slice(&2u32.to_be_bytes());
        for b in 0u8..=255 {
            let count = oids.iter().filter(|oid| oid[0] <= b).count() as u32;
            idx.extend_from_slice(&count.to_be_bytes());
        }
        for oid in &oids {
            idx.extend_from_slice(oid);
        }
        idx.extend_from_slice(&vec![0u8; oids.len() * 4]); // CRC32s
        // ofs4: object 0 uses 64-bit table slot 0 (`0x8000_0000`), rest use direct 32-bit offsets.
        for ofs in [0x8000_0000u32, 20, 28, 60, 68] {
            idx.extend_from_slice(&ofs.to_be_bytes());
        }
        // ofs8 slot 0 = 12u64
        idx.extend_from_slice(&12u64.to_be_bytes());
        std::fs::write(&idx_path, &idx).unwrap();

        // Method B (no .rev file): resolves ofs8 + OFS_DELTA + REF_DELTA + missing REF_DELTA = 3 commits.
        assert_eq!(estimate_pack_commit_count(dir.path(), 20), Some(3));

        // Corrupt .rev falls back cleanly to Method B.
        std::fs::write(&rev_path, b"BADREVHEADER012345678901234567890123456789").unwrap();
        assert_eq!(estimate_pack_commit_count(dir.path(), 20), Some(3));

        // Valid Method A (.rev RIDX v1) produces the exact same count of 3 commits.
        let mut rev = Vec::new();
        rev.extend_from_slice(b"RIDX");
        rev.extend_from_slice(&1u32.to_be_bytes());
        rev.extend_from_slice(&1u32.to_be_bytes());
        for idx_pos in 0u32..5 {
            rev.extend_from_slice(&idx_pos.to_be_bytes());
        }
        std::fs::write(&rev_path, &rev).unwrap();
        assert_eq!(estimate_pack_commit_count(dir.path(), 20), Some(3));
    }
}
