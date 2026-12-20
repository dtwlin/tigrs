// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Focused unit coverage for core `path_security` validators: checked path newtypes,
//! non-blocking metadata I/O guards, binary index & extension guards, gitfile/commondir
//! discovery, MIDX `PNAM` validation, and bounded object peeling / tree sorting.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use tigrs_core::error::TigError;

use super::super::{
    MAX_GIT_CONFIG_OVERRIDES,
    command::{apply_env_config_overrides, probe_git_config_count_support_with},
    config_scanner::ConfigSanitizationScanner,
    git_discovery::{ResolvedCommonDir, is_valid_git_dir, resolve_commondir, resolve_gitfile},
    index_guard::{
        decode_git_varint, verify_git_index_and_shared_indexes_nonblocking,
        verify_index_binary_nonblocking, verify_index_reuc_extension_iterative,
        verify_index_tree_extension_iterative, verify_index_untr_extension_iterative,
    },
    io_helpers::{
        ConfigReadOutcome, is_git_fsmonitor_ipc_socket, read_bounded_regular_file,
        read_raw_bytes_checked, verify_regular_git_metadata_file,
    },
    paths::{
        RepoRelOsPath, RepoRelPath, WorktreeSafePath, normalize_lexical_path,
        verify_relative_os_path, verify_strict_repo_relative_os_path,
        verify_strict_repo_relative_path, verify_worktree_os_path_safety,
    },
    refs_and_objects::{verify_config_refspec_bytes_nonblocking, verify_midx_pnam_nonblocking},
    tree_dag::{peel_object_to_kind_bounded, verify_tree_entries_sorted},
    worktree_guard::verify_worktree_gitignores_for_rel_path_nonblocking,
};

#[test]
fn test_repo_rel_path_newtypes_and_strict_os_path_validators() {
    // 1. RepoRelPath accessors & trait impls.
    let rel = RepoRelPath::parse("src/main.rs").expect("valid RepoRelPath");
    assert_eq!(rel.as_str(), "src/main.rs");
    assert_eq!(rel.as_path(), Path::new("src/main.rs"));
    let as_str: &str = rel.as_ref();
    let as_path: &Path = rel.as_ref();
    assert_eq!(as_str, "src/main.rs");
    assert_eq!(as_path, Path::new("src/main.rs"));
    assert_eq!(rel.to_string(), "src/main.rs");
    assert_eq!(rel.clone().into_inner(), "src/main.rs");

    // 2. verify_strict_repo_relative_path rejects empty, NUL, magic, dot segments, absolute, .git.
    for bad in [
        "",
        "a\0b",
        ":(top)a.rs",
        ":/a.rs",
        ":!a.rs",
        ":^a.rs",
        ".",
        "..",
        "./a.rs",
        "a/./b.rs",
        "a/../b.rs",
        "/etc/passwd",
        ".git/config",
        "sub/.GIT/hooks",
    ] {
        assert!(
            matches!(
                verify_strict_repo_relative_path(bad),
                Err(TigError::Security(_))
            ),
            "expected Security error for strict path '{bad}'"
        );
    }

    // 3. verify_relative_os_path & verify_strict_repo_relative_os_path.
    assert_eq!(
        verify_relative_os_path(OsStr::new("")).unwrap(),
        PathBuf::new()
    );
    assert_eq!(
        verify_relative_os_path(OsStr::new("dir/file.rs")).unwrap(),
        PathBuf::from("dir/file.rs")
    );
    assert_eq!(
        verify_strict_repo_relative_os_path(OsStr::new("dir/file.rs")).unwrap(),
        PathBuf::from("dir/file.rs")
    );
    assert!(matches!(
        verify_strict_repo_relative_os_path(OsStr::new("")),
        Err(TigError::Security(_))
    ));
    for bad in [
        ":(top)x",
        ":/x",
        ":!x",
        ":^x",
        "a/./b",
        "a/../b",
        ".",
        "..",
        "/abs/path",
        ".git/HEAD",
        "sub/.GiT/config",
    ] {
        assert!(
            matches!(
                verify_relative_os_path(OsStr::new(bad)),
                Err(TigError::Security(_))
            ),
            "verify_relative_os_path must reject '{bad}'"
        );
        assert!(
            matches!(
                verify_strict_repo_relative_os_path(OsStr::new(bad)),
                Err(TigError::Security(_))
            ),
            "verify_strict_repo_relative_os_path must reject '{bad}'"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let with_nul = OsStr::from_bytes(b"abc\0def");
        assert!(matches!(
            verify_relative_os_path(with_nul),
            Err(TigError::Security(_))
        ));
        assert!(matches!(
            verify_strict_repo_relative_os_path(with_nul),
            Err(TigError::Security(_))
        ));
    }

    // 4. RepoRelOsPath & WorktreeSafePath end-to-end inside a real worktree.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();

    let os_rel = RepoRelOsPath::from_bytes(b"src/main.rs").expect("valid RepoRelOsPath");
    assert_eq!(os_rel.as_os_str(), OsStr::new("src/main.rs"));
    assert_eq!(os_rel.as_path(), Path::new("src/main.rs"));
    assert_eq!(os_rel.to_raw_bytes(), b"src/main.rs");
    let p_ref: &Path = os_rel.as_ref();
    let o_ref: &OsStr = os_rel.as_ref();
    assert_eq!(p_ref, Path::new("src/main.rs"));
    assert_eq!(o_ref, OsStr::new("src/main.rs"));
    os_rel
        .verify_parent_in_worktree(root)
        .expect("parent inside worktree");
    let safe_via_os = os_rel.verify_in_worktree(root).expect("safe in worktree");
    assert!(safe_via_os.as_path().ends_with("src/main.rs"));
    let safe_as_path: &Path = safe_via_os.as_ref();
    assert_eq!(safe_as_path, safe_via_os.as_path());
    assert_eq!(
        safe_via_os.clone().into_path_buf(),
        safe_via_os.as_path().to_path_buf()
    );
    assert_eq!(os_rel.into_path_buf(), PathBuf::from("src/main.rs"));

    let safe_via_str =
        WorktreeSafePath::verify(root, "src/main.rs").expect("WorktreeSafePath::verify");
    let safe_via_os_direct =
        WorktreeSafePath::verify_os(root, OsStr::new("src/main.rs")).expect("verify_os");
    assert_eq!(safe_via_str, safe_via_os_direct);
    assert!(rel.verify_in_worktree(root).is_ok());

    // 5. normalize_lexical_path folds `.` and `..`.
    assert_eq!(
        normalize_lexical_path(Path::new("/a/b/./c/../d")),
        PathBuf::from("/a/b/d")
    );

    // 6. Symlink escaping / `.git` target / circular symlink loop rejected by verify_worktree_os_path_safety.
    #[cfg(unix)]
    {
        let loop1 = root.join("loop1");
        let loop2 = root.join("loop2");
        std::os::unix::fs::symlink("loop2", &loop1).unwrap();
        std::os::unix::fs::symlink("loop1", &loop2).unwrap();
        assert!(matches!(
            verify_worktree_os_path_safety(root, OsStr::new("loop1")),
            Err(TigError::Security(_))
        ));

        std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
        std::os::unix::fs::symlink(".git/hooks", root.join("sneaky_link")).unwrap();
        assert!(matches!(
            verify_worktree_os_path_safety(root, OsStr::new("sneaky_link/pre-commit")),
            Err(TigError::Security(_))
        ));
    }
}

#[test]
fn test_io_helpers_bounded_reads_metadata_checks_and_fsmonitor_socket() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let small = root.join("small.txt");
    std::fs::write(&small, b"hello").unwrap();
    assert_eq!(read_bounded_regular_file(&small, 5).unwrap(), b"hello");
    assert_eq!(
        read_bounded_regular_file(&small, 4).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(
        read_bounded_regular_file(root, 100).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );

    // verify_regular_git_metadata_file: missing, within limit, over limit, directory.
    assert!(verify_regular_git_metadata_file(&root.join("missing"), Some(10)).is_ok());
    assert!(verify_regular_git_metadata_file(&small, Some(10)).is_ok());
    assert!(verify_regular_git_metadata_file(&small, Some(3)).is_err());
    assert!(verify_regular_git_metadata_file(root, Some(10)).is_ok());

    // read_raw_bytes_checked: missing, dir, regular file.
    assert!(matches!(
        read_raw_bytes_checked(&root.join("missing")),
        ConfigReadOutcome::MissingOrSkipped
    ));
    assert!(matches!(
        read_raw_bytes_checked(root),
        ConfigReadOutcome::MissingOrSkipped
    ));
    match read_raw_bytes_checked(&small) {
        ConfigReadOutcome::Bytes(b) => assert_eq!(b, b"hello"),
        _ => panic!("expected ConfigReadOutcome::Bytes"),
    }

    #[cfg(unix)]
    {
        // FIFO rejected non-blockingly by all three helpers.
        let fifo = root.join("trap.fifo");
        let st = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(st.success());
        assert_eq!(
            read_bounded_regular_file(&fifo, 64).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert!(verify_regular_git_metadata_file(&fifo, Some(64)).is_err());
        assert!(matches!(
            read_raw_bytes_checked(&fifo),
            ConfigReadOutcome::SecurityViolation(_)
        ));

        // Symlink to forbidden procfs/fd path fails closed cleanly across Linux & macOS.
        let magic_link = root.join("magic_link");
        std::os::unix::fs::symlink("/dev/fd/0", &magic_link).unwrap();
        assert!(verify_regular_git_metadata_file(&magic_link, Some(64)).is_err());
        assert!(matches!(
            read_raw_bytes_checked(&magic_link),
            ConfigReadOutcome::SecurityViolation(_)
        ));

        // is_git_fsmonitor_ipc_socket accepts direct socket named fsmonitor--daemon.ipc only.
        let sock_path = root.join("fsmonitor--daemon.ipc");
        let other_sock = root.join("other.sock");
        let _l1 = std::os::unix::net::UnixListener::bind(&sock_path).expect("bind ipc socket");
        let _l2 = std::os::unix::net::UnixListener::bind(&other_sock).expect("bind other socket");
        let link_sock = root.join("link_ipc");
        std::os::unix::fs::symlink(&sock_path, &link_sock).unwrap();

        let sock_ft = std::fs::symlink_metadata(&sock_path).unwrap().file_type();
        let other_ft = std::fs::symlink_metadata(&other_sock).unwrap().file_type();
        let link_ft = std::fs::symlink_metadata(&link_sock).unwrap().file_type();
        let file_ft = std::fs::symlink_metadata(&small).unwrap().file_type();

        assert!(is_git_fsmonitor_ipc_socket(
            OsStr::new("fsmonitor--daemon.ipc"),
            sock_ft
        ));
        assert!(is_git_fsmonitor_ipc_socket(
            OsStr::new("FSMONITOR--DAEMON.IPC"),
            sock_ft
        ));
        assert!(!is_git_fsmonitor_ipc_socket(
            OsStr::new("other.sock"),
            other_ft
        ));
        assert!(!is_git_fsmonitor_ipc_socket(
            OsStr::new("fsmonitor--daemon.ipc"),
            link_ft
        ));
        assert!(!is_git_fsmonitor_ipc_socket(
            OsStr::new("fsmonitor--daemon.ipc"),
            file_ft
        ));
    }
}

#[test]
fn test_index_guard_varint_extensions_and_shared_index_validation_matrix() {
    // 1. decode_git_varint edge cases.
    assert_eq!(decode_git_varint(&[]), None);
    assert_eq!(decode_git_varint(&[0x05, 0xaa]), Some((5, &[0xaa][..])));
    // (1 + 1) * 128 + 3 = 259
    assert_eq!(decode_git_varint(&[0x81, 0x03]), Some((259, &[][..])));
    assert_eq!(decode_git_varint(&[0x81]), None); // truncated continuation
    assert_eq!(decode_git_varint(&[0xff; 16]), None); // overflow

    // 2. TREE extension validator: valid nested tree, invalidated (-1), excessive depth, excessive alloc.
    let mut valid_tree = Vec::new();
    valid_tree.extend_from_slice(b"\x002 1\n");
    valid_tree.extend_from_slice(&[0x11u8; 20]);
    valid_tree.extend_from_slice(b"sub\0-1 0\n"); // invalidated entry count (-1) has no trailing hash
    assert!(verify_index_tree_extension_iterative(&valid_tree, 20).is_ok());

    let mut deep_tree = Vec::new();
    for i in 0..260 {
        deep_tree.extend_from_slice(format!("d{i}\0-1 1\n").as_bytes());
    }
    assert!(verify_index_tree_extension_iterative(&deep_tree, 20).is_err());

    let huge_alloc_tree = b"\0-1 1000000\n";
    assert!(verify_index_tree_extension_iterative(huge_alloc_tree, 20).is_err());

    // 3. UNTR extension validator: missing trailing NUL, valid 0-block & nested blocks,
    //    overflowing varint, >500k dir blocks, >256 depth.
    assert!(verify_index_untr_extension_iterative(b"no_nul", 20).is_ok());
    let mut untr_overflow = vec![0xff; 16];
    untr_overflow.push(0);
    assert!(verify_index_untr_extension_iterative(&untr_overflow, 20).is_err());

    let build_untr_prefix = |dir_blocks_varint: &[u8], body: &[u8]| -> Vec<u8> {
        let mut buf = Vec::new();
        buf.push(0); // ident_len = 0
        buf.extend_from_slice(&[0u8; 36 + 36 + 4 + 40]); // fixed_hdr (SHA-1)
        buf.push(0); // empty root exclude path NUL
        buf.extend_from_slice(dir_blocks_varint);
        buf.extend_from_slice(body);
        buf.push(0); // trailing NUL
        buf
    };
    assert!(verify_index_untr_extension_iterative(&build_untr_prefix(&[0], &[]), 20).is_ok());
    // Valid 1 root block with 1 untracked name "foo" and 1 child dir block "sub".
    let valid_untr_body = b"\x01\x01\0foo\0\x00\x00sub\0";
    assert!(
        verify_index_untr_extension_iterative(&build_untr_prefix(&[2], valid_untr_body), 20)
            .is_ok()
    );
    // Depth > 256 in UNTR must fail closed.
    let mut deep_untr_body = Vec::new();
    for _ in 0..260 {
        deep_untr_body.extend_from_slice(b"\x00\x01d\0");
    }
    assert!(
        verify_index_untr_extension_iterative(
            &build_untr_prefix(&[0x81, 0x05], &deep_untr_body),
            20
        )
        .is_err()
    );

    // 4. REUC extension validator: valid multi-stage entry and truncated entry.
    let mut valid_reuc = Vec::new();
    valid_reuc.extend_from_slice(b"conflict.txt\x000\x00100644\x00100644\0");
    valid_reuc.extend_from_slice(&[0xaa; 20]); // stage 2
    valid_reuc.extend_from_slice(&[0xbb; 20]); // stage 3
    assert!(verify_index_reuc_extension_iterative(&valid_reuc, 20).is_ok());
    assert!(verify_index_reuc_extension_iterative(b"trunc_no_nul", 20).is_ok());

    // 5. Binary index & sharedindex validation matrix.
    let dir = tempfile::tempdir().unwrap();
    let git_dir = dir.path();
    let oid_hex = "1111111111111111111111111111111111111111";
    let shared_path = git_dir.join(format!("sharedindex.{oid_hex}"));

    // Truncated sharedindex -> Err.
    std::fs::write(&shared_path, b"DIRC").unwrap();
    assert!(verify_index_binary_nonblocking(&shared_path, true).is_err());

    // Bad magic sharedindex -> Err.
    let mut bad_magic = vec![0u8; 32];
    bad_magic[0..4].copy_from_slice(b"XXXX");
    bad_magic[12..32].copy_from_slice(&[0x11; 20]);
    std::fs::write(&shared_path, &bad_magic).unwrap();
    assert!(verify_index_binary_nonblocking(&shared_path, true).is_err());

    // All-zero trailing checksum -> Err.
    let mut zero_chk = vec![0u8; 32];
    zero_chk[0..4].copy_from_slice(b"DIRC");
    zero_chk[4..8].copy_from_slice(&2u32.to_be_bytes());
    std::fs::write(&shared_path, &zero_chk).unwrap();
    assert!(verify_index_binary_nonblocking(&shared_path, true).is_err());

    // Mismatched trailing checksum vs filename OID -> Err.
    let mut bad_chk = zero_chk.clone();
    bad_chk[12..32].copy_from_slice(&[0x22; 20]);
    std::fs::write(&shared_path, &bad_chk).unwrap();
    assert!(verify_index_binary_nonblocking(&shared_path, true).is_err());

    // Unsupported version 5 -> Err.
    let mut bad_ver = zero_chk.clone();
    bad_ver[4..8].copy_from_slice(&5u32.to_be_bytes());
    bad_ver[12..32].copy_from_slice(&[0x11; 20]);
    std::fs::write(&shared_path, &bad_ver).unwrap();
    assert!(verify_index_binary_nonblocking(&shared_path, true).is_err());

    // Excessive entry count (> 1,048,576) -> Err even on regular index.
    let idx_path = git_dir.join("index");
    let mut huge_count = vec![0u8; 32];
    huge_count[0..4].copy_from_slice(b"DIRC");
    huge_count[4..8].copy_from_slice(&2u32.to_be_bytes());
    huge_count[8..12].copy_from_slice(&2_000_000u32.to_be_bytes());
    huge_count[12..32].copy_from_slice(&[0x11; 20]);
    std::fs::write(&idx_path, &huge_count).unwrap();
    assert!(verify_index_binary_nonblocking(&idx_path, false).is_err());

    // Nested `link` extension inside sharedindex -> Err.
    let mut nested_link = Vec::new();
    nested_link.extend_from_slice(b"DIRC");
    nested_link.extend_from_slice(&2u32.to_be_bytes());
    nested_link.extend_from_slice(&0u32.to_be_bytes());
    nested_link.extend_from_slice(b"link");
    nested_link.extend_from_slice(&4u32.to_be_bytes());
    nested_link.extend_from_slice(&[0u8; 4]);
    nested_link.extend_from_slice(&[0x11; 20]);
    std::fs::write(&shared_path, &nested_link).unwrap();
    assert!(verify_index_binary_nonblocking(&shared_path, true).is_err());

    // Truncated known extension (`TREE`) -> Err.
    let mut trunc_ext = Vec::new();
    trunc_ext.extend_from_slice(b"DIRC");
    trunc_ext.extend_from_slice(&2u32.to_be_bytes());
    trunc_ext.extend_from_slice(&0u32.to_be_bytes());
    trunc_ext.extend_from_slice(b"TREE");
    trunc_ext.extend_from_slice(&100u32.to_be_bytes()); // declares 100 bytes, has 2
    trunc_ext.extend_from_slice(&[0u8; 2]);
    trunc_ext.extend_from_slice(&[0x11; 20]);
    std::fs::write(&idx_path, &trunc_ext).unwrap();
    assert!(verify_index_binary_nonblocking(&idx_path, false).is_err());

    // V2 entry with forbidden 0x0fff (>= 4095) path length -> Err.
    let mut v2_long = Vec::new();
    v2_long.extend_from_slice(b"DIRC");
    v2_long.extend_from_slice(&2u32.to_be_bytes());
    v2_long.extend_from_slice(&1u32.to_be_bytes());
    v2_long.extend_from_slice(&[0u8; 60]); // 40 fixed + 20 hash
    v2_long.extend_from_slice(&0x0fffu16.to_be_bytes()); // flags
    v2_long.extend_from_slice(&[0x11; 20]);
    std::fs::write(&idx_path, &v2_long).unwrap();
    assert!(verify_index_binary_nonblocking(&idx_path, false).is_err());

    // V4 entry 0 with non-zero strip_len -> Err.
    let mut v4_strip0 = Vec::new();
    v4_strip0.extend_from_slice(b"DIRC");
    v4_strip0.extend_from_slice(&4u32.to_be_bytes());
    v4_strip0.extend_from_slice(&1u32.to_be_bytes());
    v4_strip0.extend_from_slice(&[0u8; 60]);
    v4_strip0.extend_from_slice(&1u16.to_be_bytes()); // flags len = 1
    v4_strip0.push(1); // non-zero strip_len on entry 0!
    v4_strip0.extend_from_slice(b"a\0");
    v4_strip0.extend_from_slice(&[0x11; 20]);
    std::fs::write(&idx_path, &v4_strip0).unwrap();
    assert!(verify_index_binary_nonblocking(&idx_path, false).is_err());

    // V4 entry 0 with flags length mismatch -> Err.
    let mut v4_mismatch = Vec::new();
    v4_mismatch.extend_from_slice(b"DIRC");
    v4_mismatch.extend_from_slice(&4u32.to_be_bytes());
    v4_mismatch.extend_from_slice(&1u32.to_be_bytes());
    v4_mismatch.extend_from_slice(&[0u8; 60]);
    v4_mismatch.extend_from_slice(&9u16.to_be_bytes()); // claims len 9, actual "a" is 1
    v4_mismatch.push(0);
    v4_mismatch.extend_from_slice(b"a\0");
    v4_mismatch.extend_from_slice(&[0x11; 20]);
    std::fs::write(&idx_path, &v4_mismatch).unwrap();
    assert!(verify_index_binary_nonblocking(&idx_path, false).is_err());

    // > 64 `sharedindex.*` files in git_dir rejected by `verify_git_index_and_shared_indexes_nonblocking`.
    let many_dir = tempfile::tempdir().unwrap();
    for i in 0..66u32 {
        let hex = format!("{:040x}", i + 1);
        let mut valid_sh = Vec::new();
        valid_sh.extend_from_slice(b"DIRC");
        valid_sh.extend_from_slice(&2u32.to_be_bytes());
        valid_sh.extend_from_slice(&0u32.to_be_bytes());
        let oid = gix::ObjectId::from_hex(hex.as_bytes()).unwrap();
        valid_sh.extend_from_slice(oid.as_bytes());
        std::fs::write(
            many_dir.path().join(format!("sharedindex.{hex}")),
            &valid_sh,
        )
        .unwrap();
    }
    assert!(matches!(
        verify_git_index_and_shared_indexes_nonblocking(many_dir.path()),
        Err(TigError::Security(_))
    ));
}

#[test]
fn test_git_discovery_gitfile_commondir_and_is_valid_git_dir_edge_cases() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // 1. resolve_gitfile: relative target with trailing spaces (adds trimmed defensive scan_dir),
    //    chained gitfile (only hop 0 authoritative), invalid prefix, and procfs rejection.
    let gf_ws = root.join("gf_ws");
    std::fs::write(&gf_ws, "gitdir: sub/../actual_gd  \r\n").unwrap();
    let mut sec = None;
    let mut watched = Vec::new();
    let mut pre = Vec::new();
    let res_ws = resolve_gitfile(&gf_ws, root, &mut sec, &mut watched, &mut pre);
    assert!(sec.is_none());
    assert_eq!(
        res_ws.authoritative.as_deref(),
        Some(root.join("sub/../actual_gd  ").as_path())
    );
    assert!(res_ws.scan_dirs.contains(&root.join("actual_gd")));

    // Chained gitfiles: hop 0 points to hop1 file -> authoritative stays None, hop1 target in scan_dirs.
    let hop1 = root.join("hop1_gitfile");
    let hop0 = root.join("hop0_gitfile");
    std::fs::write(&hop1, "gitdir: final_gd\n").unwrap();
    std::fs::write(&hop0, "gitdir: hop1_gitfile\n").unwrap();
    let res_chain = resolve_gitfile(&hop0, root, &mut sec, &mut watched, &mut pre);
    assert!(res_chain.authoritative.is_none());
    assert!(res_chain.scan_dirs.contains(&root.join("final_gd")));

    // Forbidden procfs target inside gitfile sets security_error.
    let gf_proc = root.join("gf_proc");
    std::fs::write(&gf_proc, "gitdir: /proc/self/fd/0\n").unwrap();
    let mut sec_proc = None;
    let res_proc = resolve_gitfile(&gf_proc, root, &mut sec_proc, &mut watched, &mut pre);
    assert!(res_proc.authoritative.is_none());
    assert!(sec_proc.is_some());

    // Invalid prefix & empty target return None without security error.
    let gf_bad = root.join("gf_bad");
    std::fs::write(&gf_bad, "not-a-gitfile\n").unwrap();
    let mut sec_bad = None;
    assert!(
        resolve_gitfile(&gf_bad, root, &mut sec_bad, &mut watched, &mut pre)
            .authoritative
            .is_none()
    );
    assert!(sec_bad.is_none());

    // 2. resolve_commondir: missing, empty 0-byte, newline-only (maps back to git_dir),
    //    relative with trailing space, and procfs rejection.
    let gd_empty = root.join("gd_empty");
    std::fs::create_dir_all(&gd_empty).unwrap();
    assert!(
        resolve_commondir(&gd_empty, &mut sec, &mut watched, &mut pre)
            .authoritative
            .is_none()
    );
    std::fs::write(gd_empty.join("commondir"), b"").unwrap();
    assert!(
        resolve_commondir(&gd_empty, &mut sec, &mut watched, &mut pre)
            .authoritative
            .is_none()
    );
    std::fs::write(gd_empty.join("commondir"), b"\r\n").unwrap();
    assert_eq!(
        resolve_commondir(&gd_empty, &mut sec, &mut watched, &mut pre).authoritative,
        Some(gd_empty.clone())
    );
    std::fs::write(gd_empty.join("commondir"), b"../common_real \n").unwrap();
    let cd_ws = resolve_commondir(&gd_empty, &mut sec, &mut watched, &mut pre);
    assert!(cd_ws.authoritative.is_some());
    assert!(cd_ws.scan_dirs.contains(&root.join("common_real")));

    std::fs::write(gd_empty.join("commondir"), b"/proc/self/fd/0\n").unwrap();
    let mut sec_cd = None;
    assert!(
        resolve_commondir(&gd_empty, &mut sec_cd, &mut watched, &mut pre)
            .authoritative
            .is_none()
    );
    assert!(sec_cd.is_some());

    // 3. is_valid_git_dir: symlink HEAD pointing to `refs/heads/main` vs non-ref target.
    #[cfg(unix)]
    {
        let gd_sym = root.join("gd_sym");
        std::fs::create_dir_all(gd_sym.join("objects")).unwrap();
        std::fs::create_dir_all(gd_sym.join("refs")).unwrap();
        std::os::unix::fs::symlink("refs/heads/main", gd_sym.join("HEAD")).unwrap();
        let no_common = ResolvedCommonDir {
            authoritative: None,
            scan_dirs: Vec::new(),
        };
        let mut sec_sym = None;
        assert!(is_valid_git_dir(
            &gd_sym,
            &no_common,
            &mut sec_sym,
            &mut watched,
            &mut pre
        ));

        std::fs::remove_file(gd_sym.join("HEAD")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", gd_sym.join("HEAD")).unwrap();
        assert!(!is_valid_git_dir(
            &gd_sym,
            &no_common,
            &mut sec_sym,
            &mut watched,
            &mut pre
        ));
    }
}

#[test]
fn test_midx_pnam_validator_and_tree_sorting_and_bounded_peel() {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path();

    // 1. MIDX validation: truncated, bad magic, non-midx ignored, valid PNAM, traversal PNAM, duplicate PNAM.
    let midx = pack_dir.join("multi-pack-index");
    std::fs::write(&midx, b"short").unwrap();
    assert!(verify_midx_pnam_nonblocking(&midx, pack_dir).is_err());

    std::fs::write(&midx, b"NOT_MIDX_12345").unwrap();
    assert!(verify_midx_pnam_nonblocking(&midx, pack_dir).is_err());

    // Non-midx filename with non-MIDX bytes returns Ok.
    let plain = pack_dir.join("notes.txt");
    std::fs::write(&plain, b"NOT_MIDX_12345").unwrap();
    assert!(verify_midx_pnam_nonblocking(&plain, pack_dir).is_ok());

    let build_midx = |chunks: &[(&[u8; 4], &[u8])], num_packs: u32| -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"MIDX");
        out.push(1); // version
        out.push(1); // SHA-1
        out.push(chunks.len() as u8);
        out.push(0); // base_midx_files
        out.extend_from_slice(&num_packs.to_be_bytes());
        let mut offset = 12u64 + ((chunks.len() + 1) as u64) * 12;
        for (sig, payload) in chunks {
            out.extend_from_slice(*sig);
            out.extend_from_slice(&offset.to_be_bytes());
            offset += payload.len() as u64;
        }
        // Sentinel terminator chunk entry
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&offset.to_be_bytes());
        for (_, payload) in chunks {
            out.extend_from_slice(payload);
        }
        out
    };

    // Valid PNAM pointing at safe pack-1234.idx in pack_dir.
    std::fs::write(pack_dir.join("pack-1234.idx"), b"dummy").unwrap();
    std::fs::write(&midx, build_midx(&[(b"PNAM", b"pack-1234.idx\0")], 1)).unwrap();
    assert!(verify_midx_pnam_nonblocking(&midx, pack_dir).is_ok());

    // Traversal PNAM (`../evil.idx`) rejected.
    std::fs::write(&midx, build_midx(&[(b"PNAM", b"../evil.idx\0")], 1)).unwrap();
    assert!(verify_midx_pnam_nonblocking(&midx, pack_dir).is_err());

    // Duplicate PNAM chunks rejected.
    std::fs::write(
        &midx,
        build_midx(
            &[(b"PNAM", b"pack-1234.idx\0"), (b"PNAM", b"pack-1234.idx\0")],
            1,
        ),
    )
    .unwrap();
    assert!(verify_midx_pnam_nonblocking(&midx, pack_dir).is_err());

    // Missing PNAM chunk when num_packs > 0 rejected.
    std::fs::write(&midx, build_midx(&[(b"OIDF", &[0u8; 4])], 1)).unwrap();
    assert!(verify_midx_pnam_nonblocking(&midx, pack_dir).is_err());

    // 2. verify_tree_entries_sorted: sorted OK, unsorted rejected, duplicate rejected, invalid name rejected.
    let make_tree = |entries: &[(&str, &str)]| -> Vec<u8> {
        let mut out = Vec::new();
        for (mode, name) in entries {
            out.extend_from_slice(mode.as_bytes());
            out.push(b' ');
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            out.extend_from_slice(&[0x11u8; 20]);
        }
        out
    };
    assert!(
        verify_tree_entries_sorted(
            &make_tree(&[("100644", "a.txt"), ("40000", "b")]),
            gix::hash::Kind::Sha1
        )
        .is_ok()
    );
    assert!(
        verify_tree_entries_sorted(
            &make_tree(&[("100644", "z.txt"), ("100644", "a.txt")]),
            gix::hash::Kind::Sha1
        )
        .is_err()
    );
    assert!(
        verify_tree_entries_sorted(
            &make_tree(&[("100644", "dup"), ("100644", "dup")]),
            gix::hash::Kind::Sha1
        )
        .is_err()
    );
    assert!(
        verify_tree_entries_sorted(&make_tree(&[("100644", "..")]), gix::hash::Kind::Sha1).is_err()
    );

    // 3. peel_object_to_kind_bounded: tag -> commit -> tree succeeds; blob -> commit fails; deep tag chain (>16) fails closed.
    let repo_dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(repo_dir.path())
            .output()
            .expect("git");
        assert!(out.status.success(), "git {args:?} failed");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Peel Tester"]);
    run(&["config", "user.email", "peel@example.com"]);
    std::fs::write(repo_dir.path().join("f.txt"), "hello\n").unwrap();
    run(&["add", "f.txt"]);
    run(&["commit", "-m", "init"]);
    run(&["tag", "-a", "t0", "-m", "tag 0", "HEAD"]);
    for i in 1..=18 {
        run(&[
            "tag",
            "-a",
            &format!("t{i}"),
            "-m",
            &format!("tag {i}"),
            &format!("t{}", i - 1),
        ]);
    }
    let t0 = gix::ObjectId::from_hex(run(&["rev-parse", "t0"]).as_bytes()).unwrap();
    let t18 = gix::ObjectId::from_hex(run(&["rev-parse", "t18"]).as_bytes()).unwrap();
    let blob = gix::ObjectId::from_hex(run(&["rev-parse", "HEAD:f.txt"]).as_bytes()).unwrap();
    let repo = gix::open(repo_dir.path()).unwrap();

    // Tag -> Commit -> Tree peel succeeds.
    let peeled_tree = peel_object_to_kind_bounded(&repo, t0, gix::objs::Kind::Tree)
        .expect("tag -> commit -> tree must succeed");
    assert_eq!(peeled_tree.kind, gix::objs::Kind::Tree);

    // Blob cannot peel to Commit.
    assert!(matches!(
        peel_object_to_kind_bounded(&repo, blob, gix::objs::Kind::Commit),
        Err(TigError::Git(_))
    ));

    // >16-hop tag chain fails closed with Security error.
    assert!(matches!(
        peel_object_to_kind_bounded(&repo, t18, gix::objs::Kind::Commit),
        Err(TigError::Security(_))
    ));
}

#[test]
fn test_command_overrides_refspec_bytes_gitignores_and_gitmodules_scanner() {
    // 1. apply_env_config_overrides enforces MAX_GIT_CONFIG_OVERRIDES and supports protocol lock.
    let mut cmd = std::process::Command::new("git");
    apply_env_config_overrides(
        &mut cmd,
        &[(
            std::ffi::OsString::from("core.fsmonitor"),
            std::ffi::OsString::from("false"),
        )],
        "false",
        true,
    )
    .expect("small override list succeeds");
    let envs: Vec<_> = cmd.get_envs().collect();
    assert!(
        envs.iter()
            .any(|(k, v)| *k == OsStr::new("GIT_CONFIG_COUNT") && *v == Some(OsStr::new("4")))
    );
    assert!(
        envs.iter()
            .any(|(k, v)| *k == OsStr::new("GIT_CONFIG_KEY_3")
                && *v == Some(OsStr::new("protocol.allow")))
    );

    let too_many: Vec<(std::ffi::OsString, std::ffi::OsString)> = (0..MAX_GIT_CONFIG_OVERRIDES)
        .map(|i| (format!("k.{i}").into(), "v".into()))
        .collect();
    let mut cmd_over = std::process::Command::new("git");
    assert!(matches!(
        apply_env_config_overrides(&mut cmd_over, &too_many, "false", false),
        Err(TigError::Security(_))
    ));

    // 2. probe_git_config_count_support_with returns Err on missing binary without panicking.
    assert!(
        probe_git_config_count_support_with(OsStr::new("/nonexistent/git-binary-12345")).is_err()
    );

    // 3. verify_config_refspec_bytes_nonblocking: empty/valid refspecs pass; traversal/control-byte
    //    wildcards fail; FIFO under matched root dir fails non-blockingly.
    let dir = tempfile::tempdir().unwrap();
    let gd = dir.path().join(".git");
    std::fs::create_dir_all(gd.join("refs/heads")).unwrap();
    std::fs::create_dir_all(gd.join("hooks")).unwrap();
    assert!(verify_config_refspec_bytes_nonblocking(b"   ", &gd, &gd).is_ok());
    assert!(
        verify_config_refspec_bytes_nonblocking(b"+refs/heads/*:refs/remotes/origin/*", &gd, &gd)
            .is_ok()
    );
    assert!(
        verify_config_refspec_bytes_nonblocking(b"../escape/*:refs/heads/*", &gd, &gd).is_err()
    );
    assert!(verify_config_refspec_bytes_nonblocking(b"/abs/*:refs/heads/*", &gd, &gd).is_err());
    assert!(verify_config_refspec_bytes_nonblocking(b"bad\x01/*:refs/heads/*", &gd, &gd).is_err());
    #[cfg(unix)]
    {
        let fifo = gd.join("hooks/trap.fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo")
                .success()
        );
        assert!(
            verify_config_refspec_bytes_nonblocking(b"hooks/*:refs/heads/*", &gd, &gd).is_err()
        );
    }

    // 4. verify_worktree_gitignores_for_rel_path_nonblocking: valid dir passes, >32 depth fails,
    //    and planted FIFO `.gitignore` fails closed.
    let wt = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(wt.path().join("pkg/sub")).unwrap();
    std::fs::write(wt.path().join(".gitignore"), "*.tmp\n").unwrap();
    std::fs::write(wt.path().join("pkg/.gitignore"), "target/\n").unwrap();
    verify_worktree_gitignores_for_rel_path_nonblocking(wt.path(), Path::new("pkg/sub"))
        .expect("valid gitignores pass");

    let mut deep = wt.path().join("deep_ig");
    for i in 0..34 {
        deep = deep.join(format!("d{i}"));
    }
    std::fs::create_dir_all(&deep).unwrap();
    assert!(matches!(
        verify_worktree_gitignores_for_rel_path_nonblocking(wt.path(), Path::new("deep_ig")),
        Err(TigError::Security(_))
    ));
    #[cfg(unix)]
    {
        let ig_fifo_dir = wt.path().join("fifo_ig");
        std::fs::create_dir_all(&ig_fifo_dir).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(ig_fifo_dir.join(".gitignore"))
                .status()
                .expect("mkfifo")
                .success()
        );
        assert!(matches!(
            verify_worktree_gitignores_for_rel_path_nonblocking(wt.path(), Path::new("fifo_ig")),
            Err(TigError::Security(_))
        ));
    }

    // 5. ConfigSanitizationScanner::scan_gitmodules_bytes rejects NUL bytes and harvests subsections.
    let mut scanner_nul = ConfigSanitizationScanner::default();
    scanner_nul.scan_gitmodules_bytes(b"[submodule \"a\"]\0path = a\n", ".gitmodules");
    assert!(scanner_nul.security_error.is_some());

    let mut scanner_ok = ConfigSanitizationScanner::default();
    scanner_ok.scan_gitmodules_bytes(
        b"[submodule \"vendor/lib\"]\n\tpath = vendor/lib\n\turl = https://example.com/lib.git\n",
        ".gitmodules",
    );
    assert!(scanner_ok.security_error.is_none());
    assert!(scanner_ok.submodule_names.contains("vendor/lib"));
}
