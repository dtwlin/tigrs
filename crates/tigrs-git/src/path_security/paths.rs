// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Checked repository-relative path newtypes and worktree boundary/symlink verification.

use std::path::{Component, Path, PathBuf};
use tigrs_core::error::{Result, TigError};

/// A validated, non-empty, repository-relative UTF-8 path guaranteed free of NUL bytes,
/// `.` / `..` components, absolute prefixes, Git pathspec magic, and `.git` metadata segments.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepoRelPath(String);

impl RepoRelPath {
    /// Strictly validates and constructs a [`RepoRelPath`] from a repository-supplied path string.
    ///
    /// # Errors
    ///
    /// Returns [`TigError::Security`] if `path` is empty or contains forbidden components.
    pub fn parse(path: &str) -> Result<Self> {
        verify_strict_repo_relative_path(path).map(Self)
    }

    /// Returns the validated repository-relative path as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the validated repository-relative path as a [`Path`].
    #[must_use]
    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }

    /// Consumes the wrapper and returns the owned path string.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }

    /// Verifies that this path (including all intermediate and leaf symlinks) stays strictly
    /// inside `worktree_root` and outside `.git` metadata.
    ///
    /// # Errors
    ///
    /// Returns [`TigError::Security`] if any component or symlink escapes `worktree_root` or
    /// enters `.git`.
    pub fn verify_in_worktree(&self, worktree_root: &Path) -> Result<WorktreeSafePath> {
        verify_worktree_path_safety(worktree_root, &self.0).map(WorktreeSafePath)
    }
}

impl AsRef<str> for RepoRelPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AsRef<Path> for RepoRelPath {
    fn as_ref(&self) -> &Path {
        Path::new(&self.0)
    }
}

impl std::fmt::Display for RepoRelPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A validated, non-empty, byte-accurate repository-relative OS path (preserving non-UTF-8
/// Unix filenames) guaranteed free of NUL bytes, `.` / `..` components, absolute prefixes,
/// Git pathspec magic, and `.git` metadata segments.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepoRelOsPath(PathBuf);

impl RepoRelOsPath {
    /// Strictly validates and constructs a [`RepoRelOsPath`] from an OS path slice.
    ///
    /// # Errors
    ///
    /// Returns [`TigError::Security`] if `path` is empty or contains forbidden components.
    pub fn parse(path: &std::ffi::OsStr) -> Result<Self> {
        verify_strict_repo_relative_os_path(path).map(Self)
    }

    /// Strictly validates and constructs a [`RepoRelOsPath`] from raw Git path bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TigError::Security`] if `raw` is empty or contains forbidden components.
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            Self::parse(std::ffi::OsStr::from_bytes(raw))
        }
        #[cfg(not(unix))]
        {
            let owned = String::from_utf8_lossy(raw).into_owned();
            Self::parse(std::ffi::OsStr::new(&owned))
        }
    }

    /// Returns the validated path as an [`std::ffi::OsStr`].
    #[must_use]
    pub fn as_os_str(&self) -> &std::ffi::OsStr {
        self.0.as_os_str()
    }

    /// Returns the validated path as a [`Path`].
    #[must_use]
    pub fn as_path(&self) -> &Path {
        self.0.as_path()
    }

    /// Consumes the wrapper and returns the inner [`PathBuf`].
    #[must_use]
    pub fn into_path_buf(self) -> PathBuf {
        self.0
    }

    /// Returns the validated path encoded as raw bytes (exact on Unix, UTF-8 lossy elsewhere).
    #[must_use]
    pub fn to_raw_bytes(&self) -> Vec<u8> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            self.0.as_os_str().as_bytes().to_vec()
        }
        #[cfg(not(unix))]
        {
            self.0.to_string_lossy().into_owned().into_bytes()
        }
    }

    /// Verifies that this path (including all intermediate and leaf symlinks) stays strictly
    /// inside `worktree_root` and outside `.git` metadata.
    ///
    /// # Errors
    ///
    /// Returns [`TigError::Security`] if any component or symlink escapes `worktree_root` or
    /// enters `.git`.
    pub fn verify_in_worktree(&self, worktree_root: &Path) -> Result<WorktreeSafePath> {
        verify_worktree_os_path_safety(worktree_root, self.as_os_str()).map(WorktreeSafePath)
    }

    /// Verifies that every parent directory of this path stays strictly inside `worktree_root`
    /// and outside `.git` metadata, without following a leaf symlink.
    ///
    /// # Errors
    ///
    /// Returns [`TigError::Security`] if any parent component or symlink escapes `worktree_root`
    /// or enters `.git`.
    pub fn verify_parent_in_worktree(&self, worktree_root: &Path) -> Result<()> {
        if let Some(parent) = self.0.parent()
            && !parent.as_os_str().is_empty()
        {
            verify_worktree_os_path_safety(worktree_root, parent.as_os_str())?;
        }
        Ok(())
    }
}

impl AsRef<Path> for RepoRelOsPath {
    fn as_ref(&self) -> &Path {
        self.0.as_path()
    }
}

impl AsRef<std::ffi::OsStr> for RepoRelOsPath {
    fn as_ref(&self) -> &std::ffi::OsStr {
        self.0.as_os_str()
    }
}

/// An absolute filesystem path verified to reside strictly inside a repository worktree and
/// outside `.git` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeSafePath(pub(super) PathBuf);

impl WorktreeSafePath {
    /// Verifies a relative UTF-8 path against `worktree_root` and returns a [`WorktreeSafePath`].
    ///
    /// # Errors
    ///
    /// Returns [`TigError::Security`] if the path escapes `worktree_root` or enters `.git`.
    pub fn verify(worktree_root: &Path, rel_path: &str) -> Result<Self> {
        verify_worktree_path_safety(worktree_root, rel_path).map(Self)
    }

    /// Verifies a relative OS path against `worktree_root` and returns a [`WorktreeSafePath`].
    ///
    /// # Errors
    ///
    /// Returns [`TigError::Security`] if the path escapes `worktree_root` or enters `.git`.
    pub fn verify_os(worktree_root: &Path, rel_path: &std::ffi::OsStr) -> Result<Self> {
        verify_worktree_os_path_safety(worktree_root, rel_path).map(Self)
    }

    /// Returns the verified filesystem path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        self.0.as_path()
    }

    /// Consumes the wrapper and returns the verified [`PathBuf`].
    #[must_use]
    pub fn into_path_buf(self) -> PathBuf {
        self.0
    }
}

impl AsRef<Path> for WorktreeSafePath {
    fn as_ref(&self) -> &Path {
        self.0.as_path()
    }
}

/// Verifies that a relative git or worktree path is well-formed and does not attempt
/// directory traversal outside its root.
///
/// Returns the normalized relative path string if valid.
///
/// # Errors
///
/// Returns [`TigError::Security`] if the path contains null bytes, starts with a root/prefix,
/// or contains `..` components that would navigate above the root.
pub fn verify_relative_path(path: &str) -> Result<String> {
    if path.contains('\0') {
        return Err(TigError::Security(
            "Path contains forbidden null byte".to_string(),
        ));
    }
    if path.is_empty() {
        return Ok(String::new());
    }
    if path.starts_with(":(")
        || path.starts_with(":/")
        || path.starts_with(":!")
        || path.starts_with(":^")
    {
        return Err(TigError::Security(format!(
            "Git pathspec magic prefixes are forbidden in repository paths: '{path}'"
        )));
    }

    let p = Path::new(path);
    for comp in p.components() {
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            return Err(TigError::Security(format!(
                "Absolute paths are forbidden in repository queries: '{path}'"
            )));
        }
    }

    // Leverage gix::path::normalize to resolve lexical components and detect root escapes.
    let normalized = gix::path::normalize(std::borrow::Cow::Borrowed(p), Path::new(""))
        .ok_or_else(|| {
            TigError::Security(format!("Path traversal attempt escaping root: '{path}'"))
        })?;

    let parts: Vec<String> = normalized
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_string()),
            _ => None,
        })
        .collect();

    // Prevent direct access to internal .git directory or metadata structures
    if parts.iter().any(|part| part.eq_ignore_ascii_case(".git")) {
        return Err(TigError::Security(format!(
            "Direct access to .git metadata directory is forbidden: '{path}'"
        )));
    }

    Ok(parts.join("/"))
}

#[inline]
pub(super) fn is_path_sep_byte(b: u8) -> bool {
    #[cfg(unix)]
    {
        b == b'/'
    }
    #[cfg(not(unix))]
    {
        b == b'/' || b == b'\\'
    }
}

/// Strictly verifies a repository-supplied relative path, rejecting any `.` or `..`
/// traversal components, empty paths, absolute paths, NUL bytes, pathspec magic,
/// and `.git` metadata segments.
///
/// Use this for paths originating from Git output, index entries, or diff headers.
/// For user-typed CLI paths that may legitimately contain `./` or cancelling `a/../b`,
/// use [`verify_relative_path`].
///
/// # Errors
///
/// Returns [`TigError::Security`] if the path is empty or contains forbidden components.
pub fn verify_strict_repo_relative_path(path: &str) -> Result<String> {
    if path.contains('\0') {
        return Err(TigError::Security(
            "Path contains forbidden null byte".to_string(),
        ));
    }
    if path.is_empty() {
        return Err(TigError::Security(
            "Empty repository-relative path is forbidden".to_string(),
        ));
    }
    if path.starts_with(":(")
        || path.starts_with(":/")
        || path.starts_with(":!")
        || path.starts_with(":^")
    {
        return Err(TigError::Security(format!(
            "Git pathspec magic prefixes are forbidden in repository paths: '{path}'"
        )));
    }
    // `std::path::Path::components()` silently drops interior `.` segments (e.g. `a/./b` -> `a/b`),
    // so inspect raw separator-delimited segments first.
    if path
        .as_bytes()
        .split(|&b| is_path_sep_byte(b))
        .any(|seg| seg == b"." || seg == b"..")
    {
        return Err(TigError::Security(format!(
            "Relative dot components ('.' / '..') are forbidden in repository paths: '{path}'"
        )));
    }

    let mut parts = Vec::new();
    for comp in Path::new(path).components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                return Err(TigError::Security(format!(
                    "Absolute paths are forbidden in repository queries: '{path}'"
                )));
            }
            Component::CurDir | Component::ParentDir => {
                return Err(TigError::Security(format!(
                    "Relative dot components ('.' / '..') are forbidden in repository paths: '{path}'"
                )));
            }
            Component::Normal(part) => {
                let s = part.to_string_lossy();
                if s.eq_ignore_ascii_case(".git") {
                    return Err(TigError::Security(format!(
                        "Direct access to .git metadata directory is forbidden: '{path}'"
                    )));
                }
                parts.push(s.into_owned());
            }
        }
    }

    if parts.is_empty() {
        return Err(TigError::Security(format!(
            "Empty repository-relative path is forbidden: '{path}'"
        )));
    }
    Ok(parts.join("/"))
}

pub(super) fn verify_within_worktree_and_not_git(
    candidate: &Path,
    canonical_root: &Path,
    dot_git: &Path,
    rel_path: &str,
) -> Result<()> {
    let rel_from_root = candidate.strip_prefix(canonical_root).map_err(|_| {
        TigError::Security(format!(
            "Symlink '{rel_path}' target escapes worktree (points outside worktree to '{}')",
            candidate.display()
        ))
    })?;
    if candidate.starts_with(dot_git)
        || rel_from_root
            .components()
            .any(|c| c.as_os_str().to_string_lossy().eq_ignore_ascii_case(".git"))
    {
        return Err(TigError::Security(format!(
            "Symlink '{rel_path}' points into .git metadata directory: '{}'",
            candidate.display()
        )));
    }
    Ok(())
}

pub(super) fn resolve_worktree_components(
    canonical_root: &Path,
    dot_git: &Path,
    base: &Path,
    rel: &Path,
    rel_path_display: &str,
    hops: &mut usize,
    enforce_each_step: bool,
) -> Result<PathBuf> {
    use std::path::Component;
    const MAX_SYMLINK_DEPTH: usize = 40;

    if *hops > MAX_SYMLINK_DEPTH {
        return Err(TigError::Security(format!(
            "Symlink depth limit exceeded while resolving '{rel_path_display}'"
        )));
    }

    let mut current = base.to_path_buf();
    let mut enforce = enforce_each_step && current.starts_with(canonical_root);
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                current.pop();
                if enforce {
                    verify_within_worktree_and_not_git(
                        &current,
                        canonical_root,
                        dot_git,
                        rel_path_display,
                    )?;
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                current = PathBuf::from("/");
                enforce = false;
            }
            Component::Normal(part) => {
                if enforce && part.to_string_lossy().eq_ignore_ascii_case(".git") {
                    return Err(TigError::Security(format!(
                        "Symlink '{rel_path_display}' points into .git metadata directory"
                    )));
                }
                current.push(part);
                if current.is_symlink() {
                    *hops = hops.saturating_add(1);
                    if *hops > MAX_SYMLINK_DEPTH {
                        return Err(TigError::Security(format!(
                            "Symlink depth limit exceeded while resolving '{rel_path_display}'"
                        )));
                    }
                    let link_target = std::fs::read_link(&current)?;
                    let (link_base, enforce_inner) = if link_target.is_absolute() {
                        (PathBuf::from("/"), false)
                    } else {
                        (
                            current.parent().unwrap_or(canonical_root).to_path_buf(),
                            enforce,
                        )
                    };
                    current = resolve_worktree_components(
                        canonical_root,
                        dot_git,
                        &link_base,
                        &link_target,
                        rel_path_display,
                        hops,
                        enforce_inner,
                    )?;
                }
                if !enforce && current.starts_with(canonical_root) {
                    enforce = true;
                }
                if enforce {
                    verify_within_worktree_and_not_git(
                        &current,
                        canonical_root,
                        dot_git,
                        rel_path_display,
                    )?;
                }
            }
        }
    }

    if enforce_each_step || enforce {
        verify_within_worktree_and_not_git(&current, canonical_root, dot_git, rel_path_display)?;
    }
    Ok(current)
}

/// Verifies that a requested path inside `worktree_root` is safe to open and does not
/// escape the worktree via symlinks or directory traversal.
///
/// Returns the resolved `PathBuf` within `worktree_root`.
///
/// # Errors
///
/// Returns [`TigError::Security`] if the path or any intermediate symlink escapes `worktree_root`.
pub fn verify_worktree_path_safety(worktree_root: &Path, rel_path: &str) -> Result<PathBuf> {
    let clean_rel = verify_relative_path(rel_path)?;

    let canonical_root = worktree_root
        .canonicalize()
        .map_err(|e| TigError::Git(format!("Failed to resolve worktree root: {e}")))?;

    let dot_git = canonical_root.join(".git");
    let rel_p = Path::new(&clean_rel);

    // Resolve all path components and intermediate symlinks recursively so chained
    // symlinks (`link1 -> link2/nonexistent` where `link2 -> /outside` or `.git/hooks`)
    // are caught even when the final target file does not exist on disk.
    let mut full_hops = 0usize;
    let fully_resolved = resolve_worktree_components(
        &canonical_root,
        &dot_git,
        &canonical_root,
        rel_p,
        rel_path,
        &mut full_hops,
        true,
    )?;

    // Resolve parent directory symlinks while preserving the final leaf name so callers
    // checking `symlink_metadata` / `is_symlink()` on the returned path still observe leaf
    // symlinks directly without traversing uncanonicalized intermediate parent symlinks.
    if let (Some(parent), Some(file_name)) = (rel_p.parent(), rel_p.file_name()) {
        let resolved_parent = if parent.as_os_str().is_empty() {
            canonical_root
        } else {
            let mut parent_hops = 0usize;
            resolve_worktree_components(
                &canonical_root,
                &dot_git,
                &canonical_root,
                parent,
                rel_path,
                &mut parent_hops,
                true,
            )?
        };
        Ok(resolved_parent.join(file_name))
    } else {
        Ok(fully_resolved)
    }
}

/// Byte-accurate variant of [`verify_relative_path`] operating on [`std::ffi::OsStr`] (including non-UTF-8 Unix filenames).
pub fn verify_relative_os_path(path: &std::ffi::OsStr) -> Result<PathBuf> {
    #[cfg(unix)]
    let raw_bytes = {
        use std::os::unix::ffi::OsStrExt;
        path.as_bytes()
    };
    #[cfg(not(unix))]
    let raw_bytes = path.to_string_lossy().into_owned().into_bytes();

    if raw_bytes.contains(&0) {
        return Err(TigError::Security(
            "Path contains forbidden null byte".to_string(),
        ));
    }
    if raw_bytes.is_empty() {
        return Ok(PathBuf::new());
    }
    if raw_bytes.starts_with(b":(")
        || raw_bytes.starts_with(b":/")
        || raw_bytes.starts_with(b":!")
        || raw_bytes.starts_with(b":^")
    {
        return Err(TigError::Security(format!(
            "Git pathspec magic prefixes are forbidden in repository paths: '{}'",
            path.to_string_lossy()
        )));
    }
    // `std::path::Path::components()` silently drops interior `.` segments (e.g. `a/./b` -> `a/b`),
    // so inspect raw separator-delimited segments first.
    if raw_bytes
        .split(|&b| is_path_sep_byte(b))
        .any(|seg| seg == b"." || seg == b"..")
    {
        return Err(TigError::Security(format!(
            "Relative dot components ('.' / '..') are forbidden in repository paths: '{}'",
            path.to_string_lossy()
        )));
    }

    let p = Path::new(path);
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                return Err(TigError::Security(format!(
                    "Absolute paths are forbidden in repository queries: '{}'",
                    path.to_string_lossy()
                )));
            }
            Component::CurDir | Component::ParentDir => {
                return Err(TigError::Security(format!(
                    "Relative dot components ('.' / '..') are forbidden in repository paths: '{}'",
                    path.to_string_lossy()
                )));
            }
            Component::Normal(part) => {
                if part.to_string_lossy().eq_ignore_ascii_case(".git") {
                    return Err(TigError::Security(format!(
                        "Direct access to .git metadata directory is forbidden: '{}'",
                        path.to_string_lossy()
                    )));
                }
                parts.push(part);
            }
        }
    }

    let mut out = PathBuf::new();
    for part in parts {
        out.push(part);
    }
    Ok(out)
}

/// Byte-accurate strict variant of [`verify_strict_repo_relative_path`] operating on
/// [`std::ffi::OsStr`] (preserving non-UTF-8 Unix filenames while rejecting `.`, `..`,
/// empty paths, absolute paths, NUL bytes, pathspec magic, and `.git`).
///
/// # Errors
///
/// Returns [`TigError::Security`] if the path is empty or contains forbidden components.
pub fn verify_strict_repo_relative_os_path(path: &std::ffi::OsStr) -> Result<PathBuf> {
    #[cfg(unix)]
    let raw_bytes = {
        use std::os::unix::ffi::OsStrExt;
        path.as_bytes()
    };
    #[cfg(not(unix))]
    let raw_bytes = path.to_string_lossy().into_owned().into_bytes();

    if raw_bytes.contains(&0) {
        return Err(TigError::Security(
            "Path contains forbidden null byte".to_string(),
        ));
    }
    if raw_bytes.is_empty() {
        return Err(TigError::Security(
            "Empty repository-relative path is forbidden".to_string(),
        ));
    }
    if raw_bytes.starts_with(b":(")
        || raw_bytes.starts_with(b":/")
        || raw_bytes.starts_with(b":!")
        || raw_bytes.starts_with(b":^")
    {
        return Err(TigError::Security(format!(
            "Git pathspec magic prefixes are forbidden in repository paths: '{}'",
            path.to_string_lossy()
        )));
    }
    // `std::path::Path::components()` silently drops interior `.` segments (e.g. `a/./b` -> `a/b`),
    // so inspect raw separator-delimited segments first.
    if raw_bytes
        .split(|&b| is_path_sep_byte(b))
        .any(|seg| seg == b"." || seg == b"..")
    {
        return Err(TigError::Security(format!(
            "Relative dot components ('.' / '..') are forbidden in repository paths: '{}'",
            path.to_string_lossy()
        )));
    }

    let mut out = PathBuf::new();
    for comp in Path::new(path).components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                return Err(TigError::Security(format!(
                    "Absolute paths are forbidden in repository queries: '{}'",
                    path.to_string_lossy()
                )));
            }
            Component::CurDir | Component::ParentDir => {
                return Err(TigError::Security(format!(
                    "Relative dot components ('.' / '..') are forbidden in repository paths: '{}'",
                    path.to_string_lossy()
                )));
            }
            Component::Normal(part) => {
                if part.to_string_lossy().eq_ignore_ascii_case(".git") {
                    return Err(TigError::Security(format!(
                        "Direct access to .git metadata directory is forbidden: '{}'",
                        path.to_string_lossy()
                    )));
                }
                out.push(part);
            }
        }
    }

    if out.as_os_str().is_empty() {
        return Err(TigError::Security(format!(
            "Empty repository-relative path is forbidden: '{}'",
            path.to_string_lossy()
        )));
    }
    Ok(out)
}

/// Byte-accurate variant of [`verify_worktree_path_safety`] operating on [`std::ffi::OsStr`].
pub fn verify_worktree_os_path_safety(
    worktree_root: &Path,
    rel_path: &std::ffi::OsStr,
) -> Result<PathBuf> {
    let clean_rel = verify_relative_os_path(rel_path)?;
    let display_lossy = rel_path.to_string_lossy();

    let canonical_root = worktree_root
        .canonicalize()
        .map_err(|e| TigError::Git(format!("Failed to resolve worktree root: {e}")))?;

    let dot_git = canonical_root.join(".git");
    let rel_p = clean_rel.as_path();

    let mut full_hops = 0usize;
    let fully_resolved = resolve_worktree_components(
        &canonical_root,
        &dot_git,
        &canonical_root,
        rel_p,
        &display_lossy,
        &mut full_hops,
        true,
    )?;

    if let (Some(parent), Some(file_name)) = (rel_p.parent(), rel_p.file_name()) {
        let resolved_parent = if parent.as_os_str().is_empty() {
            canonical_root
        } else {
            let mut parent_hops = 0usize;
            resolve_worktree_components(
                &canonical_root,
                &dot_git,
                &canonical_root,
                parent,
                &display_lossy,
                &mut parent_hops,
                true,
            )?
        };
        Ok(resolved_parent.join(file_name))
    } else {
        Ok(fully_resolved)
    }
}

/// Verifies that all **parent** directory components of `rel_path` stay strictly within
/// `worktree_root` and outside `.git`, WITHOUT dereferencing the final leaf component.
///
/// Use this for `symlink_metadata` / `read_link` inspection of tracked symlinks (whose
/// targets may legitimately point outside the worktree) combined with `O_NOFOLLOW` when
/// opening regular files.
pub(crate) fn verify_worktree_parent_os_path_safety(
    worktree_root: &Path,
    rel_path: &std::ffi::OsStr,
) -> Result<PathBuf> {
    let clean_rel = verify_relative_os_path(rel_path)?;
    let display_lossy = rel_path.to_string_lossy();

    let canonical_root = worktree_root
        .canonicalize()
        .map_err(|e| TigError::Git(format!("Failed to resolve worktree root: {e}")))?;
    let dot_git = canonical_root.join(".git");
    let rel_p = clean_rel.as_path();

    let Some(file_name) = rel_p.file_name() else {
        return Err(TigError::Security(format!(
            "Invalid repository-relative path: '{display_lossy}'"
        )));
    };
    let resolved_parent = match rel_p.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            let mut parent_hops = 0usize;
            resolve_worktree_components(
                &canonical_root,
                &dot_git,
                &canonical_root,
                parent,
                &display_lossy,
                &mut parent_hops,
                true,
            )?
        }
        _ => canonical_root,
    };
    Ok(resolved_parent.join(file_name))
}

pub(super) fn normalize_lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}
