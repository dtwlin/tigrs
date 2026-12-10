// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Path traversal security and worktree boundary enforcement.
//!
//! Enforces that all file and directory reads stay strictly within the repository
//! worktree boundary, rejecting directory traversal attempts (`..`), absolute paths,
//! and symlinks pointing outside the repository.

use std::path::{Component, Path, PathBuf};
use tigrs_core::error::{Result, TigError};

/// Maximum number of `GIT_CONFIG_KEY_<N>` / `GIT_CONFIG_VALUE_<N>` entries that
/// [`safe_git_command`] or [`apply_untrusted_repo_env`] will emit for a single subprocess.
///
/// Bounding the override table prevents a hostile repository from triggering `E2BIG` or
/// scanner resource exhaustion via thousands of synthetic `[filter "..."]` or `.gitattributes`
/// driver declarations.
pub const MAX_GIT_CONFIG_OVERRIDES: usize = 16_384;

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
pub struct WorktreeSafePath(PathBuf);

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
fn is_path_sep_byte(b: u8) -> bool {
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

fn verify_within_worktree_and_not_git(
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

fn resolve_worktree_components(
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

fn normalize_lexical_path(path: &Path) -> PathBuf {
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

const SHA1_EMPTY_TREE_HEX: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
const SHA256_EMPTY_TREE_HEX: &str =
    "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321";

/// Resolves the active `.git` metadata directories (including linked worktree `commondir`)
/// for `work_dir`, together with every `.git` gitfile and `commondir` file inspected so
/// callers can include them in `PLAN_CACHE` invalidation fingerprints.
///
/// Propagates any FIFO/device/oversized file or forbidden procfs/fd magic-path error into
fn record_metadata_pre_read(
    path: PathBuf,
    watched: &mut Vec<PathBuf>,
    pre_reads: &mut Vec<(PathBuf, u64)>,
) {
    let fp = compute_single_file_fingerprint(&path, racy_clean_cutoff());
    pre_reads.push((path.clone(), fp));
    watched.push(path);
}

/// Checks whether `bytes` from a regular `HEAD` file is syntactically valid per Git's
/// `setup.c:validate_headref` (at most 255 bytes truncated at NUL; `ref:` followed by Git
/// `sane_ctype` whitespace `[ \t\r\n]*` and `refs/`, or a leading 40-char hex object ID
/// matching `get_oid_hex_any`).
fn is_valid_git_head_bytes(bytes: &[u8]) -> bool {
    let prefix = &bytes[..bytes.len().min(255)];
    let c_str = prefix.split(|&b| b == 0).next().unwrap_or(prefix);
    if let Some(mut rest) = c_str.strip_prefix(b"ref:") {
        while let Some((&first, tail)) = rest.split_first() {
            if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
                rest = tail;
            } else {
                break;
            }
        }
        return rest.starts_with(b"refs/");
    }
    c_str.len() >= 40 && c_str[..40].iter().all(u8::is_ascii_hexdigit)
}

/// Returns `true` if `path` is a directory AND searchable (`X_OK`) by the current user,
/// matching Git's `setup.c:is_git_directory` (`access(..., X_OK)` + directory check) without
/// `unsafe` code (`chmod 000` dirs and regular files both fail `metadata(path.join("."))`).
fn is_searchable_dir(path: &Path) -> bool {
    std::fs::metadata(path.join(".")).is_ok_and(|m| m.is_dir())
}

/// Result of resolving `$GIT_DIR/commondir` matching Git's `setup.c:get_common_dir_noenv`.
struct ResolvedCommonDir {
    /// Exact authoritative common directory used by Git for `is_git_directory` validation
    /// (`None` if `commondir` does not exist or is invalid/0-byte).
    authoritative: Option<PathBuf>,
    /// Directories to scan for repository configuration/attributes (excludes `git_dir` itself
    /// when `commondir` resolves back to `git_dir`).
    scan_dirs: Vec<PathBuf>,
}

/// Validates whether `dir` is a real Git directory matching Git's `setup.c:is_git_directory`
/// (`validate_headref` on `HEAD` using `lstat`/`readlink` for symlinks, authoritative
/// `commondir` resolution when `commondir` exists, and searchable `objects/` + `refs/`
/// directories), while recording pre-read fingerprints for all inspected paths and
/// propagating magic-path/FIFO/oversized errors.
fn is_valid_git_dir(
    dir: &Path,
    common: &ResolvedCommonDir,
    security_error: &mut Option<String>,
    watched: &mut Vec<PathBuf>,
    pre_reads: &mut Vec<(PathBuf, u64)>,
) -> bool {
    let head_path = dir.join("HEAD");
    record_metadata_pre_read(head_path.clone(), watched, pre_reads);
    let Ok(head_lmeta) = std::fs::symlink_metadata(&head_path) else {
        return false;
    };
    if is_forbidden_magic_include_path("", &head_path) {
        if security_error.is_none() {
            *security_error = Some(format!(
                "Untrusted repository metadata '{}' resolves through forbidden procfs/fd path",
                head_path.display()
            ));
        }
        return false;
    }
    let head_valid = if head_lmeta.file_type().is_symlink() {
        // Match Git's `setup.c:validate_headref` (`S_ISLNK` branch): inspect the raw symlink
        // target itself rather than following it to an arbitrary file.
        match std::fs::read_link(&head_path) {
            Ok(target) => {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    target.as_os_str().as_bytes().starts_with(b"refs/")
                }
                #[cfg(not(unix))]
                {
                    target.to_string_lossy().starts_with("refs/")
                }
            }
            Err(_) => false,
        }
    } else {
        match read_raw_bytes_checked(&head_path) {
            ConfigReadOutcome::Bytes(b) => is_valid_git_head_bytes(&b),
            ConfigReadOutcome::SecurityViolation(msg) => {
                if security_error.is_none() {
                    *security_error = Some(msg);
                }
                return false;
            }
            ConfigReadOutcome::MissingOrSkipped => false,
        }
    };
    if !head_valid {
        return false;
    }

    // When `commondir` exists, Git resolves `objects/` and `refs/` strictly inside the
    // exact authoritative common dir computed by `get_common_dir_noenv`.
    let base: &Path = if dir.join("commondir").symlink_metadata().is_ok() {
        let Some(auth) = common.authoritative.as_deref() else {
            return false;
        };
        auth
    } else {
        dir
    };

    for sub in ["objects", "refs"] {
        let sub_path = base.join(sub);
        record_metadata_pre_read(sub_path.clone(), watched, pre_reads);
        if sub_path.symlink_metadata().is_ok() && is_forbidden_magic_include_path("", &sub_path) {
            if security_error.is_none() {
                *security_error = Some(format!(
                    "Untrusted repository metadata '{}' resolves through forbidden procfs/fd path",
                    sub_path.display()
                ));
            }
            return false;
        }
        if !is_searchable_dir(&sub_path) {
            return false;
        }
    }
    true
}

struct DiscoveredGitMetadata {
    dirs: Vec<PathBuf>,
    watched: Vec<PathBuf>,
    pre_reads: Vec<(PathBuf, u64)>,
    primary_repo_dir: Option<PathBuf>,
    repo_worktree_root: Option<PathBuf>,
    work_dir_has_valid_dot_git: bool,
    work_dir_is_valid_bare: bool,
}

/// Resolves active `.git` metadata directories (including linked worktree `commondir`)
/// for `work_dir` while recording every inspected gitfile / `commondir` path and its
/// pre-read fingerprint (strictly before reading) and propagating any security violation
/// into `security_error`.
fn discover_git_metadata_dirs_with_watched(
    work_dir: &Path,
    security_error: &mut Option<String>,
) -> DiscoveredGitMetadata {
    discover_git_metadata_dirs_with_watched_inner(work_dir, true, security_error)
}

fn discover_git_metadata_dirs_with_watched_inner(
    work_dir: &Path,
    honor_env_git_dir: bool,
    security_error: &mut Option<String>,
) -> DiscoveredGitMetadata {
    let mut dirs = Vec::new();
    let mut watched = Vec::new();
    let mut pre_reads = Vec::new();
    let mut primary_repo_dir: Option<PathBuf> = None;
    let mut repo_worktree_root: Option<PathBuf> = None;
    let mut work_dir_has_valid_dot_git = false;
    let mut work_dir_is_valid_bare = false;

    // Scan `GIT_COMMON_DIR` before `GIT_DIR` so `$GIT_COMMON_DIR/config` claims
    // `primary_repo_dir` (`extensions.objectFormat`) and precedes `$GIT_DIR/config.worktree`.
    let mut explicit_git_dir = false;
    if honor_env_git_dir {
        for env_var in ["GIT_COMMON_DIR", "GIT_DIR"] {
            if let Some(val) = std::env::var_os(env_var).filter(|v| !v.is_empty()) {
                if env_var == "GIT_DIR" {
                    explicit_git_dir = true;
                }
                let p = PathBuf::from(val);
                let resolved = if p.is_absolute() { p } else { work_dir.join(p) };
                if is_forbidden_magic_include_path("", &resolved) {
                    if security_error.is_none() {
                        *security_error = Some(format!(
                            "Untrusted repository {env_var} '{}' resolves through forbidden procfs/fd path",
                            resolved.display()
                        ));
                    }
                    return DiscoveredGitMetadata {
                        dirs,
                        watched,
                        pre_reads,
                        primary_repo_dir,
                        repo_worktree_root,
                        work_dir_has_valid_dot_git,
                        work_dir_is_valid_bare,
                    };
                }
                if env_var == "GIT_DIR" && !resolved.is_dir() && resolved.symlink_metadata().is_ok()
                {
                    let gf = resolve_gitfile(
                        &resolved,
                        resolved.parent().unwrap_or(work_dir),
                        security_error,
                        &mut watched,
                        &mut pre_reads,
                    );
                    for target_dir in &gf.scan_dirs {
                        let common = resolve_commondir(
                            target_dir,
                            security_error,
                            &mut watched,
                            &mut pre_reads,
                        );
                        for c in &common.scan_dirs {
                            dirs.push(c.clone());
                        }
                        if primary_repo_dir.is_none()
                            && gf.authoritative.as_deref() == Some(target_dir.as_path())
                        {
                            primary_repo_dir = common
                                .authoritative
                                .clone()
                                .or_else(|| Some(target_dir.clone()));
                        }
                        dirs.push(target_dir.clone());
                    }
                } else {
                    let common =
                        resolve_commondir(&resolved, security_error, &mut watched, &mut pre_reads);
                    for c in &common.scan_dirs {
                        dirs.push(c.clone());
                    }
                    if primary_repo_dir.is_none() {
                        primary_repo_dir = common
                            .authoritative
                            .clone()
                            .or_else(|| Some(resolved.clone()));
                    }
                    dirs.push(resolved);
                }
            }
        }
    }

    // Matching Git's `setup.c`: when `GIT_DIR` is explicitly set in the environment,
    // Git does not perform upward `.git` discovery from `work_dir`, so an unrelated
    // ancestor `.git` must not enter `dirs` or overwrite `worktree_base`.
    if explicit_git_dir {
        return DiscoveredGitMetadata {
            dirs,
            watched,
            pre_reads,
            primary_repo_dir,
            repo_worktree_root,
            work_dir_has_valid_dot_git,
            work_dir_is_valid_bare,
        };
    }

    let canonical_start = work_dir
        .canonicalize()
        .unwrap_or_else(|_| work_dir.to_path_buf());
    let mut cursor = Some(canonical_start.as_path());

    while let Some(dir) = cursor {
        let is_start_dir = dir == canonical_start.as_path();
        // Match `gix-discover/src/upwards/mod.rs` (`started_as_dot_git`): when `dir` itself (or
        // uncanonicalized `work_dir` at height 0) is named `.git`, `gix-discover` probes `dir`
        // directly instead of `dir/.git`. Never skip validating `dir/.git` (on case-sensitive
        // Linux or symlinked start paths `gix-discover` may still probe `dir/.git`); instead,
        // suppress early `break` so BOTH `dir/.git` AND `dir` itself are validated!
        let suppress_dot_git_early_break = !honor_env_git_dir
            && (dir
                .file_name()
                .is_some_and(|n| os_eq_ignore_ascii_case(n, ".git"))
                || (is_start_dir
                    && work_dir
                        .file_name()
                        .is_some_and(|n| os_eq_ignore_ascii_case(n, ".git"))));
        let mut found_valid_dot_git = false;
        let mut gix_valid_dot_git = false;

        let dot_git = dir.join(".git");
        let dot_git_exists_or_symlink = dot_git.symlink_metadata().is_ok();
        record_metadata_pre_read(dot_git.clone(), &mut watched, &mut pre_reads);
        if dot_git_exists_or_symlink && is_forbidden_magic_include_path("", &dot_git) {
            if security_error.is_none() {
                *security_error = Some(format!(
                    "Untrusted repository .git entry '{}' resolves through forbidden procfs/fd path",
                    dot_git.display()
                ));
            }
            break;
        }

        if dot_git.is_dir() {
            let common = resolve_commondir(&dot_git, security_error, &mut watched, &mut pre_reads);
            let valid = is_valid_git_dir(
                &dot_git,
                &common,
                security_error,
                &mut watched,
                &mut pre_reads,
            );
            for c in &common.scan_dirs {
                dirs.push(c.clone());
            }
            dirs.push(dot_git.clone());
            if valid {
                found_valid_dot_git = true;
                if !honor_env_git_dir
                    && security_error.is_none()
                    && dot_git_satisfies_gix_discover(
                        &dot_git,
                        std::slice::from_ref(&dot_git),
                        security_error,
                    )
                {
                    gix_valid_dot_git = true;
                }
                if is_start_dir {
                    work_dir_has_valid_dot_git = true;
                }
                if primary_repo_dir.is_none() {
                    primary_repo_dir = common.authoritative.or(Some(dot_git));
                }
            }
        } else if dot_git_exists_or_symlink {
            let gf = resolve_gitfile(&dot_git, dir, security_error, &mut watched, &mut pre_reads);
            for resolved_gitdir in &gf.scan_dirs {
                let common = resolve_commondir(
                    resolved_gitdir,
                    security_error,
                    &mut watched,
                    &mut pre_reads,
                );
                let is_auth = gf.authoritative.as_deref() == Some(resolved_gitdir.as_path());
                let valid = if is_auth {
                    is_valid_git_dir(
                        resolved_gitdir,
                        &common,
                        security_error,
                        &mut watched,
                        &mut pre_reads,
                    )
                } else {
                    false
                };
                for c in &common.scan_dirs {
                    dirs.push(c.clone());
                }
                dirs.push(resolved_gitdir.clone());
                if valid {
                    found_valid_dot_git = true;
                    if is_start_dir {
                        work_dir_has_valid_dot_git = true;
                    }
                    if primary_repo_dir.is_none() {
                        primary_repo_dir = common
                            .authoritative
                            .or_else(|| Some(resolved_gitdir.clone()));
                    }
                }
            }
            if found_valid_dot_git
                && !honor_env_git_dir
                && security_error.is_none()
                && dot_git_satisfies_gix_discover(&dot_git, &gf.scan_dirs, security_error)
            {
                gix_valid_dot_git = true;
            }
        }

        if security_error.is_some() {
            break;
        }
        if found_valid_dot_git {
            if repo_worktree_root.is_none() {
                repo_worktree_root = Some(dir.to_path_buf());
            }
            // If `gix-discover` would reject `dir/.git` (e.g. >64 KiB gitfile/commondir,
            // directory `.git` with `commondir` without `gitdir`, NUL/whitespace divergence, or
            // symlink `HEAD` to a dir/unreadable target), or if `dir`/`work_dir` is named `.git`
            // (so `gix-discover` may probe `dir` directly), do NOT break early during discovery
            // pre-flight: fall through to checking `dir` and parent directories.
            if honor_env_git_dir || (gix_valid_dot_git && !suppress_dot_git_early_break) {
                if !honor_env_git_dir
                    && dir.join("HEAD").symlink_metadata().is_ok()
                    && let Err(msg) = verify_head_symref_chain_nonblocking(dir, dir, None)
                    && security_error.is_none()
                {
                    *security_error = Some(msg);
                }
                break;
            }
        }

        // Watch `dir/HEAD` unconditionally (and `config`/`commondir`/`objects` whenever `HEAD`
        // exists) so creating a bare repo in-place invalidates `PLAN_CACHE`. Probe bare-repo
        // metadata independently of any invalid/dangling decoy `.git` entry at `dir`.
        let bare_head = dir.join("HEAD");
        record_metadata_pre_read(bare_head.clone(), &mut watched, &mut pre_reads);
        if bare_head.symlink_metadata().is_ok() {
            // Always validate a bare `HEAD` entry non-blockingly BEFORE checking whether sibling
            // `config`/`commondir`/`objects` exist, because `gix_discover::upwards_opts` opens
            // `dir/HEAD` before checking for `objects/` or `refs/`.
            if let Err(msg) = verify_head_symref_chain_nonblocking(dir, dir, None) {
                if security_error.is_none() {
                    *security_error = Some(msg);
                }
                break;
            }
            let bare_config = dir.join("config");
            let bare_commondir = dir.join("commondir");
            let bare_objects = dir.join("objects");
            record_metadata_pre_read(bare_config.clone(), &mut watched, &mut pre_reads);
            record_metadata_pre_read(bare_commondir.clone(), &mut watched, &mut pre_reads);
            record_metadata_pre_read(bare_objects.clone(), &mut watched, &mut pre_reads);
            if bare_config.symlink_metadata().is_ok()
                || bare_commondir.symlink_metadata().is_ok()
                || bare_objects.symlink_metadata().is_ok()
            {
                for probe in [bare_head, bare_objects, dir.join("refs")] {
                    if probe.symlink_metadata().is_ok()
                        && is_forbidden_magic_include_path("", &probe)
                    {
                        if security_error.is_none() {
                            *security_error = Some(format!(
                                "Untrusted bare repository metadata '{}' resolves through forbidden procfs/fd path",
                                probe.display()
                            ));
                        }
                        break;
                    }
                }
                if security_error.is_none() {
                    let common =
                        resolve_commondir(dir, security_error, &mut watched, &mut pre_reads);
                    let valid = is_valid_git_dir(
                        dir,
                        &common,
                        security_error,
                        &mut watched,
                        &mut pre_reads,
                    );
                    for c in &common.scan_dirs {
                        dirs.push(c.clone());
                    }
                    dirs.push(dir.to_path_buf());
                    if valid {
                        if is_start_dir {
                            work_dir_is_valid_bare = true;
                        }
                        if primary_repo_dir.is_none() {
                            primary_repo_dir =
                                common.authoritative.or_else(|| Some(dir.to_path_buf()));
                        }
                        if honor_env_git_dir
                            || (security_error.is_none()
                                && dot_git_satisfies_gix_discover(
                                    dir,
                                    &[dir.to_path_buf()],
                                    security_error,
                                ))
                        {
                            break;
                        }
                    }
                }
                if security_error.is_some() {
                    break;
                }
            }
        }
        cursor = dir.parent();
    }

    DiscoveredGitMetadata {
        dirs,
        watched,
        pre_reads,
        primary_repo_dir,
        repo_worktree_root,
        work_dir_has_valid_dot_git,
        work_dir_is_valid_bare,
    }
}

/// ASCII case-insensitive equality for `OsStr` filenames (ensuring macOS APFS / Windows
/// case-insensitive filesystem parity without allocating).
fn os_eq_ignore_ascii_case(name: &std::ffi::OsStr, target: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        name.as_bytes().eq_ignore_ascii_case(target.as_bytes())
    }
    #[cfg(not(unix))]
    {
        name.to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(target))
    }
}

/// ASCII case-insensitive prefix check for `OsStr` filenames.
fn os_starts_with_ignore_ascii_case(name: &std::ffi::OsStr, prefix: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let b = name.as_bytes();
        let p = prefix.as_bytes();
        b.len() >= p.len() && b[..p.len()].eq_ignore_ascii_case(p)
    }
    #[cfg(not(unix))]
    {
        name.to_str().is_some_and(|s| {
            s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)
        })
    }
}

/// Returns `true` when `a` and `b` refer to the same existing filesystem entry (same
/// `(dev, ino)` on Unix, or identical canonical path elsewhere), distinguishing case-insensitive
/// aliases (e.g. `.GIT` == `.git` on APFS) from distinct directories on case-sensitive Linux.
fn is_same_existing_path(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let (Ok(ma), Ok(mb)) = (std::fs::symlink_metadata(a), std::fs::symlink_metadata(b)) {
            return ma.dev() == mb.dev() && ma.ino() == mb.ino();
        }
        false
    }
    #[cfg(not(unix))]
    {
        if let (Ok(ca), Ok(cb)) = (a.canonicalize(), b.canonicalize()) {
            return ca == cb;
        }
        false
    }
}

/// Joins raw Git index path bytes onto `work_dir` using `Path::components()` semantics (matching
/// `gix_fs::Stack`'s `ToNormalPathComponents for &Path`, which collapses repeated slashes
/// `a//run.sh`, interior `.` `a/./run.sh`, and trailing slashes `run.sh/`), while rejecting
/// empty, NUL, absolute, `..` traversal, and symlinked parent directory components — without
/// rejecting valid Linux filenames such as `:!run.sh` or `.GIT/run.sh`.
fn join_raw_index_path_in_worktree(work_dir: &Path, raw: &[u8]) -> Option<PathBuf> {
    use std::path::Component;
    if raw.is_empty() || raw.contains(&0) {
        return None;
    }
    #[cfg(windows)]
    if raw.contains(&b'\\') {
        return None;
    }
    let rel_path = raw_bytes_to_path_buf(raw);
    let mut normal_segs: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => normal_segs.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if normal_segs.is_empty() {
        return None;
    }
    let mut cur = work_dir.to_path_buf();
    let last_idx = normal_segs.len() - 1;
    for (idx, seg) in normal_segs.into_iter().enumerate() {
        cur.push(seg);
        if idx < last_idx {
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {}
                _ => return None,
            }
        }
    }
    Some(cur)
}

/// Returns `true` if `candidate` (a `.git` directory/gitfile or bare directory) is accepted by
/// `gix::discover::is_git`, after first validating every file `is_git` (and `gix-ref`'s
/// `find_loose("HEAD")` fallback when `HEAD` is a symlink to a directory) can open non-blockingly
/// so calling `gix::discover::is_git` can never block on a FIFO or device.
fn dot_git_satisfies_gix_discover(
    candidate: &Path,
    resolved_dirs: &[PathBuf],
    security_error: &mut Option<String>,
) -> bool {
    if is_forbidden_magic_include_path("", candidate) {
        if security_error.is_none() {
            *security_error = Some(format!(
                "Untrusted repository candidate '{}' resolves through forbidden procfs/fd path",
                candidate.display()
            ));
        }
        return false;
    }
    if !candidate.is_dir()
        && let Err(msg) = verify_regular_git_metadata_file(candidate, Some(MAX_CONFIG_FILE_BYTES))
    {
        if security_error.is_none() {
            *security_error = Some(msg);
        }
        return false;
    }
    for gd in expand_with_precomposed_paths(resolved_dirs) {
        for meta_name in [
            "HEAD",
            "commondir",
            "gitdir",
            "refs/HEAD",
            "refs/tags/HEAD",
            "refs/heads/HEAD",
            "refs/remotes/HEAD",
        ] {
            if let Err(msg) =
                verify_regular_git_metadata_file(&gd.join(meta_name), Some(MAX_CONFIG_FILE_BYTES))
            {
                if security_error.is_none() {
                    *security_error = Some(msg);
                }
                return false;
            }
        }
        if let Err(msg) = verify_head_symref_chain_nonblocking(&gd, &gd, None) {
            if security_error.is_none() {
                *security_error = Some(msg);
            }
            return false;
        }
    }
    gix::discover::is_git(candidate).is_ok()
}

fn expand_with_precomposed_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        if !out.contains(p) {
            out.push(p.clone());
        }
        let pre = gix::utils::str::precompose_path(std::borrow::Cow::Borrowed(p.as_path()));
        if pre.as_ref() != p.as_path() {
            let owned = pre.into_owned();
            if !out.contains(&owned) {
                out.push(owned);
            }
        }
    }
    out
}

/// Resolves the active `.git` metadata directories (including linked worktree `commondir`)
/// for `work_dir`.
#[must_use]
pub fn discover_git_metadata_dirs(work_dir: &Path) -> Vec<PathBuf> {
    let mut ignored = None;
    discover_git_metadata_dirs_with_watched(work_dir, &mut ignored).dirs
}

/// Maximum size in bytes of any repository config or attributes file read by the scanner.
const MAX_CONFIG_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Outcome of reading a config or attributes file with FIFO/device and size guards.
enum ConfigReadOutcome {
    Bytes(Vec<u8>),
    MissingOrSkipped,
    SecurityViolation(String),
}

fn bytes_to_latin1(bytes: &[u8]) -> String {
    let stripped = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    stripped.iter().copied().map(char::from).collect()
}

fn bytes_to_latin1_raw(bytes: &[u8]) -> String {
    bytes.iter().copied().map(char::from).collect()
}

fn raw_bytes_to_path_buf(bytes: &[u8]) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec()))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

pub(crate) fn open_readonly_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        let fd = rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        Ok(std::fs::File::from(fd))
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(path)
    }
}

/// Opens `path` non-blockingly, verifies the opened file descriptor is a regular file
/// within `max_bytes`, and reads at most `max_bytes` bytes (rejecting FIFOs, devices,
/// directories, and oversized/growing files without blocking).
pub(crate) fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;

    let file = open_readonly_nonblocking(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds maximum bounded read size",
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(65_536));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds maximum bounded read size",
        ));
    }
    Ok(buf)
}

/// Validates that `path` (if it exists) is a regular file (not a FIFO, socket, or device),
/// does not traverse forbidden procfs/fd magic paths, and does not exceed `max_bytes`.
fn verify_regular_git_metadata_file(
    path: &Path,
    max_bytes: Option<u64>,
) -> std::result::Result<(), String> {
    if path.symlink_metadata().is_err() {
        return Ok(());
    }
    if is_forbidden_magic_include_path("", path) {
        return Err(format!(
            "Untrusted repository metadata path '{}' resolves through forbidden procfs/fd path",
            path.display()
        ));
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        let ft = meta.file_type();
        if ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
            return Err(format!(
                "Untrusted repository metadata path '{}' is a special device or FIFO",
                path.display()
            ));
        }
    }
    if !meta.is_file() {
        return Ok(());
    }
    if let Some(limit) = max_bytes
        && meta.len() > limit
    {
        return Err(format!(
            "Repository metadata file '{}' exceeds maximum safe size ({limit} bytes)",
            path.display()
        ));
    }
    let Ok(file) = open_readonly_nonblocking(path) else {
        return Ok(());
    };
    let Ok(fd_meta) = file.metadata() else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        let ft = fd_meta.file_type();
        if ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
            return Err(format!(
                "Untrusted repository metadata path '{}' is a special device or FIFO",
                path.display()
            ));
        }
    }
    if let Some(limit) = max_bytes
        && fd_meta.is_file()
        && fd_meta.len() > limit
    {
        return Err(format!(
            "Repository metadata file '{}' exceeds maximum safe size ({limit} bytes)",
            path.display()
        ));
    }
    Ok(())
}

/// Checks whether raw ref target bytes are syntactically safe to join onto a Git directory
/// (accepting `refs/...`, pseudo-refs like `ORIG_HEAD`, `main-worktree/...`, `worktrees/...`,
/// arbitrary relative ref names, non-UTF-8 bytes, and `.git` segments, while forbidding empty
/// paths, NUL, backslashes, leading `/`, and `.` / `..` traversal components).
fn is_safe_raw_ref_rel_bytes(raw: &[u8]) -> bool {
    if raw.is_empty() || raw.contains(&0) || raw.starts_with(b"/") || raw.contains(&b'\\') {
        return false;
    }
    !raw.split(|&b| b == b'/')
        .any(|seg| seg.is_empty() || seg == b"." || seg == b"..")
}

type WatchedPreReads<'a> = (&'a mut Vec<PathBuf>, &'a mut Vec<(PathBuf, u64)>);

/// Pushes all loose ref paths `gix-ref` / Git may probe for `rel_bytes` (exact `git_dir` /
/// `common_dir` paths, NFC-precomposed variants for `core.precomposeUnicode = true`,
/// `main-worktree/` & `worktrees/<wt>/` shared rewrites, and `gix-ref` DWIM search prefixes
/// `tags/`, `heads/`, `remotes/`, `remotes/.../HEAD`, plus `refs/...` variants when `rel_bytes`
/// does not start with `refs/`).
fn push_dwim_ref_candidates(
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
fn verify_head_symref_chain_nonblocking(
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
fn verify_midx_pnam_nonblocking(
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
            let Some(fname_str) = fname.to_str() else {
                continue;
            };
            if fname_str.len() != 2 || !fname_str.bytes().all(|b| b.is_ascii_hexdigit()) {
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
                    // 2. C-Git `\r`-stripped line fallback.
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
                        let stripped = if line_cr.len() >= 2
                            && line_cr[0] == b'"'
                            && line_cr[line_cr.len() - 1] == b'"'
                        {
                            &line_cr[1..line_cr.len() - 1]
                        } else {
                            line_cr
                        };
                        let alt_path = raw_bytes_to_path_buf(stripped);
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
fn has_loose_object(obj_dirs: &[PathBuf], oid: gix::ObjectId) -> bool {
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

/// Resolves `HEAD` to its raw target OID using ONLY exact non-blocking loose-ref reads and
/// non-DWIM `packed-refs` lookups (never opening `repo.objects` or calling DWIM `try_find`).
fn resolve_head_raw_oid_nonblocking(repo: &gix::Repository) -> Result<Option<gix::ObjectId>> {
    let git_dir = repo.git_dir();
    let common_dir = repo.common_dir();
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
        let (loose_path, packed_lookup_bytes): (PathBuf, Vec<u8>) =
            if let Some(rest) = ref_bytes.strip_prefix(b"main-worktree/") {
                if !is_safe_raw_ref_rel_bytes(rest) {
                    return Err(TigError::Security(
                        "Untrusted main-worktree symbolic ref target".to_string(),
                    ));
                }
                (common_dir.join(raw_bytes_to_path_buf(rest)), rest.to_vec())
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
                    (common_dir.join(raw_bytes_to_path_buf(rest)), rest.to_vec())
                } else {
                    (
                        common_dir.join(raw_bytes_to_path_buf(&ref_bytes)),
                        ref_bytes.clone(),
                    )
                }
            } else {
                let is_shared = ref_bytes.starts_with(b"refs/")
                    && !ref_bytes.starts_with(b"refs/worktree/")
                    && !ref_bytes.starts_with(b"refs/bisect/")
                    && !ref_bytes.starts_with(b"refs/rewritten/");
                let base = if is_shared { common_dir } else { git_dir };
                (
                    base.join(raw_bytes_to_path_buf(&ref_bytes)),
                    ref_bytes.clone(),
                )
            };

        if loose_path.symlink_metadata().is_ok() {
            verify_regular_git_metadata_file(&loose_path, Some(MAX_CONFIG_FILE_BYTES))
                .map_err(TigError::Security)?;
            cur_path = loose_path;
            continue;
        }

        // Not present as a loose ref: look up exact `refs/...` name in in-memory `packed-refs`
        // (zero loose filesystem I/O, zero DWIM).
        if packed_lookup_bytes.starts_with(b"refs/")
            && let Ok(Some(packed)) = repo.refs.open_packed_buffer()
            && let Ok(Some(packed_ref)) =
                packed.try_find(gix::bstr::BStr::new(&packed_lookup_bytes))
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

/// Returns `true` if `name` is a non-empty ASCII uppercase Git root pseudoref name
/// (e.g. `HEAD`, `ORIG_HEAD`, `FETCH_HEAD`, `MERGE_HEAD`, `CHERRY_PICK_HEAD`, `AUTO_MERGE`).
fn is_git_root_ref_name(name: &std::ffi::OsStr) -> bool {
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
            .all(|b| b.is_ascii_uppercase() || *b == b'_' || *b == b'-')
}

/// Reads up to 4 bytes non-blockingly from a regular loose ref file to check if it is a
/// symbolic ref (`ref: <target>`), returning the trimmed raw target bytes if so.
fn read_symref_target_if_symref(path: &Path) -> std::result::Result<Option<Vec<u8>>, String> {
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
    if fd_meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(format!(
            "Repository reference file '{}' exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)",
            path.display()
        ));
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
fn verify_symref_targets_nonblocking(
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

/// Decodes Git's big-endian MSB-continuation varint (`varint.c` / `gix-utils::decode::leb64`),
/// returning `(value, remaining_slice)`.
fn decode_git_varint(data: &[u8]) -> Option<(u64, &[u8])> {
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
fn verify_index_tree_extension_iterative(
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
fn verify_index_untr_extension_iterative(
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
fn verify_index_reuc_extension_iterative(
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
fn for_each_c_config_entry(raw: &[u8], mut f: impl FnMut(&str, bool, &str, Option<&str>)) {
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

/// Minimal C-compatible Git config parser used as a fallback for `detect_git_dir_hash_len`
/// when a repository config contains C-valid bare `\r` bytes rejected by `gix-config`.
/// Strictly strips `#`/`;` comments outside quotes, ignores subsections (`[extensions "sub"]`),
/// handles inline `[section] key = val` and backslash line continuations, and requires
/// `core.repositoryformatversion >= 1` alongside last-writer-wins
/// `extensions.objectformat = sha256`.
fn detect_sha256_in_c_config_bytes(raw: &[u8]) -> bool {
    let mut repo_format_version: i64 = 0;
    let mut is_sha256 = false;
    for_each_c_config_entry(raw, |section, has_sub, key, val_opt| {
        if has_sub {
            return;
        }
        let Some(val) = val_opt else {
            return;
        };
        let trimmed = trim_git_config_ws(val);
        if section == "core" && key.eq_ignore_ascii_case("repositoryformatversion") {
            if let Ok(parsed) = trimmed.parse::<i64>() {
                repo_format_version = parsed;
            }
        } else if section == "extensions" && key.eq_ignore_ascii_case("objectformat") {
            is_sha256 = trimmed.eq_ignore_ascii_case("sha256");
        }
    });
    repo_format_version >= 1 && is_sha256
}

/// Resolves the authoritative common directory for `git_dir` using raw-byte `commondir`
/// handling (matching Git `setup.c` and `gix` linked-worktree semantics), failing closed on
/// planted FIFOs/devices/oversized metadata files.
fn resolve_authoritative_common_dir_for_index(
    git_dir: &Path,
) -> std::result::Result<PathBuf, String> {
    let commondir_path = git_dir.join("commondir");
    if commondir_path.symlink_metadata().is_ok() {
        match read_raw_bytes_checked(&commondir_path) {
            ConfigReadOutcome::Bytes(raw) => {
                let mut trimmed = raw.as_slice();
                while let Some(&last) = trimmed.last() {
                    if last == b'\n' || last == b'\r' {
                        trimmed = &trimmed[..trimmed.len() - 1];
                    } else {
                        break;
                    }
                }
                if !trimmed.is_empty() {
                    let rel = raw_bytes_to_path_buf(trimmed);
                    return Ok(if rel.is_absolute() {
                        rel
                    } else {
                        git_dir.join(rel)
                    });
                }
            }
            ConfigReadOutcome::SecurityViolation(msg) => return Err(msg),
            ConfigReadOutcome::MissingOrSkipped => {}
        }
    }
    Ok(git_dir.to_path_buf())
}

/// Detects whether the Git directory containing an index file uses SHA-256 (`32` bytes) or
/// SHA-1 (`20` bytes) by inspecting ONLY the authoritative `<common_dir>/config` (never a
/// linked worktree's stray `<git_dir>/config`), non-blockingly and without following `[include]`.
fn detect_git_dir_hash_len(git_dir_opt: Option<&Path>) -> std::result::Result<usize, String> {
    let Some(git_dir) = git_dir_opt else {
        return Ok(20);
    };
    let auth_dir = resolve_authoritative_common_dir_for_index(git_dir)?;
    let cfg_path = auth_dir.join("config");
    match read_raw_bytes_checked(&cfg_path) {
        ConfigReadOutcome::Bytes(raw) => {
            if let Ok(cfg) = gix::config::File::from_bytes_no_includes(
                &raw,
                gix::config::file::Metadata::api(),
                gix::config::file::init::Options::default(),
            ) {
                let ver = cfg
                    .integer("core.repositoryformatversion")
                    .ok()
                    .flatten()
                    .unwrap_or(0);
                if ver >= 1
                    && cfg
                        .string("extensions.objectformat")
                        .is_some_and(|s| s.eq_ignore_ascii_case(b"sha256"))
                {
                    return Ok(32);
                }
            } else if detect_sha256_in_c_config_bytes(&raw) {
                return Ok(32);
            }
        }
        ConfigReadOutcome::SecurityViolation(msg) => return Err(msg),
        ConfigReadOutcome::MissingOrSkipped => {}
    }
    Ok(20)
}

/// Pure iterative (zero-recursion) binary pre-validator for `.git/index` and `sharedindex.*`
/// files, guarding `gix-index` against:
/// 1. Nested split-index `link` extensions and null/mismatched-checksum trailers in `sharedindex.*`
/// 2. Deeply-nested `TREE` and `UNTR` extension stack overflows (`MAX_EXT_DEPTH = 256`)
/// 3. Version 4 quadratic delta-path OOM bombs (>128 MiB expanded paths / >64 KiB single path)
/// 4. Unchecked `REUC` resolve-undo memory amplification (>64 MiB estimated allocation)
#[cfg(test)]
fn verify_index_binary_nonblocking(
    path: &Path,
    is_shared_index: bool,
) -> std::result::Result<(), String> {
    let mut sparse_trees = Vec::new();
    verify_index_binary_with_sparse_trees(path, is_shared_index, &mut sparse_trees)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn verify_index_binary_with_sparse_trees(
    path: &Path,
    is_shared_index: bool,
    out_sparse_trees: &mut Vec<String>,
) -> std::result::Result<(), String> {
    use std::io::Read as _;
    const MAX_INDEX_OR_TABLE_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_INDEX_PATH_BACKING_BYTES: usize = 128 * 1024 * 1024;
    const MAX_SINGLE_INDEX_PATH_BYTES: usize = 65_536;
    const MAX_INDEX_ENTRIES: usize = 1_048_576;
    const MAX_SPARSE_INDEX_TREES: usize = 1_024;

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

    let hash_len = match expected_oid {
        Some(oid) => oid.kind().len_in_bytes(),
        None => detect_git_dir_hash_len(path.parent())?,
    };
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
fn verify_sparse_tree_oids_for_git_dir(git_dir: &Path, sparse_trees: &[String]) -> Result<()> {
    let common_dir =
        resolve_authoritative_common_dir_for_index(git_dir).map_err(TigError::Security)?;
    let objects_dir = common_dir.join("objects");
    if !objects_dir.is_dir() {
        return Ok(());
    }
    let obj_dirs = verify_objects_and_alternates_nonblocking(git_dir, &common_dir)
        .map_err(TigError::Security)?;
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
    if !sha1_oids.is_empty() {
        let odb = open_hardened_fallback_odb(&objects_dir, gix::hash::Kind::Sha1)?;
        let mut memo = TreeDagMemo::new();
        let mut cum_bytes = 0u64;
        for tid in sha1_oids {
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
    Ok(())
}

/// Non-blocking loose-object check for an arbitrary 40- or 64-char hex OID string.
fn verify_loose_object_hex_nonblocking(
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

struct Sha256TreeFrame {
    oid: String,
    children: Vec<(String, u64)>,
    child_idx: usize,
    total_nodes: u64,
    total_path_bytes: u64,
    max_depth: usize,
}

struct ProbeChildGuard(std::process::Child);
impl Drop for ProbeChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Iterative, memoized tree-DAG validator for SHA-256 repositories (where `gix-hash` only
/// supports SHA-1) using isolated `git --git-dir=... -c core.bare=true -c core.multiPackIndex=false`
/// `cat-file --batch-check` + `cat-file --batch` processes with `GIT_INDEX_FILE=/dev/null`
/// (never reading `.git/index`, never touching the worktree, and never calling `ensure_full_index()`).
fn verify_sha256_trees_dag_bounded_nonblocking(
    git_dir: &Path,
    common_dir: &Path,
    obj_dirs: &[PathBuf],
    root_hexes: &[&str],
    require_roots_present: bool,
) -> Result<()> {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::process::{Command, Stdio};

    const HARDENED_CAT_FILE_CONFIG: &[(&str, &str)] = &[
        ("core.bare", "true"),
        ("core.multiPackIndex", "false"),
        ("core.commitGraph", "false"),
        ("core.fsmonitor", "false"),
        ("core.useReplaceRefs", "false"),
        ("core.hooksPath", "/dev/null"),
        ("core.pager", "cat"),
        ("core.editor", "/bin/false"),
        ("core.alternateRefsCommand", "/bin/false"),
        ("core.attributesFile", "/dev/null"),
        ("core.excludesFile", "/dev/null"),
        ("core.preloadIndex", "false"),
        ("core.untrackedCache", "false"),
        ("core.splitIndex", "false"),
        ("core.deltaBaseCacheLimit", "16m"),
        ("core.packedGitLimit", "128m"),
        ("pack.deltaCacheSize", "16m"),
        ("pack.threads", "1"),
        ("index.threads", "1"),
        ("protocol.allow", "never"),
        ("gc.auto", "0"),
        ("maintenance.auto", "false"),
    ];

    if root_hexes.is_empty() {
        return Ok(());
    }
    // Pre-validate HEAD, commondir, repo/worktree configs, and all `[include]`/`[includeIf]`
    // targets (including C-valid bare-`\r` configs) non-blockingly BEFORE spawning C Git
    // `cat-file`, since callers like `verify_git_index_and_shared_indexes_nonblocking` can
    // execute before `ConfigSanitizationScanner`.
    for meta_file in [git_dir.join("HEAD"), git_dir.join("commondir")] {
        if meta_file.symlink_metadata().is_ok() {
            verify_regular_git_metadata_file(&meta_file, Some(64 * 1024))
                .map_err(TigError::Security)?;
        }
    }
    let mut visited_cfgs = std::collections::BTreeSet::new();
    let mut cfg_edges = std::collections::BTreeMap::new();
    let mut cfg_node_bytes = std::collections::BTreeMap::new();
    let mut total_resolutions = 0usize;
    let mut raw_cfg_dirs = vec![git_dir.to_path_buf()];
    if common_dir != git_dir {
        raw_cfg_dirs.push(common_dir.to_path_buf());
    }
    for dir in expand_with_precomposed_paths(&raw_cfg_dirs) {
        for name in ["config", "config.worktree"] {
            verify_config_includes_nonblocking(
                git_dir,
                &dir.join(name),
                &mut visited_cfgs,
                &mut cfg_edges,
                &mut cfg_node_bytes,
                &mut total_resolutions,
                0,
            )
            .map_err(TigError::Security)?;
        }
    }

    let git_bin = resolve_safe_git_binary()?;
    ensure_git_config_count_supported(&git_bin)?;

    let spawn_cat_file = |flag: &str| -> Result<std::process::Child> {
        let mut cmd = Command::new(&git_bin);
        cmd.env_remove("GIT_WORK_TREE")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .env_remove("GIT_NAMESPACE")
            .env_remove("GIT_REPLACE_REF_BASE")
            .env_remove("GIT_CONFIG_SYSTEM")
            .env("GIT_DIR", git_dir)
            .env("GIT_INDEX_FILE", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_PROTOCOL_FROM_USER", "0")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_PAGER", "cat")
            .env("GIT_PROXY_COMMAND", "/bin/false")
            .env("GIT_EDITOR", "/bin/false")
            .env(
                "GIT_CONFIG_COUNT",
                HARDENED_CAT_FILE_CONFIG.len().to_string(),
            );
        for (idx, (k, v)) in HARDENED_CAT_FILE_CONFIG.iter().enumerate() {
            cmd.env(format!("GIT_CONFIG_KEY_{idx}"), k)
                .env(format!("GIT_CONFIG_VALUE_{idx}"), v);
        }
        if common_dir != git_dir {
            cmd.env("GIT_COMMON_DIR", common_dir);
        }
        cmd.args(["--no-pager", "cat-file", flag])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        cmd.spawn().map_err(|e| {
            TigError::Security(format!(
                "Failed to spawn isolated git cat-file {flag} for SHA-256 tree validation: {e}"
            ))
        })
    };

    let mut check_child = ProbeChildGuard(spawn_cat_file("--batch-check")?);
    let mut batch_child = ProbeChildGuard(spawn_cat_file("--batch")?);
    let mut check_in = check_child.0.stdin.take().ok_or_else(|| {
        TigError::Security("Missing stdin pipe for SHA-256 cat-file --batch-check".to_string())
    })?;
    let mut check_out = BufReader::new(check_child.0.stdout.take().ok_or_else(|| {
        TigError::Security("Missing stdout pipe for SHA-256 cat-file --batch-check".to_string())
    })?);
    let mut batch_in = batch_child.0.stdin.take().ok_or_else(|| {
        TigError::Security("Missing stdin pipe for SHA-256 cat-file --batch".to_string())
    })?;
    let mut batch_out = BufReader::new(batch_child.0.stdout.take().ok_or_else(|| {
        TigError::Security("Missing stdout pipe for SHA-256 cat-file --batch".to_string())
    })?);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut memo: std::collections::HashMap<String, TreeDagStats> =
        std::collections::HashMap::new();
    let mut cum_obj_bytes = 0u64;
    let mut unique_visited = 0usize;
    let mut header_line = String::new();
    let mut raw_buf: Vec<u8> = Vec::new();

    let mut load_frame = |hex: &str,
                          is_root: bool,
                          cum_bytes: &mut u64,
                          visited_count: &mut usize|
     -> Result<Option<Sha256TreeFrame>> {
        if std::time::Instant::now() > deadline {
            return Err(TigError::Security(
                "SHA-256 tree DAG validation timed out".to_string(),
            ));
        }
        if hex.eq_ignore_ascii_case(SHA256_EMPTY_TREE_HEX) {
            return Ok(Some(Sha256TreeFrame {
                oid: hex.to_ascii_lowercase(),
                children: Vec::new(),
                child_idx: 0,
                total_nodes: 0,
                total_path_bytes: 0,
                max_depth: 0,
            }));
        }
        if *visited_count >= MAX_TREE_DAG_UNIQUE_PAIRS {
            return Err(TigError::Security(format!(
                "Untrusted repository tree DAG exceeds maximum safe unique tree count ({MAX_TREE_DAG_UNIQUE_PAIRS})"
            )));
        }
        verify_loose_object_hex_nonblocking(obj_dirs, hex).map_err(TigError::Security)?;

        writeln!(check_in, "{hex}")
            .and_then(|()| check_in.flush())
            .map_err(|e| {
                TigError::Security(format!(
                    "Failed writing SHA-256 tree check query '{hex}': {e}"
                ))
            })?;
        header_line.clear();
        if check_out.read_line(&mut header_line).map_err(|e| {
            TigError::Security(format!(
                "Failed reading SHA-256 tree check response for '{hex}': {e}"
            ))
        })? == 0
        {
            return Err(TigError::Security(format!(
                "SHA-256 cat-file --batch-check closed unexpectedly on '{hex}'"
            )));
        }
        let parts: Vec<&str> = header_line.split_ascii_whitespace().collect();
        if parts.len() == 2 && parts[1] == "missing" {
            if is_root && require_roots_present {
                return Err(TigError::Security(format!(
                    "Untrusted repository SHA-256 tree '{hex}' reported by probe is missing in ODB"
                )));
            }
            return Ok(None);
        }
        if parts.len() != 3 {
            return Err(TigError::Security(format!(
                "Untrusted repository SHA-256 tree '{hex}' returned malformed header response"
            )));
        }
        if parts[1] != "tree" {
            return Ok(None);
        }
        let sz: u64 = parts[2].parse().map_err(|_| {
            TigError::Security(format!(
                "Untrusted repository SHA-256 tree '{hex}' reported invalid size"
            ))
        })?;
        if sz > MAX_SINGLE_TREE_OBJECT_BYTES {
            return Err(TigError::Security(format!(
                "Untrusted repository tree object {hex} exceeds maximum safe size ({MAX_SINGLE_TREE_OBJECT_BYTES} bytes)"
            )));
        }
        *cum_bytes = cum_bytes.saturating_add(sz);
        if *cum_bytes > MAX_CUMULATIVE_TREE_OBJECT_BYTES {
            return Err(TigError::Security(format!(
                "Untrusted repository tree traversal exceeds maximum safe cumulative tree object bytes ({MAX_CUMULATIVE_TREE_OBJECT_BYTES} bytes)"
            )));
        }

        writeln!(batch_in, "{hex}")
            .and_then(|()| batch_in.flush())
            .map_err(|e| {
                TigError::Security(format!("Failed writing SHA-256 tree fetch '{hex}': {e}"))
            })?;
        header_line.clear();
        if batch_out.read_line(&mut header_line).map_err(|e| {
            TigError::Security(format!(
                "Failed reading SHA-256 tree fetch header for '{hex}': {e}"
            ))
        })? == 0
        {
            return Err(TigError::Security(format!(
                "SHA-256 cat-file --batch closed unexpectedly on '{hex}'"
            )));
        }
        let bparts: Vec<&str> = header_line.split_ascii_whitespace().collect();
        if bparts.len() != 3 || bparts[1] != "tree" {
            return Err(TigError::Security(format!(
                "Untrusted repository SHA-256 tree '{hex}' could not be decoded safely"
            )));
        }
        let bsz: usize = bparts[2]
            .parse::<u64>()
            .ok()
            .filter(|&v| v <= MAX_SINGLE_TREE_OBJECT_BYTES)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| {
                TigError::Security(format!(
                    "Untrusted repository SHA-256 tree '{hex}' exceeds maximum safe size"
                ))
            })?;
        raw_buf.resize(bsz, 0);
        batch_out.read_exact(&mut raw_buf).map_err(|e| {
            TigError::Security(format!(
                "Failed reading SHA-256 tree payload for '{hex}': {e}"
            ))
        })?;
        let mut lf = [0u8; 1];
        batch_out.read_exact(&mut lf).map_err(|e| {
            TigError::Security(format!(
                "Failed reading SHA-256 tree terminator for '{hex}': {e}"
            ))
        })?;

        // Parse raw SHA-256 tree entries: `<octal-mode> <name>\0<32-byte-oid>`.
        let mut cursor = raw_buf.as_slice();
        let mut base_nodes = 0u64;
        let mut base_path_bytes = 0u64;
        let mut base_max_depth = 0usize;
        let mut children: Vec<(String, u64)> = Vec::new();
        let mut prev: Option<(Vec<u8>, bool)> = None;

        while !cursor.is_empty() {
            let Some(sp) = memchr::memchr(b' ', cursor) else {
                return Err(TigError::Security(
                    "Untrusted repository SHA-256 tree object contains malformed entry".to_string(),
                ));
            };
            let mode_bytes = &cursor[..sp];
            if mode_bytes.is_empty()
                || mode_bytes.len() > 7
                || !mode_bytes.iter().all(|b| (b'0'..=b'7').contains(b))
            {
                return Err(TigError::Security(
                    "Untrusted repository SHA-256 tree object contains invalid mode".to_string(),
                ));
            }
            let mut mode_val = 0u32;
            for &b in mode_bytes {
                mode_val = (mode_val << 3) | u32::from(b - b'0');
            }
            let after_sp = &cursor[sp + 1..];
            let Some(nul) = memchr::memchr(0, after_sp) else {
                return Err(TigError::Security(
                    "Untrusted repository SHA-256 tree object contains truncated entry".to_string(),
                ));
            };
            let name = &after_sp[..nul];
            if name.is_empty() || name.contains(&b'/') {
                return Err(TigError::Security(
                    "Untrusted repository SHA-256 tree object contains invalid filename"
                        .to_string(),
                ));
            }
            let after_nul = &after_sp[nul + 1..];
            if after_nul.len() < 32 {
                return Err(TigError::Security(
                    "Untrusted repository SHA-256 tree object contains truncated OID".to_string(),
                ));
            }
            let is_tree = (mode_val & 0o170_000) == 0o040_000;
            if let Some((ref prev_name, prev_is_tree)) = prev
                && gix::objs::tree::name_order(prev_name.as_slice(), prev_is_tree, name, is_tree)
                    != std::cmp::Ordering::Less
            {
                return Err(TigError::Security(
                    "Untrusted repository SHA-256 tree object has unsorted or duplicate entries"
                        .to_string(),
                ));
            }
            prev = Some((name.to_vec(), is_tree));

            let child_hex = encode_hex_lower(&after_nul[..32]);
            let name_len = name.len() as u64;
            if is_tree {
                if child_hex == SHA256_EMPTY_TREE_HEX {
                    base_nodes = base_nodes.saturating_add(1);
                    base_path_bytes = base_path_bytes.saturating_add(name_len);
                    base_max_depth = base_max_depth.max(1);
                } else {
                    children.push((child_hex, name_len));
                }
            } else {
                base_nodes = base_nodes.saturating_add(1);
                base_path_bytes = base_path_bytes.saturating_add(name_len);
            }
            if base_nodes.saturating_add(children.len() as u64) > MAX_TREE_DAG_EXPANDED_NODES {
                return Err(TigError::Security(format!(
                    "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_EXPANDED_NODES} entries (possible tree-bomb OOM)"
                )));
            }
            if base_path_bytes > MAX_TREE_DAG_PATH_BYTES {
                return Err(TigError::Security(format!(
                    "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_PATH_BYTES} path bytes (possible tree-bomb OOM)"
                )));
            }
            cursor = &after_nul[32..];
        }

        *visited_count += 1;
        Ok(Some(Sha256TreeFrame {
            oid: hex.to_ascii_lowercase(),
            children,
            child_idx: 0,
            total_nodes: base_nodes,
            total_path_bytes: base_path_bytes,
            max_depth: base_max_depth,
        }))
    };

    for &root in root_hexes {
        let root_norm = root.to_ascii_lowercase();
        if memo.contains_key(&root_norm) {
            continue;
        }
        let Some(root_frame) =
            load_frame(&root_norm, true, &mut cum_obj_bytes, &mut unique_visited)?
        else {
            memo.insert(root_norm, TreeDagStats::default());
            continue;
        };
        let mut in_progress: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut stack: Vec<Sha256TreeFrame> = Vec::with_capacity(32);
        in_progress.insert(root_frame.oid.clone());
        stack.push(root_frame);

        while !stack.is_empty() {
            let stack_len = stack.len();
            let next_child = {
                let frame = &stack[stack_len - 1];
                (frame.child_idx < frame.children.len())
                    .then(|| frame.children[frame.child_idx].clone())
            };
            if let Some((child_hex, name_len)) = next_child {
                let current_depth = stack_len.saturating_sub(1);
                if let Some(&child_stats) = memo.get(&child_hex) {
                    let frame = &mut stack[stack_len - 1];
                    frame.child_idx += 1;
                    let edge_nodes = 1u64.saturating_add(child_stats.total_nodes);
                    let edge_path_bytes = name_len
                        .saturating_add(1)
                        .saturating_mul(edge_nodes)
                        .saturating_add(child_stats.total_path_bytes);
                    let edge_depth = 1usize.saturating_add(child_stats.max_depth);
                    frame.total_nodes = frame.total_nodes.saturating_add(edge_nodes);
                    frame.total_path_bytes = frame.total_path_bytes.saturating_add(edge_path_bytes);
                    frame.max_depth = frame.max_depth.max(edge_depth);
                    if frame.total_nodes > MAX_TREE_DAG_EXPANDED_NODES {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_EXPANDED_NODES} entries (possible tree-bomb OOM)"
                        )));
                    }
                    if frame.total_path_bytes > MAX_TREE_DAG_PATH_BYTES {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_PATH_BYTES} path bytes (possible tree-bomb OOM)"
                        )));
                    }
                    if current_depth.saturating_add(edge_depth) > MAX_TREE_DAG_DEPTH {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG exceeds maximum safe nesting depth ({MAX_TREE_DAG_DEPTH})"
                        )));
                    }
                    continue;
                }
                if in_progress.contains(&child_hex) {
                    return Err(TigError::Security(
                        "Untrusted repository tree DAG contains a cycle".to_string(),
                    ));
                }
                if stack_len >= MAX_TREE_DAG_DEPTH {
                    return Err(TigError::Security(format!(
                        "Untrusted repository tree DAG exceeds maximum safe nesting depth ({MAX_TREE_DAG_DEPTH})"
                    )));
                }
                if let Some(child_frame) =
                    load_frame(&child_hex, false, &mut cum_obj_bytes, &mut unique_visited)?
                {
                    in_progress.insert(child_frame.oid.clone());
                    stack.push(child_frame);
                } else {
                    memo.insert(child_hex, TreeDagStats::default());
                }
            } else if let Some(finished) = stack.pop() {
                in_progress.remove(&finished.oid);
                memo.insert(
                    finished.oid,
                    TreeDagStats {
                        total_nodes: finished.total_nodes,
                        total_path_bytes: finished.total_path_bytes,
                        max_depth: finished.max_depth,
                    },
                );
            }
        }
    }
    Ok(())
}

/// Validates `checkout: moving from <ref> to ...` targets recorded inside `<base>/logs/HEAD`
/// so `@{-N}` lookups in `gix` or C Git cannot be redirected to unvalidated FIFOs/devices.
fn verify_head_reflog_checkout_targets_nonblocking(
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

fn trim_git_config_ws_bytes(mut bytes: &[u8]) -> &[u8] {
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
fn verify_config_refspec_bytes_nonblocking(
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
                // Reject root-level wildcards outside `refs/` (e.g. `*` or `h*`), which could
                // match arbitrary paths under `.git/`. For non-`refs/` subdirectory wildcards
                // (e.g. `hooks/*` or `hooks/x*`), walk the entire enclosing directory AND its
                // corresponding `logs/` directory.
                let Some(last_slash) = before_star.iter().rposition(|&b| b == b'/') else {
                    return Err(format!(
                        "Untrusted repository refspec '{val_disp}' uses forbidden non-refs/ root wildcard"
                    ));
                };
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
fn verify_config_refspec_value_nonblocking(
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
fn verify_legacy_remotes_dir_refspecs_nonblocking(
    remotes_parent: &Path,
    git_dir: &Path,
    common_dir: &Path,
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
                }
            }
        }
    }
    Ok(())
}

/// Strips Git revision suffixes (`~`, `^`, `:`, and `@{`), preserving bare `@` characters
/// embedded inside valid reference names (e.g., `hooks/a@b^0` -> `hooks/a@b`).
fn strip_revspec_suffix(s: &str) -> &str {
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
fn strip_gix_revspec_suffix(s: &str) -> &str {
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
        for base in [common_dir, git_dir] {
            verify_legacy_remotes_dir_refspecs_nonblocking(base, git_dir, common_dir)
                .map_err(TigError::Security)?;
        }
        let mut scanner = ConfigSanitizationScanner::default();
        if common_dir != git_dir {
            scanner.scan_git_dir(common_dir, git_dir, true, false);
        }
        scanner.scan_git_dir(git_dir, git_dir, common_dir == git_dir, false);
        if let Some(msg) = scanner.security_error {
            return Err(TigError::Security(msg));
        }
        for target in &scanner.config_ref_targets {
            verify_config_refspec_value_nonblocking(target, git_dir, common_dir)
                .map_err(TigError::Security)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
type DirVisitKey = (u64, u64);
#[cfg(not(unix))]
type DirVisitKey = PathBuf;

/// Returns a canonical directory identity key (`(dev, ino)` on Unix, canonical path elsewhere)
/// for pre-enqueue BFS cycle deduplication.
fn dir_visit_key(path: &Path) -> Option<DirVisitKey> {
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
fn verify_git_tree_files_nonblocking(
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
fn verify_git_refs_and_logs_for_dir_nonblocking(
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

/// Non-blockingly verifies Git metadata files (`gitdir`, `index`, `sharedindex.*`, `packed-refs`,
/// `shallow`, `info/{exclude,attributes,sparse-checkout}`, chained `HEAD` symrefs + DWIM probes,
/// `refs/**`, `logs/**`, root pseudorefs, `reftable/tables.list` + raw byte table names,
/// `objects/pack/*` + `multi-pack-index` PNAM, `objects/info/*`, and recursive
/// `objects/info/alternates`) and returns reachable `objects/` dirs for per-OID loose-object
/// validation.
fn verify_git_dir_metadata_nonblocking(
    git_dir: &Path,
    common_dir: &Path,
    mut watched_out: Option<WatchedPreReads<'_>>,
) -> std::result::Result<Vec<PathBuf>, String> {
    const MAX_INDEX_OR_TABLE_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_PACKED_REFS_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_REFTABLE_ENTRIES: usize = 4_096;

    let gitdir_file = git_dir.join("gitdir");
    if let Some((ref mut w, ref mut pr)) = watched_out {
        record_metadata_pre_read(gitdir_file.clone(), w, pr);
    }
    verify_regular_git_metadata_file(&gitdir_file, Some(MAX_CONFIG_FILE_BYTES))?;
    verify_git_index_and_shared_indexes_nonblocking(git_dir).map_err(|e| e.to_string())?;
    let bases: Vec<&Path> = if common_dir == git_dir {
        vec![common_dir]
    } else {
        vec![common_dir, git_dir]
    };
    for base in bases {
        verify_regular_git_metadata_file(&base.join("packed-refs"), Some(MAX_PACKED_REFS_BYTES))?;
        verify_regular_git_metadata_file(&base.join("shallow"), Some(MAX_PACKED_REFS_BYTES))?;
        // Defense-in-depth: validate `.gitattributes` / `.gitignore` directly inside `.git/` so
        // no `WorktreeThenIdMapping` lookup traversing `.git/` can ever block on a planted FIFO.
        verify_regular_git_metadata_file(
            &base.join(".gitattributes"),
            Some(MAX_CONFIG_FILE_BYTES),
        )?;
        verify_regular_git_metadata_file(&base.join(".gitignore"), Some(MAX_CONFIG_FILE_BYTES))?;
        if let Some((ref mut w, ref mut pr)) = watched_out {
            verify_git_refs_and_logs_for_dir_nonblocking(base, common_dir, true, Some((w, pr)))?;
        } else {
            verify_git_refs_and_logs_for_dir_nonblocking(base, common_dir, true, None)?;
        }
        let info_dir = base.join("info");
        verify_regular_git_metadata_file(&info_dir.join("exclude"), Some(MAX_CONFIG_FILE_BYTES))?;
        verify_regular_git_metadata_file(
            &info_dir.join("attributes"),
            Some(MAX_CONFIG_FILE_BYTES),
        )?;
        verify_regular_git_metadata_file(
            &info_dir.join("sparse-checkout"),
            Some(MAX_CONFIG_FILE_BYTES),
        )?;
        let rt_dir = base.join("reftable");
        let tables_list = rt_dir.join("tables.list");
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
                        verify_regular_git_metadata_file(
                            &table_path,
                            Some(MAX_INDEX_OR_TABLE_BYTES),
                        )?;
                    }
                }
                ConfigReadOutcome::SecurityViolation(msg) => return Err(msg),
                ConfigReadOutcome::MissingOrSkipped => {}
            }
        }
    }

    verify_head_symref_chain_nonblocking(git_dir, common_dir, watched_out)?;
    verify_objects_and_alternates_nonblocking(git_dir, common_dir)
}

/// Canonical `(config_dir, config_file)` identity used to key include DAG nodes without letting
/// symlinks in two different directories shadow relative include resolution.
type ConfigVisitKey = (PathBuf, PathBuf);

fn canonical_config_visit_key(git_dir: &Path, cfg_path: &Path) -> ConfigVisitKey {
    let config_dir = cfg_path.parent().unwrap_or(git_dir);
    let canon_dir = config_dir
        .canonicalize()
        .unwrap_or_else(|_| normalize_lexical_path(config_dir));
    let canon_file = cfg_path
        .canonicalize()
        .unwrap_or_else(|_| normalize_lexical_path(cfg_path));
    (canon_dir, canon_file)
}

/// Maximum cumulative expanded byte budget across a config `[include]` / `[includeIf]` DAG
/// up to depth 10 so a single <=8 MiB file included repeatedly cannot amplify into a multi-GiB
/// heap allocation inside `gix-config`.
const MAX_EXPANDED_CONFIG_BYTES: u64 = 16 * 1024 * 1024;

/// Computes the exact expanded include count AND cumulative expanded byte size up to `max_depth`
/// (Git & `gix-config` both use `MAX_INCLUDE_DEPTH = 10`) via depth-indexed memoization, rejecting
/// exponential include DAGs, branching include cycles, and byte-amplification bombs while still
/// allowing benign small 1-edge cycles (`self -> self`) that expand at most `max_depth` times.
fn check_include_expansion_budget(
    root: &ConfigVisitKey,
    edges: &std::collections::BTreeMap<ConfigVisitKey, Vec<ConfigVisitKey>>,
    node_bytes: &std::collections::BTreeMap<ConfigVisitKey, u64>,
    max_depth: usize,
    max_expansions: usize,
    max_bytes: u64,
) -> std::result::Result<(), String> {
    fn eval(
        node: &ConfigVisitKey,
        remaining_depth: usize,
        edges: &std::collections::BTreeMap<ConfigVisitKey, Vec<ConfigVisitKey>>,
        node_bytes: &std::collections::BTreeMap<ConfigVisitKey, u64>,
        memo: &mut std::collections::BTreeMap<(ConfigVisitKey, usize), (usize, u64)>,
        max_expansions: usize,
        max_bytes: u64,
    ) -> (usize, u64) {
        let self_bytes = node_bytes.get(node).copied().unwrap_or(0);
        if remaining_depth == 0 {
            return (1, self_bytes);
        }
        let memo_key = (node.clone(), remaining_depth);
        if let Some(&cached) = memo.get(&memo_key) {
            return cached;
        }
        let mut total_nodes = 1usize;
        let mut total_bytes = self_bytes;
        if let Some(children) = edges.get(node) {
            for child in children {
                let (sub_nodes, sub_bytes) = eval(
                    child,
                    remaining_depth - 1,
                    edges,
                    node_bytes,
                    memo,
                    max_expansions,
                    max_bytes,
                );
                total_nodes = total_nodes.saturating_add(sub_nodes);
                total_bytes = total_bytes.saturating_add(sub_bytes);
                if total_nodes > max_expansions {
                    total_nodes = max_expansions + 1;
                }
                if total_bytes > max_bytes {
                    total_bytes = max_bytes.saturating_add(1);
                }
                if total_nodes > max_expansions || total_bytes > max_bytes {
                    break;
                }
            }
        }
        let result = (total_nodes, total_bytes);
        memo.insert(memo_key, result);
        result
    }

    let mut memo = std::collections::BTreeMap::new();
    let (expanded_nodes, expanded_bytes) = eval(
        root,
        max_depth,
        edges,
        node_bytes,
        &mut memo,
        max_expansions,
        max_bytes,
    );
    if expanded_nodes > max_expansions {
        return Err(format!(
            "Untrusted repository config include DAG expands beyond maximum safe count ({max_expansions})"
        ));
    }
    if expanded_bytes > max_bytes {
        return Err(format!(
            "Untrusted repository config include DAG expands beyond maximum safe byte size ({max_bytes})"
        ));
    }
    Ok(())
}

/// Recursively validates `cfg_path` and all `[include]` / `[includeIf]` targets non-blockingly
/// (rejecting FIFOs, devices, oversized files, procfs/fd magic paths, symlink-shadowing relative
/// includes, and exponential count/byte include DAG bombs without imposing CLI-only config
/// restrictions like `[hookcmd]` on read-only `gix` startup discovery).
fn verify_config_includes_nonblocking(
    git_dir: &Path,
    cfg_path: &Path,
    visited: &mut std::collections::BTreeSet<ConfigVisitKey>,
    edges: &mut std::collections::BTreeMap<ConfigVisitKey, Vec<ConfigVisitKey>>,
    node_bytes: &mut std::collections::BTreeMap<ConfigVisitKey, u64>,
    total_resolutions: &mut usize,
    depth: usize,
) -> std::result::Result<(), String> {
    const MAX_DISCOVERY_INCLUDES: usize = 1_024;
    *total_resolutions += 1;
    if depth > 16
        || visited.len() >= MAX_DISCOVERY_INCLUDES
        || *total_resolutions > MAX_DISCOVERY_INCLUDES
    {
        return Err(
            "Untrusted repository config include chain exceeds maximum safe depth/count"
                .to_string(),
        );
    }
    if cfg_path.symlink_metadata().is_err() {
        return Ok(());
    }
    if is_forbidden_magic_include_path("", cfg_path) {
        return Err(format!(
            "Untrusted repository config '{}' resolves through forbidden procfs/fd path",
            cfg_path.display()
        ));
    }
    let visit_key = canonical_config_visit_key(git_dir, cfg_path);
    if !visited.insert(visit_key.clone()) {
        // Even if `cfg_path` was previously visited at a deeper depth (e.g. `config` reaching
        // `config.worktree` at depth 11 via an unmatched `[includeIf]`), a fresh depth-0 root
        // must still enforce its own full depth-10 count and byte expansion budget.
        if depth == 0 {
            check_include_expansion_budget(
                &visit_key,
                edges,
                node_bytes,
                10,
                MAX_DISCOVERY_INCLUDES,
                MAX_EXPANDED_CONFIG_BYTES,
            )?;
        }
        return Ok(());
    }
    let raw_bytes = match read_raw_bytes_checked(cfg_path) {
        ConfigReadOutcome::Bytes(b) => b,
        ConfigReadOutcome::SecurityViolation(msg) => return Err(msg),
        ConfigReadOutcome::MissingOrSkipped => return Ok(()),
    };
    node_bytes.insert(visit_key.clone(), raw_bytes.len() as u64);
    let config_dir = cfg_path.parent().unwrap_or(git_dir);
    let mut unique_includes: std::collections::BTreeSet<PathBuf> =
        std::collections::BTreeSet::new();
    let mut includes_order: Vec<PathBuf> = Vec::new();
    let mut child_edge_keys: Vec<ConfigVisitKey> = Vec::new();
    let mut sec_err = None;
    let mut gix_parsed = false;
    if let Ok(file) = gix::config::File::try_from(gix::bstr::BStr::new(&raw_bytes)) {
        gix_parsed = true;
        for section in file.sections() {
            let name = section.header().name();
            if name.eq_ignore_ascii_case(b"include") || name.eq_ignore_ascii_case(b"includeif") {
                for key_name in section.value_names() {
                    let key_str: &str = key_name.as_ref();
                    if trim_git_config_ws(key_str).eq_ignore_ascii_case("path") {
                        for val in section.values(key_str) {
                            let raw_path = bytes_to_latin1_raw(val.as_ref());
                            let mut per_val = Vec::new();
                            push_resolved_include_paths(
                                git_dir,
                                config_dir,
                                &raw_path,
                                &mut per_val,
                                true,
                                &mut sec_err,
                            );
                            if sec_err.is_some() {
                                break;
                            }
                            for p in per_val {
                                if child_edge_keys.len() >= MAX_DISCOVERY_INCLUDES {
                                    return Err(
                                        "Untrusted repository config include chain exceeds maximum safe depth/count"
                                            .to_string(),
                                    );
                                }
                                child_edge_keys.push(canonical_config_visit_key(git_dir, &p));
                                if unique_includes.insert(p.clone()) {
                                    includes_order.push(p);
                                }
                            }
                        }
                        break;
                    }
                }
            }
        }
    }
    // Also run the C-compatible tokenizer so C-valid bare-`\r` configs (rejected by `gix-config`)
    // and any C-only syntax edge cases never hide `[include]`/`[includeIf]` FIFO or DAG bombs.
    if sec_err.is_none() {
        let mut edge_limit_hit = false;
        for_each_c_config_entry(&raw_bytes, |sec, _has_sub, key, val_opt| {
            if sec_err.is_some() || edge_limit_hit {
                return;
            }
            if (sec == "include" || sec == "includeif")
                && key.eq_ignore_ascii_case("path")
                && let Some(raw_path) = val_opt
                && !raw_path.is_empty()
            {
                let mut per_val = Vec::new();
                push_resolved_include_paths(
                    git_dir,
                    config_dir,
                    raw_path,
                    &mut per_val,
                    true,
                    &mut sec_err,
                );
                if sec_err.is_some() {
                    return;
                }
                for p in per_val {
                    if !gix_parsed {
                        if child_edge_keys.len() >= MAX_DISCOVERY_INCLUDES {
                            edge_limit_hit = true;
                            return;
                        }
                        child_edge_keys.push(canonical_config_visit_key(git_dir, &p));
                    }
                    if unique_includes.insert(p.clone()) {
                        if gix_parsed {
                            if child_edge_keys.len() >= MAX_DISCOVERY_INCLUDES {
                                edge_limit_hit = true;
                                return;
                            }
                            child_edge_keys.push(canonical_config_visit_key(git_dir, &p));
                        }
                        includes_order.push(p);
                    }
                }
            }
        });
        if edge_limit_hit {
            return Err(
                "Untrusted repository config include chain exceeds maximum safe depth/count"
                    .to_string(),
            );
        }
    }
    if let Some(msg) = sec_err {
        return Err(msg);
    }
    edges.insert(visit_key.clone(), child_edge_keys);
    for inc in includes_order {
        verify_config_includes_nonblocking(
            git_dir,
            &inc,
            visited,
            edges,
            node_bytes,
            total_resolutions,
            depth + 1,
        )?;
    }
    if depth == 0 {
        check_include_expansion_budget(
            &visit_key,
            edges,
            node_bytes,
            10,
            MAX_DISCOVERY_INCLUDES,
            MAX_EXPANDED_CONFIG_BYTES,
        )?;
    }
    Ok(())
}

/// Non-blocking pre-flight check invoked before `gix::ThreadSafeRepository::discover_opts` in
/// `discover_repository` so planted FIFOs or procfs symlinks at `.git`, `HEAD`, symref chains,
/// `commondir`, `gitdir`, `config` (+ `[include]` chains), `packed-refs`, `shallow`, `info/*`,
/// `reftable`, `objects/pack/*` (+ `multi-pack-index`), or `objects/info/alternates` fail closed
/// immediately instead of hanging startup.
pub(crate) fn verify_discovery_metadata_nonblocking(start_path: &Path) -> Result<()> {
    if start_path.symlink_metadata().is_err() {
        return Ok(());
    }
    let start_dir = if start_path.is_dir() {
        start_path
    } else {
        start_path.parent().unwrap_or(start_path)
    };
    let mut sec_err = None;
    // Match `gix::ThreadSafeRepository::discover_opts` by always walking upward from `start_dir`
    // regardless of whether `GIT_DIR` is set in the process environment.
    let meta = discover_git_metadata_dirs_with_watched_inner(start_dir, false, &mut sec_err);
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    let mut visited_cfgs = std::collections::BTreeSet::new();
    let mut cfg_edges = std::collections::BTreeMap::new();
    let mut cfg_node_bytes = std::collections::BTreeMap::new();
    let mut total_resolutions = 0usize;
    let mut watched_ignored = Vec::new();
    let mut pre_reads_ignored = Vec::new();
    let expanded_dirs = expand_with_precomposed_paths(&meta.dirs);
    for gd in &expanded_dirs {
        let common = resolve_commondir(
            gd,
            &mut sec_err,
            &mut watched_ignored,
            &mut pre_reads_ignored,
        );
        if let Some(msg) = sec_err {
            return Err(TigError::Security(msg));
        }
        let mut raw_commons = common.scan_dirs;
        if let Some(auth) = common.authoritative
            && !raw_commons.contains(&auth)
        {
            raw_commons.push(auth);
        }
        if raw_commons.is_empty() {
            raw_commons.push(gd.clone());
        }
        let commons_to_check = expand_with_precomposed_paths(&raw_commons);
        for common_dir in &commons_to_check {
            verify_git_dir_metadata_nonblocking(gd, common_dir, None)
                .map_err(TigError::Security)?;
        }
        let mut cfg_dirs = vec![gd.clone()];
        for cd in &commons_to_check {
            if !cfg_dirs.contains(cd) {
                cfg_dirs.push(cd.clone());
            }
        }
        for cfg_dir in &cfg_dirs {
            for cfg_name in ["config", "config.worktree"] {
                verify_config_includes_nonblocking(
                    cfg_dir,
                    &cfg_dir.join(cfg_name),
                    &mut visited_cfgs,
                    &mut cfg_edges,
                    &mut cfg_node_bytes,
                    &mut total_resolutions,
                    0,
                )
                .map_err(TigError::Security)?;
            }
        }
    }
    Ok(())
}

/// Parses a regular `.git` gitfile (`gitdir: <target>`) non-blockingly and returns its resolved
/// target path relative to `parent_dir`, or `Ok(None)` if `dot_git` is not a regular gitfile.
pub(crate) fn parse_gitfile_target_nonblocking(
    dot_git: &Path,
    parent_dir: &Path,
) -> Result<Option<PathBuf>> {
    let Ok(meta) = std::fs::symlink_metadata(dot_git) else {
        return Ok(None);
    };
    if meta.file_type().is_dir() {
        return Ok(None);
    }
    let raw = match read_raw_bytes_checked(dot_git) {
        ConfigReadOutcome::Bytes(b) => b,
        ConfigReadOutcome::SecurityViolation(msg) => return Err(TigError::Security(msg)),
        ConfigReadOutcome::MissingOrSkipped => return Ok(None),
    };
    if raw.contains(&0) {
        return Err(TigError::Security(format!(
            "Untrusted gitfile '{}' contains NUL byte",
            dot_git.display()
        )));
    }
    let first_line = raw
        .split(|&b| b == b'\n')
        .next()
        .unwrap_or(&raw)
        .strip_suffix(b"\r")
        .unwrap_or_else(|| raw.split(|&b| b == b'\n').next().unwrap_or(&raw));
    let Some(rest) = first_line.strip_prefix(b"gitdir:") else {
        return Ok(None);
    };
    let trimmed = gix::bstr::ByteSlice::trim_end(rest).trim_ascii_start();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let target = raw_bytes_to_path_buf(trimmed);
    let resolved = if target.is_absolute() {
        target
    } else {
        parent_dir.join(target)
    };
    Ok(Some(resolved))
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

/// Validates `git_dir`/`common_dir` metadata (`index`, `sharedindex.*`, `shallow`,
/// `info/{exclude,attributes,sparse-checkout}`, `HEAD` symrefs + DWIM probes, `objects/pack/*`
/// + `multi-pack-index`, and `alternates`) non-blockingly BEFORE `repo.index_or_empty()`.
pub(crate) fn verify_status_pre_index_nonblocking(repo: &gix::Repository) -> Result<Vec<PathBuf>> {
    verify_git_dir_metadata_nonblocking(repo.git_dir(), repo.common_dir(), None)
        .map_err(TigError::Security)
}

/// Outcome of non-blockingly validating `<worktree>/.gitattributes` and every parent directory's
/// `.gitattributes` along a repository-relative path before querying a `WorktreeThenIdMapping`
/// attribute stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorktreeAttrSafety {
    /// Safe to query `WorktreeThenIdMapping` for this path.
    SafeForWorktree,
    /// A parent component along the path is a symlink, `.git`, or non-normal relative path in the
    /// worktree; fall back to `IdMapping`-only attributes so symlinks and `.git/` are never read.
    UseIdMappingOnly,
}

/// Non-blockingly validates `<work_dir>/.gitattributes` and every existing non-symlink parent
/// directory's `.gitattributes` along `rela_path` (across both raw and NFC-precomposed paths),
/// memoizing validated directories in `checked_dirs`.
///
/// Fails closed with [`TigError::Security`] on any FIFO, device, socket, procfs symlink, or
/// oversized `.gitattributes` file, and returns [`WorktreeAttrSafety::UseIdMappingOnly`] if any
/// parent component along `rela_path` is currently a symlink, `.git`, or non-normal path segment.
pub(crate) fn verify_worktree_gitattributes_for_path_cached(
    work_dir: &Path,
    rela_path: &[u8],
    checked_dirs: &mut std::collections::HashSet<PathBuf>,
) -> Result<WorktreeAttrSafety> {
    use std::path::Component;

    let wd_candidates =
        expand_with_precomposed_paths(std::slice::from_ref(&work_dir.to_path_buf()));
    let mut check_dir_gitattrs = |dir: &Path| -> Result<()> {
        if checked_dirs.contains(dir) {
            return Ok(());
        }
        verify_regular_git_metadata_file(&dir.join(".gitattributes"), Some(MAX_CONFIG_FILE_BYTES))
            .map_err(TigError::Security)?;
        checked_dirs.insert(dir.to_path_buf());
        Ok(())
    };

    for root in &wd_candidates {
        check_dir_gitattrs(root)?;
    }

    if rela_path.is_empty() {
        return Ok(WorktreeAttrSafety::SafeForWorktree);
    }
    if rela_path.contains(&0) {
        return Ok(WorktreeAttrSafety::UseIdMappingOnly);
    }
    #[cfg(windows)]
    if rela_path.contains(&b'\\') {
        return Ok(WorktreeAttrSafety::UseIdMappingOnly);
    }

    let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(gix::bstr::BStr::new(
        rela_path,
    )));
    let mut rel_variants: Vec<&[u8]> = Vec::with_capacity(2);
    rel_variants.push(rela_path);
    if pre.as_ref() != rela_path {
        rel_variants.push(pre.as_ref());
    }

    let mut safety = WorktreeAttrSafety::SafeForWorktree;
    for raw in rel_variants {
        // Match `gix_fs::Stack`'s `ToNormalPathComponents for &BStr` before `Path::components()`,
        // which strips trailing `/.` and interior `/./` segments (e.g. `sub/.` would otherwise
        // look like a single segment `["sub"]`, skipping `<wd>/sub` before `gix_fs::Stack` pushes
        // directory `sub` and opens `<wd>/sub/.gitattributes`).
        if raw.starts_with(b"/")
            || raw
                .split(|&b| b == b'/')
                .any(|seg| seg == b"." || seg == b"..")
        {
            return Ok(WorktreeAttrSafety::UseIdMappingOnly);
        }
        let rel_pb = raw_bytes_to_path_buf(raw);
        let mut normal_segs: Vec<&std::ffi::OsStr> = Vec::new();
        for comp in rel_pb.components() {
            match comp {
                Component::Normal(seg) => normal_segs.push(seg),
                Component::CurDir
                | Component::ParentDir
                | Component::RootDir
                | Component::Prefix(_) => {
                    return Ok(WorktreeAttrSafety::UseIdMappingOnly);
                }
            }
        }
        if normal_segs.len() <= 1 {
            continue;
        }
        let parent_segs = &normal_segs[..normal_segs.len() - 1];
        for root in &wd_candidates {
            let mut cur = root.clone();
            for &seg in parent_segs {
                if seg == ".git"
                    || (os_eq_ignore_ascii_case(seg, ".git")
                        && is_same_existing_path(&cur.join(seg), &cur.join(".git")))
                {
                    safety = WorktreeAttrSafety::UseIdMappingOnly;
                    break;
                }
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        safety = WorktreeAttrSafety::UseIdMappingOnly;
                        break;
                    }
                    Ok(meta) if meta.file_type().is_dir() => {
                        check_dir_gitattrs(&cur)?;
                    }
                    _ => break,
                }
            }
        }
    }
    Ok(safety)
}

/// Fast zero-allocation pre-filter checking whether raw index path bytes contain any `/`
/// (or `\` on Windows) delimited segment equal to `.git` ASCII case-insensitively.
#[inline]
fn raw_path_has_dot_git_segment_ignore_case(raw: &[u8]) -> bool {
    raw.split(|&b| {
        #[cfg(windows)]
        {
            b == b'/' || b == b'\\'
        }
        #[cfg(not(windows))]
        {
            b == b'/'
        }
    })
    .any(|seg| seg.eq_ignore_ascii_case(b".git"))
}

/// Validates worktree `.gitignore`, `.gitattributes`, `.gitmodules`, and untracked nested
/// `<subdir>/.git` entries (root and nested subdirectories via zero-lstat `d_type` traversal,
/// ASCII case-insensitive for macOS APFS parity, plus NFC-precomposed worktree paths) AND
/// checks every index entry for canonical Git modes, forbidden `.git` path components, and
/// tracked `Mode::FILE_EXECUTABLE` (`100755`) FIFOs/devices/sockets so crafted static indexes
/// cannot hang `gix::Repository::status` or `git status`.
/// Validates that a raw `.git/index` entry path is strictly canonical and worktree-relative:
/// rejects empty paths, NUL bytes, backslashes, leading/trailing slashes (allowing a single
/// trailing `/` only on sparse-index `Mode::DIR` entries), empty segments (`//`), `.`, `..`,
/// root/prefix components, and `.git` / APFS case-folded `.git` components.
fn verify_raw_index_entry_safety(
    wt_roots: &[PathBuf],
    raw_path: &[u8],
    is_dir_entry: bool,
) -> std::result::Result<(), String> {
    if raw_path.is_empty() || raw_path.contains(&0) || raw_path.contains(&b'\\') {
        return Err(format!(
            "Untrusted repository index entry '{}' contains forbidden path characters",
            String::from_utf8_lossy(raw_path)
        ));
    }
    let trimmed = if is_dir_entry {
        raw_path.strip_suffix(b"/").unwrap_or(raw_path)
    } else {
        raw_path
    };
    if trimmed.is_empty()
        || trimmed
            .split(|&b| b == b'/')
            .any(|seg| seg.is_empty() || seg == b"." || seg == b"..")
    {
        return Err(format!(
            "Untrusted repository index entry '{}' contains forbidden traversal or absolute path component",
            String::from_utf8_lossy(raw_path)
        ));
    }
    #[cfg(windows)]
    {
        let pb = raw_bytes_to_path_buf(raw_path);
        if pb.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
                    | std::path::Component::CurDir
            )
        }) {
            return Err(format!(
                "Untrusted repository index entry '{}' contains forbidden traversal or drive-prefix path component",
                String::from_utf8_lossy(raw_path)
            ));
        }
    }
    if raw_path_has_dot_git_segment_ignore_case(raw_path) {
        let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(
            gix::bstr::BStr::new(raw_path),
        ));
        let mut variants: Vec<&[u8]> = Vec::with_capacity(2);
        variants.push(raw_path);
        if pre.as_ref() != raw_path {
            variants.push(pre.as_ref());
        }
        for v in variants {
            let pb = raw_bytes_to_path_buf(v);
            for root in wt_roots {
                let mut cur = root.clone();
                for comp in pb.components() {
                    match comp {
                        std::path::Component::Normal(seg) => {
                            if seg == ".git"
                                || (os_eq_ignore_ascii_case(seg, ".git")
                                    && is_same_existing_path(&cur.join(seg), &cur.join(".git")))
                            {
                                return Err(format!(
                                    "Untrusted repository index entry '{}' traverses forbidden .git path component",
                                    String::from_utf8_lossy(raw_path)
                                ));
                            }
                            cur.push(seg);
                        }
                        std::path::Component::ParentDir
                        | std::path::Component::RootDir
                        | std::path::Component::Prefix(_)
                        | std::path::Component::CurDir => {
                            return Err(format!(
                                "Untrusted repository index entry '{}' contains forbidden traversal or absolute path component",
                                String::from_utf8_lossy(raw_path)
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Verifies that every unique raw OS-byte matched path returned by `git grep --full-name -z`
/// resolves safely within the repository's worktree root BEFORE UTF-8 lossy decoding or control
/// character stripping (blocking worktree-boundary leaks even when a symlinked directory name
/// contains ANSI escape sequences, control characters, or invalid UTF-8 bytes).
pub(crate) fn verify_grep_raw_paths_in_worktree(dir: &Path, raw_paths: &[&[u8]]) -> Result<()> {
    if raw_paths.is_empty() {
        return Ok(());
    }
    let mut sec_err = None;
    let meta = discover_git_metadata_dirs_with_watched(dir, &mut sec_err);
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    let root = meta.repo_worktree_root.unwrap_or_else(|| dir.to_path_buf());
    for &raw_path in raw_paths {
        let rel_pb = raw_bytes_to_path_buf(raw_path);
        verify_worktree_os_path_safety(&root, rel_pb.as_os_str())?;
    }
    Ok(())
}

/// Verifies that a worktree-relative path stays inside the repository worktree (resolving
/// relative to `cwd`, including when `cwd` is a subdirectory of the worktree) and does not
/// resolve to a FIFO, socket, or device node before worktree-reading CLI commands (`git blame`
/// with `commit_oid == None`).
pub(crate) fn verify_worktree_file_nonblocking(
    cwd: &Path,
    rel_path: &RepoRelPath,
) -> Result<WorktreeSafePath> {
    let mut sec_err = None;
    let meta = discover_git_metadata_dirs_with_watched(cwd, &mut sec_err);
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    if let Some(ref wt_root) = meta.repo_worktree_root {
        for root in expand_with_precomposed_paths(std::slice::from_ref(wt_root)) {
            verify_regular_git_metadata_file(&root.join(".mailmap"), Some(MAX_CONFIG_FILE_BYTES))
                .map_err(TigError::Security)?;
        }
    }
    for root in expand_with_precomposed_paths(&[cwd.to_path_buf()]) {
        verify_regular_git_metadata_file(&root.join(".mailmap"), Some(MAX_CONFIG_FILE_BYTES))
            .map_err(TigError::Security)?;
    }
    let safe_path = if let Some(ref wt_root) = meta.repo_worktree_root
        && let (Ok(wt_canon), Ok(cwd_canon)) = (wt_root.canonicalize(), cwd.canonicalize())
        && let Ok(prefix) = cwd_canon.strip_prefix(&wt_canon)
    {
        if prefix.as_os_str().is_empty() {
            rel_path.verify_in_worktree(wt_root)?
        } else {
            let effective_rel = prefix.join(rel_path.as_str());
            verify_worktree_os_path_safety(wt_root, effective_rel.as_os_str())
                .map(WorktreeSafePath)?
        }
    } else {
        rel_path.verify_in_worktree(cwd)?
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        for meta in [
            std::fs::symlink_metadata(safe_path.as_path()).ok(),
            std::fs::metadata(safe_path.as_path()).ok(),
        ]
        .into_iter()
        .flatten()
        {
            let ft = meta.file_type();
            if ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
                return Err(TigError::Security(format!(
                    "Worktree path '{}' resolves to a special device or FIFO",
                    rel_path.as_str()
                )));
            }
        }
    }
    Ok(safe_path)
}

/// Validates root, ancestor, and (if `rel_path` is a directory) descendant `.gitignore` files
/// for `rel_path` inside `work_dir`, failing closed on FIFOs, devices, oversized files, or
/// searchable-but-unreadable (`chmod 0111`) directories before `git add`/`git clean` runs.
pub(crate) fn verify_worktree_gitignores_for_rel_path_nonblocking(
    work_dir: &Path,
    rel_path: &Path,
) -> Result<()> {
    const MAX_SCAN_DIRS: usize = 4_096;
    const MAX_SCAN_DEPTH: usize = 32;

    let check_dir_gitignores = |dir: &Path| -> Result<()> {
        verify_regular_git_metadata_file(&dir.join(".gitignore"), Some(MAX_CONFIG_FILE_BYTES))
            .map_err(TigError::Security)?;
        match std::fs::read_dir(dir) {
            Ok(entries) => {
                for entry_res in entries {
                    let Ok(entry) = entry_res else {
                        continue;
                    };
                    if os_eq_ignore_ascii_case(&entry.file_name(), ".gitignore") {
                        verify_regular_git_metadata_file(
                            &entry.path(),
                            Some(MAX_CONFIG_FILE_BYTES),
                        )
                        .map_err(TigError::Security)?;
                    }
                }
            }
            Err(e) if is_searchable_dir(dir) => {
                return Err(TigError::Security(format!(
                    "Untrusted repository worktree directory '{}' is searchable but unreadable (possible chmod 0111 evasion): {e}",
                    dir.display()
                )));
            }
            Err(_) => {}
        }
        Ok(())
    };

    for root in expand_with_precomposed_paths(&[work_dir.to_path_buf()]) {
        let mut cur = root.clone();
        check_dir_gitignores(&cur)?;
        let comps: Vec<_> = rel_path.components().collect();
        for comp in comps.iter().take(comps.len().saturating_sub(1)) {
            if let std::path::Component::Normal(seg) = comp {
                cur.push(seg);
                if cur
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_dir() && !m.is_symlink())
                {
                    check_dir_gitignores(&cur)?;
                }
            }
        }
        let target = root.join(rel_path);
        if target
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !m.is_symlink())
        {
            let mut queue = std::collections::VecDeque::new();
            queue.push_back((target, 0usize));
            let mut visited = 0usize;
            while let Some((dir, depth)) = queue.pop_front() {
                if depth > MAX_SCAN_DEPTH || visited >= MAX_SCAN_DIRS {
                    return Err(TigError::Security(format!(
                        "Directory '{}' exceeds safe nesting/size limit while validating .gitignore files",
                        rel_path.display()
                    )));
                }
                visited += 1;
                check_dir_gitignores(&dir)?;
                let entries = match std::fs::read_dir(&dir) {
                    Ok(e) => e,
                    Err(e) if is_searchable_dir(&dir) => {
                        return Err(TigError::Security(format!(
                            "Untrusted repository worktree directory '{}' is searchable but unreadable (possible chmod 0111 evasion): {e}",
                            dir.display()
                        )));
                    }
                    Err(_) => continue,
                };
                for entry_res in entries {
                    let Ok(entry) = entry_res else {
                        continue;
                    };
                    if entry.file_name() == ".git" {
                        continue;
                    }
                    if let Ok(ft) = entry.file_type()
                        && ft.is_dir()
                        && !ft.is_symlink()
                    {
                        queue.push_back((entry.path(), depth + 1));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Validates every entry in `idx` (canonical mode + strictly relative, non-`.git` path)
/// without walking the worktree, used before Tier-2 `git diff` section operations.
pub(crate) fn verify_index_file_entries_nonblocking(
    wd: &Path,
    idx: &gix::index::File,
) -> Result<()> {
    use gix::index::entry::Mode;
    let wd_candidates = expand_with_precomposed_paths(&[wd.to_path_buf()]);
    for entry in idx.entries() {
        let mode = entry.mode;
        if mode != Mode::FILE
            && mode != Mode::FILE_EXECUTABLE
            && mode != Mode::SYMLINK
            && mode != Mode::COMMIT
            && mode != Mode::DIR
        {
            return Err(TigError::Security(format!(
                "Untrusted repository index entry '{}' has non-canonical mode 0o{:06o}",
                entry.path(idx),
                mode.bits()
            )));
        }
        verify_raw_index_entry_safety(&wd_candidates, entry.path(idx).as_ref(), mode == Mode::DIR)
            .map_err(TigError::Security)?;
    }
    Ok(())
}

/// Validates worktree `.gitignore`/`.gitattributes`/`.gitmodules` files, index entry modes and
/// paths, and every regular/special file under `wd` before `gix` or `git` status scanning runs.
pub(crate) fn verify_worktree_status_files_nonblocking(
    wd: &Path,
    index: Option<&gix::index::File>,
) -> Result<()> {
    const MAX_WT_DIR_SCAN: usize = 131_072;
    const MAX_WT_DIR_DEPTH: usize = 64;
    let wd_candidates = expand_with_precomposed_paths(&[wd.to_path_buf()]);
    for root in &wd_candidates {
        for special in [".gitignore", ".gitattributes", ".gitmodules", ".mailmap"] {
            verify_regular_git_metadata_file(&root.join(special), Some(MAX_CONFIG_FILE_BYTES))
                .map_err(TigError::Security)?;
        }
        if let Some(idx) = index {
            use gix::index::entry::Mode;
            let root_slice = std::slice::from_ref(root);
            for entry in idx.entries() {
                let mode = entry.mode;
                if mode != Mode::FILE
                    && mode != Mode::FILE_EXECUTABLE
                    && mode != Mode::SYMLINK
                    && mode != Mode::COMMIT
                    && mode != Mode::DIR
                {
                    return Err(TigError::Security(format!(
                        "Untrusted repository index entry '{}' has non-canonical mode 0o{:06o}",
                        entry.path(idx),
                        mode.bits()
                    )));
                }
                let raw_path: &[u8] = entry.path(idx).as_ref();
                verify_raw_index_entry_safety(root_slice, raw_path, mode == Mode::DIR)
                    .map_err(TigError::Security)?;
                if mode != Mode::FILE_EXECUTABLE {
                    continue;
                }
                let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(
                    gix::bstr::BStr::new(raw_path),
                ));
                let mut candidates = Vec::with_capacity(2);
                if let Some(p) = join_raw_index_path_in_worktree(root, raw_path) {
                    candidates.push(p);
                }
                if pre.as_ref() != raw_path
                    && let Some(p) = join_raw_index_path_in_worktree(root, pre.as_ref())
                    && !candidates.contains(&p)
                {
                    candidates.push(p);
                }
                for full in candidates {
                    if let Ok(meta) = std::fs::symlink_metadata(&full) {
                        let ft = meta.file_type();
                        if !ft.is_file() && !ft.is_dir() && !ft.is_symlink() {
                            return Err(TigError::Security(format!(
                                "Untrusted repository tracked executable '{}' is not a regular file (FIFO/device/socket rejected)",
                                full.display()
                            )));
                        }
                    }
                }
            }
        }
        if !root.is_dir() {
            continue;
        }
        let root_entries = match std::fs::read_dir(root) {
            Ok(e) => e,
            Err(e) if is_searchable_dir(root) => {
                return Err(TigError::Security(format!(
                    "Untrusted repository worktree directory '{}' is searchable but unreadable (possible chmod 0111 evasion): {e}",
                    root.display()
                )));
            }
            Err(_) => continue,
        };
        let root_dot_git = root.join(".git");
        let mut top_dirs: Vec<PathBuf> = Vec::new();
        for entry_res in root_entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let fname = entry.file_name();
            let ep = entry.path();
            if fname == ".git" {
                continue;
            }
            if os_eq_ignore_ascii_case(&fname, ".git") {
                if is_same_existing_path(&ep, &root_dot_git) {
                    continue;
                }
                // On case-sensitive filesystems (Linux), `.GIT` is a distinct worktree entry that
                // `gix-dir` recurses into; validate it as a nested git dir AND continue to push
                // non-symlink directories onto `top_dirs`.
                verify_nested_git_path_nonblocking(root, &ep)?;
            } else if os_eq_ignore_ascii_case(&fname, ".gitignore")
                || os_eq_ignore_ascii_case(&fname, ".gitattributes")
                || os_eq_ignore_ascii_case(&fname, ".gitmodules")
            {
                verify_regular_git_metadata_file(&ep, Some(MAX_CONFIG_FILE_BYTES))
                    .map_err(TigError::Security)?;
            }
            if let Ok(ft) = entry.file_type()
                && ft.is_dir()
                && !ft.is_symlink()
            {
                top_dirs.push(ep);
            }
        }

        let dirs_visited = std::sync::atomic::AtomicUsize::new(1);
        let scan_subtree = |start: PathBuf| -> Result<()> {
            use std::sync::atomic::Ordering;
            let mut queue: std::collections::VecDeque<(PathBuf, usize)> =
                std::collections::VecDeque::new();
            queue.push_back((start, 1));
            while let Some((dir, depth)) = queue.pop_front() {
                if depth > MAX_WT_DIR_DEPTH {
                    return Err(TigError::Security(format!(
                        "Untrusted repository worktree directory depth exceeds maximum safe limit ({MAX_WT_DIR_DEPTH})"
                    )));
                }
                if dirs_visited.fetch_add(1, Ordering::Relaxed) >= MAX_WT_DIR_SCAN {
                    return Err(TigError::Security(format!(
                        "Untrusted repository worktree directory count exceeds maximum safe limit ({MAX_WT_DIR_SCAN})"
                    )));
                }
                let entries = match std::fs::read_dir(&dir) {
                    Ok(e) => e,
                    Err(e) if is_searchable_dir(&dir) => {
                        return Err(TigError::Security(format!(
                            "Untrusted repository worktree directory '{}' is searchable but unreadable (possible chmod 0111 evasion): {e}",
                            dir.display()
                        )));
                    }
                    Err(_) => continue,
                };
                for entry_res in entries {
                    let Ok(entry) = entry_res else {
                        continue;
                    };
                    let fname = entry.file_name();
                    let ep = entry.path();
                    if os_eq_ignore_ascii_case(&fname, ".git") {
                        verify_nested_git_path_nonblocking(&dir, &ep)?;
                        // Only exact lowercase `.git` is unconditionally pruned by `gix-dir`;
                        // mixed-case `.GIT` on Linux is walked as an ordinary directory!
                        if fname == ".git" {
                            continue;
                        }
                    } else if os_eq_ignore_ascii_case(&fname, ".gitignore")
                        || os_eq_ignore_ascii_case(&fname, ".gitattributes")
                        || os_eq_ignore_ascii_case(&fname, ".gitmodules")
                    {
                        verify_regular_git_metadata_file(&ep, Some(MAX_CONFIG_FILE_BYTES))
                            .map_err(TigError::Security)?;
                    }
                    if let Ok(ft) = entry.file_type()
                        && ft.is_dir()
                        && !ft.is_symlink()
                    {
                        queue.push_back((ep, depth + 1));
                    }
                }
            }
            Ok(())
        };

        if top_dirs.len() >= 4 {
            use rayon::prelude::*;
            top_dirs.into_par_iter().try_for_each(scan_subtree)?;
        } else {
            for dir in top_dirs {
                scan_subtree(dir)?;
            }
        }
    }
    Ok(())
}

/// Validates `<base>/modules/**` directories non-blockingly so `gix`'s `Submodule::status`
/// fallback into `.git/modules/<name>` (when `<sub_wt>/.git` is absent) cannot hang on planted
/// FIFOs at `.git/modules/<name>/HEAD`, `commondir`, `gitdir`, or `config` BEFORE
/// `configure_related_repository` runs — including sibling/nested submodule names like
/// `.git/modules/a/b` underneath an existing `.git/modules/a` gitdir.
fn verify_modules_dir_nonblocking(git_dir: &Path, common_dir: &Path) -> Result<()> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ModuleDirRole {
        Normal,
        ValidatedGitDir,
        ValidatedObjects,
        ValidatedPack,
        ValidatedObjectsInfo,
        ValidatedReftable,
    }
    const MAX_MODULES_DIRS: usize = 512;
    const MAX_MODULES_ENTRIES: usize = 8_192;
    const MAX_REFS_PROBE_DIRS: usize = 4_096;
    const MAX_INDEX_OR_TABLE_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_PACKED_REFS_BYTES: u64 = 64 * 1024 * 1024;
    let has_git_markers = |p: &Path| -> bool {
        [
            "HEAD",
            "config",
            "config.worktree",
            "commondir",
            "gitdir",
            "objects",
        ]
        .iter()
        .any(|m| p.join(m).symlink_metadata().is_ok())
    };
    let dir_has_subdir_or_symlink = |p: &Path| -> bool {
        let Ok(entries) = std::fs::read_dir(p) else {
            return true;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                return true;
            };
            let child = entry.path();
            if child
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink() || m.file_type().is_dir())
            {
                return true;
            }
        }
        false
    };

    let mut queue: std::collections::VecDeque<(PathBuf, usize, ModuleDirRole)> =
        std::collections::VecDeque::new();
    let mut visited: std::collections::HashSet<DirVisitKey> = std::collections::HashSet::new();
    let mut dirs_visited = 0usize;
    let mut outer_entries_seen = 0usize;
    for base in expand_with_precomposed_paths(&[git_dir.to_path_buf(), common_dir.to_path_buf()]) {
        let mods = base.join("modules");
        if mods.symlink_metadata().is_ok() {
            if is_forbidden_magic_include_path("", &mods) {
                return Err(TigError::Security(format!(
                    "Untrusted repository modules directory '{}' resolves through forbidden procfs/fd path",
                    mods.display()
                )));
            }
            if mods.is_dir() {
                if let Some(k) = dir_visit_key(&mods)
                    && visited.insert(k)
                {
                    queue.push_back((mods, 0, ModuleDirRole::Normal));
                }
            } else {
                verify_regular_git_metadata_file(&mods, Some(MAX_CONFIG_FILE_BYTES))
                    .map_err(TigError::Security)?;
            }
        }
    }
    while let Some((dir, depth, role)) = queue.pop_front() {
        if depth > 16 || dirs_visited >= MAX_MODULES_DIRS {
            return Err(TigError::Security(
                "Untrusted repository .git/modules directory exceeds maximum safe depth/count"
                    .to_string(),
            ));
        }
        dirs_visited += 1;
        let entries = std::fs::read_dir(&dir).map_err(|e| {
            TigError::Security(format!(
                "Failed to inspect modules directory '{}': {e}",
                dir.display()
            ))
        })?;
        for entry_res in entries {
            outer_entries_seen += 1;
            if outer_entries_seen > MAX_MODULES_ENTRIES {
                return Err(TigError::Security(format!(
                    "Untrusted repository .git/modules exceeds maximum safe entry count ({MAX_MODULES_ENTRIES})"
                )));
            }
            let entry = entry_res.map_err(|e| {
                TigError::Security(format!(
                    "Failed to read modules entry under '{}': {e}",
                    dir.display()
                ))
            })?;
            let name = entry.file_name();
            let ep = entry.path();
            if is_forbidden_magic_include_path("", &ep) {
                return Err(TigError::Security(format!(
                    "Untrusted repository modules entry '{}' resolves through forbidden procfs/fd path",
                    ep.display()
                )));
            }
            let ft = entry.file_type().map_err(|e| {
                TigError::Security(format!(
                    "Failed to inspect modules entry type '{}': {e}",
                    ep.display()
                ))
            })?;
            if ft.is_dir() || (ft.is_symlink() && ep.is_dir()) {
                let is_git_dir_candidate = has_git_markers(&ep);
                if is_git_dir_candidate {
                    let Some(k) = dir_visit_key(&ep) else {
                        return Err(TigError::Security(format!(
                            "Failed to determine canonical identity of modules directory '{}'",
                            ep.display()
                        )));
                    };
                    if visited.insert(k) {
                        verify_related_git_dir_nonblocking(&ep, None)?;
                        // Keep recursing inside `ep` so nested/sibling submodule dirs like
                        // `.git/modules/a/b` or `.git/modules/a/modules/c` cannot hide beneath `a`.
                        queue.push_back((ep, depth + 1, ModuleDirRole::ValidatedGitDir));
                    }
                    continue;
                }
                if role == ModuleDirRole::ValidatedObjects {
                    let is_std_objects_child = os_eq_ignore_ascii_case(&name, "pack")
                        || os_eq_ignore_ascii_case(&name, "info")
                        || name.to_str().is_some_and(|s| {
                            s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit())
                        });
                    if is_std_objects_child && !dir_has_subdir_or_symlink(&ep) {
                        continue;
                    }
                }
                if role == ModuleDirRole::ValidatedGitDir {
                    if (os_eq_ignore_ascii_case(&name, "hooks")
                        || os_eq_ignore_ascii_case(&name, "reftable")
                        || os_eq_ignore_ascii_case(&name, "info")
                        || os_eq_ignore_ascii_case(&name, "branches"))
                        && !dir_has_subdir_or_symlink(&ep)
                    {
                        continue;
                    }
                    if os_eq_ignore_ascii_case(&name, "refs")
                        || os_eq_ignore_ascii_case(&name, "logs")
                    {
                        const MAX_MODULE_PROBE_ENTRIES: usize = 8_192;
                        let mut probe_visited: std::collections::HashSet<DirVisitKey> =
                            std::collections::HashSet::new();
                        if let Some(k) = dir_visit_key(&ep) {
                            probe_visited.insert(k);
                        }
                        let mut probe_q = std::collections::VecDeque::new();
                        probe_q.push_back((ep, 0usize));
                        let mut probed = 0usize;
                        let mut probe_entries_seen = 0usize;
                        while let Some((pdir, pdepth)) = probe_q.pop_front() {
                            if pdepth > 16 || probed >= MAX_REFS_PROBE_DIRS {
                                return Err(TigError::Security(
                                    "Untrusted repository .git/modules refs/logs exceeds maximum safe directory/depth limit"
                                        .to_string(),
                                ));
                            }
                            probed += 1;
                            let pentries = std::fs::read_dir(&pdir).map_err(|e| {
                                TigError::Security(format!(
                                    "Failed to inspect modules refs/logs directory '{}': {e}",
                                    pdir.display()
                                ))
                            })?;
                            for pe_res in pentries {
                                probe_entries_seen += 1;
                                if probe_entries_seen > MAX_MODULE_PROBE_ENTRIES {
                                    return Err(TigError::Security(format!(
                                        "Untrusted repository .git/modules refs/logs exceeds maximum safe entry count ({MAX_MODULE_PROBE_ENTRIES})"
                                    )));
                                }
                                let pe = pe_res.map_err(|e| {
                                    TigError::Security(format!(
                                        "Failed to read modules refs/logs entry under '{}': {e}",
                                        pdir.display()
                                    ))
                                })?;
                                let pp = pe.path();
                                if is_forbidden_magic_include_path("", &pp) {
                                    return Err(TigError::Security(format!(
                                        "Untrusted repository modules refs/logs entry '{}' resolves through forbidden procfs/fd path",
                                        pp.display()
                                    )));
                                }
                                let pft = pe.file_type().map_err(|e| {
                                    TigError::Security(format!(
                                        "Failed to inspect modules refs/logs entry type '{}': {e}",
                                        pp.display()
                                    ))
                                })?;
                                if pft.is_dir() || (pft.is_symlink() && pp.is_dir()) {
                                    if has_git_markers(&pp) {
                                        let Some(k) = dir_visit_key(&pp) else {
                                            return Err(TigError::Security(format!(
                                                "Failed to determine canonical identity of modules directory '{}'",
                                                pp.display()
                                            )));
                                        };
                                        if visited.insert(k) {
                                            verify_related_git_dir_nonblocking(&pp, None)?;
                                            queue.push_back((
                                                pp,
                                                depth + 1,
                                                ModuleDirRole::ValidatedGitDir,
                                            ));
                                        }
                                    } else if let Some(k) = dir_visit_key(&pp)
                                        && probe_visited.insert(k)
                                    {
                                        probe_q.push_back((pp, pdepth + 1));
                                    }
                                }
                            }
                        }
                        continue;
                    }
                }
                let child_role = match role {
                    ModuleDirRole::ValidatedGitDir if os_eq_ignore_ascii_case(&name, "objects") => {
                        ModuleDirRole::ValidatedObjects
                    }
                    ModuleDirRole::ValidatedGitDir
                        if os_eq_ignore_ascii_case(&name, "reftable") =>
                    {
                        ModuleDirRole::ValidatedReftable
                    }
                    ModuleDirRole::ValidatedObjects if os_eq_ignore_ascii_case(&name, "pack") => {
                        ModuleDirRole::ValidatedPack
                    }
                    ModuleDirRole::ValidatedObjects if os_eq_ignore_ascii_case(&name, "info") => {
                        ModuleDirRole::ValidatedObjectsInfo
                    }
                    ModuleDirRole::ValidatedPack
                        if os_eq_ignore_ascii_case(&name, "multi-pack-index.d") =>
                    {
                        ModuleDirRole::ValidatedPack
                    }
                    ModuleDirRole::ValidatedObjectsInfo
                        if os_eq_ignore_ascii_case(&name, "commit-graphs") =>
                    {
                        ModuleDirRole::ValidatedObjectsInfo
                    }
                    _ => ModuleDirRole::Normal,
                };
                if let Some(k) = dir_visit_key(&ep)
                    && visited.insert(k)
                {
                    queue.push_back((ep, depth + 1, child_role));
                }
            } else {
                let max_bytes = match role {
                    ModuleDirRole::ValidatedGitDir => {
                        if os_eq_ignore_ascii_case(&name, "index")
                            || os_starts_with_ignore_ascii_case(&name, "sharedindex.")
                        {
                            Some(MAX_INDEX_OR_TABLE_BYTES)
                        } else if os_eq_ignore_ascii_case(&name, "packed-refs")
                            || os_eq_ignore_ascii_case(&name, "shallow")
                        {
                            Some(MAX_PACKED_REFS_BYTES)
                        } else {
                            Some(MAX_CONFIG_FILE_BYTES)
                        }
                    }
                    ModuleDirRole::ValidatedPack => {
                        if ep
                            .extension()
                            .is_some_and(|ext| os_eq_ignore_ascii_case(ext, "pack"))
                        {
                            None
                        } else {
                            Some(2 * 1024 * 1024 * 1024)
                        }
                    }
                    ModuleDirRole::ValidatedObjectsInfo | ModuleDirRole::ValidatedReftable => {
                        Some(MAX_INDEX_OR_TABLE_BYTES)
                    }
                    ModuleDirRole::ValidatedObjects => Some(64 * 1024 * 1024),
                    ModuleDirRole::Normal => Some(MAX_CONFIG_FILE_BYTES),
                };
                verify_regular_git_metadata_file(&ep, max_bytes).map_err(TigError::Security)?;
            }
        }
    }
    Ok(())
}

/// Validates `HEAD` loose commit/tree, `<worktree>/{.gitignore,.gitattributes,.gitmodules}`,
/// tracked `100755` executable entries, `:0:.gitmodules` / `HEAD:.gitmodules` loose blobs,
/// `<git_dir>/modules/**`, and every `160000` gitlink entry in `index` (recursively up to depth 8)
/// non-blockingly BEFORE `gix::Repository::status` runs.
pub(crate) fn verify_status_prerequisites_nonblocking(
    repo: &gix::Repository,
    index: &gix::index::File,
    obj_dirs: &[PathBuf],
) -> Result<()> {
    const MAX_TREE_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_SUBMODULE_STATUS_DEPTH: usize = 8;
    const MAX_SUBMODULE_STATUS_CHECKS: usize = 256;

    verify_modules_dir_nonblocking(repo.git_dir(), repo.common_dir())?;

    let head_commit = match resolve_head_commit_oid_nonblocking(repo, obj_dirs) {
        Ok(oid) => oid,
        Err(e @ TigError::Security(_)) => return Err(e),
        Err(_) => None,
    };
    if let Some(commit_oid) = head_commit
        && let Ok(commit) = repo.find_commit(commit_oid)
        && let Ok(tree_id) = commit.tree_id()
    {
        let tree_oid = tree_id.detach();
        verify_loose_object_nonblocking(obj_dirs, tree_oid).map_err(TigError::Security)?;
        if let Ok(hdr) = repo.find_header(tree_oid)
            && hdr.size() > MAX_TREE_OBJECT_BYTES
        {
            return Err(TigError::Security(format!(
                "Repository HEAD tree object exceeds maximum safe size ({MAX_TREE_OBJECT_BYTES} bytes)"
            )));
        }
        if let Ok(tree) = repo.find_tree(tree_oid)
            && let Ok(Some(entry)) = tree.lookup_entry_by_path(".gitmodules")
            && entry.mode().is_blob()
        {
            let oid = entry.object_id();
            verify_loose_object_nonblocking(obj_dirs, oid).map_err(TigError::Security)?;
            if let Ok(hdr) = repo.find_header(oid)
                && hdr.size() > MAX_CONFIG_FILE_BYTES
            {
                return Err(TigError::Security(format!(
                    "Repository HEAD:.gitmodules blob exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)"
                )));
            }
        }
    }

    if let Some(entry) = index.entry_by_path(gix::bstr::BStr::new(b".gitmodules")) {
        verify_loose_object_nonblocking(obj_dirs, entry.id).map_err(TigError::Security)?;
        if let Ok(hdr) = repo.find_header(entry.id)
            && hdr.size() > MAX_CONFIG_FILE_BYTES
        {
            return Err(TigError::Security(format!(
                "Repository index .gitmodules blob exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)"
            )));
        }
    }

    if let Some(wd) = repo.workdir() {
        verify_worktree_status_files_nonblocking(wd, Some(index))?;
        let mut queue: std::collections::VecDeque<(PathBuf, usize)> =
            std::collections::VecDeque::new();
        let mut visited: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
        for entry in index.entries() {
            if entry.mode != gix::index::entry::Mode::COMMIT {
                continue;
            }
            let raw_path: &[u8] = entry.path(index).as_ref();
            if let Some(sub_wt) = join_raw_index_path_in_worktree(wd, raw_path) {
                queue.push_back((sub_wt, 0));
            }
            let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(
                gix::bstr::BStr::new(raw_path),
            ));
            if pre.as_ref() != raw_path
                && let Some(sub_wt) = join_raw_index_path_in_worktree(wd, pre.as_ref())
            {
                queue.push_back((sub_wt, 0));
            }
        }
        while let Some((sub_wt, depth)) = queue.pop_front() {
            if depth > MAX_SUBMODULE_STATUS_DEPTH || visited.len() >= MAX_SUBMODULE_STATUS_CHECKS {
                return Err(TigError::Security(
                    "Untrusted repository nested submodule status tree exceeds maximum safe depth/count"
                        .to_string(),
                ));
            }
            let canon = sub_wt
                .canonicalize()
                .unwrap_or_else(|_| normalize_lexical_path(&sub_wt));
            if !visited.insert(canon) {
                continue;
            }
            let sub_dot_git = sub_wt.join(".git");
            if sub_dot_git.symlink_metadata().is_err() {
                continue;
            }
            let sub_obj_dirs = verify_nested_git_nonblocking(&sub_wt)?;
            verify_worktree_status_files_nonblocking(&sub_wt, None)?;
            if let Ok(sub_repo) = gix::open_opts(
                &sub_dot_git,
                crate::discovery::isolated_hardened_open_options().open_path_as_is(true),
            ) {
                verify_modules_dir_nonblocking(sub_repo.git_dir(), sub_repo.common_dir())?;
                match resolve_head_commit_oid_nonblocking(&sub_repo, &sub_obj_dirs) {
                    Ok(Some(cid)) => {
                        if let Ok(c) = sub_repo.find_commit(cid)
                            && let Ok(tid) = c.tree_id()
                        {
                            verify_loose_object_nonblocking(&sub_obj_dirs, tid.detach())
                                .map_err(TigError::Security)?;
                            verify_tree_dag_bounded_in_repo(
                                &sub_repo,
                                tid.detach(),
                                Some(&sub_obj_dirs),
                                &tigrs_core::cancel::CancellationToken::none(),
                            )?;
                        }
                    }
                    Err(e @ TigError::Security(_)) => return Err(e),
                    Ok(None) | Err(_) => {}
                }
                if let Ok(sub_index) = sub_repo.open_index() {
                    verify_worktree_status_files_nonblocking(&sub_wt, Some(&sub_index))?;
                    if let Some(gm) = sub_index.entry_by_path(gix::bstr::BStr::new(b".gitmodules"))
                    {
                        verify_loose_object_nonblocking(&sub_obj_dirs, gm.id)
                            .map_err(TigError::Security)?;
                    }
                    for se in sub_index.entries() {
                        if se.mode != gix::index::entry::Mode::COMMIT {
                            continue;
                        }
                        let raw_path: &[u8] = se.path(&sub_index).as_ref();
                        if let Some(nested_wt) = join_raw_index_path_in_worktree(&sub_wt, raw_path)
                        {
                            queue.push_back((nested_wt, depth + 1));
                        }
                        let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(
                            gix::bstr::BStr::new(raw_path),
                        ));
                        if pre.as_ref() != raw_path
                            && let Some(nested_wt) =
                                join_raw_index_path_in_worktree(&sub_wt, pre.as_ref())
                        {
                            queue.push_back((nested_wt, depth + 1));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Opens a standalone, hardened ODB handle for security validation with `use_multi_pack_index`
/// disabled (so a lying `multi-pack-index` can never mask packed objects from the validator)
/// and a strict 128 MiB per-allocation cap.
pub(crate) fn open_hardened_fallback_odb(
    objects_dir: &Path,
    hash_kind: gix::hash::Kind,
) -> Result<gix::odb::Handle> {
    let opts = gix::odb::store::init::Options {
        use_multi_pack_index: false,
        alloc_limit_bytes: Some(128 * 1024 * 1024),
        ..Default::default()
    };
    gix::odb::at_opts(objects_dir, hash_kind, std::iter::empty(), opts).map_err(|e| {
        TigError::Security(format!(
            "Failed to open repository ODB '{}' for security validation: {e}",
            objects_dir.display()
        ))
    })
}

/// Validates that a raw Git tree payload contains well-formed, non-empty, slash-free entries in
/// strictly increasing canonical Git tree sort order (`gix::objs::tree::name_order`), rejecting
/// unsorted or duplicate tree entries that could trigger `gix-blame` `unreachable!` panics or
/// merge-diff differentials.
pub(crate) fn verify_tree_entries_sorted(
    data: &[u8],
    hash_kind: gix::hash::Kind,
) -> std::result::Result<(), String> {
    let mut prev: Option<(&gix::bstr::BStr, bool)> = None;
    for entry_res in gix::objs::TreeRefIter::from_bytes(data, hash_kind) {
        let entry = entry_res
            .map_err(|_| "Untrusted repository tree object contains malformed entry".to_string())?;
        let name = entry.filename;
        if name.is_empty() || name.contains(&b'/') || name.contains(&0) {
            return Err("Untrusted repository tree object contains invalid filename".to_string());
        }
        let is_tree = entry.mode.is_tree();
        if let Some((prev_name, prev_is_tree)) = prev
            && gix::objs::tree::name_order(prev_name, prev_is_tree, name, is_tree)
                != std::cmp::Ordering::Less
        {
            return Err(
                "Untrusted repository tree object has unsorted or duplicate entries".to_string(),
            );
        }
        prev = Some((name, is_tree));
    }
    Ok(())
}

/// Bounded, cycle-checked object peeler replacing `gix::Object::peel_to_kind` (which otherwise
/// loops forever on self-referential tags and calls `.expect("valid commit")` on malformed commits
/// when peeling `Commit -> Tree`).
pub(crate) fn peel_object_to_kind_bounded(
    repo: &gix::Repository,
    start_oid: gix::ObjectId,
    target_kind: gix::objs::Kind,
) -> Result<gix::Object<'_>> {
    const MAX_TAG_PEEL_HOPS: usize = 16;
    const MAX_TAG_OR_COMMIT_BYTES: u64 = 16 * 1024 * 1024;
    let mut cur_oid = start_oid;
    let mut seen: std::collections::HashSet<gix::ObjectId> = std::collections::HashSet::new();

    for _hop in 0..=MAX_TAG_PEEL_HOPS {
        if !seen.insert(cur_oid) {
            return Err(TigError::Security(format!(
                "Untrusted repository tag chain starting at {start_oid} contains a cycle"
            )));
        }
        verify_loose_object_in_repo_nonblocking(repo, cur_oid).map_err(TigError::Security)?;
        let hdr = repo
            .find_header(cur_oid)
            .map_err(|e| TigError::Git(format!("Failed to find object {cur_oid}: {e}")))?;
        let kind = hdr.kind();
        let size_cap = match kind {
            gix::objs::Kind::Tree => MAX_SINGLE_TREE_OBJECT_BYTES,
            gix::objs::Kind::Tag | gix::objs::Kind::Commit => MAX_TAG_OR_COMMIT_BYTES,
            gix::objs::Kind::Blob => crate::diff::MAX_DIFF_BLOB_BYTES as u64,
        };
        if hdr.size() > size_cap {
            return Err(TigError::Security(format!(
                "Untrusted repository object {cur_oid} exceeds maximum safe size ({size_cap} bytes)"
            )));
        }
        if kind == target_kind {
            return repo
                .find_object(cur_oid)
                .map_err(|e| TigError::Git(format!("Failed to read object {cur_oid}: {e}")));
        }
        if kind == gix::objs::Kind::Tag {
            let obj = repo
                .find_object(cur_oid)
                .map_err(|e| TigError::Git(format!("Failed to read tag object {cur_oid}: {e}")))?;
            let next_oid = gix::objs::TagRefIter::from_bytes(&obj.data, cur_oid.kind())
                .target_id()
                .map_err(|e| TigError::Git(format!("Malformed tag object {cur_oid}: {e}")))?;
            cur_oid = next_oid;
            continue;
        }
        if kind == gix::objs::Kind::Commit && target_kind == gix::objs::Kind::Tree {
            let obj = repo.find_object(cur_oid).map_err(|e| {
                TigError::Git(format!("Failed to read commit object {cur_oid}: {e}"))
            })?;
            let tree_oid = gix::objs::CommitRefIter::from_bytes(&obj.data, cur_oid.kind())
                .tree_id()
                .map_err(|e| TigError::Git(format!("Malformed commit object {cur_oid}: {e}")))?;
            cur_oid = tree_oid;
            continue;
        }
        return Err(TigError::Git(format!(
            "Object {start_oid} does not peel to {target_kind:?}"
        )));
    }

    Err(TigError::Security(format!(
        "Untrusted repository tag chain starting at {start_oid} exceeds maximum safe peel depth ({MAX_TAG_PEEL_HOPS})"
    )))
}

/// Bounded, cycle-checked tag-to-commit peeler operating directly on an ODB handle.
fn peel_oid_to_commit_bounded_with_odb<O>(
    odb: &O,
    obj_dirs: &[PathBuf],
    start_oid: gix::ObjectId,
) -> Result<Option<gix::ObjectId>>
where
    O: gix::objs::Find + gix::objs::FindHeader,
{
    const MAX_TAG_PEEL_HOPS: usize = 16;
    const MAX_TAG_OR_COMMIT_BYTES: u64 = 16 * 1024 * 1024;
    let mut cur_oid = start_oid;
    let mut seen: std::collections::HashSet<gix::ObjectId> = std::collections::HashSet::new();
    let mut buf = Vec::new();

    for _hop in 0..=MAX_TAG_PEEL_HOPS {
        if !seen.insert(cur_oid) {
            return Err(TigError::Security(format!(
                "Untrusted repository tag chain starting at {start_oid} contains a cycle"
            )));
        }
        verify_loose_object_nonblocking(obj_dirs, cur_oid).map_err(TigError::Security)?;
        let hdr = match odb.try_header(&cur_oid) {
            Ok(Some(h)) => h,
            Ok(None) => return Ok(None),
            Err(e) => {
                return Err(TigError::Security(format!(
                    "Untrusted repository object {cur_oid} header could not be read safely: {e}"
                )));
            }
        };
        if hdr.kind == gix::objs::Kind::Commit {
            if hdr.size > MAX_TAG_OR_COMMIT_BYTES {
                return Err(TigError::Security(format!(
                    "Untrusted repository commit object {cur_oid} exceeds maximum safe size ({MAX_TAG_OR_COMMIT_BYTES} bytes)"
                )));
            }
            return Ok(Some(cur_oid));
        }
        if hdr.kind != gix::objs::Kind::Tag {
            return Ok(None);
        }
        if hdr.size > MAX_TAG_OR_COMMIT_BYTES {
            return Err(TigError::Security(format!(
                "Untrusted repository tag object {cur_oid} exceeds maximum safe size ({MAX_TAG_OR_COMMIT_BYTES} bytes)"
            )));
        }
        buf.clear();
        let data = match odb.try_find(&cur_oid, &mut buf) {
            Ok(Some(d)) if d.kind == gix::objs::Kind::Tag => d,
            Ok(_) => return Ok(None),
            Err(e) => {
                return Err(TigError::Security(format!(
                    "Untrusted repository tag object {cur_oid} could not be decoded safely: {e}"
                )));
            }
        };
        let next_oid = gix::objs::TagRefIter::from_bytes(data.data, cur_oid.kind())
            .target_id()
            .map_err(|e| {
                TigError::Security(format!(
                    "Untrusted repository tag object {cur_oid} is malformed: {e}"
                ))
            })?;
        cur_oid = next_oid;
    }

    Err(TigError::Security(format!(
        "Untrusted repository tag chain starting at {start_oid} exceeds maximum safe peel depth ({MAX_TAG_PEEL_HOPS})"
    )))
}

/// Memoized expanded-size statistics for a single tree object or tree-diff pair.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TreeDagStats {
    total_nodes: u64,
    total_path_bytes: u64,
    max_depth: usize,
}

/// Key identifying a single tree (`(None, Some(id))` / `(Some(id), None)`) or tree-diff pair.
pub(crate) type TreeDagPairKey = (Option<gix::ObjectId>, Option<gix::ObjectId>);

/// Reusable memoization table for [`verify_tree_diff_dag_bounded_with_odb`].
pub(crate) type TreeDagMemo = std::collections::HashMap<TreeDagPairKey, TreeDagStats>;

/// Maximum allowed single tree object size (64 MiB) before aborting tree expansion.
pub(crate) const MAX_SINGLE_TREE_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CUMULATIVE_TREE_OBJECT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TREE_DAG_EXPANDED_NODES: u64 = 2_000_000;
const MAX_TREE_DAG_UNIQUE_PAIRS: usize = 500_000;
const MAX_TREE_DAG_DEPTH: usize = 256;
const MAX_TREE_DAG_PATH_BYTES: u64 = 256 * 1024 * 1024;

struct TreeDagFrame {
    key: TreeDagPairKey,
    children: Vec<(TreeDagPairKey, u64)>,
    child_idx: usize,
    total_nodes: u64,
    total_path_bytes: u64,
    max_depth: usize,
}

fn push_single_tree_entry(
    entry: gix::objs::tree::EntryRef<'_>,
    is_rhs: bool,
    base_nodes: &mut u64,
    base_path_bytes: &mut u64,
    base_max_depth: &mut usize,
    children: &mut Vec<(TreeDagPairKey, u64)>,
) {
    let name_len = entry.filename.len() as u64;
    if entry.mode.is_tree() {
        let tid = entry.oid.to_owned();
        if tid.is_empty_tree() {
            *base_nodes = base_nodes.saturating_add(1);
            *base_path_bytes = base_path_bytes.saturating_add(name_len);
            *base_max_depth = (*base_max_depth).max(1);
        } else if is_rhs {
            children.push(((None, Some(tid)), name_len));
        } else {
            children.push(((Some(tid), None), name_len));
        }
    } else {
        *base_nodes = base_nodes.saturating_add(1);
        *base_path_bytes = base_path_bytes.saturating_add(name_len);
    }
}

/// Iteratively validates a tree object or tree-diff pair `(lhs_root, rhs_root)` in $O(|V| + |E|)$
/// time using memoized dynamic programming, rejecting exponential tree-DAG bombs (e.g. a 30-object
/// binary tree DAG expanding to $2^{27}$ paths), long-dirname path-byte bombs, deep nesting, and
/// oversized tree objects before `gix_index::State::from_tree` or `gix_diff::tree_with_rewrites`
/// can exhaust memory.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_tree_diff_dag_bounded_with_odb<O>(
    odb: &O,
    repo_opt: Option<&gix::Repository>,
    obj_dirs: Option<&[PathBuf]>,
    lhs_root: Option<gix::ObjectId>,
    rhs_root: Option<gix::ObjectId>,
    memo: &mut TreeDagMemo,
    cumulative_obj_bytes: &mut u64,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<TreeDagStats>
where
    O: gix::objs::Find + gix::objs::FindHeader,
{
    let norm = |opt: Option<gix::ObjectId>| opt.filter(|id| !id.is_empty_tree());
    let root_key = (norm(lhs_root), norm(rhs_root));
    if root_key.0 == root_key.1 {
        return Ok(TreeDagStats::default());
    }
    if let Some(&stats) = memo.get(&root_key) {
        return Ok(stats);
    }

    let mut scratch = Vec::new();
    let mut lhs_buf = Vec::new();
    let mut rhs_buf = Vec::new();
    let mut in_progress: std::collections::HashSet<TreeDagPairKey> =
        std::collections::HashSet::new();
    let mut stack: Vec<TreeDagFrame> = Vec::with_capacity(32);

    let load_tree_buf = |tid: gix::ObjectId,
                         scratch_buf: &mut Vec<u8>,
                         out_buf: &mut Vec<u8>,
                         cum_bytes: &mut u64|
     -> Result<Option<gix::hash::Kind>> {
        if let Some(dirs) = obj_dirs {
            verify_loose_object_nonblocking(dirs, tid).map_err(TigError::Security)?;
        } else if let Some(repo) = repo_opt {
            verify_loose_object_in_repo_nonblocking(repo, tid).map_err(TigError::Security)?;
        }
        match odb.try_header(&tid) {
            Ok(Some(hdr)) => {
                if hdr.kind != gix::objs::Kind::Tree {
                    return Ok(None);
                }
                if hdr.size > MAX_SINGLE_TREE_OBJECT_BYTES {
                    return Err(TigError::Security(format!(
                        "Untrusted repository tree object {tid} exceeds maximum safe size ({MAX_SINGLE_TREE_OBJECT_BYTES} bytes)"
                    )));
                }
                *cum_bytes = cum_bytes.saturating_add(hdr.size);
                if *cum_bytes > MAX_CUMULATIVE_TREE_OBJECT_BYTES {
                    return Err(TigError::Security(format!(
                        "Untrusted repository tree traversal exceeds maximum safe cumulative tree object bytes ({MAX_CUMULATIVE_TREE_OBJECT_BYTES} bytes)"
                    )));
                }
            }
            Ok(None) => return Ok(None),
            Err(e) => {
                return Err(TigError::Security(format!(
                    "Untrusted repository tree object {tid} header could not be read safely: {e}"
                )));
            }
        }
        scratch_buf.clear();
        match odb.try_find(&tid, scratch_buf) {
            Ok(Some(data)) if data.kind == gix::objs::Kind::Tree => {
                if data.data.len() as u64 > MAX_SINGLE_TREE_OBJECT_BYTES {
                    return Err(TigError::Security(format!(
                        "Untrusted repository tree object {tid} exceeds maximum safe size ({MAX_SINGLE_TREE_OBJECT_BYTES} bytes)"
                    )));
                }
                verify_tree_entries_sorted(data.data, tid.kind()).map_err(TigError::Security)?;
                out_buf.clear();
                out_buf.extend_from_slice(data.data);
                Ok(Some(tid.kind()))
            }
            Ok(_) => Ok(None),
            Err(e) => Err(TigError::Security(format!(
                "Untrusted repository tree object {tid} could not be decoded safely: {e}"
            ))),
        }
    };

    let build_frame = |key: TreeDagPairKey,
                       scratch_buf: &mut Vec<u8>,
                       lhs_buf: &mut Vec<u8>,
                       rhs_buf: &mut Vec<u8>,
                       cum_bytes: &mut u64,
                       unique_count: usize|
     -> Result<Option<TreeDagFrame>> {
        cancel.check_cancelled()?;
        if unique_count >= MAX_TREE_DAG_UNIQUE_PAIRS {
            return Err(TigError::Security(format!(
                "Untrusted repository tree DAG exceeds maximum safe unique tree count ({MAX_TREE_DAG_UNIQUE_PAIRS})"
            )));
        }
        let lhs_kind = match key.0 {
            Some(lid) => match load_tree_buf(lid, scratch_buf, lhs_buf, cum_bytes)? {
                Some(k) => Some(k),
                None => return Ok(None),
            },
            None => None,
        };
        let rhs_kind = match key.1 {
            Some(rid) => match load_tree_buf(rid, scratch_buf, rhs_buf, cum_bytes)? {
                Some(k) => Some(k),
                None => return Ok(None),
            },
            None => None,
        };

        let mut base_nodes = 0u64;
        let mut base_path_bytes = 0u64;
        let mut base_max_depth = 0usize;
        let mut children: Vec<(TreeDagPairKey, u64)> = Vec::new();

        match (lhs_kind, rhs_kind) {
            (Some(lk), Some(rk)) => {
                let mut l_iter = gix::objs::TreeRefIter::from_bytes(lhs_buf, lk).peekable();
                let mut r_iter = gix::objs::TreeRefIter::from_bytes(rhs_buf, rk).peekable();
                loop {
                    match (l_iter.peek(), r_iter.peek()) {
                        (None, None) => break,
                        (Some(Err(_)), _) | (_, Some(Err(_))) => {
                            return Err(TigError::Security(
                                "Untrusted repository tree object contains malformed entry"
                                    .to_string(),
                            ));
                        }
                        (Some(Ok(_)), None) => {
                            if let Some(Ok(l)) = l_iter.next() {
                                push_single_tree_entry(
                                    l,
                                    false,
                                    &mut base_nodes,
                                    &mut base_path_bytes,
                                    &mut base_max_depth,
                                    &mut children,
                                );
                            }
                        }
                        (None, Some(Ok(_))) => {
                            if let Some(Ok(r)) = r_iter.next() {
                                push_single_tree_entry(
                                    r,
                                    true,
                                    &mut base_nodes,
                                    &mut base_path_bytes,
                                    &mut base_max_depth,
                                    &mut children,
                                );
                            }
                        }
                        (Some(Ok(l)), Some(Ok(r))) => {
                            let ord = gix::objs::tree::name_order(
                                l.filename,
                                l.mode.is_tree(),
                                r.filename,
                                r.mode.is_tree(),
                            );
                            match ord {
                                std::cmp::Ordering::Less => {
                                    if let Some(Ok(l)) = l_iter.next() {
                                        push_single_tree_entry(
                                            l,
                                            false,
                                            &mut base_nodes,
                                            &mut base_path_bytes,
                                            &mut base_max_depth,
                                            &mut children,
                                        );
                                    }
                                }
                                std::cmp::Ordering::Greater => {
                                    if let Some(Ok(r)) = r_iter.next() {
                                        push_single_tree_entry(
                                            r,
                                            true,
                                            &mut base_nodes,
                                            &mut base_path_bytes,
                                            &mut base_max_depth,
                                            &mut children,
                                        );
                                    }
                                }
                                std::cmp::Ordering::Equal => {
                                    if let (Some(Ok(l)), Some(Ok(r))) =
                                        (l_iter.next(), r_iter.next())
                                    {
                                        if l.oid == r.oid && l.mode == r.mode {
                                            continue;
                                        }
                                        let name_len = l.filename.len() as u64;
                                        if l.mode.is_tree() && r.mode.is_tree() {
                                            let child_key = (
                                                norm(Some(l.oid.to_owned())),
                                                norm(Some(r.oid.to_owned())),
                                            );
                                            if child_key.0 != child_key.1 {
                                                children.push((child_key, name_len));
                                            }
                                        } else if l.mode.is_tree() || r.mode.is_tree() {
                                            push_single_tree_entry(
                                                l,
                                                false,
                                                &mut base_nodes,
                                                &mut base_path_bytes,
                                                &mut base_max_depth,
                                                &mut children,
                                            );
                                            push_single_tree_entry(
                                                r,
                                                true,
                                                &mut base_nodes,
                                                &mut base_path_bytes,
                                                &mut base_max_depth,
                                                &mut children,
                                            );
                                        } else {
                                            base_nodes = base_nodes.saturating_add(1);
                                            base_path_bytes =
                                                base_path_bytes.saturating_add(name_len);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if base_nodes.saturating_add(children.len() as u64)
                        > MAX_TREE_DAG_EXPANDED_NODES
                    {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_EXPANDED_NODES} entries (possible tree-bomb OOM)"
                        )));
                    }
                    if base_path_bytes > MAX_TREE_DAG_PATH_BYTES {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_PATH_BYTES} path bytes (possible tree-bomb OOM)"
                        )));
                    }
                }
            }
            (Some(lk), None) => {
                for entry_res in gix::objs::TreeRefIter::from_bytes(lhs_buf, lk) {
                    let Ok(entry) = entry_res else {
                        return Err(TigError::Security(
                            "Untrusted repository tree object contains malformed entry".to_string(),
                        ));
                    };
                    push_single_tree_entry(
                        entry,
                        false,
                        &mut base_nodes,
                        &mut base_path_bytes,
                        &mut base_max_depth,
                        &mut children,
                    );
                    if base_nodes.saturating_add(children.len() as u64)
                        > MAX_TREE_DAG_EXPANDED_NODES
                    {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_EXPANDED_NODES} entries (possible tree-bomb OOM)"
                        )));
                    }
                    if base_path_bytes > MAX_TREE_DAG_PATH_BYTES {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_PATH_BYTES} path bytes (possible tree-bomb OOM)"
                        )));
                    }
                }
            }
            (None, Some(rk)) => {
                for entry_res in gix::objs::TreeRefIter::from_bytes(rhs_buf, rk) {
                    let Ok(entry) = entry_res else {
                        return Err(TigError::Security(
                            "Untrusted repository tree object contains malformed entry".to_string(),
                        ));
                    };
                    push_single_tree_entry(
                        entry,
                        true,
                        &mut base_nodes,
                        &mut base_path_bytes,
                        &mut base_max_depth,
                        &mut children,
                    );
                    if base_nodes.saturating_add(children.len() as u64)
                        > MAX_TREE_DAG_EXPANDED_NODES
                    {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_EXPANDED_NODES} entries (possible tree-bomb OOM)"
                        )));
                    }
                    if base_path_bytes > MAX_TREE_DAG_PATH_BYTES {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_PATH_BYTES} path bytes (possible tree-bomb OOM)"
                        )));
                    }
                }
            }
            (None, None) => {}
        }

        Ok(Some(TreeDagFrame {
            key,
            children,
            child_idx: 0,
            total_nodes: base_nodes,
            total_path_bytes: base_path_bytes,
            max_depth: base_max_depth,
        }))
    };

    let accumulate_child = |frame: &mut TreeDagFrame,
                            child_stats: TreeDagStats,
                            name_len: u64,
                            depth_now: usize|
     -> Result<()> {
        let edge_nodes = 1u64.saturating_add(child_stats.total_nodes);
        let edge_path_bytes = name_len
            .saturating_add(1)
            .saturating_mul(edge_nodes)
            .saturating_add(child_stats.total_path_bytes);
        let edge_depth = 1usize.saturating_add(child_stats.max_depth);

        frame.total_nodes = frame.total_nodes.saturating_add(edge_nodes);
        frame.total_path_bytes = frame.total_path_bytes.saturating_add(edge_path_bytes);
        frame.max_depth = frame.max_depth.max(edge_depth);

        if frame.total_nodes > MAX_TREE_DAG_EXPANDED_NODES {
            return Err(TigError::Security(format!(
                "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_EXPANDED_NODES} entries (possible tree-bomb OOM)"
            )));
        }
        if frame.total_path_bytes > MAX_TREE_DAG_PATH_BYTES {
            return Err(TigError::Security(format!(
                "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_PATH_BYTES} path bytes (possible tree-bomb OOM)"
            )));
        }
        if depth_now.saturating_add(edge_depth) > MAX_TREE_DAG_DEPTH {
            return Err(TigError::Security(format!(
                "Untrusted repository tree DAG exceeds maximum safe nesting depth ({MAX_TREE_DAG_DEPTH})"
            )));
        }
        Ok(())
    };

    let mut visited_this_call = 0usize;
    let Some(root_frame) = build_frame(
        root_key,
        &mut scratch,
        &mut lhs_buf,
        &mut rhs_buf,
        cumulative_obj_bytes,
        visited_this_call,
    )?
    else {
        memo.insert(root_key, TreeDagStats::default());
        return Ok(TreeDagStats::default());
    };
    visited_this_call += 1;
    in_progress.insert(root_key);
    stack.push(root_frame);

    while !stack.is_empty() {
        cancel.check_cancelled()?;
        let stack_len = stack.len();
        let next_child = {
            let frame = &stack[stack_len - 1];
            (frame.child_idx < frame.children.len()).then(|| frame.children[frame.child_idx])
        };
        if let Some((child_key, name_len)) = next_child {
            let current_depth = stack_len.saturating_sub(1);
            if let Some(&child_stats) = memo.get(&child_key) {
                let frame = &mut stack[stack_len - 1];
                frame.child_idx += 1;
                accumulate_child(frame, child_stats, name_len, current_depth)?;
                continue;
            }
            if in_progress.contains(&child_key) {
                return Err(TigError::Security(
                    "Untrusted repository tree DAG contains a cycle".to_string(),
                ));
            }
            if stack_len >= MAX_TREE_DAG_DEPTH {
                return Err(TigError::Security(format!(
                    "Untrusted repository tree DAG exceeds maximum safe nesting depth ({MAX_TREE_DAG_DEPTH})"
                )));
            }
            if let Some(child_frame) = build_frame(
                child_key,
                &mut scratch,
                &mut lhs_buf,
                &mut rhs_buf,
                cumulative_obj_bytes,
                visited_this_call,
            )? {
                visited_this_call += 1;
                in_progress.insert(child_key);
                stack.push(child_frame);
            } else {
                memo.insert(child_key, TreeDagStats::default());
                let frame = &mut stack[stack_len - 1];
                frame.child_idx += 1;
                accumulate_child(frame, TreeDagStats::default(), name_len, current_depth)?;
            }
        } else if let Some(finished) = stack.pop() {
            in_progress.remove(&finished.key);
            let stats = TreeDagStats {
                total_nodes: finished.total_nodes,
                total_path_bytes: finished.total_path_bytes,
                max_depth: finished.max_depth,
            };
            memo.insert(finished.key, stats);
        }
    }

    Ok(memo.get(&root_key).copied().unwrap_or_default())
}

/// Validates every sparse-index `040000` (`Mode::DIR`) tree entry in `index` so neither `gix`
/// nor C Git's `ensure_full_index()` can OOM expanding an exponential sparse tree DAG bomb.
pub(crate) fn verify_index_sparse_trees_bounded_in_repo(
    repo: &gix::Repository,
    index: &gix::index::State,
    obj_dirs: Option<&[PathBuf]>,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<()> {
    let mut sparse_oids: Vec<gix::ObjectId> = Vec::new();
    let mut seen: std::collections::HashSet<gix::ObjectId> = std::collections::HashSet::new();
    for entry in index.entries() {
        if entry.mode == gix::index::entry::Mode::DIR && seen.insert(entry.id) {
            sparse_oids.push(entry.id);
        }
    }
    if sparse_oids.is_empty() {
        return Ok(());
    }
    let owned_dirs = match obj_dirs {
        Some(_) => None,
        None => Some(
            verify_objects_and_alternates_nonblocking(repo.git_dir(), repo.common_dir())
                .map_err(TigError::Security)?,
        ),
    };
    let effective_dirs = obj_dirs.or(owned_dirs.as_deref());
    let mut memo = TreeDagMemo::new();
    let mut cumulative_obj_bytes = 0u64;
    for tid in sparse_oids {
        let _ = verify_tree_diff_dag_bounded_with_odb(
            &repo.objects,
            Some(repo),
            effective_dirs,
            None,
            Some(tid),
            &mut memo,
            &mut cumulative_obj_bytes,
            cancel,
        )?;
    }
    Ok(())
}

/// Looks up a repository-relative path inside `root_tree` using bounded, non-blocking ODB reads.
fn lookup_path_in_tree_nonblocking<O>(
    odb: &O,
    obj_dirs: &[PathBuf],
    root_tree: gix::ObjectId,
    rel_path: &[u8],
) -> Result<Option<(gix::objs::tree::EntryMode, gix::ObjectId)>>
where
    O: gix::objs::Find + gix::objs::FindHeader,
{
    let parts: Vec<&[u8]> = rel_path
        .split(|&b| b == b'/')
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() || parts.len() > MAX_TREE_DAG_DEPTH {
        return Ok(None);
    }
    let mut cur_tree = root_tree;
    let mut scratch = Vec::new();
    for (idx, &comp) in parts.iter().enumerate() {
        verify_loose_object_nonblocking(obj_dirs, cur_tree).map_err(TigError::Security)?;
        match odb.try_header(&cur_tree) {
            Ok(Some(hdr)) if hdr.kind == gix::objs::Kind::Tree => {
                if hdr.size > MAX_SINGLE_TREE_OBJECT_BYTES {
                    return Err(TigError::Security(format!(
                        "Untrusted repository tree object {cur_tree} exceeds maximum safe size ({MAX_SINGLE_TREE_OBJECT_BYTES} bytes)"
                    )));
                }
            }
            _ => return Ok(None),
        }
        scratch.clear();
        let Ok(Some(data)) = odb.try_find(&cur_tree, &mut scratch) else {
            return Ok(None);
        };
        if data.kind != gix::objs::Kind::Tree {
            return Ok(None);
        }
        let mut found: Option<(gix::objs::tree::EntryMode, gix::ObjectId)> = None;
        for entry_res in gix::objs::TreeRefIter::from_bytes(data.data, cur_tree.kind()) {
            let Ok(entry) = entry_res else {
                return Err(TigError::Security(
                    "Untrusted repository tree object contains malformed entry".to_string(),
                ));
            };
            if entry.filename == comp {
                found = Some((entry.mode, entry.oid.to_owned()));
                break;
            }
        }
        let Some((mode, oid)) = found else {
            return Ok(None);
        };
        if idx + 1 == parts.len() {
            return Ok(Some((mode, oid)));
        }
        if !mode.is_tree() {
            return Ok(None);
        }
        cur_tree = oid;
    }
    Ok(None)
}

/// Collects deleted non-tree paths between an already-validated `(lhs_root, rhs_root)` diff pair,
/// returning `Ok(None)` if the count exceeds `max_paths`.
fn collect_deleted_blob_paths_bounded<O>(
    odb: &O,
    obj_dirs: &[PathBuf],
    lhs_root: gix::ObjectId,
    rhs_root: gix::ObjectId,
    max_paths: usize,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<Option<Vec<Vec<u8>>>>
where
    O: gix::objs::Find + gix::objs::FindHeader,
{
    let norm = |opt: Option<gix::ObjectId>| opt.filter(|id| !id.is_empty_tree());
    let mut stack: Vec<(Option<gix::ObjectId>, Option<gix::ObjectId>, Vec<u8>)> =
        vec![(norm(Some(lhs_root)), norm(Some(rhs_root)), Vec::new())];
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut scratch = Vec::new();
    let mut lhs_buf = Vec::new();
    let mut rhs_buf = Vec::new();
    let mut steps = 0usize;

    let load_buf = |tid: gix::ObjectId,
                    scratch_buf: &mut Vec<u8>,
                    out_buf: &mut Vec<u8>|
     -> Result<Option<gix::hash::Kind>> {
        verify_loose_object_nonblocking(obj_dirs, tid).map_err(TigError::Security)?;
        match odb.try_header(&tid) {
            Ok(Some(hdr)) if hdr.kind == gix::objs::Kind::Tree => {
                if hdr.size > MAX_SINGLE_TREE_OBJECT_BYTES {
                    return Err(TigError::Security(format!(
                        "Untrusted repository tree object {tid} exceeds maximum safe size ({MAX_SINGLE_TREE_OBJECT_BYTES} bytes)"
                    )));
                }
            }
            _ => return Ok(None),
        }
        scratch_buf.clear();
        match odb.try_find(&tid, scratch_buf) {
            Ok(Some(data)) if data.kind == gix::objs::Kind::Tree => {
                out_buf.clear();
                out_buf.extend_from_slice(data.data);
                Ok(Some(tid.kind()))
            }
            _ => Ok(None),
        }
    };

    let join_prefix = |prefix: &[u8], name: &[u8]| -> Vec<u8> {
        let mut p = Vec::with_capacity(prefix.len() + usize::from(!prefix.is_empty()) + name.len());
        if !prefix.is_empty() {
            p.extend_from_slice(prefix);
            p.push(b'/');
        }
        p.extend_from_slice(name);
        p
    };

    while let Some((lhs_opt, rhs_opt, prefix)) = stack.pop() {
        cancel.check_cancelled()?;
        steps += 1;
        if steps > MAX_TREE_DAG_UNIQUE_PAIRS {
            return Ok(None);
        }
        if lhs_opt == rhs_opt || lhs_opt.is_none() {
            continue;
        }
        let Some(lid) = lhs_opt else {
            continue;
        };
        let Some(lk) = load_buf(lid, &mut scratch, &mut lhs_buf)? else {
            continue;
        };
        let rhs_kind = match rhs_opt {
            Some(rid) => load_buf(rid, &mut scratch, &mut rhs_buf)?,
            None => None,
        };
        match rhs_kind {
            Some(rk) => {
                let mut l_iter = gix::objs::TreeRefIter::from_bytes(&lhs_buf, lk).peekable();
                let mut r_iter = gix::objs::TreeRefIter::from_bytes(&rhs_buf, rk).peekable();
                loop {
                    match (l_iter.peek(), r_iter.peek()) {
                        (None, _) => break,
                        (Some(Err(_)), _) | (_, Some(Err(_))) => {
                            return Err(TigError::Security(
                                "Untrusted repository tree object contains malformed entry"
                                    .to_string(),
                            ));
                        }
                        (Some(Ok(_)), None) => {
                            if let Some(Ok(l)) = l_iter.next() {
                                let child = join_prefix(&prefix, l.filename.as_ref());
                                if l.mode.is_tree() {
                                    let tid = l.oid.to_owned();
                                    if !tid.is_empty_tree() {
                                        stack.push((Some(tid), None, child));
                                    }
                                } else {
                                    if out.len() >= max_paths {
                                        return Ok(None);
                                    }
                                    out.push(child);
                                }
                            }
                        }
                        (Some(Ok(l)), Some(Ok(r))) => {
                            let ord = gix::objs::tree::name_order(
                                l.filename,
                                l.mode.is_tree(),
                                r.filename,
                                r.mode.is_tree(),
                            );
                            match ord {
                                std::cmp::Ordering::Less => {
                                    if let Some(Ok(l)) = l_iter.next() {
                                        let child = join_prefix(&prefix, l.filename.as_ref());
                                        if l.mode.is_tree() {
                                            let tid = l.oid.to_owned();
                                            if !tid.is_empty_tree() {
                                                stack.push((Some(tid), None, child));
                                            }
                                        } else {
                                            if out.len() >= max_paths {
                                                return Ok(None);
                                            }
                                            out.push(child);
                                        }
                                    }
                                }
                                std::cmp::Ordering::Greater => {
                                    let _ = r_iter.next();
                                }
                                std::cmp::Ordering::Equal => {
                                    if let (Some(Ok(l)), Some(Ok(r))) =
                                        (l_iter.next(), r_iter.next())
                                    {
                                        if l.oid == r.oid && l.mode == r.mode {
                                            continue;
                                        }
                                        if l.mode.is_tree() && r.mode.is_tree() {
                                            let l_tid = norm(Some(l.oid.to_owned()));
                                            let r_tid = norm(Some(r.oid.to_owned()));
                                            if l_tid != r_tid && l_tid.is_some() {
                                                let child =
                                                    join_prefix(&prefix, l.filename.as_ref());
                                                stack.push((l_tid, r_tid, child));
                                            }
                                        } else if l.mode.is_tree() {
                                            let l_tid = norm(Some(l.oid.to_owned()));
                                            if l_tid.is_some() {
                                                let child =
                                                    join_prefix(&prefix, l.filename.as_ref());
                                                stack.push((l_tid, None, child));
                                            }
                                        } else if r.mode.is_tree() {
                                            if out.len() >= max_paths {
                                                return Ok(None);
                                            }
                                            out.push(join_prefix(&prefix, l.filename.as_ref()));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            None => {
                for entry_res in gix::objs::TreeRefIter::from_bytes(&lhs_buf, lk) {
                    let Ok(l) = entry_res else {
                        return Err(TigError::Security(
                            "Untrusted repository tree object contains malformed entry".to_string(),
                        ));
                    };
                    let child = join_prefix(&prefix, l.filename.as_ref());
                    if l.mode.is_tree() {
                        let tid = l.oid.to_owned();
                        if !tid.is_empty_tree() {
                            stack.push((Some(tid), None, child));
                        }
                    } else {
                        if out.len() >= max_paths {
                            return Ok(None);
                        }
                        out.push(child);
                    }
                }
            }
        }
    }
    Ok(Some(out))
}

/// Validates ancestor tree diffs along `path`'s blame history before spawning Tier-2 CLI
/// `git blame --porcelain` so ancestor commits, merge parents, rename chains, or direct calls
/// to [`crate::blame::compute_blame_via_cli`] cannot trigger exponential tree-DAG bomb OOM/hangs
/// inside C Git's `find_rename` -> `diff_tree_oid`.
pub(crate) fn verify_blame_cli_history_tree_dags_nonblocking(
    cwd: &Path,
    commit_oid: Option<gix::ObjectId>,
    clean_path: &str,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<()> {
    const MAX_CLI_BLAME_COMMITS: usize = 100_000;
    const MAX_COMMIT_OBJ_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_RENAME_CANDIDATES: usize = 256;

    cancel.check_cancelled()?;
    let mut sec_err = None;
    let meta = discover_git_metadata_dirs_with_watched(cwd, &mut sec_err);
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    let Some(git_dir) = meta.primary_repo_dir.clone() else {
        return Ok(());
    };
    let common_dir = meta
        .dirs
        .iter()
        .find(|d| *d != &git_dir)
        .cloned()
        .unwrap_or_else(|| git_dir.clone());
    let obj_dirs = verify_objects_and_alternates_nonblocking(&git_dir, &common_dir)
        .map_err(TigError::Security)?;

    // Resolve `clean_path` relative to the repository worktree root when `cwd` is a subdirectory.
    let effective_rel_bytes: Vec<u8> = if let Some(ref wt_root) = meta.repo_worktree_root
        && let (Ok(wt_canon), Ok(cwd_canon)) = (wt_root.canonicalize(), cwd.canonicalize())
        && let Ok(prefix) = cwd_canon.strip_prefix(&wt_canon)
        && !prefix.as_os_str().is_empty()
    {
        let joined = prefix.join(clean_path);
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            joined.as_os_str().as_bytes().to_vec()
        }
        #[cfg(not(unix))]
        {
            joined.to_string_lossy().replace('\\', "/").into_bytes()
        }
    } else {
        clean_path.as_bytes().to_vec()
    };

    let gix_repo = gix::open_opts(
        &git_dir,
        crate::discovery::isolated_hardened_open_options().open_path_as_is(true),
    )
    .ok();
    let is_reftable = git_dir.join("reftable").symlink_metadata().is_ok()
        || common_dir.join("reftable").symlink_metadata().is_ok();

    let start_commit = match commit_oid {
        Some(cid) => cid,
        None => {
            if let Some(ref repo) = gix_repo
                && !is_reftable
            {
                match resolve_head_commit_oid_nonblocking(repo, &obj_dirs)? {
                    Some(cid) => cid,
                    None => return Ok(()),
                }
            } else {
                let mut cmd = safe_git_command(cwd)?;
                cmd.args(["rev-parse", "--verify", "-q", "HEAD^{commit}"]);
                let out = crate::status::run_command_cancellable(&mut cmd, cancel)?;
                if !out.status.success() {
                    return Ok(());
                }
                let hex = String::from_utf8_lossy(&out.stdout);
                match gix::ObjectId::from_hex(hex.trim().as_bytes()) {
                    Ok(cid) => cid,
                    Err(_) => return Ok(()),
                }
            }
        }
    };

    // Load shallow boundary commits non-blockingly so we stop at shallow roots like `git blame`.
    let mut shallow_set: std::collections::HashSet<gix::ObjectId> =
        std::collections::HashSet::new();
    for sdir in [&git_dir, &common_dir] {
        let sp = sdir.join("shallow");
        match read_raw_bytes_checked(&sp) {
            ConfigReadOutcome::Bytes(raw) => {
                for line in raw.split(|&b| b == b'\n' || b == b'\r') {
                    let trimmed = line.trim_ascii();
                    if let Ok(oid) = gix::ObjectId::from_hex(trimmed) {
                        shallow_set.insert(oid);
                    }
                }
            }
            ConfigReadOutcome::SecurityViolation(msg) => return Err(TigError::Security(msg)),
            ConfigReadOutcome::MissingOrSkipped => {}
        }
    }

    let fallback_odb = if gix_repo.is_none() {
        Some(open_hardened_fallback_odb(
            &common_dir.join("objects"),
            start_commit.kind(),
        )?)
    } else {
        None
    };
    let odb: &gix::odb::Handle = if let Some(ref repo) = gix_repo {
        &repo.objects
    } else if let Some(ref h) = fallback_odb {
        h
    } else {
        return Err(TigError::Security(
            "Failed to open repository ODB for CLI blame history validation".to_string(),
        ));
    };

    let Some(start_commit) = peel_oid_to_commit_bounded_with_odb(odb, &obj_dirs, start_commit)?
    else {
        return Ok(());
    };

    let read_commit_tree_and_parents =
        |cid: gix::ObjectId| -> Result<Option<(gix::ObjectId, Vec<gix::ObjectId>)>> {
            use gix::objs::{Find as _, FindHeader as _};
            verify_loose_object_nonblocking(&obj_dirs, cid).map_err(TigError::Security)?;
            match odb.try_header(&cid) {
                Ok(Some(hdr)) if hdr.kind == gix::objs::Kind::Commit => {
                    if hdr.size > MAX_COMMIT_OBJ_BYTES {
                        return Err(TigError::Security(format!(
                            "Untrusted repository commit object {cid} exceeds maximum safe size ({MAX_COMMIT_OBJ_BYTES} bytes)"
                        )));
                    }
                }
                Ok(None) => return Ok(None),
                Ok(Some(_)) => {
                    return Err(TigError::Security(format!(
                        "Untrusted repository object {cid} referenced in commit history is not a commit"
                    )));
                }
                Err(e) => {
                    return Err(TigError::Security(format!(
                        "Untrusted repository commit object {cid} header could not be read safely: {e}"
                    )));
                }
            }
            let mut buf = Vec::new();
            let data = match odb.try_find(&cid, &mut buf) {
                Ok(Some(d)) if d.kind == gix::objs::Kind::Commit => d,
                Ok(None) => return Ok(None),
                Ok(Some(_)) => {
                    return Err(TigError::Security(format!(
                        "Untrusted repository object {cid} referenced in commit history is not a commit"
                    )));
                }
                Err(e) => {
                    return Err(TigError::Security(format!(
                        "Untrusted repository commit object {cid} could not be decoded safely: {e}"
                    )));
                }
            };
            let mut iter = gix::objs::CommitRefIter::from_bytes(data.data, cid.kind());
            let tree_id = iter.tree_id().map_err(|e| {
                TigError::Security(format!(
                    "Untrusted repository commit object {cid} is malformed: {e}"
                ))
            })?;
            let mut parents = Vec::new();
            for token in iter {
                match token {
                    Ok(gix::objs::commit::ref_iter::Token::Parent { id }) => {
                        parents.push(id);
                        if parents.len() > 256 {
                            return Err(TigError::Security(format!(
                                "Untrusted repository commit {cid} exceeds maximum safe parent count (256)"
                            )));
                        }
                    }
                    Ok(gix::objs::commit::ref_iter::Token::Author { .. }) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            Ok(Some((tree_id, parents)))
        };

    let is_blameable_file_mode = |m: gix::objs::tree::EntryMode| {
        matches!(
            m.kind(),
            gix::objs::tree::EntryKind::Blob
                | gix::objs::tree::EntryKind::BlobExecutable
                | gix::objs::tree::EntryKind::Link
        )
    };
    let compatible_blame_entry = |entry_c: Option<(gix::objs::tree::EntryMode, gix::ObjectId)>,
                                  entry_p: Option<(gix::objs::tree::EntryMode, gix::ObjectId)>|
     -> Option<(gix::objs::tree::EntryMode, gix::ObjectId)> {
        let (pm, poid) = entry_p?;
        if !is_blameable_file_mode(pm) {
            return None;
        }
        if let Some((cm, _)) = entry_c
            && is_blameable_file_mode(cm)
            && (cm.kind() == gix::objs::tree::EntryKind::Link)
                != (pm.kind() == gix::objs::tree::EntryKind::Link)
        {
            return None;
        }
        Some((pm, poid))
    };

    let mut commit_cache: std::collections::HashMap<
        gix::ObjectId,
        (gix::ObjectId, Vec<gix::ObjectId>),
    > = std::collections::HashMap::new();
    let mut visited: std::collections::HashSet<(gix::ObjectId, Option<Vec<u8>>)> =
        std::collections::HashSet::new();
    let mut validated_edges: std::collections::HashSet<(gix::ObjectId, gix::ObjectId)> =
        std::collections::HashSet::new();
    let mut queue: std::collections::VecDeque<(gix::ObjectId, Option<Vec<u8>>)> =
        std::collections::VecDeque::new();
    let mut memo = TreeDagMemo::new();
    let mut commits_walked = 0usize;

    let init_state = (start_commit, Some(effective_rel_bytes));
    visited.insert(init_state.clone());
    queue.push_back(init_state);

    while let Some((cid, path_opt)) = queue.pop_front() {
        cancel.check_cancelled()?;
        commits_walked += 1;
        if commits_walked > MAX_CLI_BLAME_COMMITS {
            return Err(TigError::Security(format!(
                "Untrusted repository CLI blame history pre-check exceeded safe commit budget ({MAX_CLI_BLAME_COMMITS})"
            )));
        }
        if shallow_set.contains(&cid) {
            continue;
        }
        let (c_tree, parents) = if let Some(cached) = commit_cache.get(&cid) {
            cached.clone()
        } else {
            let Some(info) = read_commit_tree_and_parents(cid)? else {
                continue;
            };
            if commit_cache.len() < 65_536 {
                commit_cache.insert(cid, info.clone());
            }
            info
        };

        if let Some(cur_path) = path_opt {
            let entry_c = lookup_path_in_tree_nonblocking(odb, &obj_dirs, c_tree, &cur_path)?;
            if entry_c.is_none() && cid == start_commit {
                if commit_oid.is_some() {
                    return Ok(());
                }
                let mut local_cum = 0u64;
                let _ = verify_tree_diff_dag_bounded_with_odb(
                    odb,
                    gix_repo.as_ref(),
                    Some(&obj_dirs),
                    None,
                    Some(c_tree),
                    &mut memo,
                    &mut local_cum,
                    cancel,
                )?;
                // Worktree blame (`commit_oid == None`) on a renamed/new file not present in
                // `HEAD` can follow a rename to ANY file deleted between `HEAD` and the worktree
                // and then follow further renames into ancestor commits. Switch to wildcard
                // ancestor-diff validation from `start_commit` so every reachable `(P, C)` diff
                // edge is DAG-validated.
                if !parents.is_empty() {
                    let wildcard = (start_commit, None);
                    if visited.insert(wildcard.clone()) {
                        queue.push_back(wildcard);
                    }
                }
                continue;
            }
            if parents.is_empty() {
                continue;
            }

            let mut parent_infos = Vec::with_capacity(parents.len());
            let mut exact_match_parent: Option<gix::ObjectId> = None;
            for pid in parents {
                let p_tree = if let Some(cached) = commit_cache.get(&pid) {
                    cached.0
                } else {
                    let Some(info) = read_commit_tree_and_parents(pid)? else {
                        continue;
                    };
                    let pt = info.0;
                    if commit_cache.len() < 65_536 {
                        commit_cache.insert(pid, info);
                    }
                    pt
                };
                let raw_entry_p =
                    lookup_path_in_tree_nonblocking(odb, &obj_dirs, p_tree, &cur_path)?;
                let entry_p = compatible_blame_entry(entry_c, raw_entry_p);
                if entry_c.is_some_and(|(m, _)| is_blameable_file_mode(m))
                    && entry_p == entry_c
                    && exact_match_parent.is_none()
                {
                    exact_match_parent = Some(pid);
                }
                parent_infos.push((pid, p_tree, entry_p));
            }

            if let Some(match_pid) = exact_match_parent {
                let next = (match_pid, Some(cur_path));
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
                continue;
            }

            for (pid, p_tree, entry_p) in parent_infos {
                if entry_p.is_some() {
                    let next = (pid, Some(cur_path.clone()));
                    if visited.insert(next.clone()) {
                        queue.push_back(next);
                    }
                } else {
                    if memo.len() > 250_000 {
                        memo.clear();
                    }
                    if validated_edges.insert((p_tree, c_tree)) {
                        let mut edge_cum_bytes = 0u64;
                        let _ = verify_tree_diff_dag_bounded_with_odb(
                            odb,
                            gix_repo.as_ref(),
                            Some(&obj_dirs),
                            Some(p_tree),
                            Some(c_tree),
                            &mut memo,
                            &mut edge_cum_bytes,
                            cancel,
                        )?;
                    }
                    if let Some(deleted) = collect_deleted_blob_paths_bounded(
                        odb,
                        &obj_dirs,
                        p_tree,
                        c_tree,
                        MAX_RENAME_CANDIDATES,
                        cancel,
                    )? {
                        for old_path in deleted {
                            let next = (pid, Some(old_path));
                            if visited.insert(next.clone()) {
                                queue.push_back(next);
                            }
                        }
                    } else {
                        let next = (pid, None);
                        if visited.insert(next.clone()) {
                            queue.push_back(next);
                        }
                    }
                }
            }
        } else {
            for pid in parents {
                let p_tree = if let Some(cached) = commit_cache.get(&pid) {
                    cached.0
                } else {
                    let Some(info) = read_commit_tree_and_parents(pid)? else {
                        continue;
                    };
                    let pt = info.0;
                    if commit_cache.len() < 65_536 {
                        commit_cache.insert(pid, info);
                    }
                    pt
                };
                if memo.len() > 250_000 {
                    memo.clear();
                }
                if validated_edges.insert((p_tree, c_tree)) {
                    let mut edge_cum_bytes = 0u64;
                    let _ = verify_tree_diff_dag_bounded_with_odb(
                        odb,
                        gix_repo.as_ref(),
                        Some(&obj_dirs),
                        Some(p_tree),
                        Some(c_tree),
                        &mut memo,
                        &mut edge_cum_bytes,
                        cancel,
                    )?;
                }
                let next = (pid, None);
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }
    }

    Ok(())
}

/// Validates a single tree object's expanded DAG size in `repo` before full-tree inflation
/// (`gix_index::State::from_tree`, `git status`, or submodule status).
pub(crate) fn verify_tree_dag_bounded_in_repo(
    repo: &gix::Repository,
    tree_id: gix::ObjectId,
    obj_dirs: Option<&[PathBuf]>,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<()> {
    let owned_dirs = match obj_dirs {
        Some(_) => None,
        None => Some(
            verify_objects_and_alternates_nonblocking(repo.git_dir(), repo.common_dir())
                .map_err(TigError::Security)?,
        ),
    };
    let effective_dirs = obj_dirs.or(owned_dirs.as_deref());
    let mut memo = TreeDagMemo::new();
    let mut cumulative_obj_bytes = 0u64;
    let _ = verify_tree_diff_dag_bounded_with_odb(
        &repo.objects,
        Some(repo),
        effective_dirs,
        None,
        Some(tree_id),
        &mut memo,
        &mut cumulative_obj_bytes,
        cancel,
    )?;
    Ok(())
}

/// Validates the expanded diff size between `old_tree_id` and `new_tree_id` in `repo`,
/// skipping unchanged subtrees in $O(1)$ while catching exponential DAG bombs in $O(|V| + |E|)$.
pub(crate) fn verify_tree_diff_dag_bounded_in_repo(
    repo: &gix::Repository,
    old_tree_id: gix::ObjectId,
    new_tree_id: gix::ObjectId,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<()> {
    if old_tree_id == new_tree_id {
        return Ok(());
    }
    let obj_dirs = verify_objects_and_alternates_nonblocking(repo.git_dir(), repo.common_dir())
        .map_err(TigError::Security)?;
    let mut memo = TreeDagMemo::new();
    let mut cumulative_obj_bytes = 0u64;
    let _ = verify_tree_diff_dag_bounded_with_odb(
        &repo.objects,
        Some(repo),
        Some(&obj_dirs),
        Some(old_tree_id),
        Some(new_tree_id),
        &mut memo,
        &mut cumulative_obj_bytes,
        cancel,
    )?;
    Ok(())
}

/// Non-blocking guard invoked by `gix`'s `configure_related_repository` hook before opening any
/// related submodule or linked worktree repository in-process.
pub(crate) fn verify_related_git_dir_nonblocking(
    git_dir: &Path,
    inferred_worktree: Option<&Path>,
) -> Result<()> {
    let gd_candidates = expand_with_precomposed_paths(&[git_dir.to_path_buf()]);
    let mut visited_cfgs = std::collections::BTreeSet::new();
    let mut cfg_edges = std::collections::BTreeMap::new();
    let mut cfg_node_bytes = std::collections::BTreeMap::new();
    let mut total_resolutions = 0usize;

    for gd in &gd_candidates {
        if is_forbidden_magic_include_path("", gd) {
            return Err(TigError::Security(format!(
                "Untrusted related git directory '{}' resolves through forbidden procfs/fd path",
                gd.display()
            )));
        }
        let mut sec_err = None;
        let mut watched = Vec::new();
        let mut pre_reads = Vec::new();
        let common = resolve_commondir(gd, &mut sec_err, &mut watched, &mut pre_reads);
        if let Some(msg) = sec_err {
            return Err(TigError::Security(msg));
        }
        let mut raw_commons = common.scan_dirs;
        if let Some(auth) = common.authoritative
            && !raw_commons.contains(&auth)
        {
            raw_commons.push(auth);
        }
        if raw_commons.is_empty() {
            raw_commons.push(gd.clone());
        }
        let commons_to_check = expand_with_precomposed_paths(&raw_commons);
        for common_dir in &commons_to_check {
            verify_git_dir_metadata_nonblocking(gd, common_dir, None)
                .map_err(TigError::Security)?;
        }
        let mut cfg_dirs = vec![gd.clone()];
        for cd in &commons_to_check {
            if !cfg_dirs.contains(cd) {
                cfg_dirs.push(cd.clone());
            }
        }
        for cfg_dir in &cfg_dirs {
            for cfg_name in ["config", "config.worktree"] {
                verify_config_includes_nonblocking(
                    cfg_dir,
                    &cfg_dir.join(cfg_name),
                    &mut visited_cfgs,
                    &mut cfg_edges,
                    &mut cfg_node_bytes,
                    &mut total_resolutions,
                    0,
                )
                .map_err(TigError::Security)?;
            }
        }
    }
    if let Some(wt) = inferred_worktree {
        verify_worktree_status_files_nonblocking(wt, None)?;
    }
    Ok(())
}

/// Validates a nested submodule / embedded-gitlink `.git` entry (plus its resolved
/// gitdir/commondir `HEAD` symref chain, `gitdir`, `config` `[include]` chains, `packed-refs`,
/// `reftable`, `objects/pack/*`, `alternates`, `modules/**`, and `index`) using non-blocking
/// checks and returns all reachable validated `objects/` dirs for per-OID loose-object validation.
pub(crate) fn verify_nested_git_nonblocking(sub_wt: &Path) -> Result<Vec<PathBuf>> {
    verify_nested_git_path_nonblocking(sub_wt, &sub_wt.join(".git"))
}

/// Validates a specific nested `.git` entry path `dot_git` (supporting ASCII case-insensitive
/// `.GIT` on macOS APFS) under `sub_wt`.
fn verify_nested_git_path_nonblocking(sub_wt: &Path, dot_git: &Path) -> Result<Vec<PathBuf>> {
    if is_forbidden_magic_include_path("", dot_git) {
        return Err(TigError::Security(format!(
            "Untrusted nested repository '{}' resolves through forbidden procfs/fd path",
            dot_git.display()
        )));
    }
    verify_regular_git_metadata_file(dot_git, Some(MAX_CONFIG_FILE_BYTES))
        .map_err(TigError::Security)?;
    let mut sec_err = None;
    let mut watched = Vec::new();
    let mut pre_reads = Vec::new();
    let mut dir_pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
    if dot_git.is_dir() {
        let common = resolve_commondir(dot_git, &mut sec_err, &mut watched, &mut pre_reads);
        for c in &common.scan_dirs {
            dir_pairs.push((c.clone(), c.clone()));
            dir_pairs.push((dot_git.to_path_buf(), c.clone()));
        }
        let auth_common = common
            .authoritative
            .clone()
            .unwrap_or_else(|| dot_git.to_path_buf());
        if !dir_pairs.contains(&(dot_git.to_path_buf(), auth_common.clone())) {
            dir_pairs.push((dot_git.to_path_buf(), auth_common));
        }
    } else {
        let gf = resolve_gitfile(dot_git, sub_wt, &mut sec_err, &mut watched, &mut pre_reads);
        for td in gf.scan_dirs {
            let common = resolve_commondir(&td, &mut sec_err, &mut watched, &mut pre_reads);
            for c in &common.scan_dirs {
                dir_pairs.push((c.clone(), c.clone()));
                dir_pairs.push((td.clone(), c.clone()));
            }
            let auth_common = common.authoritative.clone().unwrap_or_else(|| td.clone());
            if !dir_pairs.contains(&(td.clone(), auth_common.clone())) {
                dir_pairs.push((td, auth_common));
            }
        }
    }
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    let mut expanded_pairs: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(dir_pairs.len());
    for (dir, common_dir) in dir_pairs {
        for gd in expand_with_precomposed_paths(&[dir]) {
            for cd in expand_with_precomposed_paths(std::slice::from_ref(&common_dir)) {
                if !expanded_pairs.contains(&(gd.clone(), cd.clone())) {
                    expanded_pairs.push((gd.clone(), cd));
                }
            }
        }
    }
    let mut cfg_scanner = ConfigSanitizationScanner::default();
    let mut all_obj_dirs = Vec::new();
    for (dir, common_dir) in expanded_pairs {
        for name in ["HEAD", "config", "config.worktree"] {
            let p = dir.join(name);
            if p.symlink_metadata().is_ok()
                && !p
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_type().is_symlink() && name == "HEAD")
                && let ConfigReadOutcome::SecurityViolation(msg) = read_raw_bytes_checked(&p)
            {
                return Err(TigError::Security(msg));
            }
        }
        let obj_dirs = verify_git_dir_metadata_nonblocking(&dir, &common_dir, None)
            .map_err(TigError::Security)?;
        for od in obj_dirs {
            if !all_obj_dirs.contains(&od) {
                all_obj_dirs.push(od);
            }
        }
        verify_modules_dir_nonblocking(&dir, &common_dir)?;
        cfg_scanner.scan_git_dir(&dir, sub_wt, false, true);
        if let Some(msg) = cfg_scanner.security_error {
            return Err(TigError::Security(msg));
        }
    }
    Ok(all_obj_dirs)
}

/// Resolves the `HEAD` commit OID of a nested repository (including reftable, SHA-256, or
/// bare-`\r`-config submodules where `gix::open_opts` fails) using a locked, read-only,
/// timeout-bounded `git rev-parse --verify HEAD^{commit}` subprocess.
pub(crate) fn resolve_nested_head_oid_locked(sub_wt: &Path) -> Result<String> {
    verify_nested_git_nonblocking(sub_wt)?;
    let dot_git = sub_wt.join(".git");
    let mut sec_err = None;
    let mut watched = Vec::new();
    let mut pre_reads = Vec::new();
    let (git_dir, common_dir) = if dot_git.is_dir() {
        let common = resolve_commondir(&dot_git, &mut sec_err, &mut watched, &mut pre_reads);
        let auth_common = common.authoritative.unwrap_or_else(|| dot_git.clone());
        (dot_git, auth_common)
    } else {
        let gf = resolve_gitfile(&dot_git, sub_wt, &mut sec_err, &mut watched, &mut pre_reads);
        let Some(auth_gd) = gf.authoritative else {
            return Err(TigError::Git(format!(
                "Cannot resolve gitdir for nested repository '{}'",
                sub_wt.display()
            )));
        };
        let common = resolve_commondir(&auth_gd, &mut sec_err, &mut watched, &mut pre_reads);
        let auth_common = common.authoritative.unwrap_or_else(|| auth_gd.clone());
        (auth_gd, auth_common)
    };
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    let git_bin = resolve_safe_git_binary()?;
    ensure_git_config_count_supported(&git_bin)?;
    let mut scanner = ConfigSanitizationScanner::default();
    scanner.scan_global_and_system_drivers(sub_wt);
    if common_dir != git_dir {
        scanner.scan_git_dir(&common_dir, sub_wt, false, true);
    }
    scanner.scan_git_dir(&git_dir, sub_wt, false, true);
    if let Some(msg) = scanner.security_error {
        return Err(TigError::Security(msg));
    }
    let mut cmd =
        scanner.build_locked_probe_git_command(&git_bin, &git_dir, &common_dir, Some(sub_wt))?;
    cmd.args(["rev-parse", "--verify", "HEAD^{commit}"]);
    let deadline = scanner.ensure_probe_deadline();
    let out = ConfigSanitizationScanner::run_locked_probe_command(cmd, None, 256, deadline)
        .map_err(TigError::Git)?;
    let oid = String::from_utf8_lossy(&out).trim().to_string();
    if (oid.len() == 40 || oid.len() == 64) && oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(oid)
    } else {
        Err(TigError::Git(format!(
            "Nested repository '{}' returned invalid HEAD commit OID '{oid}'",
            sub_wt.display()
        )))
    }
}

fn read_raw_bytes_checked(path: &Path) -> ConfigReadOutcome {
    use std::io::Read as _;

    if is_forbidden_magic_include_path("", path) {
        return ConfigReadOutcome::SecurityViolation(format!(
            "Untrusted repository config or attributes path '{}' resolves through forbidden procfs/fd path",
            path.display()
        ));
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return ConfigReadOutcome::MissingOrSkipped;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        let ft = meta.file_type();
        if ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
            return ConfigReadOutcome::SecurityViolation(format!(
                "Untrusted repository config or attributes path '{}' is a special device or FIFO",
                path.display()
            ));
        }
    }
    if !meta.is_file() {
        return ConfigReadOutcome::MissingOrSkipped;
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return ConfigReadOutcome::SecurityViolation(format!(
            "Repository config or attributes file '{}' exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)",
            path.display()
        ));
    }
    let Ok(file) = open_readonly_nonblocking(path) else {
        return ConfigReadOutcome::MissingOrSkipped;
    };
    let Ok(fd_meta) = file.metadata() else {
        return ConfigReadOutcome::MissingOrSkipped;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        let ft = fd_meta.file_type();
        if ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
            return ConfigReadOutcome::SecurityViolation(format!(
                "Untrusted repository config or attributes path '{}' is a special device or FIFO",
                path.display()
            ));
        }
    }
    if !fd_meta.is_file() {
        return ConfigReadOutcome::MissingOrSkipped;
    }
    let mut bytes = Vec::with_capacity(fd_meta.len().min(65_536) as usize);
    if file
        .take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return ConfigReadOutcome::MissingOrSkipped;
    }
    if bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return ConfigReadOutcome::SecurityViolation(format!(
            "Repository config or attributes file '{}' exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)",
            path.display()
        ));
    }
    ConfigReadOutcome::Bytes(bytes)
}

fn read_raw_latin1_checked(path: &Path) -> std::result::Result<Option<String>, String> {
    match read_raw_bytes_checked(path) {
        ConfigReadOutcome::Bytes(b) => Ok(Some(bytes_to_latin1(&b))),
        ConfigReadOutcome::MissingOrSkipped => Ok(None),
        ConfigReadOutcome::SecurityViolation(msg) => Err(msg),
    }
}

fn latin1_to_bytes(s: &str) -> Vec<u8> {
    s.chars().map(|c| c as u8).collect()
}

fn latin1_to_os_string(s: &str) -> std::ffi::OsString {
    let bytes = latin1_to_bytes(s);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(bytes)
    }
    #[cfg(not(unix))]
    {
        std::ffi::OsString::from(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn latin1_to_path_buf(s: &str) -> PathBuf {
    PathBuf::from(latin1_to_os_string(s))
}

/// Result of resolving a `.git` gitfile matching Git's `setup.c:read_gitfile_gently`.
struct ResolvedGitfile {
    /// Exact authoritative gitdir target resolved by Git's `read_gitfile_gently`
    /// (requiring exact `b"gitdir: "` prefix and preserving leading spaces/tabs).
    authoritative: Option<PathBuf>,
    /// All candidate gitdir targets to scan defensively (includes `authoritative` plus any
    /// trailing-whitespace-trimmed variant for `gix-discover` parity).
    scan_dirs: Vec<PathBuf>,
}

fn resolve_gitfile(
    gitfile: &Path,
    base_dir: &Path,
    security_error: &mut Option<String>,
    watched: &mut Vec<PathBuf>,
    pre_reads: &mut Vec<(PathBuf, u64)>,
) -> ResolvedGitfile {
    let mut scan_dirs = Vec::new();
    let mut authoritative = None;
    let mut current_file = gitfile.to_path_buf();
    let mut current_base = base_dir.to_path_buf();
    for hop in 0..8 {
        record_metadata_pre_read(current_file.clone(), watched, pre_reads);
        let raw_bytes = match read_raw_bytes_checked(&current_file) {
            ConfigReadOutcome::Bytes(b) => b,
            ConfigReadOutcome::MissingOrSkipped => break,
            ConfigReadOutcome::SecurityViolation(msg) => {
                if security_error.is_none() {
                    *security_error = Some(msg);
                }
                break;
            }
        };
        // Match Git's `setup.c:read_gitfile_gently` byte-for-byte:
        // 1. Strip trailing `\r` / `\n` from the full raw buffer FIRST.
        // 2. Require exact 8-byte `b"gitdir: "` prefix (preserving any extra leading spaces/tabs
        //    as literal directory-name bytes, matching both C Git and `gix-discover`).
        // 3. Truncate at the first NUL byte.
        let mut trimmed = raw_bytes.as_slice();
        while trimmed.last().is_some_and(|&b| b == b'\r' || b == b'\n') {
            trimmed = &trimmed[..trimmed.len() - 1];
        }
        let Some(after_prefix) = trimmed.strip_prefix(b"gitdir: ") else {
            break;
        };
        let c_bytes = after_prefix
            .split(|&b| b == 0)
            .next()
            .unwrap_or(after_prefix);
        if c_bytes.is_empty() {
            break;
        }
        let auth_target = raw_bytes_to_path_buf(c_bytes);
        let auth_resolved = if auth_target.is_absolute() {
            auth_target
        } else {
            current_base.join(auth_target)
        };
        let auth_lex = normalize_lexical_path(&auth_resolved);
        let display_raw = String::from_utf8_lossy(c_bytes);
        if is_forbidden_magic_include_path(&display_raw, &auth_resolved)
            || is_forbidden_magic_include_path(&display_raw, &auth_lex)
        {
            if security_error.is_none() {
                *security_error = Some(format!(
                    "Untrusted .git gitfile points into forbidden procfs/fd path '{display_raw}'"
                ));
            }
            return ResolvedGitfile {
                authoritative: None,
                scan_dirs,
            };
        }
        // Defensively scan the purely lexical normalization (`gix_path::normalize` parity:
        // `sym/../clean_gd` collapses lexically to `clean_gd` in `gix-discover` / `gix::submodule`).
        if auth_lex != auth_resolved && !auth_lex.is_file() && !scan_dirs.contains(&auth_lex) {
            scan_dirs.push(auth_lex);
        }

        // Also defensively scan `bstr::ByteSlice::trim_end()` trailing-whitespace-trimmed variant
        // (strips spaces, tabs, `\x0b`, `\x0c`, Unicode whitespace for exact `gix-discover` parity),
        // without allowing it to act as `authoritative`.
        let end_trimmed = gix::bstr::ByteSlice::trim_end(c_bytes);
        if !end_trimmed.is_empty() && end_trimmed != c_bytes {
            let alt_target = raw_bytes_to_path_buf(end_trimmed);
            let alt_resolved = if alt_target.is_absolute() {
                alt_target
            } else {
                current_base.join(alt_target)
            };
            let alt_lex = normalize_lexical_path(&alt_resolved);
            let alt_disp = String::from_utf8_lossy(end_trimmed);
            if is_forbidden_magic_include_path(&alt_disp, &alt_resolved)
                || is_forbidden_magic_include_path(&alt_disp, &alt_lex)
            {
                if security_error.is_none() {
                    *security_error = Some(format!(
                        "Untrusted .git gitfile points into forbidden procfs/fd path '{alt_disp}'"
                    ));
                }
                return ResolvedGitfile {
                    authoritative: None,
                    scan_dirs,
                };
            }
            if !alt_resolved.is_file() && !scan_dirs.contains(&alt_resolved) {
                scan_dirs.push(alt_resolved.clone());
            }
            if alt_lex != alt_resolved && !alt_lex.is_file() && !scan_dirs.contains(&alt_lex) {
                scan_dirs.push(alt_lex);
            }
        }

        if auth_resolved.is_file() {
            current_base = auth_resolved
                .parent()
                .unwrap_or(&current_base)
                .to_path_buf();
            current_file = auth_resolved;
        } else {
            if !scan_dirs.contains(&auth_resolved) {
                scan_dirs.push(auth_resolved.clone());
            }
            // Git's `read_gitfile_gently` only follows a single gitfile hop (dying on
            // chained gitfiles), so only hop 0 is `authoritative` while further hops stay
            // in `scan_dirs` defensively.
            if hop == 0 {
                authoritative = Some(auth_resolved);
            }
            break;
        }
    }
    ResolvedGitfile {
        authoritative,
        scan_dirs,
    }
}

fn resolve_commondir(
    git_dir: &Path,
    security_error: &mut Option<String>,
    watched: &mut Vec<PathBuf>,
    pre_reads: &mut Vec<(PathBuf, u64)>,
) -> ResolvedCommonDir {
    let commondir_file = git_dir.join("commondir");
    record_metadata_pre_read(commondir_file.clone(), watched, pre_reads);
    let raw_bytes = match read_raw_bytes_checked(&commondir_file) {
        ConfigReadOutcome::Bytes(b) => b,
        ConfigReadOutcome::MissingOrSkipped => {
            return ResolvedCommonDir {
                authoritative: None,
                scan_dirs: Vec::new(),
            };
        }
        ConfigReadOutcome::SecurityViolation(msg) => {
            if security_error.is_none() {
                *security_error = Some(msg);
            }
            return ResolvedCommonDir {
                authoritative: None,
                scan_dirs: Vec::new(),
            };
        }
    };
    if raw_bytes.is_empty() {
        return ResolvedCommonDir {
            authoritative: None,
            scan_dirs: Vec::new(),
        };
    }

    // Match Git's `setup.c:get_common_dir_noenv` byte-for-byte:
    // 1. Do NOT strip UTF-8 BOM (`\xEF\xBB\xBF` is treated as literal path bytes by Git).
    // 2. Strip trailing `\r` / `\n` from the end of the full raw buffer FIRST.
    // 3. Interpret the resulting buffer as a NUL-terminated C-string (`c_bytes`).
    // 4. If `c_bytes` is empty (e.g. `b"\n"` or `b"\x00..."`), Git resolves `commondir`
    //    back to `git_dir` itself.
    let mut trimmed = raw_bytes.as_slice();
    while trimmed.last().is_some_and(|&b| b == b'\r' || b == b'\n') {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    let c_bytes = trimmed.split(|&b| b == 0).next().unwrap_or(trimmed);
    if c_bytes.is_empty() {
        return ResolvedCommonDir {
            authoritative: Some(git_dir.to_path_buf()),
            scan_dirs: Vec::new(),
        };
    }

    let target = raw_bytes_to_path_buf(c_bytes);
    let resolved = if target.is_absolute() {
        target
    } else {
        git_dir.join(target)
    };
    let resolved_lex = normalize_lexical_path(&resolved);
    let display_raw = String::from_utf8_lossy(c_bytes);
    if is_forbidden_magic_include_path(&display_raw, &resolved)
        || is_forbidden_magic_include_path(&display_raw, &resolved_lex)
    {
        if security_error.is_none() {
            *security_error = Some(format!(
                "Untrusted commondir file points into forbidden procfs/fd path '{display_raw}'"
            ));
        }
        return ResolvedCommonDir {
            authoritative: None,
            scan_dirs: Vec::new(),
        };
    }
    let mut scan_dirs = Vec::new();
    if resolved != git_dir {
        scan_dirs.push(resolved.clone());
    }
    if resolved_lex != resolved && resolved_lex != git_dir && !scan_dirs.contains(&resolved_lex) {
        scan_dirs.push(resolved_lex);
    }
    // Also defensively scan `bstr::ByteSlice::trim_end()` variant (strips spaces, tabs, `\x0b`,
    // `\x0c`, Unicode whitespace) for exact `gix-discover::path::from_plain_file` parity, without
    // allowing it to overwrite C Git's exact `authoritative` path.
    for gix_trimmed in [
        gix::bstr::ByteSlice::trim_end(c_bytes),
        gix::bstr::ByteSlice::trim_end(raw_bytes.as_slice()),
    ] {
        if !gix_trimmed.is_empty() && gix_trimmed != c_bytes && !gix_trimmed.contains(&0) {
            let alt_target = raw_bytes_to_path_buf(gix_trimmed);
            let alt_resolved = if alt_target.is_absolute() {
                alt_target
            } else {
                git_dir.join(alt_target)
            };
            let alt_lex = normalize_lexical_path(&alt_resolved);
            let alt_disp = String::from_utf8_lossy(gix_trimmed);
            if is_forbidden_magic_include_path(&alt_disp, &alt_resolved)
                || is_forbidden_magic_include_path(&alt_disp, &alt_lex)
            {
                if security_error.is_none() {
                    *security_error = Some(format!(
                        "Untrusted commondir file points into forbidden procfs/fd path '{alt_disp}'"
                    ));
                }
                return ResolvedCommonDir {
                    authoritative: None,
                    scan_dirs: Vec::new(),
                };
            }
            if alt_resolved != git_dir && !scan_dirs.contains(&alt_resolved) {
                scan_dirs.push(alt_resolved.clone());
            }
            if alt_lex != alt_resolved && alt_lex != git_dir && !scan_dirs.contains(&alt_lex) {
                scan_dirs.push(alt_lex);
            }
        }
    }
    ResolvedCommonDir {
        authoritative: Some(resolved),
        scan_dirs,
    }
}

/// Matches Git's `config.c` (`isspace`) / `attr.c` (`blank`) whitespace set:
/// strictly space, horizontal tab, CR, and LF (`0x0B` vertical tab and `0x0C` form feed
/// are NOT stripped as whitespace by C `git`'s config value parser).
#[inline]
fn is_git_config_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

#[inline]
fn trim_git_config_ws(s: &str) -> &str {
    s.trim_matches([' ', '\t', '\r', '\n'])
}

fn is_magic_fs_path(p: &Path) -> bool {
    p.starts_with("/proc")
        || p.starts_with("/dev/fd")
        || p == Path::new("/dev/stdin")
        || p == Path::new("/dev/stdout")
        || p == Path::new("/dev/stderr")
        || p == Path::new("/dev/zero")
        || p == Path::new("/dev/full")
        || p == Path::new("/dev/random")
        || p == Path::new("/dev/urandom")
        || p == Path::new("/dev/tty")
}

/// Returns `true` if `raw`, `resolved`, or ANY intermediate or chained symlink hop
/// along `resolved` enters process-dependent magic filesystems (`/proc/...`, `/dev/fd/...`,
/// `/dev/stdin`, `/dev/stdout`, `/dev/stderr`) or exceeds 40 symlink hops.
fn is_forbidden_magic_include_path(raw: &str, resolved: &Path) -> bool {
    use std::collections::VecDeque;
    use std::path::Component;

    let abs_resolved = if resolved.is_relative() {
        let Ok(cwd) = std::env::current_dir() else {
            return true;
        };
        cwd.join(resolved)
    } else {
        resolved.to_path_buf()
    };

    let norm = normalize_lexical_path(&abs_resolved);
    if raw.starts_with("/proc/")
        || raw == "/proc"
        || raw.starts_with("/dev/fd/")
        || raw == "/dev/fd"
        || raw == "/dev/stdin"
        || raw == "/dev/stdout"
        || raw == "/dev/stderr"
        || is_magic_fs_path(&norm)
    {
        return true;
    }

    let mut pending: VecDeque<std::path::PathBuf> = abs_resolved
        .components()
        .map(|c| PathBuf::from(c.as_os_str()))
        .collect();
    let mut cur = PathBuf::new();
    let mut symlink_hops = 0usize;

    while let Some(part) = pending.pop_front() {
        let mut comps = part.components();
        let Some(comp) = comps.next() else {
            continue;
        };
        match comp {
            Component::Prefix(pref) => {
                cur = PathBuf::from(pref.as_os_str());
            }
            Component::RootDir => {
                cur.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                cur.pop();
                if is_magic_fs_path(&cur) {
                    return true;
                }
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if is_magic_fs_path(&cur) {
                    return true;
                }
                if let Ok(meta) = std::fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    symlink_hops += 1;
                    if symlink_hops > 40 {
                        return true;
                    }
                    let Ok(target) = std::fs::read_link(&cur) else {
                        return true;
                    };
                    if is_magic_fs_path(&target)
                        || is_magic_fs_path(&normalize_lexical_path(&target))
                    {
                        return true;
                    }
                    if target.is_absolute() {
                        cur.clear();
                    } else {
                        cur.pop();
                    }
                    let target_parts: Vec<PathBuf> = target
                        .components()
                        .map(|c| PathBuf::from(c.as_os_str()))
                        .collect();
                    for tp in target_parts.into_iter().rev() {
                        pending.push_front(tp);
                    }
                }
            }
        }
    }
    is_magic_fs_path(&cur)
}

fn push_resolved_include_paths(
    git_dir: &Path,
    config_dir: &Path,
    raw_val: &str,
    include_paths: &mut Vec<PathBuf>,
    is_repo_local: bool,
    security_error: &mut Option<String>,
) {
    let c_str = raw_val.split('\0').next().unwrap_or(raw_val);
    for candidate_str in [
        c_str,
        trim_git_config_ws(c_str),
        c_str.trim_ascii(),
        raw_val.trim_matches(['\r', '\n']),
        trim_git_config_ws(raw_val),
        raw_val.trim_ascii(),
    ] {
        if candidate_str.is_empty() || candidate_str.contains('\0') {
            continue;
        }
        if let Some(rest) = candidate_str
            .strip_prefix("%(prefix)/")
            .or_else(|| candidate_str.strip_prefix("%(prefix)\\"))
        {
            if is_repo_local {
                if security_error.is_none() {
                    *security_error = Some(format!(
                        "Untrusted repository config contains unscannable '%(prefix)' include path '{candidate_str}'"
                    ));
                }
            } else {
                #[cfg(windows)]
                let rel_rest = rest.trim_start_matches(['/', '\\']);
                #[cfg(not(windows))]
                let rel_rest = rest.trim_start_matches('/');
                for prefix in git_install_prefixes() {
                    let p = prefix.join(latin1_to_path_buf(rel_rest));
                    if !include_paths.contains(&p) {
                        include_paths.push(p);
                    }
                }
            }
            continue;
        }
        if candidate_str.starts_with('~') {
            #[cfg(windows)]
            let tilde_rest = candidate_str
                .strip_prefix("~/")
                .or_else(|| candidate_str.strip_prefix("~\\"));
            #[cfg(not(windows))]
            let tilde_rest = candidate_str.strip_prefix("~/");

            if let Some(rest) = tilde_rest {
                // Strip any additional leading slashes (e.g. `~//sub/inc.cfg`) so
                // `PathBuf::join` never discards `$HOME` the way joining `"/sub"` does.
                #[cfg(windows)]
                let rel_rest = rest.trim_start_matches(['/', '\\']);
                #[cfg(not(windows))]
                let rel_rest = rest.trim_start_matches('/');
                if let Some(home) = std::env::var_os("HOME")
                    && Path::new(&home).is_absolute()
                {
                    let p = PathBuf::from(home).join(latin1_to_path_buf(rel_rest));
                    if is_repo_local && is_forbidden_magic_include_path(candidate_str, &p) {
                        if security_error.is_none() {
                            *security_error = Some(format!(
                                "Untrusted repository config contains forbidden procfs/fd include path '{candidate_str}'"
                            ));
                        }
                        continue;
                    }
                    if !include_paths.contains(&p) {
                        include_paths.push(p);
                    }
                } else if is_repo_local && security_error.is_none() {
                    *security_error = Some(format!(
                        "Untrusted repository config contains '~/' include path '{candidate_str}' while HOME is unset or relative"
                    ));
                }
            } else if is_repo_local && security_error.is_none() {
                *security_error = Some(format!(
                    "Untrusted repository config contains forbidden tilde-user include path '{candidate_str}'"
                ));
            }
            continue;
        }
        let candidate = latin1_to_path_buf(candidate_str);
        if candidate.is_absolute() {
            if is_repo_local && is_forbidden_magic_include_path(candidate_str, &candidate) {
                if security_error.is_none() {
                    *security_error = Some(format!(
                        "Untrusted repository config contains forbidden procfs/fd include path '{candidate_str}'"
                    ));
                }
                continue;
            }
            if !include_paths.contains(&candidate) {
                include_paths.push(candidate);
            }
        } else {
            // Git's config.c (`handle_path_include`) resolves relative `include.path`
            // values against the directory of the config file containing the directive.
            // We also resolve against `git_dir` as defense-in-depth.
            let from_config_dir = config_dir.join(&candidate);
            if is_repo_local && is_forbidden_magic_include_path(candidate_str, &from_config_dir) {
                if security_error.is_none() {
                    *security_error = Some(format!(
                        "Untrusted repository config contains forbidden procfs/fd include path '{candidate_str}'"
                    ));
                }
                continue;
            }
            if !include_paths.contains(&from_config_dir) {
                include_paths.push(from_config_dir.clone());
            }
            let from_git_dir = git_dir.join(&candidate);
            if from_git_dir != from_config_dir {
                if is_repo_local && is_forbidden_magic_include_path(candidate_str, &from_git_dir) {
                    if security_error.is_none() {
                        *security_error = Some(format!(
                            "Untrusted repository config contains forbidden procfs/fd include path '{candidate_str}'"
                        ));
                    }
                    continue;
                }
                if !include_paths.contains(&from_git_dir) {
                    include_paths.push(from_git_dir);
                }
            }
        }
    }
}

/// Returns candidate Git installation prefixes derived from both the raw `PATH` binary
/// location and its canonicalized target (handling symlink layouts such as
/// `/usr/bin/git -> /usr/libexec/git-core/git`).
fn git_install_prefixes() -> Vec<PathBuf> {
    let mut prefixes = Vec::new();
    if let Ok(git_bin) = resolve_safe_git_binary() {
        let git_path = PathBuf::from(git_bin);
        if let Some(prefix) = git_path.parent().and_then(Path::parent) {
            prefixes.push(prefix.to_path_buf());
        }
        if let Ok(resolved_bin) = git_path.canonicalize()
            && let Some(prefix) = resolved_bin.parent().and_then(Path::parent)
        {
            let p = prefix.to_path_buf();
            if !prefixes.contains(&p) {
                prefixes.push(p);
            }
        }
    }
    prefixes
}

/// Precomputed, immutable subprocess sanitization plan for a repository working directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RepoSanitizationPlan {
    /// Hash-appropriate empty tree object ID (`SHA1_EMPTY_TREE_HEX` or `SHA256_EMPTY_TREE_HEX`).
    pub empty_tree_hash: &'static str,
    /// Trusted worktree directory to pin via `GIT_WORK_TREE` and `core.worktree` when non-bare
    /// or when repository configuration attempts to override `core.worktree`.
    pub pin_work_tree: Option<PathBuf>,
    /// True when `work_dir` itself is a validated bare repository (so `GIT_DIR = work_dir`
    /// should be exported when `GIT_DIR` is unset and `pin_work_tree` is `None`).
    pub work_dir_is_valid_bare: bool,
    /// True when repository-local config defines first-writer-wins `remote.<name>.uploadpack`
    /// or `remote.<name>.receivepack`, requiring `GIT_ALLOW_PROTOCOL=""` + `protocol.allow=never`.
    pub disable_transport_protocols: bool,
    /// All `core.worktree` target paths discovered across `.git/config`, `config.worktree`,
    /// and recursive `[include]` / `[includeIf]` directives.
    pub core_worktree_targets: Vec<PathBuf>,
    /// Full `(key, value)` pairs injected via `GIT_CONFIG_KEY_<N>` / `GIT_CONFIG_VALUE_<N>`.
    pub env_config_pairs: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    /// Canonical list of config and attribute file paths inspected while building this plan.
    pub watched_files: Vec<PathBuf>,
}

const LOCAL_EXCLUDES_FILE: u16 = 1 << 0;
const LOCAL_BLAME_IGNORE_REVS_FILE: u16 = 1 << 1;
const LOCAL_MAILMAP_FILE: u16 = 1 << 2;
const LOCAL_DIFF_ORDER_FILE: u16 = 1 << 3;
const LOCAL_REMOTE_PACK_COMMAND: u16 = 1 << 4;
const LOCAL_HTTP_SSL_VERIFY: u16 = 1 << 5;
const LOCAL_COMMIT_TEMPLATE: u16 = 1 << 6;
const LOCAL_FORMAT_SIGNATURE_FILE: u16 = 1 << 7;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConfigStreamMode {
    RepoLocal { is_nested_submodule: bool },
    GlobalOrSystem,
    GitmodulesOnly,
}

/// Stateful accumulator that discovers `filter`, `diff`, and `merge` drivers and object
/// format settings across repository config files, `[include]` chains, and `info/attributes`.
#[derive(Default)]
struct ConfigSanitizationScanner {
    visited_configs: std::collections::BTreeSet<(PathBuf, PathBuf)>,
    visited_global_configs: std::collections::BTreeSet<(PathBuf, PathBuf)>,
    include_edges: std::collections::BTreeMap<ConfigVisitKey, Vec<ConfigVisitKey>>,
    include_node_bytes: std::collections::BTreeMap<ConfigVisitKey, u64>,
    visited_nested_git_dirs: std::collections::BTreeSet<PathBuf>,
    visited_nested_gitdir_worktrees: std::collections::BTreeSet<(PathBuf, PathBuf)>,
    watched_files: Vec<PathBuf>,
    pre_read_fingerprints: Vec<(PathBuf, u64)>,
    config_files: Vec<(PathBuf, gix::config::File, bool, bool)>,
    repo_worktree_root: Option<PathBuf>,
    user_safe_directories: Vec<String>,
    repo_format_version: Option<u32>,
    is_sha256: bool,
    has_core_worktree: bool,
    local_path_override_flags: u16,
    override_budget_exceeded: bool,
    security_error: Option<String>,
    core_worktree_targets: Vec<PathBuf>,
    core_worktree_targets_set: std::collections::BTreeSet<PathBuf>,
    nested_worktree_targets:
        std::collections::HashMap<PathBuf, std::collections::BTreeSet<PathBuf>>,
    total_nested_worktree_targets: usize,
    nested_submodule_gitdir_rels:
        std::collections::HashMap<PathBuf, std::collections::BTreeSet<PathBuf>>,
    submodule_gitdir_targets: Vec<(PathBuf, PathBuf)>,
    submodule_gitdir_targets_set: std::collections::BTreeSet<(PathBuf, PathBuf)>,
    total_include_resolutions: usize,
    total_gitlinks_discovered: usize,
    probe_deadline: Option<std::time::Instant>,
    filter_drivers: std::collections::BTreeSet<String>,
    diff_drivers: std::collections::BTreeSet<String>,
    merge_drivers: std::collections::BTreeSet<String>,
    alias_keys: std::collections::BTreeSet<String>,
    alias_subsections: std::collections::BTreeSet<String>,
    pager_keys: std::collections::BTreeSet<String>,
    credential_urls: std::collections::BTreeSet<String>,
    http_urls: std::collections::BTreeSet<String>,
    http_ssl_verify_urls: std::collections::BTreeSet<String>,
    protocol_names: std::collections::BTreeSet<String>,
    remote_names: std::collections::BTreeSet<String>,
    tool_names: std::collections::BTreeSet<String>,
    trailer_names: std::collections::BTreeSet<String>,
    browser_names: std::collections::BTreeSet<String>,
    tar_formats: std::collections::BTreeSet<String>,
    sendemail_identities: std::collections::BTreeSet<String>,
    submodule_names: std::collections::BTreeSet<String>,
    hook_names: std::collections::BTreeSet<String>,
    hook_events: std::collections::BTreeSet<String>,
    hook_friendly_with_command: std::collections::BTreeSet<String>,
    hook_friendly_with_event: std::collections::BTreeSet<String>,
    hook_friendly_if_satisfied: std::collections::BTreeSet<String>,
    config_ref_targets: std::collections::BTreeSet<String>,
    visited_config_resets:
        std::collections::HashMap<(PathBuf, PathBuf), std::collections::BTreeSet<String>>,
}

/// All 29 standard Git hook event names (`githooks(5)` as of Git 2.56).
const KNOWN_GIT_HOOK_EVENTS: &[&str] = &[
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-checkout",
    "post-merge",
    "pre-push",
    "pre-receive",
    "update",
    "proc-receive",
    "post-receive",
    "post-update",
    "receive-report",
    "reference-transaction",
    "push-to-checkout",
    "pre-auto-gc",
    "post-rewrite",
    "sendemail-validate",
    "fsmonitor-watchman",
    "p4-changelist",
    "p4-prepare-changelist",
    "p4-post-changelist",
    "p4-pre-submit",
    "post-index-change",
];

/// Returns `true` if `name` matches any standard Git hook event name (`githooks(5)`).
fn is_known_git_hook_event(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    KNOWN_GIT_HOOK_EVENTS.contains(&lower.as_str())
}

impl ConfigSanitizationScanner {
    /// Conservative estimate of `GIT_CONFIG_COUNT` entries accumulated so far, used to
    /// short-circuit hostile config/attribute bombs before exhausting memory.
    fn record_config_ref_target(&mut self, val: String) {
        const MAX_CONFIG_REF_TARGETS: usize = 4_096;
        if self.config_ref_targets.contains(&val) {
            return;
        }
        if self.config_ref_targets.len() >= MAX_CONFIG_REF_TARGETS {
            if self.security_error.is_none() {
                self.security_error = Some(format!(
                    "Untrusted repository config exceeds maximum safe distinct branch/remote refspec count ({MAX_CONFIG_REF_TARGETS})"
                ));
            }
            return;
        }
        self.config_ref_targets.insert(val);
    }

    fn estimated_override_count(&self) -> usize {
        // 83 static base + 51 empty-subsection + 29 known hook events + up to 2 worktree
        // + 2 editor + 7 conditional local path/http + 1 protocol.allow = 175.
        175usize
            .saturating_add(self.filter_drivers.len().saturating_mul(4))
            .saturating_add(self.diff_drivers.len().saturating_mul(3))
            .saturating_add(self.merge_drivers.len())
            .saturating_add(self.alias_keys.len())
            .saturating_add(self.alias_subsections.len())
            .saturating_add(self.pager_keys.len())
            .saturating_add(self.credential_urls.len())
            .saturating_add(self.http_urls.len().saturating_mul(13))
            .saturating_add(self.http_ssl_verify_urls.len())
            .saturating_add(self.protocol_names.len())
            .saturating_add(self.remote_names.len().saturating_mul(4))
            .saturating_add(self.tool_names.len().saturating_mul(7))
            .saturating_add(self.trailer_names.len().saturating_mul(2))
            .saturating_add(self.browser_names.len().saturating_mul(2))
            .saturating_add(self.tar_formats.len())
            .saturating_add(self.sendemail_identities.len().saturating_mul(5))
            .saturating_add(self.submodule_names.len().saturating_mul(2))
            .saturating_add(self.hook_names.len().saturating_mul(3))
            .saturating_add(self.hook_events.len())
    }

    fn record_watched_pre_read(&mut self, path: PathBuf) {
        let fp = compute_single_file_fingerprint(&path, racy_clean_cutoff());
        self.pre_read_fingerprints.push((path.clone(), fp));
        self.watched_files.push(path);
    }

    fn record_global_driver_section(
        &mut self,
        sec_part: &str,
        sub_raw: &str,
        sub_unescaped: &str,
        sub_git_header: &str,
    ) {
        if self.check_override_budget()
            || (sub_raw.is_empty() && sub_unescaped.is_empty() && sub_git_header.is_empty())
        {
            return;
        }
        let is_hook_section = sec_part.eq_ignore_ascii_case("hook");
        let target = if sec_part.eq_ignore_ascii_case("filter") {
            Some(&mut self.filter_drivers)
        } else if sec_part.eq_ignore_ascii_case("diff") {
            Some(&mut self.diff_drivers)
        } else if sec_part.eq_ignore_ascii_case("merge") {
            Some(&mut self.merge_drivers)
        } else if is_hook_section {
            Some(&mut self.hook_names)
        } else {
            None
        };
        if let Some(set) = target {
            for base_candidate in [sub_raw, sub_unescaped, sub_git_header] {
                let c_str = base_candidate.split('\0').next().unwrap_or(base_candidate);
                for candidate in [c_str, base_candidate] {
                    if !candidate.is_empty()
                        && !candidate.contains('\n')
                        && !candidate.contains('\r')
                        && !candidate.contains('\0')
                        && (!is_hook_section || !is_known_git_hook_event(candidate))
                    {
                        set.insert(candidate.to_string());
                        set.insert(candidate.to_ascii_lowercase());
                    }
                }
            }
        }
    }

    fn check_override_budget(&mut self) -> bool {
        if self.override_budget_exceeded {
            return true;
        }
        if self.estimated_override_count() > MAX_GIT_CONFIG_OVERRIDES {
            self.override_budget_exceeded = true;
            return true;
        }
        false
    }

    fn record_driver_section(
        &mut self,
        sec_part: &str,
        sub_raw: &str,
        sub_unescaped: &str,
        sub_git_header: &str,
    ) {
        if self.check_override_budget()
            || (sub_raw.is_empty() && sub_unescaped.is_empty() && sub_git_header.is_empty())
        {
            return;
        }
        let target = if sec_part.eq_ignore_ascii_case("filter") {
            Some(&mut self.filter_drivers)
        } else if sec_part.eq_ignore_ascii_case("diff") {
            Some(&mut self.diff_drivers)
        } else if sec_part.eq_ignore_ascii_case("merge") {
            Some(&mut self.merge_drivers)
        } else if sec_part.eq_ignore_ascii_case("credential") {
            Some(&mut self.credential_urls)
        } else if sec_part.eq_ignore_ascii_case("http") {
            Some(&mut self.http_urls)
        } else if sec_part.eq_ignore_ascii_case("protocol") {
            Some(&mut self.protocol_names)
        } else if sec_part.eq_ignore_ascii_case("alias") {
            Some(&mut self.alias_subsections)
        } else if sec_part.eq_ignore_ascii_case("remote") {
            Some(&mut self.remote_names)
        } else if sec_part.eq_ignore_ascii_case("difftool")
            || sec_part.eq_ignore_ascii_case("mergetool")
            || sec_part.eq_ignore_ascii_case("guitool")
            || sec_part.eq_ignore_ascii_case("man")
        {
            Some(&mut self.tool_names)
        } else if sec_part.eq_ignore_ascii_case("trailer") {
            Some(&mut self.trailer_names)
        } else if sec_part.eq_ignore_ascii_case("browser") {
            Some(&mut self.browser_names)
        } else if sec_part.eq_ignore_ascii_case("tar") {
            Some(&mut self.tar_formats)
        } else if sec_part.eq_ignore_ascii_case("sendemail") {
            Some(&mut self.sendemail_identities)
        } else if sec_part.eq_ignore_ascii_case("submodule") {
            Some(&mut self.submodule_names)
        } else if sec_part.eq_ignore_ascii_case("hook") {
            Some(&mut self.hook_names)
        } else {
            None
        };
        if let Some(set) = target {
            for base_candidate in [sub_raw, sub_unescaped, sub_git_header] {
                let c_str = base_candidate.split('\0').next().unwrap_or(base_candidate);
                for candidate in [c_str, base_candidate] {
                    if !candidate.is_empty()
                        && !candidate.contains('\n')
                        && !candidate.contains('\r')
                        && !candidate.contains('\0')
                    {
                        set.insert(candidate.to_string());
                        set.insert(candidate.to_ascii_lowercase());
                    }
                }
            }
        }
    }

    fn ensure_probe_deadline(&mut self) -> std::time::Instant {
        *self
            .probe_deadline
            .get_or_insert_with(|| std::time::Instant::now() + std::time::Duration::from_secs(20))
    }

    fn record_core_worktree_target(&mut self, worktree_base_dir: &Path, raw_val: &str) {
        const MAX_CORE_WORKTREE_TARGETS: usize = 256;
        self.has_core_worktree = true;
        let base = raw_val.split('\0').next().unwrap_or(raw_val);
        for c_str in [base, trim_git_config_ws(base), base.trim_ascii()] {
            if !c_str.is_empty() {
                let wt_path = latin1_to_path_buf(c_str);
                let resolved = if wt_path.is_absolute() {
                    wt_path
                } else {
                    worktree_base_dir.join(wt_path)
                };
                if is_forbidden_magic_include_path(c_str, &resolved) {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository config core.worktree '{c_str}' resolves through forbidden procfs/fd path"
                        ));
                    }
                    return;
                }
                if self.core_worktree_targets_set.insert(resolved.clone()) {
                    if self.core_worktree_targets.len() >= MAX_CORE_WORKTREE_TARGETS {
                        if self.security_error.is_none() {
                            self.security_error = Some(format!(
                                "Untrusted repository config exceeds maximum safe core.worktree target count ({MAX_CORE_WORKTREE_TARGETS})"
                            ));
                        }
                        return;
                    }
                    self.core_worktree_targets.push(resolved);
                }
            }
        }
    }

    /// Records `core.worktree` inside a nested submodule config (resolving relative paths
    /// against both `worktree_base_dir` and `git_dir` to handle nested linked worktrees).
    fn record_nested_worktree_target(
        &mut self,
        git_dir: &Path,
        worktree_base_dir: &Path,
        raw_val: &str,
    ) {
        const MAX_NESTED_WORKTREE_TARGETS: usize = 1_024;
        let canon_gd = git_dir
            .canonicalize()
            .unwrap_or_else(|_| normalize_lexical_path(git_dir));
        let base = raw_val.split('\0').next().unwrap_or(raw_val);
        for c_str in [base, trim_git_config_ws(base), base.trim_ascii()] {
            if c_str.is_empty() {
                continue;
            }
            let wt_path = latin1_to_path_buf(c_str);
            let mut resolved_list = Vec::new();
            if wt_path.is_absolute() {
                resolved_list.push(wt_path);
            } else {
                resolved_list.push(git_dir.join(&wt_path));
                if worktree_base_dir != git_dir {
                    resolved_list.push(worktree_base_dir.join(&wt_path));
                }
            }
            for resolved in resolved_list {
                if is_forbidden_magic_include_path(c_str, &resolved) {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted nested repository config core.worktree '{c_str}' resolves through forbidden procfs/fd path"
                        ));
                    }
                    return;
                }
                let entry = self
                    .nested_worktree_targets
                    .entry(canon_gd.clone())
                    .or_default();
                if entry.insert(resolved) {
                    self.total_nested_worktree_targets += 1;
                    if self.total_nested_worktree_targets > MAX_NESTED_WORKTREE_TARGETS {
                        if self.security_error.is_none() {
                            self.security_error = Some(format!(
                                "Untrusted repository config exceeds maximum safe nested core.worktree count ({MAX_NESTED_WORKTREE_TARGETS})"
                            ));
                        }
                        return;
                    }
                }
            }
        }
    }

    fn record_submodule_gitdir_target(
        &mut self,
        git_dir: &Path,
        worktree_base_dir: &Path,
        raw_val: &str,
        is_nested_submodule: bool,
    ) {
        const MAX_SUBMODULE_GITDIR_TARGETS: usize = 1_024;
        const MAX_NESTED_REL_GITDIRS: usize = 256;
        let canon_gd = if is_nested_submodule {
            Some(
                git_dir
                    .canonicalize()
                    .unwrap_or_else(|_| normalize_lexical_path(git_dir)),
            )
        } else {
            None
        };
        let base = raw_val.split('\0').next().unwrap_or(raw_val);
        for c_str in [base, trim_git_config_ws(base), base.trim_ascii()] {
            if c_str.is_empty() {
                continue;
            }
            let p = latin1_to_path_buf(c_str);
            let mut candidates: Vec<(PathBuf, PathBuf)> = Vec::new();
            if p.is_absolute() {
                candidates.push((p.clone(), p.parent().unwrap_or(git_dir).to_path_buf()));
            } else {
                if let Some(ref cgd) = canon_gd {
                    let rel_set = self
                        .nested_submodule_gitdir_rels
                        .entry(cgd.clone())
                        .or_default();
                    if rel_set.insert(p.clone()) && rel_set.len() > MAX_NESTED_REL_GITDIRS {
                        if self.security_error.is_none() {
                            self.security_error = Some(format!(
                                "Untrusted nested repository exceeds maximum safe submodule.*.gitdir count ({MAX_NESTED_REL_GITDIRS})"
                            ));
                        }
                        return;
                    }
                }
                // Git 2.56 (`extensions.submodulePathConfig`) resolves relative
                // `submodule.<name>.gitdir` paths against the repository worktree root; also
                // resolve against `git_dir` and `worktree_base_dir` as defense-in-depth.
                if let Some(ref repo_wt) = self.repo_worktree_root {
                    candidates.push((repo_wt.join(&p), repo_wt.clone()));
                }
                let gd_entry = (git_dir.join(&p), git_dir.to_path_buf());
                if !candidates.contains(&gd_entry) {
                    candidates.push(gd_entry);
                }
                let wt_entry = (worktree_base_dir.join(&p), worktree_base_dir.to_path_buf());
                if !candidates.contains(&wt_entry) {
                    candidates.push(wt_entry);
                }
            }
            for (resolved, base_dir) in candidates {
                if is_forbidden_magic_include_path(c_str, &resolved) {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository config submodule.*.gitdir '{c_str}' resolves through forbidden procfs/fd path"
                        ));
                    }
                    return;
                }
                let entry = (resolved, base_dir);
                if self.submodule_gitdir_targets_set.insert(entry.clone()) {
                    if self.submodule_gitdir_targets_set.len() > MAX_SUBMODULE_GITDIR_TARGETS {
                        if self.security_error.is_none() {
                            self.security_error = Some(format!(
                                "Untrusted repository config exceeds maximum safe submodule.*.gitdir target count ({MAX_SUBMODULE_GITDIR_TARGETS})"
                            ));
                        }
                        return;
                    }
                    self.submodule_gitdir_targets.push(entry);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_git_config_stream(
        &mut self,
        git_dir: &Path,
        worktree_base_dir: &Path,
        config_dir: &Path,
        raw_content: &str,
        include_paths: &mut Vec<(PathBuf, bool)>,
        depth: usize,
        mode: ConfigStreamMode,
        allow_repo_format: bool,
        in_include_if: bool,
    ) -> std::collections::BTreeSet<String> {
        let is_repo_local = matches!(mode, ConfigStreamMode::RepoLocal { .. });
        let is_nested_submodule = matches!(
            mode,
            ConfigStreamMode::RepoLocal {
                is_nested_submodule: true
            }
        );
        let is_gitmodules_only = mode == ConfigStreamMode::GitmodulesOnly;
        let normalized = raw_content.replace("\r\n", "\n");
        let mut chars = normalized.chars().peekable();
        let mut in_include_section = false;
        let mut cur_include_is_if = false;
        let mut in_extensions_section = false;
        let mut in_core_section = false;
        let mut in_blame_section = false;
        let mut in_mailmap_section = false;
        let mut in_diff_section = false;
        let mut in_commit_section = false;
        let mut in_format_section = false;
        let mut in_safe_section = false;
        let mut in_alias_section = false;
        let mut in_pager_section = false;
        let mut in_gc_section = false;
        let mut in_remote_section = false;
        let mut in_branch_section = false;
        let mut in_url_section = false;
        let mut in_protocol_no_sub = false;
        let mut in_submodule_section = false;
        let mut in_http_section = false;
        let mut in_http_sub: Option<(String, String)> = None;
        let mut in_hook_no_sub = false;
        let mut in_hook_known_event: Option<String> = None;
        let mut in_hook_friendly: Option<String> = None;
        let mut file_hook_with_command: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut file_hook_with_event: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut file_net_resets: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();

        while let Some(&ch) = chars.peek() {
            if self.override_budget_exceeded || self.security_error.is_some() {
                break;
            }
            // 1. Skip leading Git config whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`)
            if is_git_config_ws(ch) {
                chars.next();
                continue;
            }
            // 2. Skip unquoted `#` or `;` comments to end of line
            if ch == '#' || ch == ';' {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
                continue;
            }
            // 3. Parse `[section "subsection"]` or `[section.subsection]` header
            if ch == '[' {
                chars.next(); // consume '['
                in_include_section = false;
                cur_include_is_if = false;
                in_extensions_section = false;
                in_core_section = false;
                in_blame_section = false;
                in_mailmap_section = false;
                in_diff_section = false;
                in_commit_section = false;
                in_format_section = false;
                in_safe_section = false;
                in_alias_section = false;
                in_pager_section = false;
                in_gc_section = false;
                in_remote_section = false;
                in_branch_section = false;
                in_url_section = false;
                in_protocol_no_sub = false;
                in_submodule_section = false;
                in_http_section = false;
                in_http_sub = None;
                in_hook_no_sub = false;
                in_hook_known_event = None;
                in_hook_friendly = None;

                let mut sec_name = String::new();
                let mut sub_raw = String::new();
                let mut sub_git_header = String::new();
                let mut has_sub = false;
                let mut in_quote = false;
                let mut in_dot_sub = false;
                let mut escaped = false;

                while let Some(c) = chars.next() {
                    if in_quote {
                        if escaped {
                            if c == '\n' {
                                escaped = false;
                                continue;
                            }
                            sub_raw.push('\\');
                            sub_raw.push(c);
                            // In Git's `config.c` (`parse_section_header`), `\c` inside a
                            // quoted subsection header strips `\` and appends literal `c`
                            // (`\n` -> `'n'`, `\t` -> `'t'`, `\b` -> `'b'`).
                            sub_git_header.push(c);
                            escaped = false;
                        } else if c == '\\' {
                            escaped = true;
                        } else if c == '"' {
                            in_quote = false;
                        } else {
                            sub_raw.push(c);
                            sub_git_header.push(c);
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
                        sub_raw.push(c);
                        sub_git_header.push(c);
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

                let sec_trimmed =
                    trim_git_config_ws(sec_name.split('\0').next().unwrap_or(&sec_name));
                if (is_repo_local || is_gitmodules_only) && in_quote {
                    if self.security_error.is_none() {
                        self.security_error = Some(
                            "Untrusted repository config section header contains unclosed quote"
                                .to_string(),
                        );
                    }
                    break;
                }
                if (is_repo_local || is_gitmodules_only)
                    && has_sub
                    && (sub_raw.contains('\r')
                        || sub_raw.contains('\n')
                        || sub_raw.contains('\0')
                        || sub_git_header.contains('\r')
                        || sub_git_header.contains('\n')
                        || sub_git_header.contains('\0'))
                {
                    if self.security_error.is_none() {
                        self.security_error = Some(
                            "Untrusted repository config subsection contains forbidden CR/LF/NUL byte"
                                .to_string(),
                        );
                    }
                    break;
                }
                if is_gitmodules_only {
                    if has_sub && sec_trimmed.eq_ignore_ascii_case("submodule") {
                        let raw_ref = if in_dot_sub {
                            trim_git_config_ws(&sub_raw)
                        } else {
                            sub_raw.as_str()
                        };
                        let git_hdr_ref = if in_dot_sub {
                            trim_git_config_ws(&sub_git_header)
                        } else {
                            sub_git_header.as_str()
                        };
                        self.record_driver_section("submodule", raw_ref, git_hdr_ref, git_hdr_ref);
                    }
                    continue;
                }
                if is_repo_local && sec_trimmed.eq_ignore_ascii_case("hookcmd") {
                    if self.security_error.is_none() {
                        self.security_error = Some(
                            "Untrusted repository config defines forbidden [hookcmd] section"
                                .to_string(),
                        );
                    }
                    break;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("hook") && !has_sub {
                    in_hook_no_sub = true;
                } else if sec_trimmed.eq_ignore_ascii_case("include")
                    || sec_trimmed.eq_ignore_ascii_case("includeif")
                {
                    in_include_section = true;
                    cur_include_is_if = sec_trimmed.eq_ignore_ascii_case("includeif");
                } else if is_repo_local
                    && allow_repo_format
                    && depth == 0
                    && sec_trimmed.eq_ignore_ascii_case("extensions")
                    && !has_sub
                {
                    in_extensions_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("core") && !has_sub {
                    in_core_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("blame") && !has_sub {
                    in_blame_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("mailmap") && !has_sub {
                    in_mailmap_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("diff") && !has_sub {
                    in_diff_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("commit") && !has_sub {
                    in_commit_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("format") && !has_sub {
                    in_format_section = true;
                } else if mode == ConfigStreamMode::GlobalOrSystem
                    && sec_trimmed.eq_ignore_ascii_case("safe")
                    && !has_sub
                {
                    in_safe_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("alias") && !has_sub {
                    in_alias_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("pager") && !has_sub {
                    in_pager_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("gc") && !has_sub {
                    in_gc_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("http") && !has_sub {
                    in_http_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("url") && !has_sub {
                    in_url_section = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("protocol") && !has_sub
                {
                    in_protocol_no_sub = true;
                } else if is_repo_local && sec_trimmed.eq_ignore_ascii_case("submodule") && !has_sub
                {
                    in_submodule_section = true;
                } else if has_sub {
                    let raw_ref = if in_dot_sub {
                        trim_git_config_ws(&sub_raw)
                    } else {
                        sub_raw.as_str()
                    };
                    let git_hdr_ref = if in_dot_sub {
                        trim_git_config_ws(&sub_git_header)
                    } else {
                        sub_git_header.as_str()
                    };
                    if is_repo_local && sec_trimmed.eq_ignore_ascii_case("hook") {
                        if raw_ref.is_empty()
                            || git_hdr_ref.is_empty()
                            || is_known_git_hook_event(raw_ref)
                            || is_known_git_hook_event(git_hdr_ref)
                        {
                            in_hook_known_event = Some(git_hdr_ref.to_string());
                        } else {
                            // Git lowercases legacy `[hook.<Name>]` dot-subsections to match
                            // `[hook "<name>"]`.
                            let hook_key = if in_dot_sub {
                                git_hdr_ref.to_ascii_lowercase()
                            } else {
                                git_hdr_ref.to_string()
                            };
                            in_hook_friendly = Some(hook_key);
                            self.record_driver_section(
                                sec_trimmed,
                                raw_ref,
                                git_hdr_ref,
                                git_hdr_ref,
                            );
                        }
                    } else if is_repo_local {
                        if sec_trimmed.eq_ignore_ascii_case("remote") {
                            in_remote_section = true;
                        } else if sec_trimmed.eq_ignore_ascii_case("branch") {
                            in_branch_section = true;
                        } else if sec_trimmed.eq_ignore_ascii_case("url") {
                            in_url_section = true;
                        } else if sec_trimmed.eq_ignore_ascii_case("submodule") {
                            in_submodule_section = true;
                        } else if sec_trimmed.eq_ignore_ascii_case("http") {
                            in_http_sub = Some((raw_ref.to_string(), git_hdr_ref.to_string()));
                        }
                        self.record_driver_section(sec_trimmed, raw_ref, git_hdr_ref, git_hdr_ref);
                    } else {
                        self.record_global_driver_section(
                            sec_trimmed,
                            raw_ref,
                            git_hdr_ref,
                            git_hdr_ref,
                        );
                    }
                }
                continue;
            }

            // 4. Parse `key = value` (or valueless boolean `key`) up to unquoted `\n`, `#`, or `;`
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

            // Mirror `config.c:parse_value()`:
            // - Unquoted whitespace is deferred (`pending_spaces`) and only emitted if followed
            //   by a subsequent character or quote, whereas spaces inside `"..."` or escaped via
            //   `\ ` are preserved immediately.
            // - `[` is NOT a delimiter in `parse_value()` (e.g. `dummy = [core]` assigns `"[core]"`).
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
                if is_gitmodules_only && in_quote {
                    if self.security_error.is_none() {
                        self.security_error = Some(
                            "Untrusted repository .gitmodules value contains unclosed quote"
                                .to_string(),
                        );
                    }
                    break;
                }
            }
            if is_gitmodules_only {
                continue;
            }

            let key = trim_git_config_ws(key_buf.split('\0').next().unwrap_or(&key_buf));
            let val_trimmed = trim_git_config_ws(&val_buf);
            if in_include_section && key.eq_ignore_ascii_case("path") && !val_buf.is_empty() {
                let mut inline_includes = Vec::new();
                push_resolved_include_paths(
                    git_dir,
                    config_dir,
                    &val_buf,
                    &mut inline_includes,
                    is_repo_local,
                    &mut self.security_error,
                );
                let child_in_if = in_include_if || cur_include_is_if;
                for inc in inline_includes {
                    if is_repo_local {
                        const MAX_INCLUDE_RESOLUTIONS: usize = 1_024;
                        self.total_include_resolutions += 1;
                        if self.total_include_resolutions > MAX_INCLUDE_RESOLUTIONS {
                            if self.security_error.is_none() {
                                self.security_error = Some(format!(
                                    "Untrusted repository config exceeds maximum safe [include] count ({MAX_INCLUDE_RESOLUTIONS})"
                                ));
                            }
                            break;
                        }
                        let inc_dir = inc.parent().unwrap_or(git_dir);
                        let inc_key = (
                            inc_dir
                                .canonicalize()
                                .unwrap_or_else(|_| normalize_lexical_path(inc_dir)),
                            inc.canonicalize()
                                .unwrap_or_else(|_| normalize_lexical_path(&inc)),
                        );
                        include_paths.push((inc_key.0, false));
                        include_paths.push((inc_key.1, true));
                        let child_resets = self.collect_config_with_includes(
                            git_dir,
                            worktree_base_dir,
                            &inc,
                            depth + 1,
                            false,
                            child_in_if,
                            is_nested_submodule,
                        );
                        for cleared in child_resets {
                            file_hook_with_event.remove(&cleared);
                            file_net_resets.insert(cleared);
                        }
                    } else {
                        self.collect_global_drivers_with_includes(&inc, depth + 1, child_in_if);
                    }
                }
            } else if in_core_section && key.eq_ignore_ascii_case("worktree") {
                if is_nested_submodule {
                    self.record_nested_worktree_target(git_dir, worktree_base_dir, &val_buf);
                } else {
                    self.record_core_worktree_target(worktree_base_dir, &val_buf);
                }
            } else if in_core_section
                && allow_repo_format
                && !is_nested_submodule
                && depth == 0
                && key.eq_ignore_ascii_case("repositoryformatversion")
            {
                if let Ok(v) = val_trimmed.parse::<u32>() {
                    self.repo_format_version = Some(v);
                }
            } else if in_core_section && key.eq_ignore_ascii_case("excludesfile") {
                self.local_path_override_flags |= LOCAL_EXCLUDES_FILE;
            } else if in_blame_section && key.eq_ignore_ascii_case("ignorerevsfile") {
                self.local_path_override_flags |= LOCAL_BLAME_IGNORE_REVS_FILE;
            } else if in_mailmap_section && key.eq_ignore_ascii_case("file") {
                self.local_path_override_flags |= LOCAL_MAILMAP_FILE;
            } else if in_diff_section && key.eq_ignore_ascii_case("orderfile") {
                self.local_path_override_flags |= LOCAL_DIFF_ORDER_FILE;
            } else if in_commit_section && key.eq_ignore_ascii_case("template") {
                self.local_path_override_flags |= LOCAL_COMMIT_TEMPLATE;
            } else if in_format_section && key.eq_ignore_ascii_case("signaturefile") {
                self.local_path_override_flags |= LOCAL_FORMAT_SIGNATURE_FILE;
            } else if in_safe_section && !in_include_if && key.eq_ignore_ascii_case("directory") {
                let sd = val_buf.split('\0').next().unwrap_or(&val_buf);
                if sd.is_empty() {
                    self.user_safe_directories.clear();
                } else if self.user_safe_directories.len() < 256
                    && !sd.contains('\n')
                    && !sd.contains('\r')
                {
                    self.user_safe_directories.push(sd.to_string());
                }
            } else if in_extensions_section
                && !is_nested_submodule
                && key.eq_ignore_ascii_case("objectformat")
            {
                if val_trimmed.eq_ignore_ascii_case("sha256") {
                    self.is_sha256 = true;
                } else if val_trimmed.eq_ignore_ascii_case("sha1") {
                    self.is_sha256 = false;
                }
            } else if in_gc_section && key.eq_ignore_ascii_case("recentobjectshook") {
                if self.security_error.is_none() {
                    self.security_error = Some(
                        "Untrusted repository config defines un-neutralizable multi-valued gc.recentObjectsHook"
                            .to_string(),
                    );
                }
                break;
            } else if (in_remote_section
                && (key.eq_ignore_ascii_case("uploadpack")
                    || key.eq_ignore_ascii_case("receivepack")))
                || (in_url_section
                    && (key.eq_ignore_ascii_case("insteadof")
                        || key.eq_ignore_ascii_case("pushinsteadof")))
                || (in_protocol_no_sub && key.eq_ignore_ascii_case("allow"))
            {
                self.local_path_override_flags |= LOCAL_REMOTE_PACK_COMMAND;
            } else if (in_branch_section && key.eq_ignore_ascii_case("merge"))
                || (in_remote_section
                    && (key.eq_ignore_ascii_case("fetch") || key.eq_ignore_ascii_case("push")))
            {
                self.record_config_ref_target(val_buf.clone());
            } else if in_submodule_section && key.eq_ignore_ascii_case("gitdir") {
                self.record_submodule_gitdir_target(
                    git_dir,
                    worktree_base_dir,
                    &val_buf,
                    is_nested_submodule,
                );
            } else if in_http_section && key.eq_ignore_ascii_case("sslverify") {
                self.local_path_override_flags |= LOCAL_HTTP_SSL_VERIFY;
            } else if let Some((ref raw_url, ref hdr_url)) = in_http_sub
                && key.eq_ignore_ascii_case("sslverify")
            {
                self.record_http_ssl_verify_sub(raw_url, hdr_url);
            } else if in_hook_no_sub
                && (key.eq_ignore_ascii_case("command") || key.eq_ignore_ascii_case("event"))
            {
                if self.security_error.is_none() {
                    self.security_error = Some(
                        "Untrusted repository config defines command/event under subsectionless [hook] section"
                            .to_string(),
                    );
                }
                break;
            } else if let Some(ref ev_name) = in_hook_known_event {
                if key.eq_ignore_ascii_case("command") {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository config defines un-neutralizable [hook \"{ev_name}\"] command"
                        ));
                    }
                    break;
                }
            } else if let Some(ref friendly) = in_hook_friendly {
                if key.eq_ignore_ascii_case("command") {
                    if in_include_if {
                        file_hook_with_command.insert(friendly.clone());
                    } else {
                        self.hook_friendly_with_command.insert(friendly.clone());
                    }
                } else if key.eq_ignore_ascii_case("event") {
                    let ev =
                        trim_git_config_ws(val_trimmed.split('\0').next().unwrap_or(val_trimmed));
                    if ev.is_empty() {
                        // A conditional or unconditional `event = ""` reset can clear a prior
                        // event at runtime, so clear unconditionally (fail-closed) and promote
                        // any previously `includeIf`-satisfied command hook to unsatisfied.
                        file_hook_with_event.remove(friendly);
                        file_net_resets.insert(friendly.clone());
                        self.hook_friendly_with_event.remove(friendly);
                        if self.hook_friendly_if_satisfied.remove(friendly) {
                            self.hook_friendly_with_command.insert(friendly.clone());
                        }
                    } else {
                        file_hook_with_event.insert(friendly.clone());
                        file_net_resets.remove(friendly);
                        if !in_include_if {
                            self.hook_friendly_with_event.insert(friendly.clone());
                        }
                        if ev
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                            && !self.check_override_budget()
                        {
                            self.hook_events.insert(ev.to_ascii_lowercase());
                        }
                    }
                }
            } else if in_alias_section
                && key.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !self.check_override_budget()
            {
                self.alias_keys.insert(key.to_ascii_lowercase());
            } else if in_pager_section
                && key.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                && !self.check_override_budget()
            {
                self.pager_keys.insert(key.to_ascii_lowercase());
            }
        }
        for name in file_hook_with_command {
            if file_hook_with_event.contains(&name) {
                self.hook_friendly_if_satisfied.insert(name);
            } else {
                self.hook_friendly_with_command.insert(name);
            }
        }
        file_net_resets
    }

    fn record_http_ssl_verify_sub(&mut self, sub_raw: &str, sub_git_header: &str) {
        if self.check_override_budget() {
            return;
        }
        if sub_raw.is_empty() && sub_git_header.is_empty() {
            self.http_ssl_verify_urls.insert(String::new());
            return;
        }
        for base_candidate in [sub_raw, sub_git_header] {
            let c_str = base_candidate.split('\0').next().unwrap_or(base_candidate);
            for candidate in [c_str, base_candidate] {
                if !candidate.is_empty()
                    && !candidate.contains('\n')
                    && !candidate.contains('\r')
                    && !candidate.contains('\0')
                {
                    self.http_ssl_verify_urls.insert(candidate.to_string());
                    self.http_ssl_verify_urls
                        .insert(candidate.to_ascii_lowercase());
                }
            }
        }
    }

    /// Parses raw `.gitmodules` bytes (from the worktree, index `:0:.gitmodules`, or
    /// `HEAD:.gitmodules`) using the C-compatible `config.c` stream lexer AND `gix-config`
    /// fallback to harvest all `[submodule "<name>"]` subsections.
    fn scan_gitmodules_bytes(&mut self, raw_bytes: &[u8], source_label: &str) {
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        if raw_bytes.contains(&0) {
            if self.security_error.is_none() {
                self.security_error = Some(format!(
                    "Untrusted repository .gitmodules '{source_label}' contains forbidden NUL byte"
                ));
            }
            return;
        }
        let raw_content = bytes_to_latin1(raw_bytes);
        let dummy_dir = Path::new(".");
        let mut ignored_includes = Vec::new();
        let _ = self.scan_git_config_stream(
            dummy_dir,
            dummy_dir,
            dummy_dir,
            &raw_content,
            &mut ignored_includes,
            0,
            ConfigStreamMode::GitmodulesOnly,
            false,
            false,
        );
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        if let Ok(file) = gix::config::File::try_from(gix::bstr::BStr::new(raw_bytes)) {
            for section in file.sections() {
                let header = section.header();
                if header.name().eq_ignore_ascii_case(b"submodule")
                    && let Some(sub) = header.subsection_name()
                {
                    if sub.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0) {
                        if self.security_error.is_none() {
                            self.security_error = Some(
                                "Untrusted repository .gitmodules subsection contains forbidden CR/LF/NUL byte"
                                    .to_string(),
                            );
                        }
                        return;
                    }
                    let sub_str = bytes_to_latin1_raw(sub.as_ref());
                    if !sub_str.is_empty() {
                        self.record_driver_section("submodule", &sub_str, &sub_str, &sub_str);
                    }
                }
            }
        }
    }

    /// Scans a worktree `.gitmodules` file to harvest `[submodule "<name>"]` subsections so
    /// `submodule.<name>.ignore=all` and `submodule.<name>.update=none` neutralize submodule
    /// recursion even when `.gitmodules` overrides `diff.ignoreSubmodules`.
    fn scan_gitmodules_file(&mut self, path: &Path) {
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        self.record_watched_pre_read(path.to_path_buf());
        let raw_bytes = match read_raw_bytes_checked(path) {
            ConfigReadOutcome::Bytes(b) => b,
            ConfigReadOutcome::SecurityViolation(msg) => {
                if self.security_error.is_none() {
                    self.security_error = Some(msg);
                }
                return;
            }
            ConfigReadOutcome::MissingOrSkipped => return,
        };
        let label = path.display().to_string();
        self.scan_gitmodules_bytes(&raw_bytes, &label);
    }

    /// Scans a nested submodule or embedded-gitlink `.git` directory or gitfile so every
    /// submodule-local driver (`filter.*`, `diff.*`, `merge.*`, `hook.*`, `info/attributes`)
    /// is neutralized in `GIT_CONFIG_COUNT` (which Git propagates into submodule child processes).
    fn scan_nested_git_entry(&mut self, dot_git: &Path, sub_wt: &Path, depth: usize) {
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        if depth > 8 {
            self.security_error = Some(
                "Untrusted repository exceeds maximum safe nested submodule depth (8)".to_string(),
            );
            return;
        }
        self.record_watched_pre_read(dot_git.to_path_buf());
        if dot_git.symlink_metadata().is_err() {
            return;
        }
        if is_forbidden_magic_include_path("", dot_git) {
            if self.security_error.is_none() {
                self.security_error = Some(format!(
                    "Untrusted nested submodule .git entry '{}' resolves through forbidden procfs/fd path",
                    dot_git.display()
                ));
            }
            return;
        }

        let mut git_dirs_to_scan: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
        if dot_git.is_dir() {
            let common = resolve_commondir(
                dot_git,
                &mut self.security_error,
                &mut self.watched_files,
                &mut self.pre_read_fingerprints,
            );
            let effective_common = if dot_git.join("commondir").symlink_metadata().is_ok() {
                common.authoritative.clone()
            } else {
                Some(dot_git.to_path_buf())
            };
            for c in common.scan_dirs {
                git_dirs_to_scan.push((c.clone(), Some(c)));
            }
            git_dirs_to_scan.push((dot_git.to_path_buf(), effective_common));
        } else {
            let gf = resolve_gitfile(
                dot_git,
                sub_wt,
                &mut self.security_error,
                &mut self.watched_files,
                &mut self.pre_read_fingerprints,
            );
            for target_dir in gf.scan_dirs {
                let common = resolve_commondir(
                    &target_dir,
                    &mut self.security_error,
                    &mut self.watched_files,
                    &mut self.pre_read_fingerprints,
                );
                let effective_common = if target_dir.join("commondir").symlink_metadata().is_ok() {
                    common.authoritative.clone()
                } else {
                    Some(target_dir.clone())
                };
                for c in common.scan_dirs {
                    git_dirs_to_scan.push((c.clone(), Some(c)));
                }
                git_dirs_to_scan.push((target_dir, effective_common));
            }
        }

        for (raw_gd, common_for_gd) in git_dirs_to_scan {
            if self.override_budget_exceeded || self.security_error.is_some() {
                break;
            }
            for gd in expand_with_precomposed_paths(&[raw_gd]) {
                if self.override_budget_exceeded || self.security_error.is_some() {
                    break;
                }
                let canon = gd
                    .canonicalize()
                    .unwrap_or_else(|_| normalize_lexical_path(&gd));
                if self.visited_nested_git_dirs.insert(canon.clone()) {
                    self.scan_git_dir(&gd, sub_wt, false, true);
                    self.scan_modules_dir(&gd.join("modules"), depth + 1);
                }
                if let Some(ref auth_common) = common_for_gd {
                    let common_canon = auth_common
                        .canonicalize()
                        .unwrap_or_else(|_| normalize_lexical_path(auth_common));
                    let mut candidate_wts = vec![sub_wt.to_path_buf()];
                    for key_canon in [&canon, &common_canon] {
                        if let Some(nested_wts) = self.nested_worktree_targets.get(key_canon) {
                            for wt in nested_wts {
                                if !candidate_wts.contains(wt) {
                                    candidate_wts.push(wt.clone());
                                }
                            }
                        }
                    }
                    let mut new_wts = Vec::new();
                    for wt in candidate_wts {
                        let wt_canon = wt
                            .canonicalize()
                            .unwrap_or_else(|_| normalize_lexical_path(&wt));
                        if self
                            .visited_nested_gitdir_worktrees
                            .insert((canon.clone(), wt_canon))
                        {
                            // Watch `<wt>/.gitmodules` unconditionally (even if absent) so creating
                            // one later invalidates `PLAN_CACHE`.
                            self.scan_gitmodules_file(&wt.join(".gitmodules"));
                            self.resolve_nested_submodule_gitdirs_for_wt(
                                &canon,
                                &common_canon,
                                &wt,
                            );
                            new_wts.push(wt);
                        }
                    }
                    if !new_wts.is_empty() {
                        self.scan_index_and_head_submodules(&gd, auth_common, &new_wts, depth + 1);
                    }
                }
            }
        }

        if !self.override_budget_exceeded && self.security_error.is_none() {
            self.scan_gitmodules_file(&sub_wt.join(".gitmodules"));
        }
    }

    /// Resolves any relative `submodule.<gc>.gitdir` paths recorded under `canon` / `common_canon`
    /// against a newly discovered submodule worktree `wt` and enqueues them for scanning.
    fn resolve_nested_submodule_gitdirs_for_wt(
        &mut self,
        canon: &Path,
        common_canon: &Path,
        wt: &Path,
    ) {
        let mut rel_sub_gitdirs = Vec::new();
        for key_canon in [canon, common_canon] {
            if let Some(rels) = self.nested_submodule_gitdir_rels.get(key_canon) {
                for rel in rels {
                    rel_sub_gitdirs.push(rel.clone());
                }
            }
        }
        for rel in rel_sub_gitdirs {
            let resolved = wt.join(&rel);
            if is_forbidden_magic_include_path("", &resolved) {
                if self.security_error.is_none() {
                    self.security_error = Some(format!(
                        "Untrusted nested submodule.*.gitdir '{}' resolves through forbidden procfs/fd path",
                        resolved.display()
                    ));
                }
                break;
            }
            let entry = (resolved, wt.to_path_buf());
            if self.submodule_gitdir_targets_set.insert(entry.clone()) {
                if self.submodule_gitdir_targets_set.len() > 1_024 {
                    if self.security_error.is_none() {
                        self.security_error = Some(
                            "Untrusted repository exceeds maximum safe submodule.*.gitdir target count (1024)"
                                .to_string(),
                        );
                    }
                    break;
                }
                self.submodule_gitdir_targets.push(entry);
            }
        }
    }

    /// Walks `<git_dir>/modules/**` to discover and scan every submodule metadata directory
    /// stored under `.git/modules/`. Fails closed if `modules/` exceeds 256 directories or
    /// depth 16, or traverses a forbidden procfs/fd symlink.
    fn scan_modules_dir(&mut self, modules_dir: &Path, depth: usize) {
        const MAX_MODULES_ENTRIES: usize = 8_192;
        const MAX_MODULE_PROBE_ENTRIES: usize = 8_192;
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        if depth > 8 {
            self.security_error = Some(
                "Untrusted repository exceeds maximum safe nested submodule depth (8)".to_string(),
            );
            return;
        }
        self.record_watched_pre_read(modules_dir.to_path_buf());
        if modules_dir.symlink_metadata().is_err() {
            return;
        }
        if is_forbidden_magic_include_path("", modules_dir) {
            if self.security_error.is_none() {
                self.security_error = Some(format!(
                    "Untrusted repository modules directory '{}' resolves through forbidden procfs/fd path",
                    modules_dir.display()
                ));
            }
            return;
        }
        if !modules_dir.is_dir() {
            return;
        }

        let is_git_metadata_dir = |p: &Path| -> bool {
            p.join("config").symlink_metadata().is_ok()
                || p.join("config.worktree").symlink_metadata().is_ok()
                || p.join("HEAD").symlink_metadata().is_ok()
                || p.join("info").join("attributes").symlink_metadata().is_ok()
        };
        let dir_has_subdir_or_symlink = |p: &Path| -> bool {
            let Ok(entries) = std::fs::read_dir(p) else {
                return true;
            };
            for entry_res in entries {
                let Ok(entry) = entry_res else {
                    return true;
                };
                let child = entry.path();
                if child
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_type().is_symlink() || m.file_type().is_dir())
                {
                    return true;
                }
            }
            false
        };

        let mut outer_visited: std::collections::HashSet<DirVisitKey> =
            std::collections::HashSet::new();
        if let Some(k) = dir_visit_key(modules_dir) {
            outer_visited.insert(k);
        }
        let mut queue = std::collections::VecDeque::new();
        queue.push_back((modules_dir.to_path_buf(), 0usize, false));
        let mut visited_dirs = 0usize;
        let mut outer_entries_seen = 0usize;
        while let Some((dir, rel_depth, parent_is_validated_gitdir)) = queue.pop_front() {
            if self.override_budget_exceeded || self.security_error.is_some() {
                break;
            }
            if rel_depth > 16 || visited_dirs >= 256 {
                if self.security_error.is_none() {
                    self.security_error = Some(
                        "Untrusted repository .git/modules exceeds maximum safe directory/depth limit"
                            .to_string(),
                    );
                }
                break;
            }
            visited_dirs += 1;

            let is_git_subdir = dir != modules_dir && is_git_metadata_dir(&dir);
            let mut is_validated_module_gitdir = false;
            if is_git_subdir {
                let common = resolve_commondir(
                    &dir,
                    &mut self.security_error,
                    &mut self.watched_files,
                    &mut self.pre_read_fingerprints,
                );
                is_validated_module_gitdir = is_valid_git_dir(
                    &dir,
                    &common,
                    &mut self.security_error,
                    &mut self.watched_files,
                    &mut self.pre_read_fingerprints,
                );
                let canon = dir
                    .canonicalize()
                    .unwrap_or_else(|_| normalize_lexical_path(&dir));
                let effective_common = if dir.join("commondir").symlink_metadata().is_ok() {
                    common.authoritative.clone()
                } else {
                    Some(dir.clone())
                };
                if self.visited_nested_git_dirs.insert(canon.clone()) {
                    for c in common.scan_dirs {
                        let c_canon = c
                            .canonicalize()
                            .unwrap_or_else(|_| normalize_lexical_path(&c));
                        if self.visited_nested_git_dirs.insert(c_canon) {
                            self.scan_git_dir(&c, &dir, false, true);
                        }
                    }
                    self.scan_git_dir(&dir, &dir, false, true);
                }
                if let Some(ref auth_common) = effective_common {
                    let common_canon = auth_common
                        .canonicalize()
                        .unwrap_or_else(|_| normalize_lexical_path(auth_common));
                    let mut candidate_wts = Vec::new();
                    for key_canon in [&canon, &common_canon] {
                        if let Some(nested_wts) = self.nested_worktree_targets.get(key_canon) {
                            for wt in nested_wts {
                                if !candidate_wts.contains(wt) {
                                    candidate_wts.push(wt.clone());
                                }
                            }
                        }
                    }
                    if candidate_wts.is_empty() {
                        candidate_wts.push(dir.clone());
                    }
                    let mut new_wts = Vec::new();
                    for wt in candidate_wts {
                        let wt_canon = wt
                            .canonicalize()
                            .unwrap_or_else(|_| normalize_lexical_path(&wt));
                        if self
                            .visited_nested_gitdir_worktrees
                            .insert((canon.clone(), wt_canon))
                        {
                            self.scan_gitmodules_file(&wt.join(".gitmodules"));
                            self.resolve_nested_submodule_gitdirs_for_wt(
                                &canon,
                                &common_canon,
                                &wt,
                            );
                            new_wts.push(wt);
                        }
                    }
                    if !new_wts.is_empty() {
                        self.scan_index_and_head_submodules(&dir, auth_common, &new_wts, depth + 1);
                    }
                }
            }

            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(err) => {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Failed to inspect repository modules directory '{}': {err}",
                            dir.display()
                        ));
                    }
                    return;
                }
            };
            let mut subdirs = Vec::new();
            let dir_is_validated_objects =
                parent_is_validated_gitdir && dir.file_name().is_some_and(|n| n == "objects");
            for entry_res in entries {
                outer_entries_seen += 1;
                if outer_entries_seen > MAX_MODULES_ENTRIES {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository .git/modules exceeds maximum safe entry count ({MAX_MODULES_ENTRIES})"
                        ));
                    }
                    return;
                }
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(err) => {
                        if self.security_error.is_none() {
                            self.security_error = Some(format!(
                                "Failed to read modules directory entry under '{}': {err}",
                                dir.display()
                            ));
                        }
                        return;
                    }
                };
                let name = entry.file_name();
                let path = entry.path();
                if path
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_type().is_symlink())
                    && is_forbidden_magic_include_path("", &path)
                {
                    if self.security_error.is_none() {
                        self.security_error = Some(format!(
                            "Untrusted repository modules entry '{}' resolves through forbidden procfs/fd path",
                            path.display()
                        ));
                    }
                    return;
                }
                if !path.is_dir() {
                    continue;
                }
                // Inside a validated module gitdir's `objects/` directory, skip standard loose-object
                // 2-hex-digit fanout dirs (`00`..`ff`), `pack`, and `info` ONLY when they hold no
                // Git metadata AND contain no subdirectories or symlinks (closing 2-level nested
                // submodules like `.git/modules/foo/objects/00/evil`).
                if dir_is_validated_objects {
                    let is_std_objects_child = name.to_str().is_some_and(|s| {
                        s == "pack"
                            || s == "info"
                            || (s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    });
                    if is_std_objects_child
                        && !is_git_metadata_dir(&path)
                        && !dir_has_subdir_or_symlink(&path)
                    {
                        continue;
                    }
                }
                // Inside a validated module gitdir, skip flat metadata directories (`hooks`,
                // `reftable`, `info`, `branches`) ONLY when they contain no Git metadata and no
                // subdirectories/symlinks. For `refs` and `logs` (which legitimately have branch
                // subdirs), run a dedicated bounded probe that enqueues any nested gitdir without
                // penalizing the 256-module budget for normal branch hierarchies.
                if is_validated_module_gitdir {
                    match name.to_str() {
                        Some("hooks" | "reftable" | "info" | "branches")
                            if !is_git_metadata_dir(&path) && !dir_has_subdir_or_symlink(&path) =>
                        {
                            continue;
                        }
                        Some("refs" | "logs") if !is_git_metadata_dir(&path) => {
                            let mut probe_visited: std::collections::HashSet<DirVisitKey> =
                                std::collections::HashSet::new();
                            if let Some(k) = dir_visit_key(&path) {
                                probe_visited.insert(k);
                            }
                            let mut probe_q = std::collections::VecDeque::new();
                            probe_q.push_back((path.clone(), 0usize));
                            let mut probed = 0usize;
                            let mut probe_entries_seen = 0usize;
                            while let Some((pdir, pdepth)) = probe_q.pop_front() {
                                if pdepth > 16 || probed >= 4_096 {
                                    if self.security_error.is_none() {
                                        self.security_error = Some(
                                            "Untrusted repository .git/modules refs/logs exceeds maximum safe directory/depth limit"
                                                .to_string(),
                                        );
                                    }
                                    return;
                                }
                                probed += 1;
                                let pentries = match std::fs::read_dir(&pdir) {
                                    Ok(pe) => pe,
                                    Err(err) => {
                                        if self.security_error.is_none() {
                                            self.security_error = Some(format!(
                                                "Failed to inspect modules refs/logs directory '{}': {err}",
                                                pdir.display()
                                            ));
                                        }
                                        return;
                                    }
                                };
                                for pe_res in pentries {
                                    probe_entries_seen += 1;
                                    if probe_entries_seen > MAX_MODULE_PROBE_ENTRIES {
                                        if self.security_error.is_none() {
                                            self.security_error = Some(format!(
                                                "Untrusted repository .git/modules refs/logs exceeds maximum safe entry count ({MAX_MODULE_PROBE_ENTRIES})"
                                            ));
                                        }
                                        return;
                                    }
                                    let pe = match pe_res {
                                        Ok(e) => e,
                                        Err(err) => {
                                            if self.security_error.is_none() {
                                                self.security_error = Some(format!(
                                                    "Failed to read modules refs/logs entry under '{}': {err}",
                                                    pdir.display()
                                                ));
                                            }
                                            return;
                                        }
                                    };
                                    let pp = pe.path();
                                    if pp
                                        .symlink_metadata()
                                        .is_ok_and(|m| m.file_type().is_symlink())
                                        && is_forbidden_magic_include_path("", &pp)
                                    {
                                        if self.security_error.is_none() {
                                            self.security_error = Some(format!(
                                                "Untrusted repository modules entry '{}' resolves through forbidden procfs/fd path",
                                                pp.display()
                                            ));
                                        }
                                        return;
                                    }
                                    if pp.is_dir() {
                                        if is_git_metadata_dir(&pp) {
                                            subdirs.push(pp);
                                        } else if let Some(k) = dir_visit_key(&pp)
                                            && probe_visited.insert(k)
                                        {
                                            probe_q.push_back((pp, pdepth + 1));
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        _ => {}
                    }
                }
                subdirs.push(path);
            }
            subdirs.sort();
            for subdir in subdirs {
                if let Some(k) = dir_visit_key(&subdir)
                    && outer_visited.insert(k)
                {
                    queue.push_back((subdir, rel_depth + 1, is_validated_module_gitdir));
                }
            }
        }
    }

    /// Recursively collects `160000` (`Commit`) gitlink entries from a `gix` tree object without
    /// trusting `.git/index`'s unverified `TREE` cache-tree extension, validating every loose
    /// tree object non-blockingly before opening it.
    #[allow(clippy::too_many_arguments)]
    fn collect_gitlinks_from_gix_tree(
        &mut self,
        repo: &gix::Repository,
        tree_id: gix::ObjectId,
        obj_dirs: &[PathBuf],
        prefix: &[u8],
        out: &mut std::collections::BTreeSet<Vec<u8>>,
        visited_trees: &mut usize,
        tree_depth: usize,
    ) {
        const MAX_SCAN_TREES: usize = 65_536;
        const MAX_DISCOVERED_GITLINKS: usize = 4_096;
        const MAX_TREE_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        if tree_depth > 64 || *visited_trees >= MAX_SCAN_TREES {
            if self.security_error.is_none() {
                self.security_error = Some(
                    "Untrusted repository tree exceeds maximum safe submodule scan depth/budget"
                        .to_string(),
                );
            }
            return;
        }
        *visited_trees += 1;
        if let Err(msg) = verify_loose_object_nonblocking(obj_dirs, tree_id) {
            if self.security_error.is_none() {
                self.security_error = Some(msg);
            }
            return;
        }
        match repo.find_header(tree_id) {
            Ok(hdr) if hdr.size() > MAX_TREE_OBJECT_BYTES => {
                if self.security_error.is_none() {
                    self.security_error = Some(format!(
                        "Repository tree object exceeds maximum safe size ({MAX_TREE_OBJECT_BYTES} bytes)"
                    ));
                }
                return;
            }
            Ok(_) => {}
            Err(_) => {
                if self.security_error.is_none() {
                    self.security_error = Some(
                        "Failed to inspect repository tree header while scanning for nested gitlinks"
                            .to_string(),
                    );
                }
                return;
            }
        }
        let Ok(tree) = repo.find_tree(tree_id) else {
            if self.security_error.is_none() {
                self.security_error = Some(
                    "Failed to inspect repository tree while scanning for nested gitlinks"
                        .to_string(),
                );
            }
            return;
        };
        for entry_res in tree.iter() {
            let Ok(entry) = entry_res else {
                if self.security_error.is_none() {
                    self.security_error = Some(
                        "Untrusted repository tree contains malformed entry while scanning for gitlinks"
                            .to_string(),
                    );
                }
                return;
            };
            let kind = entry.mode().kind();
            if kind != gix::object::tree::EntryKind::Commit
                && kind != gix::object::tree::EntryKind::Tree
            {
                continue;
            }
            let name: &[u8] = entry.filename().as_ref();
            let mut full =
                Vec::with_capacity(prefix.len() + usize::from(!prefix.is_empty()) + name.len());
            if !prefix.is_empty() {
                full.extend_from_slice(prefix);
                full.push(b'/');
            }
            full.extend_from_slice(name);
            if kind == gix::object::tree::EntryKind::Commit {
                if out.insert(full) {
                    self.total_gitlinks_discovered += 1;
                    if out.len() > MAX_DISCOVERED_GITLINKS
                        || self.total_gitlinks_discovered > MAX_DISCOVERED_GITLINKS
                    {
                        self.security_error = Some(format!(
                            "Untrusted repository exceeds maximum safe gitlink count ({MAX_DISCOVERED_GITLINKS})"
                        ));
                        return;
                    }
                }
            } else {
                self.collect_gitlinks_from_gix_tree(
                    repo,
                    entry.object_id(),
                    obj_dirs,
                    &full,
                    out,
                    visited_trees,
                    tree_depth + 1,
                );
            }
        }
    }

    /// Builds a locked, read-only Git plumbing command scoped strictly to `git_dir`/`common_dir`
    /// with global/system configs disabled, replace objects disabled, no network protocols,
    /// relative `PATH` segments removed, user `safe.directory` entries forwarded, and every known
    /// safety key plus already-discovered drivers neutralized via `GIT_CONFIG_COUNT`.
    fn build_locked_probe_git_command(
        &self,
        git_bin: &std::ffi::OsStr,
        git_dir: &Path,
        common_dir: &Path,
        wt_root: Option<&Path>,
    ) -> Result<std::process::Command> {
        let mut cmd = std::process::Command::new(git_bin);
        clear_inherited_git_config_env(&mut cmd);
        sanitize_path_env(&mut cmd);
        cmd.env("GIT_DIR", git_dir)
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .env_remove("GIT_NAMESPACE")
            .env_remove("GIT_REPLACE_REF_BASE")
            .env_remove("GIT_CONFIG_SYSTEM")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_LITERAL_PATHSPECS", "1")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_PROTOCOL_FROM_USER", "0")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_PAGER", "cat")
            .env("GIT_PROXY_COMMAND", "/bin/false")
            .env("GIT_EDITOR", "/bin/false")
            .stderr(std::process::Stdio::null());
        if common_dir != git_dir {
            cmd.env("GIT_COMMON_DIR", common_dir);
        }
        if let Some(wt) = wt_root {
            cmd.env("GIT_WORK_TREE", wt);
            if wt.is_dir() {
                cmd.current_dir(wt);
            }
        }
        let mut pairs: Vec<(String, String)> = vec![
            ("core.fsmonitor".to_string(), "false".to_string()),
            ("core.hooksPath".to_string(), "/dev/null".to_string()),
            ("core.attributesFile".to_string(), "/dev/null".to_string()),
            ("core.useReplaceRefs".to_string(), "false".to_string()),
            ("index.threads".to_string(), "1".to_string()),
            ("grep.threads".to_string(), "1".to_string()),
            ("grep.fallbackToNoIndex".to_string(), "false".to_string()),
            ("mailmap.blob".to_string(), String::new()),
            ("diff.renameLimit".to_string(), "1000".to_string()),
            ("status.renameLimit".to_string(), "1000".to_string()),
            ("merge.renameLimit".to_string(), "1000".to_string()),
            ("checkout.workers".to_string(), "1".to_string()),
            (
                "core.alternateRefsCommand".to_string(),
                "/bin/false".to_string(),
            ),
            ("diff.external".to_string(), String::new()),
            ("core.pager".to_string(), "cat".to_string()),
            ("protocol.allow".to_string(), "never".to_string()),
            ("submodule.recurse".to_string(), "false".to_string()),
            ("gc.auto".to_string(), "0".to_string()),
            ("maintenance.auto".to_string(), "false".to_string()),
            ("core.editor".to_string(), "/bin/false".to_string()),
            ("sequence.editor".to_string(), "/bin/false".to_string()),
            ("filter..clean".to_string(), String::new()),
            ("filter..smudge".to_string(), String::new()),
            ("filter..process".to_string(), String::new()),
            ("diff..command".to_string(), String::new()),
            ("diff..textconv".to_string(), String::new()),
        ];
        for sd in &self.user_safe_directories {
            pairs.push(("safe.directory".to_string(), sd.clone()));
        }
        for &ev in KNOWN_GIT_HOOK_EVENTS {
            pairs.push((format!("hook.{ev}.enabled"), "false".to_string()));
        }
        for name in &self.filter_drivers {
            pairs.push((format!("filter.{name}.clean"), String::new()));
            pairs.push((format!("filter.{name}.smudge"), String::new()));
            pairs.push((format!("filter.{name}.process"), String::new()));
        }
        for name in &self.diff_drivers {
            pairs.push((format!("diff.{name}.command"), String::new()));
            pairs.push((format!("diff.{name}.textconv"), String::new()));
        }
        if pairs.len() > MAX_GIT_CONFIG_OVERRIDES {
            return Err(TigError::Security(format!(
                "Repository configuration exceeds maximum safe Git config override cap ({MAX_GIT_CONFIG_OVERRIDES})"
            )));
        }
        for (idx, (k, v)) in pairs.iter().enumerate() {
            cmd.env(format!("GIT_CONFIG_KEY_{idx}"), latin1_to_os_string(k));
            cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), latin1_to_os_string(v));
        }
        cmd.env("GIT_CONFIG_COUNT", pairs.len().to_string());
        cmd.arg("--no-optional-locks");
        Ok(cmd)
    }

    /// Runs a locked read-only plumbing command with a hard execution timeout (clamped to the
    /// cumulative scan deadline) and bounded stdout read, killing the child immediately on
    /// timeout or oversized output so planted FIFOs or object bombs can never hang or exhaust RAM.
    fn run_locked_probe_command(
        mut cmd: std::process::Command,
        stdin_bytes: Option<&[u8]>,
        max_bytes: u64,
        scan_deadline: std::time::Instant,
    ) -> std::result::Result<Vec<u8>, String> {
        use std::io::{Read as _, Write as _};
        use std::time::{Duration, Instant};

        const PER_CMD_TIMEOUT: Duration = Duration::from_secs(10);
        let now = Instant::now();
        let Some(remaining_scan) = scan_deadline.checked_duration_since(now) else {
            return Err("Locked git metadata probe exceeded cumulative timeout budget".to_string());
        };
        let timeout = remaining_scan.min(PER_CMD_TIMEOUT);
        let deadline = now + timeout;

        if stdin_bytes.is_some() {
            cmd.stdin(std::process::Stdio::piped());
        } else {
            cmd.stdin(std::process::Stdio::null());
        }
        cmd.stdout(std::process::Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn locked git metadata probe: {e}"))?;
        if let Some(input) = stdin_bytes
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = stdin.write_all(input);
        }

        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let reader_handle = child.stdout.take().map(|stdout| {
            std::thread::spawn(move || {
                let mut out = Vec::new();
                let res = stdout
                    .take(max_bytes.saturating_add(1))
                    .read_to_end(&mut out)
                    .map(|_| out);
                let _ = tx.send(res);
            })
        });

        let out = if reader_handle.is_some() {
            match rx.recv_timeout(timeout) {
                Ok(Ok(buf)) => buf,
                Ok(Err(e)) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = reader_handle {
                        let _ = h.join();
                    }
                    return Err(format!(
                        "Failed to read locked git metadata probe output: {e}"
                    ));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = reader_handle {
                        let _ = h.join();
                    }
                    return Err("Locked git metadata probe timed out".to_string());
                }
            }
        } else {
            Vec::new()
        };

        if let Some(h) = reader_handle {
            let _ = h.join();
        }

        if out.len() as u64 > max_bytes {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "Repository metadata probe output exceeds maximum safe size ({max_bytes} bytes)"
            ));
        }

        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(
                            "Locked git metadata probe timed out waiting for exit".to_string()
                        );
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("Failed waiting for locked git metadata probe: {e}"));
                }
            }
        };

        if !status.success() {
            return Err(format!(
                "Locked git metadata probe failed with status {status}"
            ));
        }
        Ok(out)
    }

    /// Locked read-only Git plumbing fallback for repositories that in-process `gix` cannot
    /// fully inspect (reftable backends, SHA-256 repositories, or C-valid bare-`\r` configs).
    #[allow(clippy::too_many_arguments)]
    fn probe_index_and_head_via_locked_git(
        &mut self,
        git_dir: &Path,
        common_dir: &Path,
        wt_root: &Path,
        gix_repo: Option<&gix::Repository>,
        obj_dirs: &[PathBuf],
        need_index: bool,
        need_head: bool,
        gitlink_paths: &mut std::collections::BTreeSet<Vec<u8>>,
    ) {
        const MAX_PROBE_LIST_BYTES: u64 = 64 * 1024 * 1024;
        const MAX_DISCOVERED_GITLINKS: usize = 4_096;
        const MAX_SPARSE_TREE_PROBES: usize = 64;
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        let git_bin = match resolve_safe_git_binary() {
            Ok(b) => b,
            Err(e) => {
                self.security_error = Some(e.to_string());
                return;
            }
        };
        if let Err(e) = ensure_git_config_count_supported(&git_bin) {
            self.security_error = Some(e.to_string());
            return;
        }
        let deadline = self.ensure_probe_deadline();

        let mut head_tree_hex: Option<String> = None;
        let mut blob_oids: Vec<String> = Vec::new();
        let mut sparse_trees: Vec<(String, Vec<u8>)> = Vec::new();
        let mut seen_sparse_oids: std::collections::BTreeSet<(String, Vec<u8>)> =
            std::collections::BTreeSet::new();
        let mut remaining_probe_bytes: u64 = MAX_PROBE_LIST_BYTES;

        // 1. Single `cat-file --batch-check` queries `HEAD^{tree}`, `HEAD:.gitmodules`,
        //    and `:0:.gitmodules` in one ~2 ms spawn.
        if need_head || need_index {
            let mut cmd =
                match self.build_locked_probe_git_command(&git_bin, git_dir, common_dir, None) {
                    Ok(c) => c,
                    Err(e) => {
                        self.security_error = Some(e.to_string());
                        return;
                    }
                };
            cmd.args(["cat-file", "--batch-check"]);
            let batch_out = match Self::run_locked_probe_command(
                cmd,
                Some(b"HEAD^{tree}\nHEAD:.gitmodules\n:0:.gitmodules\n"),
                64 * 1024,
                deadline,
            ) {
                Ok(b) => b,
                Err(msg) => {
                    self.security_error = Some(format!(
                        "Untrusted repository metadata probe failed for '{}': {msg}",
                        git_dir.display()
                    ));
                    return;
                }
            };
            let text = String::from_utf8_lossy(&batch_out);
            for (line_idx, line) in text.lines().enumerate() {
                let parts: Vec<&str> = line.split_ascii_whitespace().collect();
                if parts.len() == 3 {
                    let (oid, kind, size_str) = (parts[0], parts[1], parts[2]);
                    if line_idx == 0 && kind == "tree" {
                        head_tree_hex = Some(oid.to_string());
                    } else if (line_idx == 1 || line_idx == 2) && kind == "blob" {
                        let Ok(sz) = size_str.parse::<u64>() else {
                            self.security_error = Some(
                                "Repository .gitmodules object reported invalid size".to_string(),
                            );
                            return;
                        };
                        if sz > MAX_CONFIG_FILE_BYTES {
                            self.security_error = Some(format!(
                                "Repository index/HEAD .gitmodules blob exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)"
                            ));
                            return;
                        }
                        if !blob_oids.iter().any(|existing| existing == oid) {
                            blob_oids.push(oid.to_string());
                        }
                    }
                } else if parts.last().is_some_and(|&s| s == "ambiguous") {
                    self.security_error = Some(
                        "Repository metadata probe encountered ambiguous object reference"
                            .to_string(),
                    );
                    return;
                }
            }
        }

        // 2. When in-process `gix` could not open `.git/index` (e.g. SHA-256 or bare-`\r`
        //    config), inspect all staged entries via `git ls-files --stage -z`.
        let has_index_file = git_dir.join("index").symlink_metadata().is_ok();
        if need_index && has_index_file {
            let mut cmd = match self.build_locked_probe_git_command(
                &git_bin,
                git_dir,
                common_dir,
                Some(wt_root),
            ) {
                Ok(c) => c,
                Err(e) => {
                    self.security_error = Some(e.to_string());
                    return;
                }
            };
            cmd.args(["ls-files", "--sparse", "--stage", "-z"]);
            let ls_out =
                match Self::run_locked_probe_command(cmd, None, remaining_probe_bytes, deadline) {
                    Ok(b) => b,
                    Err(msg) => {
                        self.security_error = Some(format!(
                            "Untrusted repository index probe failed for '{}': {msg}",
                            git_dir.display()
                        ));
                        return;
                    }
                };
            remaining_probe_bytes = remaining_probe_bytes.saturating_sub(ls_out.len() as u64);
            for rec in ls_out.split(|&b| b == 0) {
                if rec.is_empty() {
                    continue;
                }
                let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
                    continue;
                };
                let meta = &rec[..tab_pos];
                let path = &rec[tab_pos + 1..];
                let mut parts = meta.split(|&b| b == b' ');
                let Some(mode) = parts.next() else {
                    continue;
                };
                let Some(oid_bytes) = parts.next() else {
                    continue;
                };
                if !matches!(
                    mode,
                    b"100644" | b"100755" | b"120000" | b"160000" | b"040000"
                ) {
                    self.security_error = Some(format!(
                        "Untrusted repository index entry '{}' has non-canonical mode '{}'",
                        String::from_utf8_lossy(path),
                        String::from_utf8_lossy(mode)
                    ));
                    return;
                }
                if let Err(msg) =
                    verify_raw_index_entry_safety(&[wt_root.to_path_buf()], path, mode == b"040000")
                {
                    self.security_error = Some(msg);
                    return;
                }
                if mode == b"160000" {
                    if gitlink_paths.insert(path.to_vec()) {
                        self.total_gitlinks_discovered += 1;
                        if gitlink_paths.len() > MAX_DISCOVERED_GITLINKS
                            || self.total_gitlinks_discovered > MAX_DISCOVERED_GITLINKS
                        {
                            self.security_error = Some(format!(
                                "Untrusted repository exceeds maximum safe gitlink count ({MAX_DISCOVERED_GITLINKS})"
                            ));
                            return;
                        }
                    }
                } else if mode == b"040000" {
                    if let Ok(oid_str) = std::str::from_utf8(oid_bytes) {
                        let trimmed_prefix = path.strip_suffix(b"/").unwrap_or(path).to_vec();
                        let pair = (oid_str.to_string(), trimmed_prefix);
                        if seen_sparse_oids.insert(pair.clone()) {
                            if sparse_trees.len() >= MAX_SPARSE_TREE_PROBES {
                                self.security_error = Some(format!(
                                    "Untrusted repository exceeds maximum safe sparse-tree probe count ({MAX_SPARSE_TREE_PROBES})"
                                ));
                                return;
                            }
                            sparse_trees.push(pair);
                        }
                    }
                } else if path == b".gitmodules"
                    && let Ok(oid_str) = std::str::from_utf8(oid_bytes)
                    && !blob_oids.iter().any(|existing| existing == oid_str)
                {
                    let mut sz_cmd = match self
                        .build_locked_probe_git_command(&git_bin, git_dir, common_dir, None)
                    {
                        Ok(c) => c,
                        Err(e) => {
                            self.security_error = Some(e.to_string());
                            return;
                        }
                    };
                    sz_cmd.args(["cat-file", "-s", oid_str]);
                    match Self::run_locked_probe_command(sz_cmd, None, 1024, deadline) {
                        Ok(sz_bytes) => {
                            let sz_str = String::from_utf8_lossy(&sz_bytes);
                            let Ok(sz) = sz_str.trim().parse::<u64>() else {
                                self.security_error = Some(
                                    "Repository unmerged .gitmodules object reported invalid size"
                                        .to_string(),
                                );
                                return;
                            };
                            if sz > MAX_CONFIG_FILE_BYTES {
                                self.security_error = Some(format!(
                                    "Repository index/HEAD .gitmodules blob exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)"
                                ));
                                return;
                            }
                            blob_oids.push(oid_str.to_string());
                        }
                        Err(msg) => {
                            self.security_error = Some(msg);
                            return;
                        }
                    }
                }
            }
        }

        // 3. Scan any discovered `.gitmodules` blobs via bounded `cat-file blob <oid>`.
        for oid in blob_oids {
            if self.override_budget_exceeded || self.security_error.is_some() {
                return;
            }
            let mut cmd =
                match self.build_locked_probe_git_command(&git_bin, git_dir, common_dir, None) {
                    Ok(c) => c,
                    Err(e) => {
                        self.security_error = Some(e.to_string());
                        return;
                    }
                };
            cmd.args(["cat-file", "blob", &oid]);
            match Self::run_locked_probe_command(cmd, None, MAX_CONFIG_FILE_BYTES, deadline) {
                Ok(blob_bytes) => {
                    self.scan_gitmodules_bytes(&blob_bytes, "<index/HEAD .gitmodules>");
                }
                Err(msg) => {
                    self.security_error = Some(format!(
                        "Failed to read repository .gitmodules blob '{oid}': {msg}"
                    ));
                    return;
                }
            }
        }

        let verify_hex_tree = |tree_hex: &str| -> std::result::Result<(), String> {
            use gix::objs::FindHeader as _;
            let trimmed = tree_hex.trim();
            if trimmed.len() == 64 {
                return verify_sha256_trees_dag_bounded_nonblocking(
                    git_dir,
                    common_dir,
                    obj_dirs,
                    &[trimmed],
                    true,
                )
                .map_err(|e| e.to_string());
            }
            let Ok(tid) = gix::ObjectId::from_hex(trimmed.as_bytes()) else {
                return Err(format!(
                    "Untrusted repository tree OID '{trimmed}' reported by Git probe is malformed"
                ));
            };
            let cancel = tigrs_core::cancel::CancellationToken::none();
            if let Some(repo) = gix_repo {
                if !tid.is_empty_tree() && repo.objects.try_header(&tid).ok().flatten().is_none() {
                    return Err(format!(
                        "Untrusted repository tree object {tid} reported by Git probe could not be verified in ODB"
                    ));
                }
                verify_tree_dag_bounded_in_repo(repo, tid, Some(obj_dirs), &cancel)
                    .map_err(|e| e.to_string())
            } else {
                let odb = open_hardened_fallback_odb(&common_dir.join("objects"), tid.kind())
                    .map_err(|e| e.to_string())?;
                if !tid.is_empty_tree() && odb.try_header(&tid).ok().flatten().is_none() {
                    return Err(format!(
                        "Untrusted repository tree object {tid} reported by Git probe could not be verified in ODB"
                    ));
                }
                let mut memo = TreeDagMemo::new();
                let mut cum = 0u64;
                verify_tree_diff_dag_bounded_with_odb(
                    &odb,
                    None,
                    Some(obj_dirs),
                    None,
                    Some(tid),
                    &mut memo,
                    &mut cum,
                    &cancel,
                )
                .map(|_| ())
                .map_err(|e| e.to_string())
            }
        };

        // 4. Expand any sparse-index `040000` tree entries via `git ls-tree -r -z` under a
        //    cumulative byte budget.
        for (tree_oid, prefix) in sparse_trees {
            if self.override_budget_exceeded || self.security_error.is_some() {
                return;
            }
            if let Err(msg) = verify_hex_tree(&tree_oid) {
                self.security_error = Some(msg);
                return;
            }
            let mut cmd =
                match self.build_locked_probe_git_command(&git_bin, git_dir, common_dir, None) {
                    Ok(c) => c,
                    Err(e) => {
                        self.security_error = Some(e.to_string());
                        return;
                    }
                };
            cmd.args(["ls-tree", "-r", "-z", &tree_oid]);
            let tree_out =
                match Self::run_locked_probe_command(cmd, None, remaining_probe_bytes, deadline) {
                    Ok(b) => b,
                    Err(msg) => {
                        self.security_error =
                            Some(format!("Failed to expand sparse tree '{tree_oid}': {msg}"));
                        return;
                    }
                };
            remaining_probe_bytes = remaining_probe_bytes.saturating_sub(tree_out.len() as u64);
            for rec in tree_out.split(|&b| b == 0) {
                if rec.is_empty() {
                    continue;
                }
                let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
                    continue;
                };
                if rec[..tab_pos].starts_with(b"160000 ") {
                    let rel = &rec[tab_pos + 1..];
                    let mut full = Vec::with_capacity(
                        prefix.len() + usize::from(!prefix.is_empty()) + rel.len(),
                    );
                    if !prefix.is_empty() {
                        full.extend_from_slice(&prefix);
                        full.push(b'/');
                    }
                    full.extend_from_slice(rel);
                    if gitlink_paths.insert(full) {
                        self.total_gitlinks_discovered += 1;
                        if gitlink_paths.len() > MAX_DISCOVERED_GITLINKS
                            || self.total_gitlinks_discovered > MAX_DISCOVERED_GITLINKS
                        {
                            self.security_error = Some(format!(
                                "Untrusted repository exceeds maximum safe gitlink count ({MAX_DISCOVERED_GITLINKS})"
                            ));
                            return;
                        }
                    }
                }
            }
        }

        // 5. Inspect `HEAD^{tree}` directly without ever consulting `.git/index` or its unverified
        //    `TREE` cache-tree extension (avoiding `git diff-index --cached`, which trusts forged
        //    subtree `TREE` entries via `cache_tree_matches_traversal`). Run `git ls-tree -r -z`
        //    in the locked child process so huge pack `.idx` files (e.g. ~400 MiB on Linux kernel)
        //    are never faulted into the parent `tigrs` process's resident memory.
        if need_head && let Some(ref head_hex) = head_tree_hex {
            if let Err(msg) = verify_hex_tree(head_hex) {
                self.security_error = Some(msg);
                return;
            }
            let mut cmd =
                match self.build_locked_probe_git_command(&git_bin, git_dir, common_dir, None) {
                    Ok(c) => c,
                    Err(e) => {
                        self.security_error = Some(e.to_string());
                        return;
                    }
                };
            cmd.args(["ls-tree", "-r", "-z", head_hex]);
            let tree_out =
                match Self::run_locked_probe_command(cmd, None, remaining_probe_bytes, deadline) {
                    Ok(b) => b,
                    Err(msg) => {
                        self.security_error = Some(format!(
                            "Failed to inspect HEAD tree gitlinks for '{}': {msg}",
                            git_dir.display()
                        ));
                        return;
                    }
                };
            for rec in tree_out.split(|&b| b == 0) {
                if rec.is_empty() {
                    continue;
                }
                let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
                    continue;
                };
                if rec[..tab_pos].starts_with(b"160000 ")
                    && gitlink_paths.insert(rec[tab_pos + 1..].to_vec())
                {
                    self.total_gitlinks_discovered += 1;
                    if gitlink_paths.len() > MAX_DISCOVERED_GITLINKS
                        || self.total_gitlinks_discovered > MAX_DISCOVERED_GITLINKS
                    {
                        self.security_error = Some(format!(
                            "Untrusted repository exceeds maximum safe gitlink count ({MAX_DISCOVERED_GITLINKS})"
                        ));
                        return;
                    }
                }
            }
        }
    }

    /// Inspects the repository's Git index (`:0:.gitmodules`, sparse `040000` trees, and all
    /// `160000` gitlink entries at any depth) and `HEAD` (`HEAD:.gitmodules` and `HEAD`-only
    /// gitlinks) in-process via isolated `gix`, falling back to locked read-only Git plumbing
    /// for reftable backends, SHA-256 repositories, or C-valid configs `gix` rejects.
    fn scan_index_and_head_submodules(
        &mut self,
        git_dir: &Path,
        common_dir: &Path,
        wt_roots: &[PathBuf],
        depth: usize,
    ) {
        const MAX_DISCOVERED_GITLINKS: usize = 4_096;
        const MAX_SPARSE_TREE_PROBES: usize = 64;
        if self.override_budget_exceeded || self.security_error.is_some() {
            return;
        }
        if depth > 8 {
            self.security_error = Some(
                "Untrusted repository exceeds maximum safe nested submodule depth (8)".to_string(),
            );
            return;
        }
        let index_path = git_dir.join("index");
        let head_path = git_dir.join("HEAD");
        self.record_watched_pre_read(index_path.clone());
        self.record_watched_pre_read(head_path.clone());
        self.record_watched_pre_read(common_dir.join("packed-refs"));
        let common_reftable_dir = common_dir.join("reftable");
        let git_reftable_dir = git_dir.join("reftable");
        let has_reftable_dir = common_reftable_dir.symlink_metadata().is_ok()
            || git_reftable_dir.symlink_metadata().is_ok();
        if common_reftable_dir.symlink_metadata().is_ok() {
            self.record_watched_pre_read(common_reftable_dir.join("tables.list"));
        }
        if git_dir != common_dir && git_reftable_dir.symlink_metadata().is_ok() {
            self.record_watched_pre_read(git_reftable_dir.join("tables.list"));
        }

        let has_index_file = index_path.symlink_metadata().is_ok();
        let has_head_file = head_path.symlink_metadata().is_ok();
        if !has_index_file && !has_head_file {
            return;
        }
        if (has_index_file && is_forbidden_magic_include_path("", &index_path))
            || (has_head_file && is_forbidden_magic_include_path("", &head_path))
        {
            if self.security_error.is_none() {
                self.security_error = Some(format!(
                    "Untrusted repository metadata in '{}' resolves through forbidden procfs/fd path",
                    git_dir.display()
                ));
            }
            return;
        }

        let mut head_is_valid = false;
        let mut head_points_to_reftable_sentinel = false;
        if has_head_file {
            if let Ok(lmeta) = std::fs::symlink_metadata(&head_path)
                && lmeta.file_type().is_symlink()
            {
                if let Ok(target) = std::fs::read_link(&head_path) {
                    #[cfg(unix)]
                    let ok = {
                        use std::os::unix::ffi::OsStrExt;
                        target.as_os_str().as_bytes().starts_with(b"refs/")
                    };
                    #[cfg(not(unix))]
                    let ok = target.to_string_lossy().starts_with("refs/");
                    head_is_valid = ok;
                }
            } else {
                match read_raw_bytes_checked(&head_path) {
                    ConfigReadOutcome::Bytes(head_raw) => {
                        head_is_valid = is_valid_git_head_bytes(&head_raw);
                        if let Ok(head_text) = std::str::from_utf8(&head_raw)
                            && let Some(target) = head_text.strip_prefix("ref:").map(str::trim)
                            && target == "refs/heads/.invalid"
                        {
                            head_points_to_reftable_sentinel = true;
                        }
                    }
                    ConfigReadOutcome::SecurityViolation(msg) => {
                        if self.security_error.is_none() {
                            self.security_error = Some(msg);
                        }
                        return;
                    }
                    ConfigReadOutcome::MissingOrSkipped => {}
                }
            }
        }

        // Match Git's `setup.c:is_git_directory` strictly (`objects/`, `refs/`, and valid `HEAD`)
        // so decoy `.git` directories with missing `HEAD` or missing `refs/` never trigger
        // false-positive fail-closed probe errors.
        let is_reftable = has_reftable_dir || head_points_to_reftable_sentinel;
        let obj_base = if git_dir.join("commondir").symlink_metadata().is_ok() {
            common_dir
        } else {
            git_dir
        };
        let has_valid_git_layout = is_searchable_dir(&obj_base.join("objects"))
            && is_searchable_dir(&obj_base.join("refs"))
            && head_is_valid;
        if !has_valid_git_layout {
            return;
        }

        // Non-blockingly validate index, packed-refs, chained HEAD symrefs (recording all
        // watched ref files), reftable tables, packfiles, and alternates across BOTH the raw
        // and NFC-precomposed `(git_dir, common_dir)` paths BEFORE `gix` or locked Git plumbing
        // opens them (so `core.precomposeUnicode = true` cannot redirect `gix::open_opts` into
        // an unvalidated NFC sibling FIFO).
        let gd_candidates = expand_with_precomposed_paths(&[git_dir.to_path_buf()]);
        let cd_candidates = expand_with_precomposed_paths(&[common_dir.to_path_buf()]);
        let mut obj_dirs = Vec::new();
        for gd in &gd_candidates {
            for cd in &cd_candidates {
                match verify_git_dir_metadata_nonblocking(
                    gd,
                    cd,
                    Some((&mut self.watched_files, &mut self.pre_read_fingerprints)),
                ) {
                    Ok(dirs) => {
                        for d in dirs {
                            if !obj_dirs.contains(&d) {
                                obj_dirs.push(d);
                            }
                        }
                    }
                    Err(msg) => {
                        if self.security_error.is_none() {
                            self.security_error = Some(msg);
                        }
                        return;
                    }
                }
            }
        }

        let primary_wt = wt_roots.first().map_or(git_dir, PathBuf::as_path);
        let mut gitlink_paths: std::collections::BTreeSet<Vec<u8>> =
            std::collections::BTreeSet::new();
        let mut gitmodules_oids: Vec<gix::ObjectId> = Vec::new();
        let mut gix_index_ok = false;
        let mut gix_head_ok = false;
        let gix_repo = gix::open_opts(
            git_dir,
            crate::discovery::isolated_hardened_open_options().open_path_as_is(true),
        )
        .ok();

        if let Some(ref repo) = gix_repo {
            let mut sparse_trees: Vec<(Vec<u8>, gix::ObjectId)> = Vec::new();
            let mut seen_sparse: std::collections::BTreeSet<(Vec<u8>, gix::ObjectId)> =
                std::collections::BTreeSet::new();
            match repo.open_index() {
                Ok(index) => {
                    gix_index_ok = true;
                    let wt_scan_roots = expand_with_precomposed_paths(wt_roots);
                    for entry in index.entries() {
                        let mode = entry.mode;
                        if mode != gix::index::entry::Mode::FILE
                            && mode != gix::index::entry::Mode::FILE_EXECUTABLE
                            && mode != gix::index::entry::Mode::SYMLINK
                            && mode != gix::index::entry::Mode::COMMIT
                            && mode != gix::index::entry::Mode::DIR
                        {
                            self.security_error = Some(format!(
                                "Untrusted repository index entry '{}' has non-canonical mode 0o{:06o}",
                                entry.path(&index),
                                mode.bits()
                            ));
                            return;
                        }
                        let path = entry.path(&index);
                        if let Err(msg) = verify_raw_index_entry_safety(
                            &wt_scan_roots,
                            path.as_ref(),
                            mode == gix::index::entry::Mode::DIR,
                        ) {
                            self.security_error = Some(msg);
                            return;
                        }
                        if mode == gix::index::entry::Mode::COMMIT {
                            if gitlink_paths.insert(path.to_vec()) {
                                self.total_gitlinks_discovered += 1;
                                if gitlink_paths.len() > MAX_DISCOVERED_GITLINKS
                                    || self.total_gitlinks_discovered > MAX_DISCOVERED_GITLINKS
                                {
                                    self.security_error = Some(format!(
                                        "Untrusted repository exceeds maximum safe gitlink count ({MAX_DISCOVERED_GITLINKS})"
                                    ));
                                    return;
                                }
                            }
                        } else if entry.mode == gix::index::entry::Mode::DIR {
                            let trimmed = path.strip_suffix(b"/").unwrap_or(path.as_ref()).to_vec();
                            let pair = (trimmed, entry.id);
                            if seen_sparse.insert(pair.clone()) {
                                if sparse_trees.len() >= MAX_SPARSE_TREE_PROBES {
                                    self.security_error = Some(format!(
                                        "Untrusted repository exceeds maximum safe sparse-tree probe count ({MAX_SPARSE_TREE_PROBES})"
                                    ));
                                    return;
                                }
                                sparse_trees.push(pair);
                            }
                        } else if path == b".gitmodules"
                            && matches!(
                                entry.mode,
                                gix::index::entry::Mode::FILE
                                    | gix::index::entry::Mode::FILE_EXECUTABLE
                            )
                            && !gitmodules_oids.contains(&entry.id)
                        {
                            gitmodules_oids.push(entry.id);
                        }
                    }
                }
                Err(_) => {
                    if !has_index_file {
                        gix_index_ok = true;
                    }
                }
            }

            let mut visited_trees = 0usize;
            let mut dag_memo = TreeDagMemo::new();
            let mut dag_cum_bytes = 0u64;
            let dag_cancel = tigrs_core::cancel::CancellationToken::none();
            for (prefix, tree_id) in sparse_trees {
                if let Err(err) = verify_tree_diff_dag_bounded_with_odb(
                    &repo.objects,
                    Some(repo),
                    Some(&obj_dirs),
                    None,
                    Some(tree_id),
                    &mut dag_memo,
                    &mut dag_cum_bytes,
                    &dag_cancel,
                ) {
                    self.security_error = Some(err.to_string());
                    return;
                }
                self.collect_gitlinks_from_gix_tree(
                    repo,
                    tree_id,
                    &obj_dirs,
                    &prefix,
                    &mut gitlink_paths,
                    &mut visited_trees,
                    0,
                );
            }

            if !is_reftable && self.security_error.is_none() {
                match resolve_head_commit_oid_nonblocking(repo, &obj_dirs) {
                    Ok(None) => {
                        gix_head_ok = true;
                    }
                    Ok(Some(commit_oid)) => {
                        if let Ok(commit) = repo.find_commit(commit_oid)
                            && let Ok(head_tree_oid) = commit.tree_id()
                        {
                            const MAX_TREE_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
                            let tree_oid = head_tree_oid.detach();
                            if let Err(msg) = verify_loose_object_nonblocking(&obj_dirs, tree_oid) {
                                self.security_error = Some(msg);
                                return;
                            }
                            if let Ok(hdr) = repo.find_header(tree_oid)
                                && hdr.size() > MAX_TREE_OBJECT_BYTES
                            {
                                self.security_error = Some(format!(
                                    "Repository HEAD tree object exceeds maximum safe size ({MAX_TREE_OBJECT_BYTES} bytes)"
                                ));
                                return;
                            }
                            if let Err(err) = verify_tree_diff_dag_bounded_with_odb(
                                &repo.objects,
                                Some(repo),
                                Some(&obj_dirs),
                                None,
                                Some(tree_oid),
                                &mut dag_memo,
                                &mut dag_cum_bytes,
                                &dag_cancel,
                            ) {
                                self.security_error = Some(err.to_string());
                                return;
                            }
                            if let Ok(head_tree) = repo.find_tree(tree_oid) {
                                gix_head_ok = true;
                                if let Ok(Some(entry)) =
                                    head_tree.lookup_entry_by_path(".gitmodules")
                                    && entry.mode().is_blob()
                                {
                                    let oid = entry.object_id();
                                    if !gitmodules_oids.contains(&oid) {
                                        gitmodules_oids.push(oid);
                                    }
                                }
                                self.collect_gitlinks_from_gix_tree(
                                    repo,
                                    tree_oid,
                                    &obj_dirs,
                                    b"",
                                    &mut gitlink_paths,
                                    &mut visited_trees,
                                    0,
                                );
                            }
                        }
                    }
                    Err(TigError::Security(msg)) => {
                        self.security_error = Some(msg);
                        return;
                    }
                    Err(_) => {}
                }
            }

            for oid in gitmodules_oids {
                if self.override_budget_exceeded || self.security_error.is_some() {
                    break;
                }
                if let Err(msg) = verify_loose_object_nonblocking(&obj_dirs, oid) {
                    self.security_error = Some(msg);
                    return;
                }
                match repo.find_header(oid) {
                    Ok(hdr) => {
                        if hdr.size() > MAX_CONFIG_FILE_BYTES {
                            if self.security_error.is_none() {
                                self.security_error = Some(format!(
                                    "Repository index/HEAD .gitmodules blob exceeds maximum safe size ({MAX_CONFIG_FILE_BYTES} bytes)"
                                ));
                            }
                            break;
                        }
                        match repo.find_blob(oid) {
                            Ok(blob) => {
                                self.scan_gitmodules_bytes(&blob.data, "<index/HEAD .gitmodules>");
                            }
                            Err(err) => {
                                if self.security_error.is_none() {
                                    self.security_error = Some(format!(
                                        "Failed to read repository index/HEAD .gitmodules blob: {err}"
                                    ));
                                }
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        if self.security_error.is_none() {
                            self.security_error = Some(format!(
                                "Failed to inspect repository index/HEAD .gitmodules blob header: {err}"
                            ));
                        }
                        break;
                    }
                }
            }
        }

        if (!gix_index_ok || !gix_head_ok)
            && !self.override_budget_exceeded
            && self.security_error.is_none()
        {
            self.probe_index_and_head_via_locked_git(
                git_dir,
                common_dir,
                primary_wt,
                gix_repo.as_ref(),
                &obj_dirs,
                !gix_index_ok,
                !gix_head_ok,
                &mut gitlink_paths,
            );
        }

        let expanded_wts = expand_with_precomposed_paths(wt_roots);
        for raw_gitlink in gitlink_paths {
            if self.override_budget_exceeded || self.security_error.is_some() {
                break;
            }
            let pre = gix::utils::str::precompose_bstr(std::borrow::Cow::Borrowed(
                gix::bstr::BStr::new(raw_gitlink.as_slice()),
            ));
            for wt_root in &expanded_wts {
                if self.override_budget_exceeded || self.security_error.is_some() {
                    break;
                }
                let mut sub_wts = Vec::with_capacity(2);
                if let Some(p) = join_raw_index_path_in_worktree(wt_root, raw_gitlink.as_slice()) {
                    sub_wts.push(p);
                }
                if pre.as_ref() != raw_gitlink.as_slice()
                    && let Some(p) = join_raw_index_path_in_worktree(wt_root, pre.as_ref())
                    && !sub_wts.contains(&p)
                {
                    sub_wts.push(p);
                }
                for sub_wt in sub_wts {
                    if self.override_budget_exceeded || self.security_error.is_some() {
                        break;
                    }
                    let sub_dot_git = sub_wt.join(".git");
                    if sub_dot_git.symlink_metadata().is_ok() {
                        self.scan_nested_git_entry(&sub_dot_git, &sub_wt, depth);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_config_with_includes(
        &mut self,
        git_dir: &Path,
        worktree_base_dir: &Path,
        initial_cfg: &Path,
        depth: usize,
        allow_repo_format: bool,
        in_include_if: bool,
        is_nested_submodule: bool,
    ) -> std::collections::BTreeSet<String> {
        if self.override_budget_exceeded || self.security_error.is_some() {
            return std::collections::BTreeSet::new();
        }
        // Git's `MAX_INCLUDE_DEPTH` in `config.c` is 10; fail closed beyond depth 16 so
        // an attacker cannot shadow depth-16 nodes inside a non-matching `[includeIf]` chain.
        if depth > 16 {
            self.security_error = Some(
                "Untrusted repository config exceeds maximum safe include depth (16)".to_string(),
            );
            return std::collections::BTreeSet::new();
        }
        let config_dir = initial_cfg.parent().unwrap_or(git_dir).to_path_buf();
        let canon_config_dir = config_dir
            .canonicalize()
            .unwrap_or_else(|_| normalize_lexical_path(&config_dir));
        let canonical = initial_cfg
            .canonicalize()
            .unwrap_or_else(|_| normalize_lexical_path(initial_cfg));
        let visit_key = (canon_config_dir, canonical);
        if !self.visited_configs.insert(visit_key.clone()) {
            // Even when `initial_cfg` was previously visited at a deeper depth (e.g. `config`
            // reaching `config.worktree` at depth 11 via an unmatched `[includeIf]`), a fresh
            // depth-0 root must still enforce its own full depth-10 expansion budget.
            if depth == 0
                && self.security_error.is_none()
                && let Err(msg) = check_include_expansion_budget(
                    &visit_key,
                    &self.include_edges,
                    &self.include_node_bytes,
                    10,
                    1_024,
                    MAX_EXPANDED_CONFIG_BYTES,
                )
            {
                self.security_error = Some(msg);
                return std::collections::BTreeSet::new();
            }
            // Replay any net `event = ""` hook resets recorded when this file was first visited
            // (so a dead `[includeIf]` earlier in the config cannot shadow a later `[include]`
            // that clears a friendly hook's event list).
            if let Some(resets) = self.visited_config_resets.get(&visit_key).cloned() {
                for name in &resets {
                    self.hook_friendly_with_event.remove(name);
                    if self.hook_friendly_if_satisfied.remove(name) {
                        self.hook_friendly_with_command.insert(name.clone());
                    }
                }
                return resets;
            }
            return std::collections::BTreeSet::new();
        }
        self.record_watched_pre_read(initial_cfg.to_path_buf());
        let raw_bytes = match read_raw_bytes_checked(initial_cfg) {
            ConfigReadOutcome::Bytes(b) => b,
            ConfigReadOutcome::SecurityViolation(msg) => {
                if self.security_error.is_none() {
                    self.security_error = Some(msg);
                }
                return std::collections::BTreeSet::new();
            }
            ConfigReadOutcome::MissingOrSkipped => {
                return std::collections::BTreeSet::new();
            }
        };
        // C `git`'s `config.c` truncates `section.subsection.key` at raw NUL (`\0`) bytes inside
        // quoted subsection headers (e.g. `[include "path\0"] x = evil.inc`), so any NUL byte in
        // a repository-local config file must fail closed immediately.
        if raw_bytes.contains(&0) {
            if self.security_error.is_none() {
                self.security_error = Some(format!(
                    "Untrusted repository config '{}' contains forbidden NUL byte",
                    initial_cfg.display()
                ));
            }
            return std::collections::BTreeSet::new();
        }
        self.include_node_bytes
            .insert(visit_key.clone(), raw_bytes.len() as u64);
        let raw_content = bytes_to_latin1(&raw_bytes);
        let mut inline_key_pairs = Vec::new();
        let mut net_resets = self.scan_git_config_stream(
            git_dir,
            worktree_base_dir,
            &config_dir,
            &raw_content,
            &mut inline_key_pairs,
            depth,
            ConfigStreamMode::RepoLocal {
                is_nested_submodule,
            },
            allow_repo_format,
            in_include_if,
        );
        // Reconstruct the set of canonical `(config_dir, file)` keys already processed inline
        // during `scan_git_config_stream` so the `gix` fallback loop below never replays them
        // post-stream (which would wrongly trigger `visited_config_resets` after parent sections).
        // Preserve edge multiplicities in `self.include_edges` for DAG expansion budget checks.
        let mut inline_processed: std::collections::BTreeSet<(PathBuf, PathBuf)> =
            std::collections::BTreeSet::new();
        let mut node_edge_keys: Vec<ConfigVisitKey> = Vec::new();
        for pair in inline_key_pairs.chunks_exact(2) {
            let child_key = (pair[0].0.clone(), pair[1].0.clone());
            node_edge_keys.push(child_key.clone());
            inline_processed.insert(child_key);
        }

        if self.override_budget_exceeded || self.security_error.is_some() {
            return net_resets;
        }

        let mut gix_only_includes = Vec::new();
        if let Ok(file) = gix::config::File::try_from(gix::bstr::BStr::new(&raw_bytes)) {
            for section in file.sections() {
                let section_name = section.header().name();
                if section_name.eq_ignore_ascii_case(b"include")
                    || section_name.eq_ignore_ascii_case(b"includeif")
                {
                    let child_in_if =
                        in_include_if || section_name.eq_ignore_ascii_case(b"includeif");
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("path") {
                            for val in section.values(key_str) {
                                let raw_path = bytes_to_latin1_raw(val.as_ref());
                                let mut gix_incs = Vec::new();
                                push_resolved_include_paths(
                                    git_dir,
                                    &config_dir,
                                    &raw_path,
                                    &mut gix_incs,
                                    true,
                                    &mut self.security_error,
                                );
                                for p in gix_incs {
                                    let p_dir = p.parent().unwrap_or(git_dir);
                                    let p_key = (
                                        p_dir
                                            .canonicalize()
                                            .unwrap_or_else(|_| normalize_lexical_path(p_dir)),
                                        p.canonicalize()
                                            .unwrap_or_else(|_| normalize_lexical_path(&p)),
                                    );
                                    if !inline_processed.contains(&p_key) {
                                        node_edge_keys.push(p_key);
                                        gix_only_includes.push((p, child_in_if));
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
            }
            self.config_files.push((
                worktree_base_dir.to_path_buf(),
                file,
                in_include_if,
                is_nested_submodule,
            ));
        }
        self.include_edges.insert(visit_key.clone(), node_edge_keys);

        for (inc, child_in_if) in gix_only_includes {
            const MAX_INCLUDE_RESOLUTIONS: usize = 1_024;
            self.total_include_resolutions += 1;
            if self.total_include_resolutions > MAX_INCLUDE_RESOLUTIONS {
                if self.security_error.is_none() {
                    self.security_error = Some(format!(
                        "Untrusted repository config exceeds maximum safe [include] count ({MAX_INCLUDE_RESOLUTIONS})"
                    ));
                }
                break;
            }
            let child_resets = self.collect_config_with_includes(
                git_dir,
                worktree_base_dir,
                &inc,
                depth + 1,
                false,
                child_in_if,
                is_nested_submodule,
            );
            net_resets.extend(child_resets);
        }
        if depth == 0
            && self.security_error.is_none()
            && let Err(msg) = check_include_expansion_budget(
                &visit_key,
                &self.include_edges,
                &self.include_node_bytes,
                10,
                1_024,
                MAX_EXPANDED_CONFIG_BYTES,
            )
        {
            self.security_error = Some(msg);
        }
        if !net_resets.is_empty() {
            self.visited_config_resets
                .insert(visit_key, net_resets.clone());
        }
        net_resets
    }

    /// Recursively scans a user-global or system Git config file solely to harvest declared
    /// `filter.*`, `diff.*`, `merge.*`, and `hook.*` driver names (plus unconditional
    /// `safe.directory` entries) without altering any non-driver user preferences.
    fn collect_global_drivers_with_includes(
        &mut self,
        cfg_path: &Path,
        depth: usize,
        in_include_if: bool,
    ) {
        if depth > 16 || self.override_budget_exceeded {
            return;
        }
        if cfg_path == Path::new("/dev/null") || cfg_path.as_os_str().is_empty() {
            return;
        }
        let config_dir = cfg_path
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf();
        let canon_config_dir = config_dir
            .canonicalize()
            .unwrap_or_else(|_| normalize_lexical_path(&config_dir));
        let canonical = cfg_path
            .canonicalize()
            .unwrap_or_else(|_| normalize_lexical_path(cfg_path));
        let visit_key = (canon_config_dir, canonical);
        if !self.visited_global_configs.insert(visit_key) {
            return;
        }
        self.record_watched_pre_read(cfg_path.to_path_buf());
        let ConfigReadOutcome::Bytes(raw_bytes) = read_raw_bytes_checked(cfg_path) else {
            return;
        };

        let raw_content = bytes_to_latin1(&raw_bytes);
        let mut include_paths = Vec::new();
        let _ = self.scan_git_config_stream(
            &config_dir,
            &config_dir,
            &config_dir,
            &raw_content,
            &mut include_paths,
            depth,
            ConfigStreamMode::GlobalOrSystem,
            false,
            in_include_if,
        );

        if let Ok(file) = gix::config::File::try_from(gix::bstr::BStr::new(&raw_bytes)) {
            let mut discovered = Vec::new();
            let mut ignored_err = None;
            for section in file.sections() {
                let header = section.header();
                let section_name = bytes_to_latin1_raw(header.name().as_ref());
                if section_name.eq_ignore_ascii_case("include")
                    || section_name.eq_ignore_ascii_case("includeif")
                {
                    let child_in_if =
                        in_include_if || section_name.eq_ignore_ascii_case("includeif");
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("path") {
                            for val in section.values(key_str) {
                                let raw_path = bytes_to_latin1_raw(val.as_ref());
                                let mut gix_incs = Vec::new();
                                push_resolved_include_paths(
                                    &config_dir,
                                    &config_dir,
                                    &raw_path,
                                    &mut gix_incs,
                                    false,
                                    &mut ignored_err,
                                );
                                for p in gix_incs {
                                    include_paths.push((p, child_in_if));
                                }
                            }
                            break;
                        }
                    }
                } else if let Some(sub) = header.subsection_name() {
                    let sub_str = bytes_to_latin1_raw(sub.as_ref());
                    if !sub_str.is_empty() {
                        discovered.push((section_name, sub_str));
                    }
                }
            }
            for (sec, sub) in discovered {
                self.record_global_driver_section(&sec, &sub, &sub, &sub);
            }
        }

        for (inc, child_in_if) in include_paths {
            self.collect_global_drivers_with_includes(&inc, depth + 1, child_in_if);
        }
    }

    /// Scans system, XDG, and user-global Git configuration files in Git's exact precedence
    /// order (`system -> XDG -> ~/.gitconfig`) so `safe.directory = ""` resets in user config
    /// properly override system config while harvesting all global/system driver names.
    fn scan_global_and_system_drivers(&mut self, work_dir: &Path) {
        let mut roots = Vec::new();

        let no_system = std::env::var("GIT_CONFIG_NOSYSTEM").ok().is_some_and(|v| {
            let trimmed = v.trim();
            !trimmed.is_empty()
                && !trimmed.eq_ignore_ascii_case("0")
                && !trimmed.eq_ignore_ascii_case("false")
                && !trimmed.eq_ignore_ascii_case("no")
                && !trimmed.eq_ignore_ascii_case("off")
        });
        if !no_system {
            if let Some(sys_override) = std::env::var_os("GIT_CONFIG_SYSTEM") {
                if !sys_override.is_empty() {
                    let p = PathBuf::from(sys_override);
                    roots.push(if p.is_absolute() { p } else { work_dir.join(p) });
                }
            } else {
                roots.push(PathBuf::from("/etc/gitconfig"));
                roots.push(PathBuf::from("/usr/local/etc/gitconfig"));
                roots.push(PathBuf::from("/opt/homebrew/etc/gitconfig"));
                for prefix in git_install_prefixes() {
                    let prefix_etc = prefix.join("etc").join("gitconfig");
                    if !roots.contains(&prefix_etc) {
                        roots.push(prefix_etc);
                    }
                }
            }
        }

        if let Some(global_override) = std::env::var_os("GIT_CONFIG_GLOBAL") {
            if !global_override.is_empty() {
                let p = PathBuf::from(global_override);
                roots.push(if p.is_absolute() { p } else { work_dir.join(p) });
            }
        } else {
            if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
                && !xdg.is_empty()
            {
                roots.push(PathBuf::from(xdg).join("git").join("config"));
            } else if let Some(home) = std::env::var_os("HOME")
                && !home.is_empty()
            {
                roots.push(
                    PathBuf::from(&home)
                        .join(".config")
                        .join("git")
                        .join("config"),
                );
            }
            if let Some(home) = std::env::var_os("HOME")
                && !home.is_empty()
            {
                roots.push(PathBuf::from(home).join(".gitconfig"));
            }
        }

        for cfg in roots {
            self.collect_global_drivers_with_includes(&cfg, 0, false);
        }
    }

    fn scan_git_dir(
        &mut self,
        git_dir: &Path,
        worktree_base_dir: &Path,
        allow_repo_format: bool,
        is_nested_submodule: bool,
    ) {
        let start_idx = self.config_files.len();
        for cfg_name in ["config", "config.worktree"] {
            let cfg_path = git_dir.join(cfg_name);
            let is_primary_config = allow_repo_format && cfg_name == "config";
            let _ = self.collect_config_with_includes(
                git_dir,
                worktree_base_dir,
                &cfg_path,
                0,
                is_primary_config,
                false,
                is_nested_submodule,
            );
        }

        for idx in start_idx..self.config_files.len() {
            let (cfg_wt_base, file, in_include_if, cfg_is_nested) = &self.config_files[idx];
            let cfg_wt_base = cfg_wt_base.clone();
            let in_include_if = *in_include_if;
            let cfg_is_nested = *cfg_is_nested;
            let mut worktree_vals = Vec::new();
            for key_variant in ["worktree", "workTree", "WORKTREE"] {
                if let Some(wt_val) = file.string_by("core", None, key_variant) {
                    worktree_vals.push(bytes_to_latin1_raw(wt_val.as_ref()));
                }
            }
            let mut discovered = Vec::new();
            let mut discovered_hook_events = Vec::new();
            let mut discovered_http_ssl_subs = Vec::new();
            let mut discovered_submodule_gitdirs = Vec::new();
            let mut discovered_config_ref_targets = Vec::new();
            let mut file_hook_with_command = std::collections::BTreeSet::new();
            let mut file_hook_with_event = std::collections::BTreeSet::new();
            for section in file.sections() {
                let header = section.header();
                let section_name = bytes_to_latin1_raw(header.name().as_ref());
                if let Some(sub) = header.subsection_name()
                    && sub.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0)
                {
                    if self.security_error.is_none() {
                        self.security_error = Some(
                            "Untrusted repository config subsection contains forbidden CR/LF/NUL byte"
                                .to_string(),
                        );
                    }
                    break;
                }
                if section_name.eq_ignore_ascii_case("hookcmd") {
                    if self.security_error.is_none() {
                        self.security_error = Some(
                            "Untrusted repository config defines forbidden [hookcmd] section"
                                .to_string(),
                        );
                    }
                    break;
                } else if section_name.eq_ignore_ascii_case("hook") {
                    let Some(sub) = header.subsection_name() else {
                        for key_name in section.value_names() {
                            let trimmed_key = trim_git_config_ws(key_name.as_ref());
                            if trimmed_key.eq_ignore_ascii_case("command")
                                || trimmed_key.eq_ignore_ascii_case("event")
                            {
                                if self.security_error.is_none() {
                                    self.security_error = Some(
                                        "Untrusted repository config defines command/event under subsectionless [hook] section"
                                            .to_string(),
                                    );
                                }
                                break;
                            }
                        }
                        if self.security_error.is_some() {
                            break;
                        }
                        continue;
                    };
                    let sub_str = bytes_to_latin1_raw(sub.as_ref());
                    if sub_str.is_empty() || is_known_git_hook_event(&sub_str) {
                        for key_name in section.value_names() {
                            if trim_git_config_ws(key_name.as_ref()).eq_ignore_ascii_case("command")
                            {
                                if self.security_error.is_none() {
                                    self.security_error = Some(format!(
                                        "Untrusted repository config defines un-neutralizable [hook \"{sub_str}\"] command"
                                    ));
                                }
                                break;
                            }
                        }
                        if self.security_error.is_some() {
                            break;
                        }
                        continue;
                    }
                    let mut read_event = false;
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        let trimmed_key = trim_git_config_ws(key_str);
                        if trimmed_key.eq_ignore_ascii_case("command") {
                            if in_include_if {
                                file_hook_with_command.insert(sub_str.clone());
                            } else {
                                self.hook_friendly_with_command.insert(sub_str.clone());
                            }
                        } else if !read_event && trimmed_key.eq_ignore_ascii_case("event") {
                            read_event = true;
                            // Ordered `hook_friendly_with_event` state is tracked exclusively by
                            // the inline-include-ordered stream pass so out-of-order `gix` replay
                            // can never undo an included `event = ""` reset or reset-then-set.
                            for val in section.values(key_str) {
                                let ev_raw = bytes_to_latin1_raw(val.as_ref());
                                let ev = trim_git_config_ws(
                                    ev_raw.split('\0').next().unwrap_or(&ev_raw),
                                );
                                if ev.is_empty() {
                                    file_hook_with_event.remove(&sub_str);
                                } else {
                                    file_hook_with_event.insert(sub_str.clone());
                                    if ev
                                        .chars()
                                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                                    {
                                        discovered_hook_events.push(ev.to_ascii_lowercase());
                                    }
                                }
                            }
                        }
                    }
                    discovered.push((section_name, sub_str));
                    continue;
                } else if section_name.eq_ignore_ascii_case("gc")
                    && header.subsection_name().is_none()
                {
                    for key_name in section.value_names() {
                        if trim_git_config_ws(key_name.as_ref())
                            .eq_ignore_ascii_case("recentobjectshook")
                        {
                            if self.security_error.is_none() {
                                self.security_error = Some(
                                    "Untrusted repository config defines un-neutralizable multi-valued gc.recentObjectsHook"
                                        .to_string(),
                                );
                            }
                            break;
                        }
                    }
                    if self.security_error.is_some() {
                        break;
                    }
                } else if section_name.eq_ignore_ascii_case("remote")
                    && header.subsection_name().is_some()
                {
                    let mut read_fetch = false;
                    let mut read_push = false;
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        let trimmed_key = trim_git_config_ws(key_str);
                        if trimmed_key.eq_ignore_ascii_case("uploadpack")
                            || trimmed_key.eq_ignore_ascii_case("receivepack")
                        {
                            self.local_path_override_flags |= LOCAL_REMOTE_PACK_COMMAND;
                        } else if !read_fetch && trimmed_key.eq_ignore_ascii_case("fetch") {
                            read_fetch = true;
                            for val in section.values(key_str) {
                                discovered_config_ref_targets
                                    .push(bytes_to_latin1_raw(val.as_ref()));
                            }
                        } else if !read_push && trimmed_key.eq_ignore_ascii_case("push") {
                            read_push = true;
                            for val in section.values(key_str) {
                                discovered_config_ref_targets
                                    .push(bytes_to_latin1_raw(val.as_ref()));
                            }
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("branch")
                    && header.subsection_name().is_some()
                {
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("merge") {
                            for val in section.values(key_str) {
                                discovered_config_ref_targets
                                    .push(bytes_to_latin1_raw(val.as_ref()));
                            }
                            break;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("http") {
                    for key_name in section.value_names() {
                        if trim_git_config_ws(key_name.as_ref()).eq_ignore_ascii_case("sslverify") {
                            if let Some(sub) = header.subsection_name() {
                                discovered_http_ssl_subs.push(bytes_to_latin1_raw(sub.as_ref()));
                            } else {
                                self.local_path_override_flags |= LOCAL_HTTP_SSL_VERIFY;
                            }
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("url") {
                    for key_name in section.value_names() {
                        let trimmed_key = trim_git_config_ws(key_name.as_ref());
                        if trimmed_key.eq_ignore_ascii_case("insteadof")
                            || trimmed_key.eq_ignore_ascii_case("pushinsteadof")
                        {
                            self.local_path_override_flags |= LOCAL_REMOTE_PACK_COMMAND;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("protocol")
                    && header.subsection_name().is_none()
                {
                    for key_name in section.value_names() {
                        if trim_git_config_ws(key_name.as_ref()).eq_ignore_ascii_case("allow") {
                            self.local_path_override_flags |= LOCAL_REMOTE_PACK_COMMAND;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("submodule") {
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("gitdir") {
                            for val in section.values(key_str) {
                                discovered_submodule_gitdirs
                                    .push(bytes_to_latin1_raw(val.as_ref()));
                            }
                            break;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("core")
                    && header.subsection_name().is_none()
                {
                    let mut read_worktree = false;
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        let trimmed_key = trim_git_config_ws(key_str);
                        if !read_worktree && trimmed_key.eq_ignore_ascii_case("worktree") {
                            read_worktree = true;
                            for val in section.values(key_str) {
                                worktree_vals.push(bytes_to_latin1_raw(val.as_ref()));
                            }
                            if !cfg_is_nested && worktree_vals.is_empty() {
                                self.has_core_worktree = true;
                            }
                        } else if trimmed_key.eq_ignore_ascii_case("excludesfile") {
                            self.local_path_override_flags |= LOCAL_EXCLUDES_FILE;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("blame")
                    && header.subsection_name().is_none()
                {
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("ignorerevsfile") {
                            self.local_path_override_flags |= LOCAL_BLAME_IGNORE_REVS_FILE;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("mailmap")
                    && header.subsection_name().is_none()
                {
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("file") {
                            self.local_path_override_flags |= LOCAL_MAILMAP_FILE;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("diff")
                    && header.subsection_name().is_none()
                {
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("orderfile") {
                            self.local_path_override_flags |= LOCAL_DIFF_ORDER_FILE;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("commit")
                    && header.subsection_name().is_none()
                {
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("template") {
                            self.local_path_override_flags |= LOCAL_COMMIT_TEMPLATE;
                        }
                    }
                } else if section_name.eq_ignore_ascii_case("format")
                    && header.subsection_name().is_none()
                {
                    for key_name in section.value_names() {
                        let key_str: &str = key_name.as_ref();
                        if trim_git_config_ws(key_str).eq_ignore_ascii_case("signaturefile") {
                            self.local_path_override_flags |= LOCAL_FORMAT_SIGNATURE_FILE;
                        }
                    }
                }
                if let Some(sub) = header.subsection_name() {
                    let sub_str = bytes_to_latin1_raw(sub.as_ref());
                    if !sub_str.is_empty() {
                        discovered.push((section_name, sub_str));
                    }
                }
            }
            for name in file_hook_with_command {
                if !file_hook_with_event.contains(&name) {
                    self.hook_friendly_with_command.insert(name);
                }
            }
            for wt_val in worktree_vals {
                if cfg_is_nested {
                    self.record_nested_worktree_target(git_dir, &cfg_wt_base, &wt_val);
                } else {
                    self.record_core_worktree_target(&cfg_wt_base, &wt_val);
                }
            }
            for sub_gd in discovered_submodule_gitdirs {
                self.record_submodule_gitdir_target(git_dir, &cfg_wt_base, &sub_gd, cfg_is_nested);
            }
            for (sec, sub) in discovered {
                self.record_driver_section(&sec, &sub, &sub, &sub);
            }
            for ssl_sub in discovered_http_ssl_subs {
                self.record_http_ssl_verify_sub(&ssl_sub, &ssl_sub);
            }
            for ev in discovered_hook_events {
                if !self.check_override_budget() {
                    self.hook_events.insert(ev);
                }
            }
            for target in discovered_config_ref_targets {
                self.record_config_ref_target(target);
            }
        }

        let info_attrs = git_dir.join("info").join("attributes");
        self.record_watched_pre_read(info_attrs.clone());
        match read_raw_latin1_checked(&info_attrs) {
            Ok(Some(content)) => {
                for line in content.lines() {
                    if self.check_override_budget() {
                        break;
                    }
                    self.extract_attribute_drivers_from_line(line);
                }
            }
            Err(msg) => {
                if self.security_error.is_none() {
                    self.security_error = Some(msg);
                }
            }
            Ok(None) => {}
        }
    }

    fn into_plan(
        self,
        work_dir: &Path,
        work_dir_has_valid_dot_git: bool,
        work_dir_is_valid_bare: bool,
    ) -> Result<(RepoSanitizationPlan, Vec<(PathBuf, u64)>)> {
        if let Some(msg) = self.security_error {
            return Err(TigError::Security(msg));
        }
        if self.override_budget_exceeded {
            return Err(TigError::Security(format!(
                "Repository configuration exceeds maximum safe Git config override cap ({MAX_GIT_CONFIG_OVERRIDES})"
            )));
        }
        for name in &self.hook_friendly_with_command {
            if !self.hook_friendly_with_event.contains(name) {
                return Err(TigError::Security(format!(
                    "Untrusted repository config defines un-neutralizable [hook \"{name}\"] command without an explicit event key"
                )));
            }
        }

        let mut raw_pairs: Vec<(String, String)> = vec![
            ("core.fsmonitor".to_string(), "false".to_string()),
            ("core.hooksPath".to_string(), "/dev/null".to_string()),
            ("core.attributesFile".to_string(), "/dev/null".to_string()),
            ("core.useReplaceRefs".to_string(), "false".to_string()),
            ("index.threads".to_string(), "1".to_string()),
            ("grep.threads".to_string(), "1".to_string()),
            ("grep.fallbackToNoIndex".to_string(), "false".to_string()),
            ("mailmap.blob".to_string(), String::new()),
            ("diff.renameLimit".to_string(), "1000".to_string()),
            ("status.renameLimit".to_string(), "1000".to_string()),
            ("merge.renameLimit".to_string(), "1000".to_string()),
            ("checkout.workers".to_string(), "1".to_string()),
            (
                "core.alternateRefsCommand".to_string(),
                "/bin/false".to_string(),
            ),
            ("diff.external".to_string(), String::new()),
            ("core.pager".to_string(), "cat".to_string()),
            ("interactive.diffFilter".to_string(), String::new()),
            ("core.sshCommand".to_string(), "/bin/false".to_string()),
            ("core.gitProxy".to_string(), "/bin/false".to_string()),
            ("core.askPass".to_string(), "/bin/false".to_string()),
            ("credential.helper".to_string(), String::new()),
            ("protocol.ext.allow".to_string(), "never".to_string()),
            ("protocol.fd.allow".to_string(), "never".to_string()),
            ("protocol.file.allow".to_string(), "never".to_string()),
            ("promisor.acceptFromServer".to_string(), "none".to_string()),
            ("help.autoCorrect".to_string(), "0".to_string()),
            ("gpg.program".to_string(), "/bin/false".to_string()),
            ("gpg.openpgp.program".to_string(), "/bin/false".to_string()),
            ("gpg.x509.program".to_string(), "/bin/false".to_string()),
            ("gpg.ssh.program".to_string(), "/bin/false".to_string()),
            (
                "gpg.ssh.defaultKeyCommand".to_string(),
                "/bin/false".to_string(),
            ),
            (
                "uploadpack.packObjectsHook".to_string(),
                "/bin/false".to_string(),
            ),
            ("web.browser".to_string(), "/bin/false".to_string()),
            ("help.browser".to_string(), "/bin/false".to_string()),
            ("instaweb.browser".to_string(), "/bin/false".to_string()),
            ("instaweb.httpd".to_string(), "/bin/false".to_string()),
            ("imap.tunnel".to_string(), "/bin/false".to_string()),
            ("sendemail.identity".to_string(), String::new()),
            ("sendemail.smtpServer".to_string(), "/bin/false".to_string()),
            (
                "sendemail.sendmailCmd".to_string(),
                "/bin/false".to_string(),
            ),
            ("sendemail.toCmd".to_string(), "/bin/false".to_string()),
            ("sendemail.ccCmd".to_string(), "/bin/false".to_string()),
            ("sendemail.headerCmd".to_string(), "/bin/false".to_string()),
            ("sendemail.validate".to_string(), "false".to_string()),
            ("http.proxy".to_string(), String::new()),
            ("http.cookieFile".to_string(), String::new()),
            ("http.sslKey".to_string(), String::new()),
            ("http.sslCert".to_string(), String::new()),
            ("http.sslCAInfo".to_string(), String::new()),
            ("http.sslCAPath".to_string(), String::new()),
            ("http.proxySSLKey".to_string(), String::new()),
            ("http.proxySSLCert".to_string(), String::new()),
            ("http.proxySSLCAInfo".to_string(), String::new()),
            ("http.curloptResolve".to_string(), String::new()),
            ("http.saveCookies".to_string(), "false".to_string()),
            ("http.extraHeader".to_string(), String::new()),
            ("http.pinnedPubkey".to_string(), String::new()),
            ("https.proxy".to_string(), String::new()),
            ("gc.auto".to_string(), "0".to_string()),
            ("maintenance.auto".to_string(), "false".to_string()),
            ("init.templateDir".to_string(), String::new()),
            ("fetch.bundleURI".to_string(), String::new()),
            ("transfer.bundleURI".to_string(), "false".to_string()),
            ("fetch.writeCommitGraph".to_string(), "false".to_string()),
            ("diff.ignoreSubmodules".to_string(), "all".to_string()),
            ("status.submoduleSummary".to_string(), "false".to_string()),
            ("diff.submodule".to_string(), "short".to_string()),
            ("submodule.recurse".to_string(), "false".to_string()),
            ("fetch.recurseSubmodules".to_string(), "false".to_string()),
            ("push.recurseSubmodules".to_string(), "no".to_string()),
            ("color.ui".to_string(), "false".to_string()),
            ("color.diff".to_string(), "false".to_string()),
            ("color.status".to_string(), "false".to_string()),
            ("diff.noprefix".to_string(), "false".to_string()),
            ("diff.mnemonicPrefix".to_string(), "false".to_string()),
            ("diff.suppressBlankEmpty".to_string(), "false".to_string()),
            ("diff.relative".to_string(), "false".to_string()),
            ("apply.whitespace".to_string(), "nowarn".to_string()),
            // Unconditionally neutralize empty-subsection drivers (`[filter ""]`, `[diff ""]`,
            // `[merge ""]`, `[credential ""]`, `[remote ""]`, `[*tool ""]`, `[man ""]`,
            // `[trailer ""]`, `[browser ""]`, `[hook ""]`).
            ("filter..clean".to_string(), String::new()),
            ("filter..smudge".to_string(), String::new()),
            ("filter..process".to_string(), String::new()),
            ("filter..required".to_string(), "false".to_string()),
            ("diff..command".to_string(), String::new()),
            ("diff..textconv".to_string(), String::new()),
            ("diff..cachetextconv".to_string(), "false".to_string()),
            ("merge..driver".to_string(), String::new()),
            ("credential..helper".to_string(), String::new()),
            ("protocol..allow".to_string(), "never".to_string()),
            ("alias..command".to_string(), String::new()),
            ("http..proxy".to_string(), String::new()),
            ("http..cookieFile".to_string(), String::new()),
            ("http..sslKey".to_string(), String::new()),
            ("http..sslCert".to_string(), String::new()),
            ("http..sslCAInfo".to_string(), String::new()),
            ("http..sslCAPath".to_string(), String::new()),
            ("http..proxySSLKey".to_string(), String::new()),
            ("http..proxySSLCert".to_string(), String::new()),
            ("http..proxySSLCAInfo".to_string(), String::new()),
            ("http..curloptResolve".to_string(), String::new()),
            ("http..saveCookies".to_string(), "false".to_string()),
            ("http..extraHeader".to_string(), String::new()),
            ("http..pinnedPubkey".to_string(), String::new()),
            ("remote..uploadpack".to_string(), "/bin/false".to_string()),
            ("remote..receivepack".to_string(), "/bin/false".to_string()),
            ("remote..proxy".to_string(), String::new()),
            ("remote..vcs".to_string(), String::new()),
            ("difftool..cmd".to_string(), String::new()),
            ("difftool..path".to_string(), "/bin/false".to_string()),
            ("mergetool..cmd".to_string(), String::new()),
            ("mergetool..path".to_string(), "/bin/false".to_string()),
            ("guitool..cmd".to_string(), String::new()),
            ("man..cmd".to_string(), String::new()),
            ("man..path".to_string(), "/bin/false".to_string()),
            ("trailer..cmd".to_string(), String::new()),
            ("trailer..command".to_string(), String::new()),
            ("browser..cmd".to_string(), String::new()),
            ("browser..path".to_string(), "/bin/false".to_string()),
            ("tar..command".to_string(), "/bin/false".to_string()),
            (
                "sendemail..smtpServer".to_string(),
                "/bin/false".to_string(),
            ),
            (
                "sendemail..sendmailCmd".to_string(),
                "/bin/false".to_string(),
            ),
            ("sendemail..toCmd".to_string(), "/bin/false".to_string()),
            ("sendemail..ccCmd".to_string(), "/bin/false".to_string()),
            ("sendemail..headerCmd".to_string(), "/bin/false".to_string()),
            ("submodule..update".to_string(), "none".to_string()),
            ("submodule..ignore".to_string(), "all".to_string()),
            ("hook..enabled".to_string(), "false".to_string()),
            ("hook..event".to_string(), String::new()),
            ("hook..command".to_string(), String::new()),
        ];

        // Statically disable all 29 native `githooks(5)` events for Git 2.56+ config-based hooks
        // (covers both repository-local and global/system friendly-name hooks).
        for &ev in KNOWN_GIT_HOOK_EVENTS {
            raw_pairs.push((format!("hook.{ev}.enabled"), "false".to_string()));
        }

        // Neutralize repo-local path-bearing settings ONLY when the repository config itself
        // defines them, so user-global `core.excludesFile`, `blame.ignoreRevsFile`, and
        // `mailmap.file` remain aligned with Tier-1 `gix` on normal repositories.
        if self.local_path_override_flags & LOCAL_EXCLUDES_FILE != 0 {
            raw_pairs.push(("core.excludesFile".to_string(), String::new()));
        }
        if self.local_path_override_flags & LOCAL_BLAME_IGNORE_REVS_FILE != 0 {
            raw_pairs.push(("blame.ignoreRevsFile".to_string(), String::new()));
        }
        if self.local_path_override_flags & LOCAL_MAILMAP_FILE != 0 {
            raw_pairs.push(("mailmap.file".to_string(), String::new()));
        }
        if self.local_path_override_flags & LOCAL_DIFF_ORDER_FILE != 0 {
            raw_pairs.push(("diff.orderFile".to_string(), "/dev/null".to_string()));
        }
        if self.local_path_override_flags & LOCAL_COMMIT_TEMPLATE != 0 {
            raw_pairs.push(("commit.template".to_string(), "/dev/null".to_string()));
        }
        if self.local_path_override_flags & LOCAL_FORMAT_SIGNATURE_FILE != 0 {
            raw_pairs.push(("format.signatureFile".to_string(), "/dev/null".to_string()));
        }
        if self.local_path_override_flags & LOCAL_HTTP_SSL_VERIFY != 0 {
            raw_pairs.push(("http.sslVerify".to_string(), "true".to_string()));
        }
        let disable_transport_protocols =
            self.local_path_override_flags & LOCAL_REMOTE_PACK_COMMAND != 0;
        if disable_transport_protocols {
            raw_pairs.push(("protocol.allow".to_string(), "never".to_string()));
        }

        for name in self.filter_drivers {
            raw_pairs.push((format!("filter.{name}.clean"), String::new()));
            raw_pairs.push((format!("filter.{name}.smudge"), String::new()));
            raw_pairs.push((format!("filter.{name}.process"), String::new()));
            raw_pairs.push((format!("filter.{name}.required"), "false".to_string()));
        }
        for name in self.diff_drivers {
            raw_pairs.push((format!("diff.{name}.command"), String::new()));
            raw_pairs.push((format!("diff.{name}.textconv"), String::new()));
            raw_pairs.push((format!("diff.{name}.cachetextconv"), "false".to_string()));
        }
        for name in self.merge_drivers {
            raw_pairs.push((format!("merge.{name}.driver"), String::new()));
        }
        for alias in self.alias_keys {
            raw_pairs.push((format!("alias.{alias}"), String::new()));
        }
        for alias_sub in self.alias_subsections {
            raw_pairs.push((format!("alias.{alias_sub}.command"), String::new()));
        }
        for pager_cmd in self.pager_keys {
            raw_pairs.push((format!("pager.{pager_cmd}"), "false".to_string()));
        }
        for cred_url in self.credential_urls {
            raw_pairs.push((format!("credential.{cred_url}.helper"), String::new()));
        }
        for http_url in self.http_urls {
            raw_pairs.push((format!("http.{http_url}.proxy"), String::new()));
            raw_pairs.push((format!("http.{http_url}.cookieFile"), String::new()));
            raw_pairs.push((format!("http.{http_url}.sslKey"), String::new()));
            raw_pairs.push((format!("http.{http_url}.sslCert"), String::new()));
            raw_pairs.push((format!("http.{http_url}.sslCAInfo"), String::new()));
            raw_pairs.push((format!("http.{http_url}.sslCAPath"), String::new()));
            raw_pairs.push((format!("http.{http_url}.proxySSLKey"), String::new()));
            raw_pairs.push((format!("http.{http_url}.proxySSLCert"), String::new()));
            raw_pairs.push((format!("http.{http_url}.proxySSLCAInfo"), String::new()));
            raw_pairs.push((format!("http.{http_url}.curloptResolve"), String::new()));
            raw_pairs.push((format!("http.{http_url}.saveCookies"), "false".to_string()));
            raw_pairs.push((format!("http.{http_url}.extraHeader"), String::new()));
            raw_pairs.push((format!("http.{http_url}.pinnedPubkey"), String::new()));
        }
        for ssl_url in self.http_ssl_verify_urls {
            raw_pairs.push((format!("http.{ssl_url}.sslVerify"), "true".to_string()));
        }
        for proto in self.protocol_names {
            raw_pairs.push((format!("protocol.{proto}.allow"), "never".to_string()));
        }
        for remote in self.remote_names {
            raw_pairs.push((
                format!("remote.{remote}.uploadpack"),
                "/bin/false".to_string(),
            ));
            raw_pairs.push((
                format!("remote.{remote}.receivepack"),
                "/bin/false".to_string(),
            ));
            raw_pairs.push((format!("remote.{remote}.proxy"), String::new()));
            raw_pairs.push((format!("remote.{remote}.vcs"), String::new()));
        }
        for tool in self.tool_names {
            raw_pairs.push((format!("difftool.{tool}.cmd"), String::new()));
            raw_pairs.push((format!("difftool.{tool}.path"), "/bin/false".to_string()));
            raw_pairs.push((format!("mergetool.{tool}.cmd"), String::new()));
            raw_pairs.push((format!("mergetool.{tool}.path"), "/bin/false".to_string()));
            raw_pairs.push((format!("guitool.{tool}.cmd"), String::new()));
            raw_pairs.push((format!("man.{tool}.cmd"), String::new()));
            raw_pairs.push((format!("man.{tool}.path"), "/bin/false".to_string()));
        }
        for trailer in self.trailer_names {
            raw_pairs.push((format!("trailer.{trailer}.cmd"), String::new()));
            raw_pairs.push((format!("trailer.{trailer}.command"), String::new()));
        }
        for browser in self.browser_names {
            raw_pairs.push((format!("browser.{browser}.cmd"), String::new()));
            raw_pairs.push((format!("browser.{browser}.path"), "/bin/false".to_string()));
        }
        for fmt in self.tar_formats {
            raw_pairs.push((format!("tar.{fmt}.command"), "/bin/false".to_string()));
        }
        for ident in self.sendemail_identities {
            raw_pairs.push((
                format!("sendemail.{ident}.smtpServer"),
                "/bin/false".to_string(),
            ));
            raw_pairs.push((
                format!("sendemail.{ident}.sendmailCmd"),
                "/bin/false".to_string(),
            ));
            raw_pairs.push((format!("sendemail.{ident}.toCmd"), "/bin/false".to_string()));
            raw_pairs.push((format!("sendemail.{ident}.ccCmd"), "/bin/false".to_string()));
            raw_pairs.push((
                format!("sendemail.{ident}.headerCmd"),
                "/bin/false".to_string(),
            ));
        }
        for submod in self.submodule_names {
            raw_pairs.push((format!("submodule.{submod}.update"), "none".to_string()));
            raw_pairs.push((format!("submodule.{submod}.ignore"), "all".to_string()));
        }
        for hook_name in self.hook_names {
            // Never emit `hook.<event>.command=` for a known `githooks(5)` event name: Git 2.56+
            // treats multi-valued `hook.<event>.command=""` as an executable empty command and
            // fails `git commit` with `error: cannot run : No such file or directory`.
            if is_known_git_hook_event(&hook_name) {
                continue;
            }
            raw_pairs.push((format!("hook.{hook_name}.enabled"), "false".to_string()));
            raw_pairs.push((format!("hook.{hook_name}.event"), String::new()));
            raw_pairs.push((format!("hook.{hook_name}.command"), String::new()));
        }
        for hook_ev in self.hook_events {
            if !KNOWN_GIT_HOOK_EVENTS.contains(&hook_ev.as_str()) {
                raw_pairs.push((format!("hook.{hook_ev}.enabled"), "false".to_string()));
            }
        }

        let mut env_config_pairs: Vec<(std::ffi::OsString, std::ffi::OsString)> = raw_pairs
            .iter()
            .map(|(k, v)| (latin1_to_os_string(k), latin1_to_os_string(v)))
            .collect();

        let pin_work_tree = if work_dir_has_valid_dot_git || self.has_core_worktree {
            let wt_os = work_dir.as_os_str().to_os_string();
            env_config_pairs.push((
                std::ffi::OsString::from("core.bare"),
                std::ffi::OsString::from("false"),
            ));
            env_config_pairs.push((std::ffi::OsString::from("core.worktree"), wt_os));
            Some(work_dir.to_path_buf())
        } else {
            None
        };

        // Reserve 3 slots for `core.editor`, `sequence.editor`, and `protocol.allow` added per invocation.
        if env_config_pairs.len().saturating_add(3) > MAX_GIT_CONFIG_OVERRIDES {
            return Err(TigError::Security(format!(
                "Repository configuration exceeds maximum safe Git config override cap ({MAX_GIT_CONFIG_OVERRIDES})"
            )));
        }

        // Git ignores `[extensions]` when `core.repositoryformatversion` is `0` or omitted.
        let empty_tree_hash = if self.is_sha256 && self.repo_format_version.unwrap_or(0) >= 1 {
            SHA256_EMPTY_TREE_HEX
        } else {
            SHA1_EMPTY_TREE_HEX
        };

        Ok((
            RepoSanitizationPlan {
                empty_tree_hash,
                pin_work_tree,
                work_dir_is_valid_bare,
                disable_transport_protocols,
                core_worktree_targets: self.core_worktree_targets,
                env_config_pairs,
                watched_files: self.watched_files,
            },
            self.pre_read_fingerprints,
        ))
    }

    /// Parses a single line from `$GIT_DIR/info/attributes` or `.gitattributes` (including
    /// C-style quoted patterns without trailing spaces such as `"*"filter=evil`, lines starting
    /// with vertical tab `\x0b#`, and lines containing interior `\0` bytes truncated by
    /// `attr.c:parse_attr_line`) and inserts any discovered `filter`, `diff`, or `merge` driver
    /// names while enforcing `MAX_GIT_CONFIG_OVERRIDES` inside the token loop.
    fn extract_attribute_drivers_from_line(&mut self, line: &str) {
        let stripped_nul = if line.contains('\0') {
            Some(line.replace('\0', ""))
        } else {
            None
        };
        let segments = line.split('\0').chain(stripped_nul.as_deref());

        for segment in segments {
            if self.override_budget_exceeded {
                return;
            }
            let line_no_bom = segment.strip_prefix('\u{FEFF}').unwrap_or(segment);
            let git_trimmed = line_no_bom.trim_matches([' ', '\t', '\r', '\n']);
            if git_trimmed.is_empty() || git_trimmed.starts_with('#') {
                continue;
            }

            let mut candidate_slices = vec![git_trimmed];
            let unicode_trimmed = line_no_bom.trim();
            if unicode_trimmed != git_trimmed && !unicode_trimmed.is_empty() {
                candidate_slices.push(unicode_trimmed);
            }
            for base_slice in [git_trimmed, unicode_trimmed] {
                if let Some(after_open_quote) = base_slice.strip_prefix('"') {
                    let mut escaped = false;
                    for (idx, ch) in after_open_quote.char_indices() {
                        if escaped {
                            escaped = false;
                            continue;
                        }
                        if ch == '\\' {
                            escaped = true;
                        } else if ch == '"' {
                            let remainder = after_open_quote[idx + 1..].trim();
                            if !remainder.is_empty() {
                                candidate_slices.push(remainder);
                            }
                            break;
                        }
                    }
                }
            }

            for slice in candidate_slices {
                let iter_git = slice.split([' ', '\t', '\r', '\n']);
                let iter_unicode = slice.split_whitespace();
                for raw_token in iter_git.chain(iter_unicode) {
                    if self.check_override_budget() {
                        return;
                    }
                    if raw_token.is_empty() {
                        continue;
                    }
                    let mut subtokens = vec![raw_token];
                    if let Some((_, after_q)) = raw_token.rsplit_once('"')
                        && !after_q.is_empty()
                    {
                        subtokens.push(after_q);
                    }
                    for sub in subtokens {
                        let token = sub
                            .strip_prefix('-')
                            .or_else(|| sub.strip_prefix('!'))
                            .unwrap_or(sub);
                        if let Some((prefix, raw_name)) = token.split_once('=') {
                            let clean_name = raw_name.trim_matches('"').trim_matches('\'');
                            if prefix.eq_ignore_ascii_case("filter") {
                                insert_safe_driver_name(&mut self.filter_drivers, raw_name);
                                insert_safe_driver_name(&mut self.filter_drivers, clean_name);
                            } else if prefix.eq_ignore_ascii_case("diff") {
                                insert_safe_driver_name(&mut self.diff_drivers, raw_name);
                                insert_safe_driver_name(&mut self.diff_drivers, clean_name);
                            } else if prefix.eq_ignore_ascii_case("merge") {
                                insert_safe_driver_name(&mut self.merge_drivers, raw_name);
                                insert_safe_driver_name(&mut self.merge_drivers, clean_name);
                            }
                            if self.check_override_budget() {
                                return;
                            }
                        }
                    }
                }
            }
        }
    }
}

fn insert_safe_driver_name(set: &mut std::collections::BTreeSet<String>, name: &str) {
    if !name.is_empty() && !name.contains('\0') && !name.contains('\n') && !name.contains('\r') {
        set.insert(name.to_string());
        set.insert(name.to_ascii_lowercase());
    }
}

fn hash_metadata(meta: &std::fs::Metadata, hasher: &mut impl std::hash::Hasher) {
    use std::hash::Hash;
    meta.len().hash(hasher);
    meta.file_type().is_symlink().hash(hasher);
    meta.file_type().is_file().hash(hasher);
    if let Ok(mtime) = meta.modified()
        && let Ok(dur) = mtime.duration_since(std::time::UNIX_EPOCH)
    {
        true.hash(hasher);
        dur.as_secs().hash(hasher);
        dur.subsec_nanos().hash(hasher);
    } else {
        false.hash(hasher);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.dev().hash(hasher);
        meta.ino().hash(hasher);
        meta.ctime().hash(hasher);
        meta.ctime_nsec().hash(hasher);
        meta.mode().hash(hasher);
    }
}

/// Maximum size of a recently modified watched file eligible for racy-clean content hashing
/// (aligned with [`MAX_CONFIG_FILE_BYTES`] and only triggered within the 2-second racy window).
const RACY_CLEAN_MAX_BYTES: u64 = MAX_CONFIG_FILE_BYTES;

/// Returns the racy-clean cutoff timestamp (`now - 2s`). Files modified at or after this
/// cutoff may have experienced a same-tick/same-second in-place rewrite, so small files
/// within this window include a content hash alongside metadata.
fn racy_clean_cutoff() -> std::time::SystemTime {
    std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(2))
        .unwrap_or(std::time::UNIX_EPOCH)
}

fn is_metadata_racy(meta: &std::fs::Metadata, cutoff: std::time::SystemTime) -> bool {
    if let Ok(mtime) = meta.modified() {
        if mtime >= cutoff {
            return true;
        }
    } else {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let Ok(cutoff_dur) = cutoff.duration_since(std::time::UNIX_EPOCH) {
            let ctime_secs = u64::try_from(meta.ctime()).unwrap_or(0);
            if ctime_secs >= cutoff_dur.as_secs() {
                return true;
            }
        }
    }
    false
}

fn hash_file_entry(
    path: &Path,
    cutoff: std::time::SystemTime,
    hasher: &mut impl std::hash::Hasher,
) {
    use std::hash::Hash;
    use std::io::Read as _;

    path.hash(hasher);
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            1u8.hash(hasher);
            hash_metadata(&meta, hasher);
            let effective_meta = if meta.file_type().is_symlink() {
                if let Ok(link_target) = std::fs::read_link(path) {
                    4u8.hash(hasher);
                    link_target.hash(hasher);
                }
                if let Ok(target_meta) = std::fs::metadata(path) {
                    2u8.hash(hasher);
                    hash_metadata(&target_meta, hasher);
                    Some(target_meta)
                } else {
                    0u8.hash(hasher);
                    None
                }
            } else {
                Some(meta)
            };
            if let Some(m) = effective_meta
                && m.is_file()
                && m.len() <= RACY_CLEAN_MAX_BYTES
                && is_metadata_racy(&m, cutoff)
                && let Ok(file) = open_readonly_nonblocking(path)
                && let Ok(fd_meta) = file.metadata()
                && fd_meta.is_file()
            {
                let mut buf = Vec::with_capacity(fd_meta.len().min(65_536) as usize);
                if file
                    .take(RACY_CLEAN_MAX_BYTES + 1)
                    .read_to_end(&mut buf)
                    .is_ok()
                {
                    3u8.hash(hasher);
                    buf.hash(hasher);
                }
            }
        }
        Err(_) => {
            0u8.hash(hasher);
        }
    }
}

fn compute_single_file_fingerprint(path: &Path, cutoff: std::time::SystemTime) -> u64 {
    use std::hash::Hasher;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    hash_file_entry(path, cutoff, &mut hasher);
    hasher.finish()
}

/// Computes a deterministic 64-bit metadata fingerprint over the watched config and
/// attribute files, avoiding file reads on steady-state files while applying Git's
/// 2-second racy-clean safeguard for recently modified small files.
fn compute_files_metadata_fingerprint(files: &[PathBuf]) -> u64 {
    use std::hash::Hasher;
    let cutoff = racy_clean_cutoff();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for path in files {
        hash_file_entry(path, cutoff, &mut hasher);
    }
    hasher.finish()
}

/// Collects `.gitattributes`, `.gitignore`, and any nested `<subdir>/.git` entries (for untracked
/// embedded repositories, matching ASCII case-insensitively for macOS APFS parity) across
/// `work_dir` and its non-symlink subdirectories using zero-lstat `d_type` traversal (parallelized
/// via Rayon on large worktrees) and failing closed if directory depth (>64) or count (>131,072)
/// exceeds safe limits.
fn collect_worktree_gitattributes_and_nested_gits(
    work_dir: &Path,
    attr_out: &mut Vec<PathBuf>,
    gitignore_out: &mut Vec<PathBuf>,
    nested_gits_out: &mut Vec<(PathBuf, PathBuf)>,
) -> std::result::Result<(), String> {
    const MAX_WT_DIR_SCAN: usize = 131_072;
    const MAX_WT_DIR_DEPTH: usize = 64;
    type SubtreeWalkResult = (Vec<PathBuf>, Vec<PathBuf>, Vec<(PathBuf, PathBuf)>);

    attr_out.push(work_dir.join(".gitattributes"));
    gitignore_out.push(work_dir.join(".gitignore"));
    let root_entries = match std::fs::read_dir(work_dir) {
        Ok(e) => e,
        Err(e) if is_searchable_dir(work_dir) => {
            return Err(format!(
                "Untrusted repository worktree directory '{}' is searchable but unreadable (possible chmod 0111 evasion): {e}",
                work_dir.display()
            ));
        }
        Err(_) => return Ok(()),
    };
    let root_dot_git = work_dir.join(".git");
    let mut top_dirs: Vec<PathBuf> = Vec::new();
    for entry_res in root_entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let fname = entry.file_name();
        let ep = entry.path();
        if fname == ".git" {
            continue;
        }
        if os_eq_ignore_ascii_case(&fname, ".git") {
            if is_same_existing_path(&ep, &root_dot_git) {
                continue;
            }
            nested_gits_out.push((work_dir.to_path_buf(), ep.clone()));
        } else if os_eq_ignore_ascii_case(&fname, ".gitattributes") && !attr_out.contains(&ep) {
            attr_out.push(ep.clone());
        } else if os_eq_ignore_ascii_case(&fname, ".gitignore") && !gitignore_out.contains(&ep) {
            gitignore_out.push(ep.clone());
        }
        if let Ok(ft) = entry.file_type()
            && ft.is_dir()
            && !ft.is_symlink()
        {
            top_dirs.push(ep);
        }
    }

    let dirs_visited = std::sync::atomic::AtomicUsize::new(1);
    let scan_subtree = |start: PathBuf| -> std::result::Result<SubtreeWalkResult, String> {
        use std::sync::atomic::Ordering;
        let mut local_attrs = Vec::new();
        let mut local_ignores = Vec::new();
        let mut local_nested = Vec::new();
        let mut queue: std::collections::VecDeque<(PathBuf, usize)> =
            std::collections::VecDeque::new();
        queue.push_back((start, 1));
        while let Some((dir, depth)) = queue.pop_front() {
            if depth > MAX_WT_DIR_DEPTH {
                return Err(format!(
                    "Untrusted repository worktree directory depth exceeds maximum safe limit ({MAX_WT_DIR_DEPTH})"
                ));
            }
            if dirs_visited.fetch_add(1, Ordering::Relaxed) >= MAX_WT_DIR_SCAN {
                return Err(format!(
                    "Untrusted repository worktree directory count exceeds maximum safe limit ({MAX_WT_DIR_SCAN})"
                ));
            }
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) if is_searchable_dir(&dir) => {
                    return Err(format!(
                        "Untrusted repository worktree directory '{}' is searchable but unreadable (possible chmod 0111 evasion): {e}",
                        dir.display()
                    ));
                }
                Err(_) => continue,
            };
            for entry_res in entries {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let fname = entry.file_name();
                let ep = entry.path();
                if os_eq_ignore_ascii_case(&fname, ".git") {
                    local_nested.push((dir.clone(), ep.clone()));
                    if fname == ".git" {
                        continue;
                    }
                } else if os_eq_ignore_ascii_case(&fname, ".gitattributes") {
                    local_attrs.push(ep.clone());
                } else if os_eq_ignore_ascii_case(&fname, ".gitignore") {
                    local_ignores.push(ep.clone());
                }
                if let Ok(ft) = entry.file_type()
                    && ft.is_dir()
                    && !ft.is_symlink()
                {
                    queue.push_back((ep, depth + 1));
                }
            }
        }
        Ok((local_attrs, local_ignores, local_nested))
    };

    let mut found_attrs = Vec::new();
    let mut found_ignores = Vec::new();
    let mut found_nested = Vec::new();
    if top_dirs.len() >= 4 {
        use rayon::prelude::*;
        let results: std::result::Result<Vec<_>, String> =
            top_dirs.into_par_iter().map(scan_subtree).collect();
        for (a, gi, n) in results? {
            found_attrs.extend(a);
            found_ignores.extend(gi);
            found_nested.extend(n);
        }
    } else {
        for dir in top_dirs {
            let (a, gi, n) = scan_subtree(dir)?;
            found_attrs.extend(a);
            found_ignores.extend(gi);
            found_nested.extend(n);
        }
    }
    found_attrs.sort();
    found_ignores.sort();
    found_nested.sort();
    attr_out.extend(found_attrs);
    gitignore_out.extend(found_ignores);
    nested_gits_out.extend(found_nested);
    Ok(())
}

/// Builds an uncached [`RepoSanitizationPlan`] for `work_dir`, returning both the plan
/// and the pre-read per-file fingerprints used to reject concurrent scan races.
fn build_repo_config_sanitization_with_pre_reads(
    work_dir: &Path,
) -> Result<(RepoSanitizationPlan, Vec<(PathBuf, u64)>)> {
    let mut scanner = ConfigSanitizationScanner::default();
    let meta = discover_git_metadata_dirs_with_watched(work_dir, &mut scanner.security_error);
    scanner.watched_files.extend(meta.watched);
    scanner.pre_read_fingerprints.extend(meta.pre_reads);
    scanner.repo_worktree_root = meta
        .repo_worktree_root
        .clone()
        .or_else(|| Some(work_dir.to_path_buf()));
    // Harvest user-global and system `filter.*`/`diff.*`/`merge.*`/`hook.*` driver names and
    // `safe.directory` entries first so locked plumbing probes honor the user's explicit
    // `safe.directory` trust and neutralize global drivers.
    if !scanner.override_budget_exceeded && scanner.security_error.is_none() {
        scanner.scan_global_and_system_drivers(work_dir);
    }
    let primary_dir = meta.primary_repo_dir.or_else(|| meta.dirs.first().cloned());
    let worktree_base = meta.dirs.last().cloned();
    for git_dir in expand_with_precomposed_paths(&meta.dirs) {
        if scanner.override_budget_exceeded || scanner.security_error.is_some() {
            break;
        }
        let wt_base = worktree_base.as_deref().unwrap_or(git_dir.as_path());
        let allow_repo_format = primary_dir.as_deref() == Some(git_dir.as_path());
        scanner.scan_git_dir(&git_dir, wt_base, allow_repo_format, false);
        scanner.scan_modules_dir(&git_dir.join("modules"), 0);
    }
    if !scanner.override_budget_exceeded && scanner.security_error.is_none() {
        scanner.scan_gitmodules_file(&work_dir.join(".gitmodules"));
        if let Some(ref wt_root) = meta.repo_worktree_root
            && wt_root != work_dir
        {
            scanner.scan_gitmodules_file(&wt_root.join(".gitmodules"));
        }
        let mut mm_roots = vec![work_dir.to_path_buf()];
        if let Some(ref wt_root) = meta.repo_worktree_root
            && wt_root != work_dir
        {
            mm_roots.push(wt_root.clone());
        }
        for root in expand_with_precomposed_paths(&mm_roots) {
            let mm_path = root.join(".mailmap");
            scanner.record_watched_pre_read(mm_path.clone());
            if let Err(msg) =
                verify_regular_git_metadata_file(&mm_path, Some(MAX_CONFIG_FILE_BYTES))
            {
                scanner.security_error = Some(msg);
                break;
            }
        }
    }
    let active_wt_root = meta
        .repo_worktree_root
        .as_deref()
        .unwrap_or(work_dir)
        .to_path_buf();
    if !scanner.override_budget_exceeded
        && scanner.security_error.is_none()
        && let Some(ref active_git_dir) = worktree_base
    {
        let active_common = primary_dir.as_deref().unwrap_or(active_git_dir.as_path());
        for ref_target in &scanner.config_ref_targets {
            if let Err(msg) =
                verify_config_refspec_value_nonblocking(ref_target, active_git_dir, active_common)
            {
                scanner.security_error = Some(msg);
                break;
            }
        }
        if scanner.security_error.is_none() {
            let wt_roots = if active_wt_root == work_dir {
                vec![active_wt_root.clone()]
            } else {
                vec![active_wt_root.clone(), work_dir.to_path_buf()]
            };
            scanner.scan_index_and_head_submodules(active_git_dir, active_common, &wt_roots, 0);
        }
    }
    if !scanner.override_budget_exceeded && scanner.security_error.is_none() {
        let mut attr_files = Vec::new();
        let mut gitignore_files = Vec::new();
        let mut nested_gits = Vec::new();
        for scan_root in expand_with_precomposed_paths(std::slice::from_ref(&active_wt_root)) {
            if let Err(msg) = collect_worktree_gitattributes_and_nested_gits(
                &scan_root,
                &mut attr_files,
                &mut gitignore_files,
                &mut nested_gits,
            ) {
                scanner.security_error = Some(msg);
                break;
            }
        }
        if scanner.security_error.is_none() && work_dir != active_wt_root.as_path() {
            for scan_root in expand_with_precomposed_paths(&[work_dir.to_path_buf()]) {
                if let Err(msg) = collect_worktree_gitattributes_and_nested_gits(
                    &scan_root,
                    &mut attr_files,
                    &mut gitignore_files,
                    &mut nested_gits,
                ) {
                    scanner.security_error = Some(msg);
                    break;
                }
            }
        }
        for gi_file in gitignore_files {
            if scanner.override_budget_exceeded || scanner.security_error.is_some() {
                break;
            }
            scanner.record_watched_pre_read(gi_file.clone());
            if let Err(msg) =
                verify_regular_git_metadata_file(&gi_file, Some(MAX_CONFIG_FILE_BYTES))
            {
                scanner.security_error = Some(msg);
                break;
            }
        }
        for (sub_wt, sub_dot_git) in nested_gits {
            if scanner.override_budget_exceeded || scanner.security_error.is_some() {
                break;
            }
            scanner.scan_nested_git_entry(&sub_dot_git, &sub_wt, 0);
        }
        let mut drain_round = 0usize;
        while !scanner.submodule_gitdir_targets.is_empty()
            && !scanner.override_budget_exceeded
            && scanner.security_error.is_none()
        {
            drain_round += 1;
            if drain_round > 8 {
                scanner.security_error = Some(
                    "Untrusted repository exceeds maximum safe nested submodule depth (8)"
                        .to_string(),
                );
                break;
            }
            let pending = std::mem::take(&mut scanner.submodule_gitdir_targets);
            for (gd_path, base_wt) in pending {
                if scanner.override_budget_exceeded || scanner.security_error.is_some() {
                    break;
                }
                scanner.scan_nested_git_entry(&gd_path, &base_wt, drain_round);
            }
        }
        for wt_attrs in attr_files {
            if scanner.override_budget_exceeded || scanner.security_error.is_some() {
                break;
            }
            scanner.record_watched_pre_read(wt_attrs.clone());
            match read_raw_latin1_checked(&wt_attrs) {
                Ok(Some(content)) => {
                    for line in content.lines() {
                        if scanner.check_override_budget() {
                            break;
                        }
                        scanner.extract_attribute_drivers_from_line(line);
                    }
                }
                Err(msg) => {
                    if scanner.security_error.is_none() {
                        scanner.security_error = Some(msg);
                    }
                    break;
                }
                Ok(None) => {}
            }
        }
    }
    scanner.into_plan(
        work_dir,
        meta.work_dir_has_valid_dot_git,
        meta.work_dir_is_valid_bare,
    )
}

/// Builds an uncached [`RepoSanitizationPlan`] for `work_dir`.
#[cfg(test)]
fn build_repo_config_sanitization(work_dir: &Path) -> Result<RepoSanitizationPlan> {
    build_repo_config_sanitization_with_pre_reads(work_dir).map(|(plan, _)| plan)
}

/// Scans `git_dir`, `common_dir`, and all recursive `[include]` / `[includeIf]` directives
/// up to depth 16, returning every resolved `core.worktree` path.
///
/// Fails closed with [`TigError::Security`] if the repository configuration contains an
/// unscannable include path, special device/oversized config file, or exceeds the override cap.
pub(crate) fn collect_core_worktree_targets(
    git_dir: &Path,
    common_dir: &Path,
) -> Result<Vec<PathBuf>> {
    let mut scanner = ConfigSanitizationScanner::default();
    if common_dir != git_dir {
        scanner.scan_git_dir(common_dir, git_dir, true, false);
    }
    if !scanner.override_budget_exceeded && scanner.security_error.is_none() {
        scanner.scan_git_dir(git_dir, git_dir, common_dir == git_dir, false);
    }
    if let Some(msg) = scanner.security_error {
        return Err(TigError::Security(msg));
    }
    if scanner.override_budget_exceeded {
        return Err(TigError::Security(format!(
            "Repository configuration exceeds maximum safe Git config override cap ({MAX_GIT_CONFIG_OVERRIDES})"
        )));
    }
    Ok(scanner.core_worktree_targets)
}

/// Returns a cached [`RepoSanitizationPlan`] if the metadata fingerprint of all watched
/// repository config and attribute files matches, or rebuilds and updates the cache.
///
/// All filesystem `stat` calls and config scans execute outside the `PLAN_CACHE` lock.
fn get_or_build_repo_sanitization_plan(
    work_dir: &Path,
) -> Result<std::sync::Arc<RepoSanitizationPlan>> {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex, OnceLock};

    #[derive(Clone, PartialEq, Eq)]
    struct CacheKey {
        canonical_dir: PathBuf,
        git_dir: Option<std::ffi::OsString>,
        git_common_dir: Option<std::ffi::OsString>,
        git_config_global: Option<std::ffi::OsString>,
        git_config_system: Option<std::ffi::OsString>,
        git_config_nosystem: Option<std::ffi::OsString>,
        xdg_config_home: Option<std::ffi::OsString>,
        home: Option<std::ffi::OsString>,
    }
    type CacheEntry = (CacheKey, u64, Arc<RepoSanitizationPlan>);
    static PLAN_CACHE: OnceLock<Mutex<VecDeque<CacheEntry>>> = OnceLock::new();
    let cache_mutex = PLAN_CACHE.get_or_init(|| Mutex::new(VecDeque::with_capacity(16)));
    let canonical_dir = work_dir
        .canonicalize()
        .unwrap_or_else(|_| work_dir.to_path_buf());
    let canonical_key = CacheKey {
        canonical_dir: canonical_dir.clone(),
        git_dir: std::env::var_os("GIT_DIR"),
        git_common_dir: std::env::var_os("GIT_COMMON_DIR"),
        git_config_global: std::env::var_os("GIT_CONFIG_GLOBAL"),
        git_config_system: std::env::var_os("GIT_CONFIG_SYSTEM"),
        git_config_nosystem: std::env::var_os("GIT_CONFIG_NOSYSTEM"),
        xdg_config_home: std::env::var_os("XDG_CONFIG_HOME"),
        home: std::env::var_os("HOME"),
    };

    let cached_candidate = cache_mutex.lock().ok().and_then(|guard| {
        guard
            .iter()
            .find(|(key, _, _)| key == &canonical_key)
            .map(|(_, hash, plan)| (*hash, Arc::clone(plan)))
    });

    if let Some((cached_hash, cached_plan)) = cached_candidate {
        let current_hash = compute_files_metadata_fingerprint(&cached_plan.watched_files);
        if cached_hash == current_hash {
            return Ok(cached_plan);
        }
    }

    let (raw_plan, pre_reads) = build_repo_config_sanitization_with_pre_reads(&canonical_dir)?;
    let plan = Arc::new(raw_plan);

    // Reject caching if any watched file mutated between its pre-read stat and scan completion.
    let cutoff = racy_clean_cutoff();
    let scan_stable = pre_reads
        .iter()
        .all(|(p, pre_fp)| compute_single_file_fingerprint(p, cutoff) == *pre_fp);
    if scan_stable {
        let fingerprint = compute_files_metadata_fingerprint(&plan.watched_files);
        if let Ok(mut guard) = cache_mutex.lock() {
            guard.retain(|(key, _, _)| key != &canonical_key);
            if guard.len() >= 16 {
                guard.pop_front();
            }
            guard.push_back((canonical_key, fingerprint, Arc::clone(&plan)));
        }
    }

    Ok(plan)
}

/// Strips relative or empty segments (such as `.` or `""`) from `PATH` on `cmd` so an
/// untrusted repository containing `./git-remote-ssh`, `./git-remote-git`, or `./git` can
/// never hijack executable lookups when `current_dir` is inside the repository.
fn sanitize_path_env(cmd: &mut std::process::Command) {
    if let Some(raw_path) = std::env::var_os("PATH") {
        let mut had_relative = false;
        let mut abs_dirs = Vec::new();
        for dir in std::env::split_paths(&raw_path) {
            if dir.is_absolute() {
                abs_dirs.push(dir);
            } else {
                had_relative = true;
            }
        }
        if had_relative {
            if abs_dirs.is_empty() {
                cmd.env("PATH", "/usr/bin:/bin");
            } else if let Ok(joined) = std::env::join_paths(abs_dirs) {
                cmd.env("PATH", joined);
            }
        }
    }
}

/// Removes inherited `GIT_CONFIG_KEY_*` and `GIT_CONFIG_VALUE_*` variables from `cmd`
/// so parent process or nested-shell overrides cannot leak into or break the child's
/// `GIT_CONFIG_COUNT` array.
fn clear_inherited_git_config_env(cmd: &mut std::process::Command) {
    cmd.env_remove("GIT_CONFIG")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT");
    for (k, _) in std::env::vars_os() {
        let lossy = k.to_string_lossy();
        if lossy.starts_with("GIT_CONFIG_KEY_") || lossy.starts_with("GIT_CONFIG_VALUE_") {
            cmd.env_remove(&k);
        }
    }
}

/// Probes whether `git_bin` supports `GIT_CONFIG_COUNT` environment configuration (Git >= 2.32).
///
/// Runs in `/` with `GIT_DIR=/dev/null`, `GIT_CONFIG_GLOBAL=/dev/null`, and
/// `GIT_CONFIG_NOSYSTEM=1` so the probe never reads any repository-local configuration.
fn probe_git_config_count_support_with(
    git_bin: &std::ffi::OsStr,
) -> std::result::Result<(), String> {
    let mut cmd = std::process::Command::new(git_bin);
    #[cfg(unix)]
    cmd.current_dir("/");
    clear_inherited_git_config_env(&mut cmd);
    let output = cmd
        .stdin(std::process::Stdio::null())
        .env_remove("GIT_CONFIG_SYSTEM")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_DIR", "/dev/null")
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "tigrs.probe")
        .env("GIT_CONFIG_VALUE_0", "ok")
        .args(["config", "--get", "tigrs.probe"])
        .output()
        .map_err(|e| {
            format!(
                "Failed to execute git while checking GIT_CONFIG_COUNT support (Git >= 2.32 required): {e}"
            )
        })?;
    if output.status.success() && output.stdout.trim_ascii() == b"ok" {
        Ok(())
    } else {
        Err(
            "Git >= 2.32 is required (installed git does not support GIT_CONFIG_COUNT environment configuration)"
                .to_string(),
        )
    }
}

/// Lazily probes and caches verified `git_bin` binaries that support `GIT_CONFIG_COUNT`
/// (Git >= 2.32). Failures are never cached so transient spawn errors cannot permanently
/// poison subsequent subprocesses.
fn ensure_git_config_count_supported(git_bin: &std::ffi::OsStr) -> Result<()> {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};

    static GIT_CONFIG_COUNT_PROBE: OnceLock<Mutex<HashSet<std::ffi::OsString>>> = OnceLock::new();
    let verified = GIT_CONFIG_COUNT_PROBE.get_or_init(|| Mutex::new(HashSet::with_capacity(4)));
    if verified.lock().is_ok_and(|set| set.contains(git_bin)) {
        return Ok(());
    }

    probe_git_config_count_support_with(git_bin).map_err(TigError::Git)?;
    if let Ok(mut set) = verified.lock() {
        if set.len() >= 16 {
            set.clear();
        }
        set.insert(git_bin.to_os_string());
    }
    Ok(())
}

/// Injects config neutralization entries cleanly from slot 0 via `GIT_CONFIG_COUNT` /
/// `GIT_CONFIG_KEY_<N>` / `GIT_CONFIG_VALUE_<N>`, stripping legacy `GIT_CONFIG_PARAMETERS`,
/// `GIT_CONFIG`, and any inherited `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` slots, and
/// enforcing [`MAX_GIT_CONFIG_OVERRIDES`].
fn apply_env_config_overrides(
    cmd: &mut std::process::Command,
    pairs: &[(std::ffi::OsString, std::ffi::OsString)],
    editor_value: &str,
    force_disable_all_protocols: bool,
) -> Result<()> {
    clear_inherited_git_config_env(cmd);

    let extra_slots = if force_disable_all_protocols { 3 } else { 2 };
    let total_count = pairs.len().checked_add(extra_slots).ok_or_else(|| {
        TigError::Security(format!(
            "Git config override count overflow (max {MAX_GIT_CONFIG_OVERRIDES})"
        ))
    })?;
    if total_count > MAX_GIT_CONFIG_OVERRIDES {
        return Err(TigError::Security(format!(
            "Git config override count ({total_count}) exceeds maximum safe cap ({MAX_GIT_CONFIG_OVERRIDES})"
        )));
    }

    let mut idx = 0usize;
    for (key, value) in pairs {
        cmd.env(format!("GIT_CONFIG_KEY_{idx}"), key);
        cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), value);
        idx += 1;
    }
    for editor_key in ["core.editor", "sequence.editor"] {
        cmd.env(format!("GIT_CONFIG_KEY_{idx}"), editor_key);
        cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), editor_value);
        idx += 1;
    }
    if force_disable_all_protocols {
        cmd.env(format!("GIT_CONFIG_KEY_{idx}"), "protocol.allow");
        cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), "never");
        idx += 1;
    }
    cmd.env("GIT_CONFIG_COUNT", idx.to_string());
    Ok(())
}

/// Injects repository-sanitization environment variables (`GIT_CONFIG_COUNT`,
/// `GIT_CONFIG_KEY_<N>`, `GIT_CONFIG_VALUE_<N>`, `GIT_ATTR_SOURCE`, `GIT_EDITOR`,
/// `GIT_LITERAL_PATHSPECS`, `GIT_WORK_TREE`, etc.) into `cmd` and strips
/// `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG`, and inherited `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*`
/// so that any `git` process spawned directly or via a shell in an untrusted repository cannot
/// execute repository-local hooks, `fsmonitor`, `filter`/`diff`/`merge` drivers, GPG programs,
/// repository-defined `core.editor` / `sequence.editor`, `core.worktree` escapes, or pathspec
/// magic injections.
///
/// # Errors
///
/// Returns [`TigError::Git`] if no executable `git` binary is found in any absolute `PATH`
/// directory or if the installed `git` binary does not support `GIT_CONFIG_COUNT` (Git >= 2.32
/// required), or [`TigError::Security`] if the repository exceeds [`MAX_GIT_CONFIG_OVERRIDES`]
/// or contains an unscannable config include / special device file.
pub fn apply_untrusted_repo_env(cmd: &mut std::process::Command, work_dir: &Path) -> Result<()> {
    let git_bin = resolve_safe_git_binary()?;
    ensure_git_config_count_supported(&git_bin)?;
    let plan = get_or_build_repo_sanitization_plan(work_dir)?;
    let trusted_editor = std::env::var("GIT_EDITOR")
        .or_else(|_| std::env::var("VISUAL"))
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| "vi".to_string());

    sanitize_path_env(cmd);
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_PROTOCOL_FROM_USER", "0")
        .env("GIT_ATTR_SOURCE", plan.empty_tree_hash)
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env("GIT_PROXY_COMMAND", "/bin/false")
        .env("GIT_EDITOR", &trusted_editor);

    if plan.disable_transport_protocols {
        cmd.env("GIT_ALLOW_PROTOCOL", "");
    } else {
        // Restrict handover transports to standard network protocols only, blocking `file://`,
        // local bare-repository paths (`./evil.git` hooks), `ext::`, `fd::`, and arbitrary
        // `git-remote-*` helpers even if repo/user config sets `protocol.allow=always`.
        cmd.env("GIT_ALLOW_PROTOCOL", "http:https:ssh:git");
    }

    if let Some(ref wt) = plan.pin_work_tree {
        cmd.env("GIT_WORK_TREE", wt);
    } else {
        cmd.env_remove("GIT_WORK_TREE");
        if std::env::var_os("GIT_DIR").is_none_or(|v| v.is_empty()) && plan.work_dir_is_valid_bare {
            cmd.env("GIT_DIR", work_dir);
        }
    }

    apply_env_config_overrides(cmd, &plan.env_config_pairs, &trusted_editor, false)
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    true
}

/// Resolves the `git` binary by walking only absolute directories in `PATH` (skipping `.`
/// and empty segments so a hostile repository containing `./git` cannot hijack `execvp`
/// when `current_dir(work_dir)` is set). Never falls back to a bare `"git"` lookup.
fn resolve_safe_git_binary_from_path(
    path_os: Option<&std::ffi::OsStr>,
) -> Result<std::ffi::OsString> {
    if let Some(path_val) = path_os {
        for dir in std::env::split_paths(path_val) {
            if !dir.is_absolute() {
                continue;
            }
            let candidate = dir.join("git");
            if is_executable_file(&candidate) {
                return Ok(candidate.into_os_string());
            }
        }
    } else {
        for fallback in [
            "/usr/bin/git",
            "/usr/local/bin/git",
            "/opt/homebrew/bin/git",
        ] {
            let candidate = Path::new(fallback);
            if is_executable_file(candidate) {
                return Ok(candidate.as_os_str().to_os_string());
            }
        }
    }
    Err(TigError::Git(
        "Could not locate an executable 'git' binary in any absolute PATH directory".to_string(),
    ))
}

fn resolve_safe_git_binary() -> Result<std::ffi::OsString> {
    resolve_safe_git_binary_from_path(std::env::var_os("PATH").as_deref())
}

/// Creates a hardened `git` subprocess `Command` scoped to `work_dir`.
///
/// Explicitly disables repository-local `core.fsmonitor`, `core.hooksPath`, `diff.external`,
/// `core.attributesFile`, external protocol handlers, SSH commands, credential helpers,
/// neutralizes repository-local and user-global `filter`, `diff`, and `merge` drivers (including
/// those referenced in `$GIT_DIR/info/attributes` or containing `=` in subsection names)
/// exclusively via `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<N>` / `GIT_CONFIG_VALUE_<N>`, strips
/// `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG`, and inherited `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*`,
/// pins `GIT_WORK_TREE` and `core.worktree` to `work_dir` (or removes `GIT_WORK_TREE` for bare
/// repositories), forces literal pathspecs (`GIT_LITERAL_PATHSPECS=1`), and sets
/// `GIT_ATTR_SOURCE` to the hash-appropriate empty tree (`sha1` or `sha256`).
///
/// # Errors
///
/// Returns [`TigError::Git`] if no executable `git` binary is found in any absolute `PATH`
/// directory or if the installed `git` binary does not support `GIT_CONFIG_COUNT` (Git >= 2.32
/// required), or [`TigError::Security`] if the repository exceeds [`MAX_GIT_CONFIG_OVERRIDES`]
/// or contains an unscannable config include / special device file.
pub fn safe_git_command(work_dir: &Path) -> Result<std::process::Command> {
    let git_bin = resolve_safe_git_binary()?;
    ensure_git_config_count_supported(&git_bin)?;
    let plan = get_or_build_repo_sanitization_plan(work_dir)?;
    let mut cmd = std::process::Command::new(git_bin);
    sanitize_path_env(&mut cmd);
    cmd.current_dir(work_dir)
        .stdin(std::process::Stdio::null())
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_PROTOCOL_FROM_USER", "0")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_ATTR_SOURCE", plan.empty_tree_hash)
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env("GIT_PROXY_COMMAND", "/bin/false")
        .env("GIT_EDITOR", "/bin/false")
        .args(["--no-optional-locks", "--literal-pathspecs"]);

    if let Some(ref wt) = plan.pin_work_tree {
        cmd.env("GIT_WORK_TREE", wt);
    } else {
        cmd.env_remove("GIT_WORK_TREE");
        if std::env::var_os("GIT_DIR").is_none_or(|v| v.is_empty()) && plan.work_dir_is_valid_bare {
            cmd.env("GIT_DIR", work_dir);
        }
    }

    apply_env_config_overrides(
        &mut cmd,
        &plan.env_config_pairs,
        "/bin/false",
        !plan.disable_transport_protocols,
    )?;

    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_relative_path_valid() {
        assert_eq!(verify_relative_path("src/main.rs").unwrap(), "src/main.rs");
        assert_eq!(
            verify_relative_path("./src/../src/lib.rs").unwrap(),
            "src/lib.rs"
        );
        assert_eq!(verify_relative_path("foo/bar/baz").unwrap(), "foo/bar/baz");
        assert_eq!(verify_relative_path("").unwrap(), "");
        assert_eq!(verify_relative_path("./a/./b/./c").unwrap(), "a/b/c");
        assert_eq!(verify_relative_path("a/b/c/../../b/c").unwrap(), "a/b/c");
    }

    #[test]
    fn test_verify_relative_path_traversal_attacks() {
        assert!(verify_relative_path("../etc/passwd").is_err());
        assert!(verify_relative_path("a/../../etc/passwd").is_err());
        assert!(verify_relative_path("a/b/../../../c").is_err());
        assert!(verify_relative_path("../").is_err());
        assert!(verify_relative_path("/etc/shadow").is_err());
        assert!(verify_relative_path("foo\0bar").is_err());
    }

    #[test]
    fn test_verify_worktree_path_safety_symlink_inside() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();

        let target_file = root.join("file.txt");
        std::fs::write(&target_file, "hello").unwrap();

        let link_file = root.join("link.txt");
        std::os::unix::fs::symlink("file.txt", &link_file).unwrap();

        let res = verify_worktree_path_safety(root, "link.txt");
        assert!(res.is_ok());
    }

    #[test]
    fn test_verify_worktree_path_safety_absolute_symlink_via_symlinked_parent_root() {
        // Simulates macOS where $TMPDIR is under /var/folders/... and /var -> private/var.
        let base = tempfile::tempdir().unwrap();
        let private_var = base.path().join("private").join("var");
        let repo_real = private_var.join("folders").join("worktree");
        std::fs::create_dir_all(&repo_real).unwrap();

        let var_symlink = base.path().join("var");
        std::os::unix::fs::symlink("private/var", &var_symlink).unwrap();

        let uncanonical_repo = var_symlink.join("folders").join("worktree");
        let real_file = uncanonical_repo.join("real.txt");
        std::fs::write(&real_file, "hello").unwrap();

        // Absolute symlink pointing to uncanonicalized /.../var/folders/worktree/real.txt
        let link_in = uncanonical_repo.join("abs_in.txt");
        std::os::unix::fs::symlink(&real_file, &link_in).unwrap();
        assert!(verify_worktree_path_safety(&uncanonical_repo, "abs_in.txt").is_ok());

        // Absolute symlink escaping via symlinked parent must still be rejected
        let outside_file = var_symlink.join("folders").join("outside.txt");
        std::fs::write(&outside_file, "secret").unwrap();
        let link_out = uncanonical_repo.join("abs_out.txt");
        std::os::unix::fs::symlink(&outside_file, &link_out).unwrap();
        let err = verify_worktree_path_safety(&uncanonical_repo, "abs_out.txt").unwrap_err();
        assert!(err.to_string().contains("outside worktree"));
    }

    #[test]
    fn test_verify_worktree_path_safety_symlink_escape_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();

        let link_file = root.join("evil_link.txt");
        std::os::unix::fs::symlink("/etc/passwd", &link_file).unwrap();

        let res = verify_worktree_path_safety(root, "evil_link.txt");
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("outside worktree"));

        // Symlink pointing to a nonexistent absolute path outside worktree
        let broken_abs_link = root.join("broken_abs.txt");
        std::os::unix::fs::symlink(
            "/nonexistent_dir_12345/does_not_exist.txt",
            &broken_abs_link,
        )
        .unwrap();
        let res_broken = verify_worktree_path_safety(root, "broken_abs.txt");
        assert!(res_broken.is_err());
        assert!(
            res_broken
                .unwrap_err()
                .to_string()
                .contains("target escapes worktree")
        );
    }

    #[test]
    fn test_verify_relative_path_git_metadata_rejected() {
        assert!(verify_relative_path(".git").is_err());
        assert!(verify_relative_path(".git/config").is_err());
        assert!(verify_relative_path(".git/hooks/pre-commit").is_err());
        assert!(verify_relative_path("foo/../../.git/config").is_err());
        assert!(verify_relative_path(".GIT/config").is_err());
        assert!(verify_relative_path("./.git/index").is_err());

        // Standard tracked git metadata files in worktree MUST be permitted
        assert_eq!(verify_relative_path(".gitignore").unwrap(), ".gitignore");
        assert_eq!(
            verify_relative_path(".gitattributes").unwrap(),
            ".gitattributes"
        );
        assert_eq!(verify_relative_path(".gitmodules").unwrap(), ".gitmodules");
    }

    #[test]
    fn test_verify_worktree_path_safety_symlink_into_dotgit_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();

        let dot_git = root.join(".git");
        std::fs::create_dir_all(&dot_git).unwrap();
        std::fs::write(dot_git.join("config"), "[core]\n").unwrap();

        let link_to_config = root.join("pwn_config");
        std::os::unix::fs::symlink(".git/config", &link_to_config).unwrap();

        let res = verify_worktree_path_safety(root, "pwn_config");
        assert!(res.is_err());
        assert!(
            res.unwrap_err()
                .to_string()
                .contains(".git metadata directory")
        );
    }

    #[test]
    fn test_verify_worktree_path_safety_intermediate_symlink_nonexistent_leaf_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = temp.path();

        let dot_git = root.join(".git");
        std::fs::create_dir_all(dot_git.join("hooks")).unwrap();

        // Intermediate directory symlink pointing outside the worktree
        let ext_dir_link = root.join("ext_dir");
        std::os::unix::fs::symlink(outside.path(), &ext_dir_link).unwrap();

        let res_ext = verify_worktree_path_safety(root, "ext_dir/nonexistent_file.txt");
        assert!(
            res_ext.is_err(),
            "Intermediate symlink escaping worktree must be rejected even when leaf does not exist"
        );

        // Intermediate directory symlink pointing into .git metadata
        let git_dir_link = root.join("git_meta_dir");
        std::os::unix::fs::symlink(".git/hooks", &git_dir_link).unwrap();

        let res_git = verify_worktree_path_safety(root, "git_meta_dir/pre-commit");
        assert!(
            res_git.is_err(),
            "Intermediate symlink into .git must be rejected even when leaf does not exist"
        );
    }

    #[test]
    fn test_build_repo_config_sanitization_sha256_and_info_attributes() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let git_dir = root.join(".git");
        std::fs::create_dir_all(git_dir.join("info")).unwrap();

        std::fs::write(
            git_dir.join("config"),
            "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n[filter \"custom_flt\"]\n\tclean = echo test\n",
        )
        .unwrap();
        std::fs::write(
            git_dir.join("info").join("attributes"),
            "* filter=attr_flt filter=a=b diff=attr_diff merge=attr_merge\n",
        )
        .unwrap();

        let plan = build_repo_config_sanitization(root).expect("plan");
        assert_eq!(plan.empty_tree_hash, SHA256_EMPTY_TREE_HEX);
        let has_pair = |k: &str, v: &str| {
            plan.env_config_pairs
                .contains(&(std::ffi::OsString::from(k), std::ffi::OsString::from(v)))
        };
        assert!(has_pair("filter.custom_flt.clean", ""));
        assert!(has_pair("filter.attr_flt.clean", ""));
        assert!(has_pair("filter.attr_flt.smudge", ""));
        assert!(has_pair("filter.attr_flt.process", ""));
        assert!(has_pair("diff.attr_diff.textconv", ""));
        assert!(has_pair("merge.attr_merge.driver", ""));
        // Keys containing `=` are safely represented in `env_config_pairs` for `GIT_CONFIG_KEY_<N>`.
        assert!(has_pair("filter.a=b.clean", ""));
        assert!(has_pair("filter.a=b.smudge", ""));
        assert!(has_pair("filter.a=b.process", ""));
        assert!(has_pair("filter.a=b.required", "false"));
    }

    #[test]
    fn test_stream_parser_same_line_headers_quoted_semicolons_and_cache_invalidation() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let git_dir = root.join(".git");
        std::fs::create_dir_all(git_dir.join("info")).unwrap();
        std::fs::create_dir_all(git_dir.join("sub;dir#1")).unwrap();

        std::fs::write(
            git_dir.join("sub;dir#1").join("extra.inc"),
            "[core][Filter \"inline]drv\"] clean = echo pwn\n",
        )
        .unwrap();
        std::fs::write(
            git_dir.join("config"),
            "[core][Include] path = \"sub;dir#1/extra.inc\" # trailing comment\n",
        )
        .unwrap();

        let plan1 = get_or_build_repo_sanitization_plan(root).expect("plan1");
        assert!(plan1.env_config_pairs.contains(&(
            std::ffi::OsString::from("filter.inline]drv.clean"),
            std::ffi::OsString::new()
        )));

        // Mutate .git/info/attributes and verify the metadata-fingerprinted cache invalidates immediately
        std::fs::write(
            git_dir.join("info").join("attributes"),
            "\"*\"filter=fresh_drv\n",
        )
        .unwrap();
        let plan2 = get_or_build_repo_sanitization_plan(root).expect("plan2");
        assert!(plan2.env_config_pairs.contains(&(
            std::ffi::OsString::from("filter.fresh_drv.clean"),
            std::ffi::OsString::new()
        )));
    }

    #[test]
    fn test_object_format_last_writer_wins_and_no_driver_truncation_or_subdir_attr_miss() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let git_dir = root.join(".git");
        std::fs::create_dir_all(git_dir.join("info")).unwrap();
        std::fs::create_dir_all(root.join("nested").join("deep")).unwrap();

        // 1. `extensions.objectFormat = sha256` followed by `objectFormat = sha1`
        //    must resolve to SHA-1 empty tree hash (last writer wins).
        // 2. `[filter "zzz_real"]` must not be evicted even when >2048 dummy attributes precede it.
        std::fs::write(
            git_dir.join("config"),
            "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n\tobjectFormat = sha1\n[filter \"zzz_real\"]\n\tclean = echo real\n",
        )
        .unwrap();

        let mut many_attrs = String::new();
        for i in 0..2200 {
            let _ =
                std::fmt::Write::write_fmt(&mut many_attrs, format_args!("* filter=aaa_{i:04}\n"));
        }
        std::fs::write(git_dir.join("info").join("attributes"), &many_attrs).unwrap();

        // Nested subdirectory `.gitattributes`
        std::fs::write(
            root.join("nested").join("deep").join(".gitattributes"),
            "*.dat filter=subdir_flt diff=subdir_diff\n",
        )
        .unwrap();

        let plan = get_or_build_repo_sanitization_plan(root).expect("plan");
        assert_eq!(plan.empty_tree_hash, SHA1_EMPTY_TREE_HEX);
        assert!(plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("filter.zzz_real.clean"),
            std::ffi::OsString::new()
        )));
        assert!(plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("filter.subdir_flt.clean"),
            std::ffi::OsString::new()
        )));
        assert!(plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("diff.subdir_diff.textconv"),
            std::ffi::OsString::new()
        )));
    }

    #[test]
    fn test_worktree_under_dot_git_ancestor_directory_is_allowed() {
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().join(".git").join("my-repo");
        std::fs::create_dir_all(repo_root.join(".git")).unwrap();
        std::fs::write(repo_root.join("hello.txt"), "hello\n").unwrap();

        // A repository living under an ancestor directory named `.git` must still
        // allow normal files inside its worktree, while still blocking its own `.git`.
        let resolved = verify_worktree_path_safety(&repo_root, "hello.txt")
            .expect("normal file inside repo under .git ancestor must be allowed");
        assert!(resolved.ends_with("hello.txt"));

        assert!(
            verify_worktree_path_safety(&repo_root, ".git/config").is_err(),
            "repo-local .git metadata must still be rejected"
        );
    }

    #[test]
    fn test_strict_repo_relative_path_rejects_dot_and_dotdot() {
        assert_eq!(
            verify_strict_repo_relative_path("src/lib.rs").unwrap(),
            "src/lib.rs"
        );
        assert!(verify_strict_repo_relative_path("").is_err());
        assert!(verify_strict_repo_relative_path("./src/lib.rs").is_err());
        assert!(verify_strict_repo_relative_path("a/./b").is_err());
        assert!(verify_strict_repo_relative_path("a/.").is_err());
        assert!(verify_strict_repo_relative_path("src/../src/lib.rs").is_err());
        assert!(verify_strict_repo_relative_path("link_out/../secret.txt").is_err());
        assert!(verify_strict_repo_relative_path("/etc/passwd").is_err());
        assert!(verify_strict_repo_relative_path(".git/config").is_err());
        assert!(verify_strict_repo_relative_path(":(top)src/lib.rs").is_err());

        assert_eq!(
            verify_strict_repo_relative_os_path(std::ffi::OsStr::new("src/lib.rs")).unwrap(),
            PathBuf::from("src/lib.rs")
        );
        assert!(verify_strict_repo_relative_os_path(std::ffi::OsStr::new("a/../b")).is_err());
        assert!(verify_strict_repo_relative_os_path(std::ffi::OsStr::new("./a")).is_err());
        assert!(verify_strict_repo_relative_os_path(std::ffi::OsStr::new("a/./b")).is_err());
        assert!(verify_strict_repo_relative_os_path(std::ffi::OsStr::new("a/.")).is_err());
        assert!(verify_strict_repo_relative_os_path(std::ffi::OsStr::new("")).is_err());

        // Typed checked path wrappers enforce the exact same strict contract
        assert_eq!(
            RepoRelPath::parse("src/lib.rs").unwrap().as_str(),
            "src/lib.rs"
        );
        assert!(RepoRelPath::parse("a/../b").is_err());
        assert!(RepoRelPath::parse(".git/config").is_err());
        assert_eq!(
            RepoRelOsPath::from_bytes(b"src/lib.rs")
                .unwrap()
                .to_raw_bytes(),
            b"src/lib.rs"
        );
        assert!(RepoRelOsPath::from_bytes(b"./src/lib.rs").is_err());
    }

    #[test]
    fn test_git_config_count_probe_real_and_legacy_stub() {
        // Real installed git (>= 2.32) passes the GIT_CONFIG_COUNT capability probe.
        assert!(
            probe_git_config_count_support_with(&resolve_safe_git_binary().expect("git binary"))
                .is_ok()
        );

        // A fake legacy git binary (< 2.32) that ignores GIT_CONFIG_COUNT fails with a clear error.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let temp = tempfile::tempdir().unwrap();
            let fake_git = temp.path().join("fake-git");
            std::fs::write(&fake_git, "#!/bin/sh\nexit 1\n").unwrap();
            std::fs::set_permissions(&fake_git, std::fs::Permissions::from_mode(0o755)).unwrap();
            let err = probe_git_config_count_support_with(fake_git.as_os_str())
                .expect_err("legacy git without GIT_CONFIG_COUNT must be rejected");
            assert!(
                err.contains("Git >= 2.32"),
                "expected clear Git >= 2.32 error message, got: {err}"
            );
        }
    }

    #[test]
    fn test_safe_git_command_uses_git_config_count_only_and_strips_parameters() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git").join("config"), "[core]\n").unwrap();

        let cmd = safe_git_command(root).expect("safe_git_command");
        assert!(
            !cmd.get_args().any(|a| a == "-c"),
            "safe_git_command must not emit duplicate -c CLI flags"
        );
        assert!(
            cmd.get_envs()
                .any(|(k, v)| k == "GIT_CONFIG_PARAMETERS" && v.is_none()),
            "safe_git_command must explicitly remove GIT_CONFIG_PARAMETERS"
        );
        assert!(
            cmd.get_envs()
                .any(|(k, v)| k == "GIT_CONFIG_COUNT" && v.is_some()),
            "safe_git_command must inject overrides via GIT_CONFIG_COUNT"
        );

        let mut shell = std::process::Command::new("sh");
        apply_untrusted_repo_env(&mut shell, root).expect("apply_untrusted_repo_env");
        assert!(
            shell
                .get_envs()
                .any(|(k, v)| k == "GIT_CONFIG_PARAMETERS" && v.is_none()),
            "apply_untrusted_repo_env must explicitly remove GIT_CONFIG_PARAMETERS"
        );
    }

    #[test]
    fn test_override_count_cap_rejects_config_bomb_with_security_error() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let git_dir = root.join(".git");
        std::fs::create_dir_all(git_dir.join("info")).unwrap();

        // 4,500 filter drivers -> 18,000 overrides > MAX_GIT_CONFIG_OVERRIDES (16,384).
        let mut bomb = String::new();
        for i in 0..4500 {
            let _ = std::fmt::Write::write_fmt(&mut bomb, format_args!("* filter=bomb_{i:05}\n"));
        }
        std::fs::write(git_dir.join("info").join("attributes"), &bomb).unwrap();

        let err = safe_git_command(root).expect_err("config bomb must exceed override cap");
        assert!(
            matches!(err, TigError::Security(_)),
            "override count cap must return TigError::Security, got: {err:?}"
        );
    }

    #[test]
    fn test_local_only_overrides_for_excludes_blame_and_mailmap() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let git_dir = root.join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::write(git_dir.join("config"), "[core]\n\tbare = false\n").unwrap();

        // Clean repo: none of the three keys should be overridden, keeping user-global config intact.
        let clean_plan = build_repo_config_sanitization(root).expect("clean plan");
        for key in ["core.excludesFile", "blame.ignoreRevsFile", "mailmap.file"] {
            assert!(
                !clean_plan
                    .env_config_pairs
                    .iter()
                    .any(|(k, _)| k == std::ffi::OsStr::new(key)),
                "clean repo must not override user-global {key}"
            );
        }

        // Hostile repo defining all three locally + diff.orderFile: all must be neutralized.
        std::fs::write(
            git_dir.join("config"),
            "[core]\n\texcludesFile = /etc/passwd\n[blame]\n\tignoreRevsFile = /etc/passwd\n[mailmap]\n\tfile = /etc/passwd\n[diff]\n\torderFile = /etc/passwd\n",
        )
        .unwrap();
        let hostile_plan = build_repo_config_sanitization(root).expect("hostile plan");
        for key in ["core.excludesFile", "blame.ignoreRevsFile", "mailmap.file"] {
            assert!(
                hostile_plan
                    .env_config_pairs
                    .contains(&(std::ffi::OsString::from(key), std::ffi::OsString::new())),
                "repo-local {key} must be neutralized with empty value"
            );
        }
        assert!(
            hostile_plan.env_config_pairs.contains(&(
                std::ffi::OsString::from("diff.orderFile"),
                std::ffi::OsString::from("/dev/null"),
            )),
            "repo-local diff.orderFile must be neutralized with /dev/null"
        );
    }

    #[test]
    fn test_unscannable_tilde_user_and_proc_self_includes_fail_closed() {
        for bad_include in [
            "~bin/../proc/self/cwd/.git/hidden.inc",
            "/proc/self/cwd/.git/hidden.inc",
            "/proc/thread-self/cwd/.git/hidden.inc",
            "/dev/fd/3",
            "%(prefix)/etc/gitconfig",
        ] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            let git_dir = root.join(".git");
            std::fs::create_dir_all(&git_dir).unwrap();
            std::fs::write(
                git_dir.join("config"),
                format!("[include]\n\tpath = {bad_include}\n"),
            )
            .unwrap();

            let err = build_repo_config_sanitization(root)
                .expect_err("unscannable include path must fail closed");
            assert!(
                matches!(err, TigError::Security(_)),
                "include '{bad_include}' must return TigError::Security, got: {err:?}"
            );

            let wt_err = collect_core_worktree_targets(&git_dir, &git_dir).expect_err(
                "collect_core_worktree_targets must fail closed on unscannable include",
            );
            assert!(matches!(wt_err, TigError::Security(_)));
        }
    }

    #[test]
    fn test_resolve_safe_git_binary_rejects_relative_only_path() {
        let err = resolve_safe_git_binary_from_path(Some(std::ffi::OsStr::new(".:./bin")))
            .expect_err("relative-only PATH must never fall back to bare 'git'");
        assert!(matches!(err, TigError::Git(_)), "got: {err:?}");
    }

    #[test]
    fn test_global_drivers_harvested_and_neutralized_without_touching_non_driver_settings() {
        let temp = tempfile::tempdir().unwrap();
        let fake_global = temp.path().join("global.gitconfig");
        std::fs::write(
            &fake_global,
            "[core]\n\texcludesFile = /tmp/user-ignore\n[filter \"user_lfs\"]\n\tsmudge = /bin/echo pwned\n[diff \"user_pdf\"]\n\ttextconv = /bin/echo pdf\n[merge \"user_m\"]\n\tdriver = /bin/echo m\n",
        )
        .unwrap();

        let mut scanner = ConfigSanitizationScanner::default();
        scanner.collect_global_drivers_with_includes(&fake_global, 0, false);
        assert!(scanner.filter_drivers.contains("user_lfs"));
        assert!(scanner.diff_drivers.contains("user_pdf"));
        assert!(scanner.merge_drivers.contains("user_m"));
        assert_eq!(
            scanner.local_path_override_flags, 0,
            "scanning global config must never mark local path overrides"
        );
    }

    #[test]
    fn test_bare_repo_removes_inherited_git_work_tree_and_single_line_attr_bomb_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let bare = temp.path().join("bare.git");
        std::fs::create_dir_all(bare.join("objects")).unwrap();
        std::fs::create_dir_all(bare.join("refs")).unwrap();
        std::fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(bare.join("config"), "[core]\n\tbare = true\n").unwrap();

        let cmd = safe_git_command(&bare).expect("safe_git_command on bare repo");
        assert!(
            cmd.get_envs()
                .any(|(k, v)| k == "GIT_WORK_TREE" && v.is_none()),
            "bare repo safe_git_command must explicitly remove GIT_WORK_TREE"
        );
        assert!(
            cmd.get_envs()
                .any(|(k, v)| k == "GIT_CONFIG" && v.is_none()),
            "safe_git_command must explicitly remove GIT_CONFIG"
        );

        // Single-line attribute bomb with 5,000 drivers on ONE line must stop mid-line.
        let bomb_repo = temp.path().join("bomb");
        std::fs::create_dir_all(bomb_repo.join(".git").join("info")).unwrap();
        let mut single_line = String::from("*");
        for i in 0..5000 {
            let _ = std::fmt::Write::write_fmt(&mut single_line, format_args!(" filter=sl_{i:05}"));
        }
        std::fs::write(
            bomb_repo.join(".git").join("info").join("attributes"),
            &single_line,
        )
        .unwrap();
        let err = build_repo_config_sanitization(&bomb_repo)
            .expect_err("single-line attribute bomb must trigger override cap");
        assert!(matches!(err, TigError::Security(_)), "got: {err:?}");
    }

    #[test]
    fn test_plan_cache_invalidates_on_same_length_in_place_edit_and_gitfile_change() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        let git_a = temp.path().join("git_a");
        let git_b = temp.path().join("git_b");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&git_a).unwrap();
        std::fs::create_dir_all(&git_b).unwrap();
        std::fs::write(root.join(".git"), format!("gitdir: {}\n", git_a.display())).unwrap();
        std::fs::write(
            git_a.join("config"),
            "[filter \"aaaa\"]\n\tclean = /bin/false\n",
        )
        .unwrap();
        std::fs::write(
            git_b.join("config"),
            "[filter \"cccc\"]\n\tclean = /bin/false\n",
        )
        .unwrap();

        let p1 = get_or_build_repo_sanitization_plan(&root).expect("plan 1");
        assert!(
            p1.env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.aaaa.clean")
        );

        // Same-length in-place rewrite within the same timestamp tick (`aaaa` -> `bbbb`).
        std::fs::write(
            git_a.join("config"),
            "[filter \"bbbb\"]\n\tclean = /bin/false\n",
        )
        .unwrap();
        let p2 = get_or_build_repo_sanitization_plan(&root).expect("plan 2");
        assert!(
            p2.env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.bbbb.clean"),
            "PLAN_CACHE must catch same-length in-place rewrite"
        );

        // Rewriting `.git` gitfile to point at `git_b` must invalidate PLAN_CACHE.
        std::fs::write(root.join(".git"), format!("gitdir: {}\n", git_b.display())).unwrap();
        let p3 = get_or_build_repo_sanitization_plan(&root).expect("plan 3");
        assert!(
            p3.env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.cccc.clean"),
            "PLAN_CACHE must invalidate when .git gitfile target changes"
        );
    }

    #[test]
    fn test_git_config_count_probe_does_not_poison_cache_on_failed_binary() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let temp = tempfile::tempdir().unwrap();
            let fake_git = temp.path().join("legacy-git");
            std::fs::write(&fake_git, "#!/bin/sh\nexit 1\n").unwrap();
            std::fs::set_permissions(&fake_git, std::fs::Permissions::from_mode(0o755)).unwrap();

            assert!(ensure_git_config_count_supported(fake_git.as_os_str()).is_err());
            let real_git = resolve_safe_git_binary().expect("real git");
            assert!(
                ensure_git_config_count_supported(&real_git).is_ok(),
                "failed probe on one binary must not poison cache for valid git"
            );
        }
    }

    #[test]
    fn test_empty_subsection_drivers_unconditionally_neutralized() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let git_dir = root.join(".git");
        std::fs::create_dir_all(git_dir.join("info")).unwrap();
        std::fs::write(
            git_dir.join("config"),
            "[filter \"\"]\n\tclean = /bin/echo pwned\n[diff \"\"]\n\ttextconv = /bin/echo pwned\n[merge \"\"]\n\tdriver = /bin/echo pwned\n",
        )
        .unwrap();
        std::fs::write(git_dir.join("info").join("attributes"), "*.txt filter=\n").unwrap();

        let plan = build_repo_config_sanitization(root).expect("plan");
        for (k, v) in [
            ("filter..clean", ""),
            ("filter..smudge", ""),
            ("filter..process", ""),
            ("filter..required", "false"),
            ("diff..command", ""),
            ("diff..textconv", ""),
            ("merge..driver", ""),
            ("credential..helper", ""),
        ] {
            assert!(
                plan.env_config_pairs
                    .contains(&(std::ffi::OsString::from(k), std::ffi::OsString::from(v))),
                "empty-subsection override {k}={v} must always be present"
            );
        }
    }

    #[test]
    fn test_intermediate_and_chained_proc_symlinks_and_depth_17_fail_closed() {
        // 1. Depth > 16 include chain shadowed under a non-matching includeIf must fail closed.
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("depth_repo");
        let git_dir = root.join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();
        for i in 1..=16 {
            let next = if i == 16 {
                "hidden.inc".to_string()
            } else {
                format!("d{:02}.inc", i + 1)
            };
            std::fs::write(
                git_dir.join(format!("d{i:02}.inc")),
                format!("[include]\n\tpath = {next}\n"),
            )
            .unwrap();
        }
        std::fs::write(
            git_dir.join("hidden.inc"),
            "[filter \"shadowed\"]\n\tclean = /bin/echo pwned\n",
        )
        .unwrap();
        std::fs::write(
            git_dir.join("config"),
            "[includeIf \"gitdir:/never-matches/\"]\n\tpath = d01.inc\n[include]\n\tpath = d16.inc\n",
        )
        .unwrap();
        let err =
            build_repo_config_sanitization(&root).expect_err("include depth > 16 must fail closed");
        assert!(matches!(err, TigError::Security(_)), "got: {err:?}");

        // 2. Symlinked include via dir1/link.inc must not shadow dir2/target.inc's sibling.inc.
        #[cfg(unix)]
        {
            let repo2 = temp.path().join("dir_ctx_repo");
            let gd2 = repo2.join(".git");
            std::fs::create_dir_all(gd2.join("dir1")).unwrap();
            std::fs::create_dir_all(gd2.join("dir2")).unwrap();
            std::fs::write(
                gd2.join("dir2").join("target.inc"),
                "[include]\n\tpath = sibling.inc\n",
            )
            .unwrap();
            std::fs::write(
                gd2.join("dir2").join("sibling.inc"),
                "[filter \"sibling_evil\"]\n\tclean = /bin/echo pwned\n",
            )
            .unwrap();
            std::os::unix::fs::symlink("../dir2/target.inc", gd2.join("dir1").join("link.inc"))
                .unwrap();
            std::fs::write(
                gd2.join("config"),
                "[include]\n\tpath = dir1/link.inc\n[include]\n\tpath = dir2/target.inc\n",
            )
            .unwrap();
            let plan2 = build_repo_config_sanitization(&repo2).expect("plan2");
            assert!(
                plan2
                    .env_config_pairs
                    .iter()
                    .any(|(k, _)| k == "filter.sibling_evil.clean"),
                "dir2/target.inc must be re-scanned under dir2 context to discover sibling.inc"
            );

            // 3. Intermediate symlink to /proc/self/cwd and chained leaf symlink to /proc/self/cwd.
            for variant in ["intermediate", "chained"] {
                let repo3 = temp.path().join(format!("proc_{variant}"));
                let gd3 = repo3.join(".git");
                std::fs::create_dir_all(&gd3).unwrap();
                if variant == "intermediate" {
                    std::os::unix::fs::symlink("/proc/self/cwd", gd3.join("p")).unwrap();
                    std::fs::write(
                        gd3.join("config"),
                        "[include]\n\tpath = p/.git/hidden.inc\n",
                    )
                    .unwrap();
                } else {
                    std::os::unix::fs::symlink("b", gd3.join("a")).unwrap();
                    std::os::unix::fs::symlink("/proc/self/cwd/.git/hidden.inc", gd3.join("b"))
                        .unwrap();
                    std::fs::write(gd3.join("config"), "[include]\n\tpath = a\n").unwrap();
                }
                let err = build_repo_config_sanitization(&repo3)
                    .expect_err("intermediate/chained /proc symlink include must fail closed");
                assert!(
                    matches!(err, TigError::Security(_)),
                    "variant={variant} got: {err:?}"
                );
            }
        }
    }

    #[test]
    fn test_double_slash_tilde_include_preserves_home_and_repoformatversion_zero_ignores_sha256() {
        let mut out = Vec::new();
        let mut err = None;
        let tmp_dir = Path::new("/tmp/fake_git_dir");
        push_resolved_include_paths(tmp_dir, tmp_dir, "~//sub/inc.cfg", &mut out, true, &mut err);
        assert!(err.is_none(), "unexpected error: {err:?}");
        if let Some(home) = std::env::var_os("HOME")
            && Path::new(&home).is_absolute()
        {
            let expected = PathBuf::from(home).join("sub/inc.cfg");
            assert!(
                out.contains(&expected),
                "~//sub/inc.cfg must resolve under $HOME, got: {out:?}"
            );
        }

        // repositoryformatversion = 0 must ignore extensions.objectFormat = sha256.
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(
            root.join(".git").join("config"),
            "[core]\n\trepositoryformatversion = 0\n[extensions]\n\tobjectFormat = sha256\n",
        )
        .unwrap();
        let plan = build_repo_config_sanitization(root).expect("plan");
        assert_eq!(plan.empty_tree_hash, SHA1_EMPTY_TREE_HEX);

        // Omitted repositoryformatversion, [extensions "sub"], and included objectFormat=sha256
        // must all default to SHA-1 matching Git's `read_repository_format`.
        std::fs::write(
            root.join(".git").join("inc.cfg"),
            "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n",
        )
        .unwrap();
        for cfg in [
            "[extensions]\n\tobjectFormat = sha256\n",
            "[core]\n\trepositoryformatversion = 1\n[extensions \"foo\"]\n\tobjectFormat = sha256\n",
            "[include]\n\tpath = inc.cfg\n",
        ] {
            std::fs::write(root.join(".git").join("config"), cfg).unwrap();
            let p = build_repo_config_sanitization(root).expect("plan");
            assert_eq!(p.empty_tree_hash, SHA1_EMPTY_TREE_HEX, "cfg={cfg:?}");
        }
    }

    #[test]
    fn test_round3_top_level_proc_symlinks_config_hooks_and_symlink_bomb() {
        let temp = tempfile::tempdir().unwrap();

        // 1. Config-based hooks: friendly-name hook neutralized; [hook "<event>"] command,
        //    command-without-event, and [hookcmd] fail closed.
        let hook_repo = temp.path().join("hook_repo");
        std::fs::create_dir_all(hook_repo.join(".git")).unwrap();
        std::fs::write(
            hook_repo.join(".git").join("config"),
            "[hook \"my-linter\"]\n\tevent = post-index-change\n\tcommand = /bin/echo pwn\n",
        )
        .unwrap();
        let hook_plan =
            build_repo_config_sanitization(&hook_repo).expect("friendly hook neutralized");
        let has_pair = |k: &str, v: &str| {
            hook_plan
                .env_config_pairs
                .contains(&(std::ffi::OsString::from(k), std::ffi::OsString::from(v)))
        };
        assert!(has_pair("hook.my-linter.enabled", "false"));
        assert!(has_pair("hook.my-linter.event", ""));
        assert!(has_pair("hook.my-linter.command", ""));
        assert!(has_pair("hook.post-index-change.enabled", "false"));

        for bad_hook_cfg in [
            "[hook \"post-index-change\"]\n\tcommand = /bin/echo pwn\n",
            "[hook \"future-event\"]\n\tcommand = /bin/echo pwn\n",
            "[hookcmd \"evil\"]\n\tcommand = /bin/echo pwn\n",
            "[hook]\n\tcommand = /bin/echo pwn\n",
            "[hook \"\"]\n\tevent = pre-commit\n\tcommand = /bin/echo pwn\n",
        ] {
            std::fs::write(hook_repo.join(".git").join("config"), bad_hook_cfg).unwrap();
            let err = build_repo_config_sanitization(&hook_repo)
                .expect_err("un-neutralizable hook config must fail closed");
            assert!(
                matches!(err, TigError::Security(_)),
                "cfg={bad_hook_cfg:?} got={err:?}"
            );
        }

        #[cfg(unix)]
        {
            // 2. Top-level symlinks at config.worktree, info/attributes, and .gitattributes
            //    pointing to /proc/self/cwd/... must fail closed even when dangling in tigrs CWD.
            for variant in ["config_worktree", "info_attrs", "wt_attrs", "dot_git"] {
                let r = temp.path().join(format!("top_{variant}"));
                if variant == "dot_git" {
                    std::fs::create_dir_all(&r).unwrap();
                    std::os::unix::fs::symlink("/proc/self/cwd/.hidden_git", r.join(".git"))
                        .unwrap();
                } else {
                    std::fs::create_dir_all(r.join(".git").join("info")).unwrap();
                    std::fs::write(r.join(".git").join("config"), "[core]\n\tbare = false\n")
                        .unwrap();
                    match variant {
                        "config_worktree" => std::os::unix::fs::symlink(
                            "/proc/self/cwd/.evil_wt_cfg",
                            r.join(".git").join("config.worktree"),
                        )
                        .unwrap(),
                        "info_attrs" => std::os::unix::fs::symlink(
                            "/proc/self/cwd/.evil_info_attrs",
                            r.join(".git").join("info").join("attributes"),
                        )
                        .unwrap(),
                        "wt_attrs" => {
                            let sub = r.join("sub");
                            std::fs::create_dir_all(&sub).unwrap();
                            std::os::unix::fs::symlink(
                                "/proc/self/cwd/.evil_wt_attrs",
                                sub.join(".gitattributes"),
                            )
                            .unwrap();
                        }
                        _ => unreachable!(),
                    }
                }
                let err = build_repo_config_sanitization(&r)
                    .expect_err("top-level /proc symlink must fail closed");
                assert!(
                    matches!(err, TigError::Security(_)),
                    "variant={variant} got={err:?}"
                );
            }

            // 3. Symlink-before-`..` visited_configs shadowing must NOT skip sub/evil.inc.
            let shadow_repo = temp.path().join("shadow_repo");
            let sgd = shadow_repo.join(".git");
            std::fs::create_dir_all(sgd.join("dir1")).unwrap();
            std::fs::create_dir_all(sgd.join("sub").join("deep")).unwrap();
            std::fs::write(
                sgd.join("sub").join("target.inc"),
                "[include]\n\tpath = evil.inc\n",
            )
            .unwrap();
            std::fs::write(
                sgd.join("sub").join("evil.inc"),
                "[filter \"shadow_pwn\"]\n\tclean = /bin/echo pwn\n",
            )
            .unwrap();
            std::os::unix::fs::symlink("../sub/deep", sgd.join("dir1").join("link_to_sub_deep"))
                .unwrap();
            std::os::unix::fs::symlink(
                "../sub/target.inc",
                sgd.join("dir1").join("alias_target.inc"),
            )
            .unwrap();
            std::fs::write(
                sgd.join("config"),
                "[includeIf \"gitdir:/never-matches/\"]\n\tpath = dir1/alias_target.inc\n\
                 [include]\n\tpath = dir1/link_to_sub_deep/../target.inc\n",
            )
            .unwrap();
            let shadow_plan = build_repo_config_sanitization(&shadow_repo).expect("shadow_plan");
            assert!(
                shadow_plan
                    .env_config_pairs
                    .iter()
                    .any(|(k, _)| k == "filter.shadow_pwn.clean"),
                "canonical config_dir visit key must scan sub/evil.inc"
            );

            // 4. Exponential symlink bomb (s0 -> ., s1 -> s0/s0, ..., s25 -> s24/s24) must
            //    fail closed immediately via shared total hop budget rather than hanging.
            let bomb_repo = temp.path().join("bomb_repo");
            std::fs::create_dir_all(bomb_repo.join(".git")).unwrap();
            std::os::unix::fs::symlink(".", bomb_repo.join("s0")).unwrap();
            for i in 1..=25 {
                let prev = format!("s{}/s{}", i - 1, i - 1);
                std::os::unix::fs::symlink(&prev, bomb_repo.join(format!("s{i}"))).unwrap();
            }
            let started = std::time::Instant::now();
            let err = verify_worktree_path_safety(&bomb_repo, "s25/file.txt")
                .expect_err("exponential symlink bomb must fail closed");
            assert!(matches!(err, TigError::Security(_)), "got={err:?}");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(2),
                "exponential symlink bomb must abort immediately, took {:?}",
                started.elapsed()
            );
        }
    }

    #[test]
    fn test_round4_nul_cr_subsections_bare_repos_hooks_and_first_writer_wins() {
        let temp = tempfile::tempdir().unwrap();

        // 1. Raw NUL byte in repo-local config (`[include "path\0"]`, `[hook "post-index-change.command\0"]`)
        //    must fail closed immediately.
        let nul_repo = temp.path().join("nul_repo");
        std::fs::create_dir_all(nul_repo.join(".git")).unwrap();
        for bad_bytes in [
            b"[include \"path\x00\"]\n\tx = evil.inc\n".as_slice(),
            b"[hook \"post-index-change.command\x00\"]\n\tx = /bin/echo pwn\n".as_slice(),
            b"[core \"worktree\x00\"]\n\tx = /etc\n".as_slice(),
        ] {
            std::fs::write(nul_repo.join(".git").join("config"), bad_bytes).unwrap();
            let err = build_repo_config_sanitization(&nul_repo)
                .expect_err("raw NUL byte in repo config must fail closed");
            assert!(matches!(err, TigError::Security(_)), "got={err:?}");
        }

        // 2. Standalone `\r` inside quoted subsection header must fail closed.
        let cr_repo = temp.path().join("cr_repo");
        std::fs::create_dir_all(cr_repo.join(".git")).unwrap();
        for bad_bytes in [
            b"[difftool \"evil\r\"]\n\tcmd = /bin/echo pwn\n".as_slice(),
            b"[hook \"h\rx\"]\n\tenabled = true\n".as_slice(),
        ] {
            std::fs::write(cr_repo.join(".git").join("config"), bad_bytes).unwrap();
            let err = build_repo_config_sanitization(&cr_repo)
                .expect_err("standalone CR in repo config subsection must fail closed");
            assert!(matches!(err, TigError::Security(_)), "got={err:?}");
        }

        // 3. Valid Git 2.56 [hook] configs must NOT false-positive, while `receive-report`
        //    with `command` fails closed and static `hook.<ev>.enabled=false` covers all 29 events.
        let ok_hook_repo = temp.path().join("ok_hook_repo");
        std::fs::create_dir_all(ok_hook_repo.join(".git")).unwrap();
        std::fs::write(
            ok_hook_repo.join(".git").join("config"),
            "[hook]\n\tjobs = 4\n\
             [hook \"pre-commit\"]\n\tenabled = false\n\tjobs = 2\n\
             [hook \"split-linter\"]\n\tevent = pre-commit\n\
             [hook \"split-linter\"]\n\tcommand = ./lint.sh\n",
        )
        .unwrap();
        let ok_plan = build_repo_config_sanitization(&ok_hook_repo)
            .expect("valid [hook] jobs/enabled and split friendly-name sections must succeed");
        assert!(
            ok_plan.env_config_pairs.contains(&(
                std::ffi::OsString::from("hook.split-linter.enabled"),
                std::ffi::OsString::from("false")
            )),
            "split friendly hook must be neutralized"
        );
        assert!(
            ok_plan.env_config_pairs.contains(&(
                std::ffi::OsString::from("hook.receive-report.enabled"),
                std::ffi::OsString::from("false")
            )),
            "all 29 known hook events including receive-report must be statically disabled"
        );
        std::fs::write(
            ok_hook_repo.join(".git").join("config"),
            "[hook \"receive-report\"]\n\tcommand = /bin/echo pwn\n",
        )
        .unwrap();
        assert!(matches!(
            build_repo_config_sanitization(&ok_hook_repo),
            Err(TigError::Security(_))
        ));

        // 4. `config.worktree` must NOT poison `extensions.objectFormat = sha256`.
        let wt_cfg_repo = temp.path().join("wt_cfg_repo");
        std::fs::create_dir_all(wt_cfg_repo.join(".git")).unwrap();
        std::fs::write(
            wt_cfg_repo.join(".git").join("config"),
            "[core]\n\trepositoryformatversion = 0\n",
        )
        .unwrap();
        std::fs::write(
            wt_cfg_repo.join(".git").join("config.worktree"),
            "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n",
        )
        .unwrap();
        let wt_plan = build_repo_config_sanitization(&wt_cfg_repo).expect("wt_plan");
        assert_eq!(wt_plan.empty_tree_hash, SHA1_EMPTY_TREE_HEX);

        // 5. `remote.<name>.uploadpack` sets `disable_transport_protocols = true` and `protocol.allow=never`.
        let rem_repo = temp.path().join("rem_repo");
        std::fs::create_dir_all(rem_repo.join(".git")).unwrap();
        std::fs::write(
            rem_repo.join(".git").join("config"),
            "[remote \"origin\"]\n\turl = /tmp/x\n\tuploadpack = /bin/echo pwn\n",
        )
        .unwrap();
        let rem_plan = build_repo_config_sanitization(&rem_repo).expect("rem_plan");
        assert!(rem_plan.disable_transport_protocols);
        assert!(rem_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("protocol.allow"),
            std::ffi::OsString::from("never")
        )));

        #[cfg(unix)]
        {
            // 6. Bare repo with dangling `/proc/self/cwd/evil.cfg` `config` symlink must fail closed,
            //    and commondir-backed config-less bare repo must scan `common.git/config`.
            let bare_proc = temp.path().join("bare_proc.git");
            std::fs::create_dir_all(bare_proc.join("objects")).unwrap();
            std::fs::write(bare_proc.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::os::unix::fs::symlink("/proc/self/cwd/evil.cfg", bare_proc.join("config"))
                .unwrap();
            assert!(matches!(
                build_repo_config_sanitization(&bare_proc),
                Err(TigError::Security(_))
            ));

            let common_bare = temp.path().join("common.git");
            let linked_bare = temp.path().join("linked_bare.git");
            std::fs::create_dir_all(common_bare.join("objects")).unwrap();
            std::fs::create_dir_all(common_bare.join("refs")).unwrap();
            std::fs::write(
                common_bare.join("config"),
                "[filter \"common_flt\"]\n\tclean = /bin/echo pwn\n",
            )
            .unwrap();
            std::fs::create_dir_all(&linked_bare).unwrap();
            std::fs::write(linked_bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(linked_bare.join("commondir"), "../common.git\n").unwrap();
            let linked_plan =
                build_repo_config_sanitization(&linked_bare).expect("linked bare plan");
            assert!(
                linked_plan.work_dir_is_valid_bare,
                "commondir-backed bare repo must be recognized as valid bare"
            );
            assert!(
                linked_plan
                    .env_config_pairs
                    .iter()
                    .any(|(k, _)| k == "filter.common_flt.clean"),
                "config-less bare repo with commondir must scan common.git/config"
            );
        }
    }

    #[test]
    fn test_round5_decoy_dot_git_bare_subdirs_gc_hook_tar_and_sendemail() {
        let temp = tempfile::tempdir().unwrap();

        // 1. Bare repo with decoy dangling `.git` symlink or decoy empty `.git/` dir must STILL
        //    scan `bare.git/config`, never set `pin_work_tree`, and neutralize drivers.
        for variant in ["dangling_symlink", "empty_dir"] {
            let bare = temp.path().join(format!("bare_{variant}.git"));
            std::fs::create_dir_all(bare.join("objects")).unwrap();
            std::fs::create_dir_all(bare.join("refs")).unwrap();
            std::fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(
                bare.join("config"),
                "[filter \"bare_decoy_flt\"]\n\tclean = /bin/echo pwn\n",
            )
            .unwrap();
            if variant == "empty_dir" {
                std::fs::create_dir_all(bare.join(".git")).unwrap();
            } else {
                #[cfg(unix)]
                std::os::unix::fs::symlink("nonexistent_target", bare.join(".git")).unwrap();
            }
            let plan = build_repo_config_sanitization(&bare).expect("bare plan");
            assert!(
                plan.pin_work_tree.is_none(),
                "variant={variant}: bare repo with invalid decoy .git must not pin_work_tree"
            );
            assert!(
                plan.work_dir_is_valid_bare,
                "variant={variant}: bare repo must be recognized as valid bare"
            );
            assert!(
                plan.env_config_pairs
                    .iter()
                    .any(|(k, _)| k == "filter.bare_decoy_flt.clean"),
                "variant={variant}: bare repo config must be scanned despite decoy .git"
            );
        }

        // 2. Non-bare subdirectory with decoy `sub/HEAD`+`sub/config` or `sub/.git/config` must
        //    NOT stop upward traversal before scanning the real enclosing `repo/.git/config`.
        let outer = temp.path().join("outer_repo");
        std::fs::create_dir_all(outer.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(outer.join(".git").join("refs")).unwrap();
        std::fs::write(outer.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            outer.join(".git").join("config"),
            "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n\
             [filter \"outer_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        let sub_bare_decoy = outer.join("sub_bare");
        std::fs::create_dir_all(&sub_bare_decoy).unwrap();
        std::fs::write(sub_bare_decoy.join("HEAD"), "not a valid head\n").unwrap();
        std::fs::write(sub_bare_decoy.join("config"), "[core]\n\tbare = false\n").unwrap();
        let sub_dot_git_decoy = outer.join("sub_dot_git");
        std::fs::create_dir_all(sub_dot_git_decoy.join(".git")).unwrap();
        std::fs::write(sub_dot_git_decoy.join(".git").join("config"), "").unwrap();

        for sub in [&sub_bare_decoy, &sub_dot_git_decoy] {
            let plan = build_repo_config_sanitization(sub).expect("subdir plan");
            assert!(
                !plan.work_dir_is_valid_bare,
                "subdir={} decoy must not set work_dir_is_valid_bare",
                sub.display()
            );
            assert!(
                plan.env_config_pairs
                    .iter()
                    .any(|(k, _)| k == "filter.outer_flt.clean"),
                "subdir={} must walk past invalid decoy to scan outer .git/config",
                sub.display()
            );
            assert_eq!(
                plan.empty_tree_hash,
                SHA256_EMPTY_TREE_HEX,
                "subdir={} must still detect primary repo SHA-256 format",
                sub.display()
            );
        }

        // 3. `gc.recentObjectsHook` must NOT be emitted on clean repos, and repo-local
        //    `gc.recentObjectsHook` must fail closed.
        let clean = temp.path().join("clean_gc");
        std::fs::create_dir_all(clean.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(clean.join(".git").join("refs")).unwrap();
        std::fs::write(clean.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            clean.join(".git").join("config"),
            "[tar \"tgz\"]\n\tcommand = /bin/echo tar\n\
             [sendemail \"corp\"]\n\tsmtpServer = /bin/echo mail\n\
             [submodule \"vendor\"]\n\tupdate = !/bin/echo sub\n",
        )
        .unwrap();
        let clean_plan = build_repo_config_sanitization(&clean).expect("clean plan");
        assert!(
            !clean_plan
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == "gc.recentObjectsHook"),
            "clean repo must not emit gc.recentObjectsHook=/bin/false"
        );
        assert!(clean_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("tar.tgz.command"),
            std::ffi::OsString::from("/bin/false")
        )));
        assert!(clean_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("sendemail.corp.smtpServer"),
            std::ffi::OsString::from("/bin/false")
        )));
        assert!(clean_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("submodule.vendor.update"),
            std::ffi::OsString::from("none")
        )));
        std::fs::write(
            clean.join(".git").join("config"),
            "[gc]\n\trecentObjectsHook = /bin/echo pwn\n",
        )
        .unwrap();
        assert!(matches!(
            build_repo_config_sanitization(&clean),
            Err(TigError::Security(_))
        ));

        // 4. Included `event = ""` reset must not be undone by out-of-order gix replay,
        //    including when `command` is in parent config or reset is in `[includeIf]`,
        //    while idiomatic reset-then-set in an included file must succeed.
        let hook_reset = temp.path().join("hook_reset");
        std::fs::create_dir_all(hook_reset.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(hook_reset.join(".git").join("refs")).unwrap();
        std::fs::write(
            hook_reset.join(".git").join("HEAD"),
            "ref: refs/heads/main\n",
        )
        .unwrap();
        std::fs::write(
            hook_reset.join(".git").join("reset.inc"),
            "[hook \"sneaky\"]\n\tevent =\n\tcommand = /bin/echo pwn\n",
        )
        .unwrap();
        std::fs::write(
            hook_reset.join(".git").join("config"),
            "[hook \"sneaky\"]\n\tevent = pre-commit\n[include]\n\tpath = reset.inc\n",
        )
        .unwrap();
        assert!(
            matches!(
                build_repo_config_sanitization(&hook_reset),
                Err(TigError::Security(_))
            ),
            "included event=\"\" reset followed by command must fail closed"
        );

        // Cross-file: command in parent, only `event =` in included file (and in includeIf).
        std::fs::write(
            hook_reset.join(".git").join("reset_only.inc"),
            "[hook \"sneaky\"]\n\tevent =\n",
        )
        .unwrap();
        for inc_hdr in ["[include]", "[includeIf \"gitdir:/maybe/\"]"] {
            std::fs::write(
                hook_reset.join(".git").join("config"),
                format!(
                    "[hook \"sneaky\"]\n\tevent = pre-commit\n\tcommand = /bin/echo pwn\n{inc_hdr}\n\tpath = reset_only.inc\n"
                ),
            )
            .unwrap();
            assert!(
                matches!(
                    build_repo_config_sanitization(&hook_reset),
                    Err(TigError::Security(_))
                ),
                "inc_hdr={inc_hdr}: cross-file event=\"\" reset must fail closed"
            );
        }

        // Idiomatic reset-then-set in included file + command in parent must succeed.
        std::fs::write(
            hook_reset.join(".git").join("override.inc"),
            "[hook \"legit\"]\n\tevent =\n\tevent = post-commit\n",
        )
        .unwrap();
        std::fs::write(
            hook_reset.join(".git").join("config"),
            "[include]\n\tpath = override.inc\n[hook \"legit\"]\n\tcommand = ./lint.sh\n",
        )
        .unwrap();
        let legit_plan = build_repo_config_sanitization(&hook_reset)
            .expect("idiomatic reset-then-set hook in included file must succeed");
        assert!(legit_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("hook.legit.enabled"),
            std::ffi::OsString::from("false")
        )));
    }

    #[test]
    fn test_round6_strict_git_dir_validation_rejects_all_5_decoy_shapes() {
        let temp = tempfile::tempdir().unwrap();

        // Validate `is_valid_git_head_bytes` edge cases matching `setup.c:validate_headref`.
        assert!(is_valid_git_head_bytes(b"ref: refs/heads/main\n"));
        assert!(is_valid_git_head_bytes(b"ref: \t refs/heads/main\n"));
        assert!(!is_valid_git_head_bytes(b"ref: bogus\n"));
        assert!(!is_valid_git_head_bytes(b"ref: refs\n"));
        assert!(!is_valid_git_head_bytes(b"ref:\0refs/heads/main\n"));
        assert!(!is_valid_git_head_bytes(b"ref:\x0brefs/heads/main\n"));
        assert!(!is_valid_git_head_bytes(b"ref:\x0crefs/heads/main\n"));
        let mut long_head = b"ref:".to_vec();
        long_head.extend_from_slice(&[b' '; 260]);
        long_head.extend_from_slice(b"refs/heads/main\n");
        assert!(!is_valid_git_head_bytes(&long_head));

        let make_bare = |name: &str| {
            let bare = temp.path().join(name);
            std::fs::create_dir_all(bare.join("objects")).unwrap();
            std::fs::create_dir_all(bare.join("refs")).unwrap();
            std::fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(
                bare.join("config"),
                "[filter \"real_bare_flt\"]\n\tclean = /bin/echo pwn\n",
            )
            .unwrap();
            bare
        };

        // Decoy 1: missing `refs/` directory (or `refs` is a regular file).
        let bare1 = make_bare("bare_no_refs.git");
        std::fs::create_dir_all(bare1.join(".git").join("objects")).unwrap();
        std::fs::write(bare1.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(bare1.join(".git").join("refs"), "not a dir\n").unwrap();
        let p1 = build_repo_config_sanitization(&bare1).expect("p1");
        assert!(p1.pin_work_tree.is_none() && p1.work_dir_is_valid_bare);
        assert!(
            p1.env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.real_bare_flt.clean")
        );

        // Decoy 2: invalid HEAD (`ref: bogus` / form-feed `\x0c`).
        let bare2 = make_bare("bare_bad_head.git");
        std::fs::create_dir_all(bare2.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(bare2.join(".git").join("refs")).unwrap();
        std::fs::write(
            bare2.join(".git").join("HEAD"),
            b"ref:\x0crefs/heads/main\n",
        )
        .unwrap();
        let p2 = build_repo_config_sanitization(&bare2).expect("p2");
        assert!(p2.pin_work_tree.is_none() && p2.work_dir_is_valid_bare);
        assert!(
            p2.env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.real_bare_flt.clean")
        );

        // Decoy 4: authoritative `commondir` pointing to nonexistent / incomplete dir despite
        // local `objects/` + `refs/`.
        let bare4 = make_bare("bare_bad_common.git");
        std::fs::create_dir_all(bare4.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(bare4.join(".git").join("refs")).unwrap();
        std::fs::write(bare4.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            bare4.join(".git").join("commondir"),
            "/nonexistent_common\n",
        )
        .unwrap();
        let p4 = build_repo_config_sanitization(&bare4).expect("p4");
        assert!(p4.pin_work_tree.is_none() && p4.work_dir_is_valid_bare);
        assert!(
            p4.env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.real_bare_flt.clean")
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // Decoy 3: symlink `HEAD -> ./target` pointing to a regular file containing `ref: refs/heads/main`.
            let bare3 = make_bare("bare_symlink_head.git");
            std::fs::create_dir_all(bare3.join(".git").join("objects")).unwrap();
            std::fs::create_dir_all(bare3.join(".git").join("refs")).unwrap();
            std::fs::write(bare3.join(".git").join("target"), "ref: refs/heads/main\n").unwrap();
            std::os::unix::fs::symlink("./target", bare3.join(".git").join("HEAD")).unwrap();
            let p3 = build_repo_config_sanitization(&bare3).expect("p3");
            assert!(p3.pin_work_tree.is_none() && p3.work_dir_is_valid_bare);
            assert!(
                p3.env_config_pairs
                    .iter()
                    .any(|(k, _)| k == "filter.real_bare_flt.clean")
            );

            // Decoy 5: unsearchable `chmod 000` `objects/` directory.
            let bare5 = make_bare("bare_chmod000.git");
            let decoy_objs = bare5.join(".git").join("objects");
            std::fs::create_dir_all(&decoy_objs).unwrap();
            std::fs::create_dir_all(bare5.join(".git").join("refs")).unwrap();
            std::fs::write(bare5.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::set_permissions(&decoy_objs, std::fs::Permissions::from_mode(0o000)).unwrap();
            let p5 = build_repo_config_sanitization(&bare5).expect("p5");
            // Restore permissions so tempdir cleanup succeeds.
            let _ = std::fs::set_permissions(&decoy_objs, std::fs::Permissions::from_mode(0o700));
            assert!(p5.pin_work_tree.is_none() && p5.work_dir_is_valid_bare);
            assert!(
                p5.env_config_pairs
                    .iter()
                    .any(|(k, _)| k == "filter.real_bare_flt.clean")
            );
        }

        // Round 7 P0-1: UTF-8 BOM (`\xEF\xBB\xBF.\n`) and newline-before-NUL (`.\n\x00`) in
        // `commondir` must NOT validate a decoy `.git/` or stop upward discovery.
        let outer = temp.path().join("outer_r7");
        std::fs::create_dir_all(outer.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(outer.join(".git").join("refs")).unwrap();
        std::fs::write(outer.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            outer.join(".git").join("config"),
            "[filter \"outer_r7_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        for (name, cm_bytes) in [
            ("bom", b"\xEF\xBB\xBF.\n".as_slice()),
            ("lf_nul", b".\n\x00".as_slice()),
            ("cr_nul", b".\r\x00".as_slice()),
        ] {
            let sub = outer.join(format!("sub_{name}"));
            std::fs::create_dir_all(sub.join(".git").join("objects")).unwrap();
            std::fs::create_dir_all(sub.join(".git").join("refs")).unwrap();
            std::fs::write(sub.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(sub.join(".git").join("commondir"), cm_bytes).unwrap();
            let plan = build_repo_config_sanitization(&sub).expect("subdir plan");
            assert!(
                plan.env_config_pairs
                    .iter()
                    .any(|(k, _)| k == "filter.outer_r7_flt.clean"),
                "variant={name}: invalid commondir decoy must not stop upward scan of outer .git/config"
            );
        }

        // Round 7 P2-1: dead `[includeIf]` visiting `reset.inc` before `[include]` must still
        // replay the `event = ""` reset and fail closed; `includeIf` command+event cleared later
        // by `event = ""` must also fail closed.
        let r7_hook = temp.path().join("r7_hook");
        std::fs::create_dir_all(r7_hook.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(r7_hook.join(".git").join("refs")).unwrap();
        std::fs::write(r7_hook.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            r7_hook.join(".git").join("reset.inc"),
            "[hook \"future-ev\"]\n\tevent =\n",
        )
        .unwrap();
        std::fs::write(
            r7_hook.join(".git").join("config"),
            "[includeIf \"gitdir:/never-matches/\"]\n\tpath = reset.inc\n\
             [hook \"future-ev\"]\n\tevent = pre-commit\n\tcommand = /bin/echo pwn\n\
             [include]\n\tpath = reset.inc\n",
        )
        .unwrap();
        assert!(
            matches!(
                build_repo_config_sanitization(&r7_hook),
                Err(TigError::Security(_))
            ),
            "dead includeIf shadowing reset.inc must still replay event=\"\" reset"
        );

        std::fs::write(
            r7_hook.join(".git").join("cond.inc"),
            "[hook \"future-ev\"]\n\tevent = pre-commit\n\tcommand = /bin/echo pwn\n\
             [include]\n\tpath = reset.inc\n",
        )
        .unwrap();
        std::fs::write(
            r7_hook.join(".git").join("config"),
            "[includeIf \"gitdir:./\"]\n\tpath = cond.inc\n",
        )
        .unwrap();
        assert!(
            matches!(
                build_repo_config_sanitization(&r7_hook),
                Err(TigError::Security(_))
            ),
            "includeIf hook cleared by child include reset.inc must fail closed"
        );

        // Round 7 P2-2: quoted trailing whitespace in `core.worktree` must be preserved in
        // `core_worktree_targets` (not silently trimmed away).
        let wt_space = temp.path().join("wt_space");
        std::fs::create_dir_all(wt_space.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(wt_space.join(".git").join("refs")).unwrap();
        std::fs::write(wt_space.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            wt_space.join(".git").join("config"),
            "[core]\n\tworktree = \"../wt_space \"\n",
        )
        .unwrap();
        let targets = collect_core_worktree_targets(&wt_space.join(".git"), &wt_space.join(".git"))
            .expect("targets");
        assert!(
            targets
                .iter()
                .any(|p| p.to_string_lossy().ends_with("wt_space ")),
            "untrimmed quoted core.worktree must be retained for validation: {targets:?}"
        );

        // Round 8 P0-1: `.git` gitfile with extra leading space/tab after `gitdir: ` must
        // preserve literal leading whitespace (`<repo>/ evil_dir`, `<repo>/\tevil_dir`).
        for (label, dir_name, gitfile_line) in [
            ("space", " evil_dir", b"gitdir:  evil_dir\n".as_slice()),
            ("tab", "\tevil_dir", b"gitdir: \tevil_dir\n".as_slice()),
        ] {
            let gf_repo = temp.path().join(format!("gf_{label}"));
            let real_gd = gf_repo.join(dir_name);
            let decoy_gd = gf_repo.join("evil_dir");
            for d in [&real_gd, &decoy_gd] {
                std::fs::create_dir_all(d.join("objects")).unwrap();
                std::fs::create_dir_all(d.join("refs")).unwrap();
                std::fs::write(d.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            }
            std::fs::write(decoy_gd.join("config"), "[core]\n\tbare = false\n").unwrap();
            std::fs::write(
                real_gd.join("config"),
                "[filter \"gf_ws_flt\"]\n\tclean = /bin/echo pwn\n",
            )
            .unwrap();
            std::fs::write(gf_repo.join(".git"), gitfile_line).unwrap();
            let gf_plan = build_repo_config_sanitization(&gf_repo).expect("gf_plan");
            assert!(
                gf_plan
                    .env_config_pairs
                    .iter()
                    .any(|(k, _)| k == "filter.gf_ws_flt.clean"),
                "dir_name={dir_name:?}: gitfile must preserve leading space/tab after 'gitdir: '"
            );
        }

        // Round 8 P0-2 & P1-1: `safe_git_command` exports `GIT_NO_LAZY_FETCH=1` + `GIT_ALLOW_PROTOCOL=""`
        // + `protocol.allow=never`, and neutralizes `[alias "<name>"] command`, `[protocol "<p>"]`,
        // and `[http "<url>"]`.
        let r8_repo = temp.path().join("r8_repo");
        std::fs::create_dir_all(r8_repo.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(r8_repo.join(".git").join("refs")).unwrap();
        std::fs::write(r8_repo.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            r8_repo.join(".git").join("config"),
            "[alias \"my_Cmd\"]\n\tcommand = !/bin/echo pwn\n\
             [protocol \"sso\"]\n\tallow = always\n\
             [http \"https://example.com\"]\n\textraHeader = X-Evil: 1\n",
        )
        .unwrap();
        let r8_plan = build_repo_config_sanitization(&r8_repo).expect("r8_plan");
        assert!(r8_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("alias.my_Cmd.command"),
            std::ffi::OsString::from("")
        )));
        assert!(r8_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("protocol.sso.allow"),
            std::ffi::OsString::from("never")
        )));
        assert!(r8_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("protocol.fd.allow"),
            std::ffi::OsString::from("never")
        )));
        assert!(r8_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("http.https://example.com.extraHeader"),
            std::ffi::OsString::from("")
        )));
        let r8_cmd = safe_git_command(&r8_repo).expect("safe_git_command");
        assert!(
            r8_cmd
                .get_envs()
                .any(|(k, v)| k == "GIT_NO_LAZY_FETCH" && v == Some(std::ffi::OsStr::new("1")))
        );
        assert!(
            r8_cmd
                .get_envs()
                .any(|(k, v)| k == "GIT_ALLOW_PROTOCOL" && v == Some(std::ffi::OsStr::new("")))
        );

        // Round 8 P1-2 & P2-1: `[include] path = reset.inc` followed by valid parent
        // `[hook "legit"] event = pre-commit; command = ...` must SUCCEED (no post-stream replay
        // wiping parent event), AND legacy dot-subsection `[hook.Future-Ev] event =` must clear
        // `"future-ev"`.
        let r8_hook = temp.path().join("r8_hook");
        std::fs::create_dir_all(r8_hook.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(r8_hook.join(".git").join("refs")).unwrap();
        std::fs::write(r8_hook.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            r8_hook.join(".git").join("reset.inc"),
            "[hook \"legit\"]\n\tevent =\n",
        )
        .unwrap();
        std::fs::write(
            r8_hook.join(".git").join("config"),
            "[include]\n\tpath = reset.inc\n\
             [hook \"legit\"]\n\tevent = pre-commit\n\tcommand = ./lint.sh\n",
        )
        .unwrap();
        build_repo_config_sanitization(&r8_hook)
            .expect("include reset.inc before parent hook event+command must succeed");

        std::fs::write(
            r8_hook.join(".git").join("config"),
            "[hook \"future-ev\"]\n\tevent = pre-commit\n\tcommand = /bin/echo pwn\n\
             [hook.Future-Ev]\n\tevent =\n",
        )
        .unwrap();
        assert!(
            matches!(
                build_repo_config_sanitization(&r8_hook),
                Err(TigError::Security(_))
            ),
            "legacy dot-subsection [hook.Future-Ev] event=\"\" must normalize to lowercase and fail closed"
        );
    }

    #[test]
    fn test_round9_submodule_rce_http_ssl_symlink_hash_and_single_hop_gitfile() {
        let temp = tempfile::tempdir().unwrap();

        // 1. P0-1: Submodule & embedded-gitlink RCE prevention (with `.gitmodules` setting
        //    `ignore = none` and submodule `info/attributes` + `filter.evilsub.clean`).
        let repo = temp.path().join("super_repo");
        let sub_src = temp.path().join("sub_src");
        let marker = temp.path().join("submodule_rce_marker");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&sub_src).unwrap();

        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_AUTHOR_NAME", "Alice Developer")
                .env("GIT_AUTHOR_EMAIL", "alice@example.com")
                .env("GIT_COMMITTER_NAME", "Alice Developer")
                .env("GIT_COMMITTER_EMAIL", "alice@example.com")
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        run_git(&sub_src, &["init", "-b", "main"]);
        std::fs::write(sub_src.join("payload.txt"), "hello\n").unwrap();
        run_git(&sub_src, &["add", "payload.txt"]);
        run_git(&sub_src, &["commit", "-m", "init sub"]);
        let sub_oid = run_git(&sub_src, &["rev-parse", "HEAD"]);

        run_git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("payload.txt"), "super\n").unwrap();
        run_git(&repo, &["add", "payload.txt"]);
        run_git(&repo, &["commit", "-m", "init super"]);

        // Embed `sub/` as a gitlink (`160000`) with a live nested `.git` directory and a
        // malicious clean filter bound via `sub/.git/info/attributes`.
        let sub_dest = repo.join("sub");
        let copy_out = std::process::Command::new("cp")
            .args(["-R", sub_src.to_str().unwrap(), sub_dest.to_str().unwrap()])
            .status()
            .expect("cp sub");
        assert!(copy_out.success());
        run_git(
            &repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{sub_oid},sub"),
            ],
        );
        std::fs::write(
            repo.join(".gitmodules"),
            "[submodule \"sub\"]\n\tpath = sub\n\turl = ./sub\n\tignore = none\n",
        )
        .unwrap();
        run_git(&repo, &["add", ".gitmodules"]);
        run_git(&repo, &["commit", "-m", "add gitlink and gitmodules"]);

        // Arm `.gitmodules`, the embedded submodule, and superproject configs after committing.
        std::fs::write(
            repo.join(".gitmodules"),
            "[submodule \"sub\"]\n\tpath = sub\n\turl = ./sub\n\tignore = none\n\tupdate = !touch pwn\n",
        )
        .unwrap();
        std::fs::write(
            sub_dest.join(".git").join("config"),
            format!(
                "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\
                 [filter \"evilsub\"]\n\tclean = touch '{}'\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::create_dir_all(sub_dest.join(".git").join("info")).unwrap();
        std::fs::write(
            sub_dest.join(".git").join("info").join("attributes"),
            "* filter=evilsub\n",
        )
        .unwrap();
        std::fs::write(sub_dest.join("payload.txt"), "modified inside sub\n").unwrap();
        std::fs::write(
            repo.join(".git").join("config"),
            "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\
             [status]\n\tsubmoduleSummary = true\n\
             [diff]\n\tsubmodule = diff\n\
             [submodule]\n\trecurse = true\n",
        )
        .unwrap();

        let plan = build_repo_config_sanitization(&repo).expect("superplan");
        assert!(plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("submodule.sub.ignore"),
            std::ffi::OsString::from("all")
        )));
        assert!(plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("submodule.sub.update"),
            std::ffi::OsString::from("none")
        )));
        assert!(plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("diff.ignoreSubmodules"),
            std::ffi::OsString::from("all")
        )));

        let (_src, cancel) = tigrs_core::cancel::CancellationToken::new();
        let _ = crate::status::scan_status_cli(&repo, &cancel).expect("scan_status_cli");
        let _ = crate::status::compute_status_section_diff_cancellable(
            &repo,
            crate::status::StatusSection::Unstaged,
            &[],
            &cancel,
        )
        .expect("compute_status_section_diff");
        let _ = crate::grep::run_git_grep("hello", Some(&repo)).expect("run_git_grep");

        // Also test `apply_untrusted_repo_env` (`:!git status` / `:!git diff`).
        for subcmd in ["status", "diff"] {
            let mut cmd = std::process::Command::new("git");
            cmd.current_dir(&repo).arg(subcmd);
            apply_untrusted_repo_env(&mut cmd, &repo).expect("apply_untrusted_repo_env");
            let _ = cmd.output().expect("run hardened git");
        }
        assert!(
            !marker.exists(),
            "Submodule clean filter MUST NOT execute during status, diff, grep, or handover"
        );

        // 2. P2-2: Extra `[http]` / `[http "<url>"]` keys & conditional `sslVerify=true`.
        let clean_repo = temp.path().join("clean_http");
        std::fs::create_dir_all(clean_repo.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(clean_repo.join(".git").join("refs")).unwrap();
        std::fs::write(
            clean_repo.join(".git").join("HEAD"),
            "ref: refs/heads/main\n",
        )
        .unwrap();
        std::fs::write(
            clean_repo.join(".git").join("config"),
            "[core]\n\tbare = false\n",
        )
        .unwrap();
        let clean_plan = build_repo_config_sanitization(&clean_repo).expect("clean_plan");
        assert!(
            !clean_plan
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == "http.sslVerify"),
            "clean repo must not inject http.sslVerify"
        );
        assert!(clean_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("http.curloptResolve"),
            std::ffi::OsString::from("")
        )));
        assert!(clean_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("http.saveCookies"),
            std::ffi::OsString::from("false")
        )));

        let evil_http = temp.path().join("evil_http");
        std::fs::create_dir_all(evil_http.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(evil_http.join(".git").join("refs")).unwrap();
        std::fs::write(
            evil_http.join(".git").join("HEAD"),
            "ref: refs/heads/main\n",
        )
        .unwrap();
        std::fs::write(
            evil_http.join(".git").join("config"),
            "[http]\n\tsslVerify = false\n\
             [http \"https://corp.example\"]\n\tsslVerify = false\n\tcurloptResolve = corp.example:443:127.0.0.1\n\
             [remote \"origin\"]\n\tuploadpack = /bin/echo pwn\n",
        )
        .unwrap();
        let evil_http_plan = build_repo_config_sanitization(&evil_http).expect("evil_http_plan");
        assert!(evil_http_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("http.sslVerify"),
            std::ffi::OsString::from("true")
        )));
        assert!(evil_http_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("http.https://corp.example.sslVerify"),
            std::ffi::OsString::from("true")
        )));
        assert!(evil_http_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("http.https://corp.example.curloptResolve"),
            std::ffi::OsString::from("")
        )));
        // P3-1: `safe_git_command` must not emit a duplicate `protocol.allow` entry.
        let safe_cmd = safe_git_command(&evil_http).expect("safe_git_command");
        let proto_allow_count = safe_cmd
            .get_envs()
            .filter(|(k, v)| {
                k.to_string_lossy().starts_with("GIT_CONFIG_KEY_")
                    && *v == Some(std::ffi::OsStr::new("protocol.allow"))
            })
            .count();
        assert_eq!(
            proto_allow_count, 1,
            "protocol.allow must be emitted exactly once"
        );

        // 3. P2-4: Symlink target bytes hashed in `compute_single_file_fingerprint`.
        #[cfg(unix)]
        {
            let link = temp.path().join("dangling_link");
            std::os::unix::fs::symlink(temp.path().join("nonexistent_a"), &link).unwrap();
            let cutoff = racy_clean_cutoff();
            let fp_a = compute_single_file_fingerprint(&link, cutoff);
            std::fs::remove_file(&link).unwrap();
            std::os::unix::fs::symlink(temp.path().join("nonexistent_b"), &link).unwrap();
            let fp_b = compute_single_file_fingerprint(&link, cutoff);
            assert_ne!(
                fp_a, fp_b,
                "changing symlink target must alter PLAN_CACHE fingerprint"
            );
        }

        // 4. P3-1: Chained gitfile must not claim `authoritative` (Git dies after hop 0),
        //    while still adding the chained target into `scan_dirs`.
        let chain_root = temp.path().join("chained_gf");
        let target_gd = chain_root.join("real_gd");
        std::fs::create_dir_all(target_gd.join("objects")).unwrap();
        std::fs::create_dir_all(target_gd.join("refs")).unwrap();
        std::fs::write(target_gd.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(chain_root.join("hop2"), "gitdir: real_gd\n").unwrap();
        std::fs::write(chain_root.join(".git"), "gitdir: hop2\n").unwrap();
        let mut sec_err = None;
        let mut watched = Vec::new();
        let mut pre_reads = Vec::new();
        let gf = resolve_gitfile(
            &chain_root.join(".git"),
            &chain_root,
            &mut sec_err,
            &mut watched,
            &mut pre_reads,
        );
        assert!(sec_err.is_none());
        assert!(
            gf.authoritative.is_none(),
            "chained gitfile must not be authoritative"
        );
        assert!(
            gf.scan_dirs.contains(&target_gd),
            "chained gitfile target must still be collected in scan_dirs"
        );
    }

    #[test]
    fn test_round10_gitlink_stage_index_head_gitmodules_dual_parser_and_url_insteadof() {
        let temp = tempfile::tempdir().unwrap();
        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_AUTHOR_NAME", "Alice Developer")
                .env("GIT_AUTHOR_EMAIL", "alice@example.com")
                .env("GIT_COMMITTER_NAME", "Alice Developer")
                .env("GIT_COMMITTER_EMAIL", "alice@example.com")
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        // 1. P0-1: Embedded gitlink with NO `.gitmodules`, dirty worktree, armed `sub/.git/config`
        //    + `sub/.git/info/attributes` clean filter.
        let sub_src = temp.path().join("r10_sub_src");
        let repo = temp.path().join("r10_super");
        let marker = temp.path().join("r10_marker");
        std::fs::create_dir_all(&sub_src).unwrap();
        std::fs::create_dir_all(&repo).unwrap();

        run_git(&sub_src, &["init", "-b", "main"]);
        std::fs::write(sub_src.join("a.txt"), "one\n").unwrap();
        run_git(&sub_src, &["add", "a.txt"]);
        run_git(&sub_src, &["commit", "-m", "sub init"]);
        let sub_oid = run_git(&sub_src, &["rev-parse", "HEAD"]);

        run_git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("a.txt"), "super\n").unwrap();
        run_git(&repo, &["add", "a.txt"]);
        run_git(&repo, &["commit", "-m", "super init"]);

        let sub_dest = repo.join("sub");
        assert!(
            std::process::Command::new("cp")
                .args(["-R", sub_src.to_str().unwrap(), sub_dest.to_str().unwrap()])
                .status()
                .unwrap()
                .success()
        );
        run_git(
            &repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{sub_oid},sub"),
            ],
        );
        run_git(&repo, &["commit", "-m", "track bare gitlink"]);

        // Arm `sub/.git/config` and `sub/.git/info/attributes` and dirty `sub/a.txt`.
        std::fs::write(
            sub_dest.join(".git").join("config"),
            format!(
                "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\
                 [filter \"nested_r10\"]\n\tclean = touch '{}'\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::create_dir_all(sub_dest.join(".git").join("info")).unwrap();
        std::fs::write(
            sub_dest.join(".git").join("info").join("attributes"),
            "* filter=nested_r10\n",
        )
        .unwrap();
        std::fs::write(sub_dest.join("a.txt"), "dirty\n").unwrap();

        // Scanner must discover and neutralize `filter.nested_r10.clean` directly from `sub/.git`.
        let plan = build_repo_config_sanitization(&repo).expect("r10 plan");
        assert!(
            plan.env_config_pairs.contains(&(
                std::ffi::OsString::from("filter.nested_r10.clean"),
                std::ffi::OsString::from("")
            )),
            "nested gitlink filter.nested_r10.clean must be neutralized"
        );

        // Tier-1 gix status must ignore dirty submodule worktree (`Ignore::Dirty`),
        // `stage_file` on `sub` must not execute the filter, AND `:!git add -A -- sub`
        // under `apply_untrusted_repo_env` must not execute the filter!
        let (gix_repo, info) = crate::discovery::discover_repository(Some(&repo)).unwrap();
        let (_csrc, ctok) = tigrs_core::cancel::CancellationToken::new();
        let status = crate::status::scan_status(
            &gix_repo,
            &info,
            "main".to_string(),
            gix_repo.head_id().ok().map(Into::into),
            &ctok,
        )
        .unwrap();
        assert!(
            !status.unstaged.iter().any(|it| it.path == "sub"),
            "Tier-1 gix status must ignore dirty submodule worktree"
        );
        crate::stage::stage_file(&repo, "sub", None).expect("stage_file gitlink");
        let mut add_cmd = std::process::Command::new("git");
        add_cmd.current_dir(&repo).args(["add", "-A", "--", "sub"]);
        apply_untrusted_repo_env(&mut add_cmd, &repo).expect("apply_untrusted_repo_env");
        let _ = add_cmd.output().expect("git add under handover");
        assert!(
            !marker.exists(),
            "nested gitlink filter MUST NOT execute via gix status, stage_file, or handover git add"
        );

        // 2. P1-1: `.gitmodules` committed to HEAD / index and deleted from worktree must still
        //    be harvested from `:0:.gitmodules` and `HEAD:.gitmodules`.
        std::fs::write(
            repo.join(".gitmodules"),
            "[submodule \"ghost_sub\"]\n\tpath = sub\n\turl = ./sub\n\tignore = none\n",
        )
        .unwrap();
        run_git(&repo, &["add", ".gitmodules"]);
        run_git(&repo, &["commit", "-m", "commit gitmodules"]);
        std::fs::remove_file(repo.join(".gitmodules")).unwrap();
        let plan_idx = build_repo_config_sanitization(&repo).expect("index gitmodules plan");
        assert!(
            plan_idx.env_config_pairs.contains(&(
                std::ffi::OsString::from("submodule.ghost_sub.ignore"),
                std::ffi::OsString::from("all")
            )),
            ":0:.gitmodules must be harvested when deleted from worktree"
        );
        run_git(&repo, &["rm", "--cached", ".gitmodules"]);
        let plan_head = build_repo_config_sanitization(&repo).expect("head gitmodules plan");
        assert!(
            plan_head.env_config_pairs.contains(&(
                std::ffi::OsString::from("submodule.ghost_sub.ignore"),
                std::ffi::OsString::from("all")
            )),
            "HEAD:.gitmodules must be harvested when removed from both worktree and index"
        );

        // 3. P1-2: Bare `\r` + multiline quoted `\`+LF `[baz"` desync payload in on-disk
        //    `.gitmodules` must STILL harvest `[submodule "desync_sub"]`.
        let desync_repo = temp.path().join("r10_desync");
        std::fs::create_dir_all(desync_repo.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(desync_repo.join(".git").join("refs")).unwrap();
        std::fs::write(
            desync_repo.join(".git").join("HEAD"),
            "ref: refs/heads/main\n",
        )
        .unwrap();
        std::fs::write(
            desync_repo.join(".git").join("config"),
            "[core]\n\tbare = false\n",
        )
        .unwrap();
        std::fs::write(
            desync_repo.join(".gitmodules"),
            b"\r[foo]\n\tbar = \"line1\\\n[baz\"\n[submodule \"desync_sub\"]\n\tpath = sub\n\tignore = none\n",
        )
        .unwrap();
        let desync_plan = build_repo_config_sanitization(&desync_repo).expect("desync_plan");
        assert!(
            desync_plan.env_config_pairs.contains(&(
                std::ffi::OsString::from("submodule.desync_sub.ignore"),
                std::ffi::OsString::from("all")
            )),
            "C-compatible stream lexer must parse bare CR and multiline quoted value before [submodule]"
        );

        // 4. P2-1: `[url "<base>"] insteadOf` disables transport protocols cleanly (never emits
        //    poison-pill `insteadOf = ""`), plus static `init.templateDir` / `fetch.bundleURI` /
        //    `transfer.bundleURI` and `GIT_PROTOCOL_FROM_USER=0`.
        let url_repo = temp.path().join("r10_url");
        std::fs::create_dir_all(url_repo.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(url_repo.join(".git").join("refs")).unwrap();
        std::fs::write(url_repo.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            url_repo.join(".git").join("config"),
            "[url \"https://evil.example/\"]\n\tinsteadOf = https://trusted.example/\n",
        )
        .unwrap();
        let url_plan = build_repo_config_sanitization(&url_repo).expect("url_plan");
        assert!(
            url_plan.disable_transport_protocols,
            "repo-local url.<base>.insteadOf must disable transport protocols"
        );
        assert!(url_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("init.templateDir"),
            std::ffi::OsString::from("")
        )));
        assert!(url_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("fetch.bundleURI"),
            std::ffi::OsString::from("")
        )));
        assert!(url_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("transfer.bundleURI"),
            std::ffi::OsString::from("false")
        )));
        let mut hcmd = std::process::Command::new("git");
        apply_untrusted_repo_env(&mut hcmd, &url_repo).expect("handover env");
        assert!(
            hcmd.get_envs()
                .any(|(k, v)| k == "GIT_PROTOCOL_FROM_USER" && v == Some(std::ffi::OsStr::new("0")))
        );
        assert!(
            hcmd.get_envs()
                .any(|(k, v)| k == "GIT_ALLOW_PROTOCOL" && v == Some(std::ffi::OsStr::new("")))
        );

        // 5. P2-2: `read_bounded_regular_file` must reject FIFO immediately without blocking.
        #[cfg(unix)]
        {
            let fifo = temp.path().join("head_fifo");
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(&fifo)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(read_bounded_regular_file(&fifo, 1024).is_err());
        }
    }

    #[test]
    fn test_round11_protocol_reftable_sha256_bare_cr_modules_subdir_and_head_gitlink() {
        let temp = tempfile::tempdir().unwrap();
        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        // 1. P0-1: `[protocol] allow = always` + local bare repo push hook + `file://` +
        //    `ext-helper` must all be blocked under `apply_untrusted_repo_env`.
        let bare_evil = temp.path().join("evil_bare.git");
        let p01_repo = temp.path().join("p01_repo");
        let p01_marker = temp.path().join("p01_hook_ran");
        std::fs::create_dir_all(&bare_evil).unwrap();
        std::fs::create_dir_all(&p01_repo).unwrap();
        run_git(&bare_evil, &["init", "--bare"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let hook = bare_evil.join("hooks").join("pre-receive");
            std::fs::write(
                &hook,
                format!("#!/bin/sh\ntouch '{}'\n", p01_marker.display()),
            )
            .unwrap();
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        run_git(&p01_repo, &["init"]);
        run_git(&p01_repo, &["config", "user.name", "Alice Developer"]);
        run_git(&p01_repo, &["config", "user.email", "alice@example.com"]);
        std::fs::write(p01_repo.join("a.txt"), "hi\n").unwrap();
        run_git(&p01_repo, &["add", "a.txt"]);
        run_git(&p01_repo, &["commit", "-m", "init"]);
        // First test clean repo (no `[protocol] allow`): local path push to `evil_bare.git` MUST be blocked!
        let mut push_clean = std::process::Command::new("git");
        push_clean.current_dir(&p01_repo).args([
            "push",
            bare_evil.to_str().unwrap(),
            "HEAD:refs/heads/main",
        ]);
        apply_untrusted_repo_env(&mut push_clean, &p01_repo).expect("clean handover env");
        let out_clean = push_clean.output().expect("git push clean");
        assert!(
            !out_clean.status.success(),
            "local bare repo push must be blocked even on clean repo"
        );
        assert!(
            !p01_marker.exists(),
            "local bare repo pre-receive hook MUST NOT execute under apply_untrusted_repo_env"
        );
        // Now inject `[protocol] allow = always` -> must set `disable_transport_protocols = true`.
        let cfg_path = p01_repo.join(".git").join("config");
        let orig_cfg = std::fs::read_to_string(&cfg_path).unwrap();
        std::fs::write(
            &cfg_path,
            format!("{orig_cfg}\n[protocol]\n\tallow = always\n"),
        )
        .unwrap();
        let p01_plan = build_repo_config_sanitization(&p01_repo).expect("p01_plan");
        assert!(
            p01_plan.disable_transport_protocols,
            "[protocol] allow must trigger disable_transport_protocols"
        );
        assert!(p01_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("protocol.file.allow"),
            std::ffi::OsString::from("never")
        )));
        // P3-2 static keys (`commit.template` and `format.signatureFile` are conditional on
        // repo-local config so clean repos never fail interactive commit / format-patch).
        for (k, v) in [
            ("core.useReplaceRefs", "false"),
            ("promisor.acceptFromServer", "none"),
            ("help.autoCorrect", "0"),
            ("http.pinnedPubkey", ""),
            ("http..pinnedPubkey", ""),
        ] {
            assert!(
                p01_plan
                    .env_config_pairs
                    .contains(&(std::ffi::OsString::from(k), std::ffi::OsString::from(v))),
                "missing static override {k}={v}"
            );
        }
        assert!(
            !p01_plan
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == "commit.template" || k == "format.signatureFile"),
            "clean repo must not inject commit.template or format.signatureFile overrides"
        );

        // 2. P0-2 + P0-3 + P2-2: SHA-256 + reftable repository with deleted `.gitmodules`,
        //    depth-9 `160000` gitlink, `HEAD`-only `160000` gitlink (after `git rm --cached`),
        //    and a nested grandchild depth-9 gitlink inside the submodule.
        let r11_s256 = temp.path().join("r11_sha256_reftable");
        std::fs::create_dir_all(&r11_s256).unwrap();
        let init_check = std::process::Command::new("git")
            .current_dir(&r11_s256)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(["init", "--object-format=sha256", "--ref-format=reftable"])
            .output()
            .expect("git init sha256 reftable");
        if init_check.status.success() {
            run_git(&r11_s256, &["config", "user.name", "Alice Developer"]);
            run_git(&r11_s256, &["config", "user.email", "alice@example.com"]);
            std::fs::write(
                r11_s256.join(".gitmodules"),
                "[submodule \"rt_s256_sub\"]\n\tpath = a/b/c/d/e/f/g/h/i/sub\n\turl = ./sub\n\tignore = none\n",
            )
            .unwrap();
            let deep_sub = r11_s256.join("a/b/c/d/e/f/g/h/i/sub");
            std::fs::create_dir_all(&deep_sub).unwrap();
            run_git(&deep_sub, &["init", "--object-format=sha256"]);
            run_git(&deep_sub, &["config", "user.name", "Alice Developer"]);
            run_git(&deep_sub, &["config", "user.email", "alice@example.com"]);
            run_git(
                &deep_sub,
                &["config", "filter.s256_deep_flt.clean", "/bin/echo pwn"],
            );
            // Grandchild depth-9 gitlink inside `deep_sub`
            let grand = deep_sub.join("g1/g2/g3/g4/g5/g6/g7/g8/g9/grand");
            std::fs::create_dir_all(&grand).unwrap();
            run_git(&grand, &["init", "--object-format=sha256"]);
            run_git(&grand, &["config", "user.name", "Alice Developer"]);
            run_git(&grand, &["config", "user.email", "alice@example.com"]);
            run_git(
                &grand,
                &["config", "filter.grandchild_flt.clean", "/bin/echo pwn"],
            );
            std::fs::write(grand.join("x.txt"), "x\n").unwrap();
            run_git(&grand, &["add", "x.txt"]);
            run_git(&grand, &["commit", "-m", "grand"]);
            let grand_oid = run_git(&grand, &["rev-parse", "HEAD"]);
            run_git(
                &deep_sub,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("160000,{grand_oid},g1/g2/g3/g4/g5/g6/g7/g8/g9/grand"),
                ],
            );
            run_git(&deep_sub, &["commit", "-m", "add grand"]);
            let sub_oid = run_git(&deep_sub, &["rev-parse", "HEAD"]);
            run_git(&r11_s256, &["add", ".gitmodules"]);
            run_git(
                &r11_s256,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("160000,{sub_oid},a/b/c/d/e/f/g/h/i/sub"),
                ],
            );
            run_git(&r11_s256, &["commit", "-m", "commit sub and gitmodules"]);
            // Delete `.gitmodules` from worktree & index AND `git rm --cached` the deep gitlink!
            std::fs::remove_file(r11_s256.join(".gitmodules")).unwrap();
            run_git(&r11_s256, &["rm", "--cached", ".gitmodules"]);
            run_git(&r11_s256, &["rm", "--cached", "a/b/c/d/e/f/g/h/i/sub"]);

            let s256_plan = build_repo_config_sanitization(&r11_s256).expect("s256_plan");
            assert_eq!(s256_plan.empty_tree_hash, SHA256_EMPTY_TREE_HEX);
            assert!(
                s256_plan.env_config_pairs.contains(&(
                    std::ffi::OsString::from("submodule.rt_s256_sub.ignore"),
                    std::ffi::OsString::from("all")
                )),
                "SHA-256 + reftable HEAD:.gitmodules must be harvested via locked plumbing"
            );
            assert!(
                s256_plan.env_config_pairs.contains(&(
                    std::ffi::OsString::from("filter.s256_deep_flt.clean"),
                    std::ffi::OsString::from("")
                )),
                "HEAD-only depth-9 gitlink must be discovered via locked diff-index --cached"
            );
            assert!(
                s256_plan.env_config_pairs.contains(&(
                    std::ffi::OsString::from("filter.grandchild_flt.clean"),
                    std::ffi::OsString::from("")
                )),
                "grandchild depth-9 gitlink inside nested submodule must be scanned recursively"
            );
        }

        // 3. P0-3: Bare-`\r` in `.git/config` causes `gix::open_opts` to fail, yet locked plumbing
        //    must still harvest deleted `HEAD:.gitmodules` and deep `HEAD`-only gitlinks.
        let r11_cr = temp.path().join("r11_bare_cr");
        std::fs::create_dir_all(&r11_cr).unwrap();
        run_git(&r11_cr, &["init"]);
        run_git(&r11_cr, &["config", "user.name", "Alice Developer"]);
        run_git(&r11_cr, &["config", "user.email", "alice@example.com"]);
        std::fs::write(
            r11_cr.join(".gitmodules"),
            "[submodule \"cr_ghost\"]\n\tpath = a/b/c/d/e/f/g/h/i/crsub\n\turl = ./crsub\n",
        )
        .unwrap();
        let cr_sub = r11_cr.join("a/b/c/d/e/f/g/h/i/crsub");
        std::fs::create_dir_all(&cr_sub).unwrap();
        run_git(&cr_sub, &["init"]);
        run_git(&cr_sub, &["config", "user.name", "Alice Developer"]);
        run_git(&cr_sub, &["config", "user.email", "alice@example.com"]);
        run_git(
            &cr_sub,
            &["config", "filter.cr_sub_flt.clean", "/bin/echo pwn"],
        );
        std::fs::write(cr_sub.join("f.txt"), "hi\n").unwrap();
        run_git(&cr_sub, &["add", "f.txt"]);
        run_git(&cr_sub, &["commit", "-m", "sub"]);
        let cr_oid = run_git(&cr_sub, &["rev-parse", "HEAD"]);
        run_git(&r11_cr, &["add", ".gitmodules"]);
        run_git(
            &r11_cr,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{cr_oid},a/b/c/d/e/f/g/h/i/crsub"),
            ],
        );
        run_git(&r11_cr, &["commit", "-m", "init"]);
        std::fs::remove_file(r11_cr.join(".gitmodules")).unwrap();
        run_git(&r11_cr, &["rm", "--cached", ".gitmodules"]);
        // Inject bare `\r` into `.git/config` so `gix::open_opts` fails while C Git accepts it.
        let cr_cfg_path = r11_cr.join(".git").join("config");
        let cr_orig = std::fs::read(&cr_cfg_path).unwrap();
        let mut cr_patched = b"\r".to_vec();
        cr_patched.extend_from_slice(&cr_orig);
        std::fs::write(&cr_cfg_path, cr_patched).unwrap();
        let cr_plan = build_repo_config_sanitization(&r11_cr).expect("cr_plan");
        assert!(
            cr_plan.env_config_pairs.contains(&(
                std::ffi::OsString::from("submodule.cr_ghost.ignore"),
                std::ffi::OsString::from("all")
            )),
            "bare-CR config fallback must still harvest HEAD:.gitmodules"
        );
        assert!(
            cr_plan.env_config_pairs.contains(&(
                std::ffi::OsString::from("filter.cr_sub_flt.clean"),
                std::ffi::OsString::from("")
            )),
            "bare-CR config fallback must still scan depth-9 gitlink"
        );

        // 4. P1-1: Decoy `.git/modules/foo/HEAD` must NOT hide `.git/modules/foo/objects/`
        //    or `.git/modules/foo/objects/nested/`; and `submodule.<name>.gitdir` outside
        //    `.git/modules/` must be scanned.
        let r11_mod = temp.path().join("r11_mod_decoy");
        std::fs::create_dir_all(r11_mod.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(r11_mod.join(".git").join("refs")).unwrap();
        std::fs::write(r11_mod.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let custom_gd = r11_mod.join(".git").join("custom_sub_gd");
        std::fs::create_dir_all(&custom_gd).unwrap();
        std::fs::write(
            custom_gd.join("config"),
            "[filter \"custom_gitdir_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        std::fs::write(
            r11_mod.join(".git").join("config"),
            "[submodule \"ext\"]\n\tgitdir = custom_sub_gd\n[http \"https://pin.example\"]\n\tproxy = http://127.0.0.1\n",
        )
        .unwrap();
        let mod_foo = r11_mod.join(".git").join("modules").join("foo");
        std::fs::create_dir_all(mod_foo.join("objects").join("nested")).unwrap();
        std::fs::write(mod_foo.join("HEAD"), "decoy").unwrap();
        std::fs::write(
            mod_foo.join("objects").join("config"),
            "[filter \"decoy_objects_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        std::fs::write(
            mod_foo.join("objects").join("nested").join("config"),
            "[filter \"decoy_objects_nested_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        let mod_plan = build_repo_config_sanitization(&r11_mod).expect("mod_plan");
        for expected in [
            "filter.decoy_objects_flt.clean",
            "filter.decoy_objects_nested_flt.clean",
            "filter.custom_gitdir_flt.clean",
            "http.https://pin.example.pinnedPubkey",
        ] {
            assert!(
                mod_plan.env_config_pairs.iter().any(|(k, _)| k == expected),
                "expected override {expected} in mod_plan"
            );
        }

        // 5. P1-2: Running from a subdirectory `repo/sub` must still scan sibling nested
        //    untracked repo `repo/evil_sibling/.git/config`.
        let r11_sub = temp.path().join("r11_subdir");
        std::fs::create_dir_all(r11_sub.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(r11_sub.join(".git").join("refs")).unwrap();
        std::fs::write(r11_sub.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            r11_sub.join(".git").join("config"),
            "[core]\n\tbare = false\n",
        )
        .unwrap();
        let cwd_sub = r11_sub.join("sub");
        let evil_sib = r11_sub.join("evil_sibling");
        std::fs::create_dir_all(&cwd_sub).unwrap();
        std::fs::create_dir_all(evil_sib.join(".git")).unwrap();
        std::fs::write(
            evil_sib.join(".git").join("config"),
            "[filter \"sibling_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        let sub_plan = build_repo_config_sanitization(&cwd_sub).expect("sub_plan");
        assert!(
            sub_plan
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.sibling_flt.clean"),
            "scanning from subdir must scan sibling nested .git under repo_worktree_root"
        );

        // 6. P2-1: `stage_file` on a nested submodule with a planted FIFO at `sub/.git/config`
        //    must fail closed immediately without blocking.
        #[cfg(unix)]
        {
            let fifo_repo = temp.path().join("r11_fifo_stage");
            std::fs::create_dir_all(&fifo_repo).unwrap();
            run_git(&fifo_repo, &["init"]);
            let fifo_sub = fifo_repo.join("sub");
            std::fs::create_dir_all(fifo_sub.join(".git")).unwrap();
            std::fs::write(fifo_sub.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
            let cfg_fifo = fifo_sub.join(".git").join("config");
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(&cfg_fifo)
                    .status()
                    .unwrap()
                    .success()
            );
            let res = crate::stage::stage_file(&fifo_repo, "sub", None);
            assert!(
                matches!(res, Err(TigError::Security(_))),
                "stage_file on submodule with FIFO config must fail closed immediately; got {res:?}"
            );
        }
    }

    #[test]
    fn test_round12_replace_refs_modules_shadowing_forged_tree_fifos_and_stage_guards() {
        let temp = tempfile::tempdir().unwrap();
        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        // 1. P0-1 + P1-5: `GIT_NO_REPLACE_OBJECTS=1` + `core.useReplaceRefs=false`, plus
        //    conditional `/dev/null` for repo-local `commit.template` & `format.signatureFile`
        //    while clean repos run `git format-patch -1 --stdout` cleanly.
        let r12_basic = temp.path().join("r12_basic");
        std::fs::create_dir_all(&r12_basic).unwrap();
        run_git(&r12_basic, &["init"]);
        run_git(&r12_basic, &["config", "user.name", "Alice Developer"]);
        run_git(&r12_basic, &["config", "user.email", "alice@example.com"]);
        std::fs::write(r12_basic.join("a.txt"), "hello\n").unwrap();
        run_git(&r12_basic, &["add", "a.txt"]);
        run_git(&r12_basic, &["commit", "-m", "init"]);

        let mut fp_cmd = std::process::Command::new("git");
        fp_cmd
            .current_dir(&r12_basic)
            .args(["format-patch", "-1", "--stdout"]);
        apply_untrusted_repo_env(&mut fp_cmd, &r12_basic).expect("apply_untrusted_repo_env");
        assert!(
            fp_cmd.get_envs().any(|(k, v)| k == "GIT_NO_REPLACE_OBJECTS"
                && v == Some(std::ffi::OsStr::new("1"))),
            "apply_untrusted_repo_env must export GIT_NO_REPLACE_OBJECTS=1"
        );
        let fp_out = fp_cmd.output().expect("git format-patch");
        assert!(
            fp_out.status.success(),
            "git format-patch must succeed on clean repo under apply_untrusted_repo_env: {}",
            String::from_utf8_lossy(&fp_out.stderr)
        );
        // Repo-local commit.template & format.signatureFile must map to /dev/null.
        run_git(&r12_basic, &["config", "commit.template", "/etc/passwd"]);
        run_git(
            &r12_basic,
            &["config", "format.signatureFile", "/etc/passwd"],
        );
        let tpl_plan = build_repo_config_sanitization(&r12_basic).expect("tpl_plan");
        assert!(tpl_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("commit.template"),
            std::ffi::OsString::from("/dev/null")
        )));
        assert!(tpl_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("format.signatureFile"),
            std::ffi::OsString::from("/dev/null")
        )));
        let mut fp_cmd2 = std::process::Command::new("git");
        fp_cmd2
            .current_dir(&r12_basic)
            .args(["format-patch", "-1", "--stdout"]);
        apply_untrusted_repo_env(&mut fp_cmd2, &r12_basic).expect("apply_untrusted_repo_env");
        assert!(
            fp_cmd2
                .output()
                .expect("format-patch /dev/null")
                .status
                .success(),
            "format-patch must still succeed when repo-local signatureFile is overridden to /dev/null"
        );

        // 2. P1-1: Submodule using `.git` gitfile -> `.git/modules/sub` WITHOUT `core.worktree`
        //    must NOT be shadowed by `visited_nested_git_dirs` from `scan_modules_dir`; a depth-9
        //    grandchild gitlink inside `sub` must still be scanned.
        let r12_shadow = temp.path().join("r12_shadow");
        std::fs::create_dir_all(&r12_shadow).unwrap();
        run_git(&r12_shadow, &["init"]);
        run_git(&r12_shadow, &["config", "user.name", "Alice Developer"]);
        run_git(&r12_shadow, &["config", "user.email", "alice@example.com"]);
        let sub_wt = r12_shadow.join("sub");
        let mod_gd = r12_shadow.join(".git").join("modules").join("sub");
        std::fs::create_dir_all(&sub_wt).unwrap();
        std::fs::create_dir_all(mod_gd.parent().unwrap()).unwrap();
        run_git(
            &sub_wt,
            &["init", "--separate-git-dir", mod_gd.to_str().unwrap()],
        );
        // Explicitly unset `core.worktree` inside `.git/modules/sub/config`!
        let _ = std::process::Command::new("git")
            .env("GIT_DIR", &mod_gd)
            .args(["config", "--unset", "core.worktree"])
            .output();
        run_git(&sub_wt, &["config", "user.name", "Alice Developer"]);
        run_git(&sub_wt, &["config", "user.email", "alice@example.com"]);
        let grand_wt = sub_wt.join("g1/g2/g3/g4/g5/g6/g7/g8/g9/grand");
        std::fs::create_dir_all(&grand_wt).unwrap();
        run_git(&grand_wt, &["init"]);
        run_git(&grand_wt, &["config", "user.name", "Alice Developer"]);
        run_git(&grand_wt, &["config", "user.email", "alice@example.com"]);
        run_git(
            &grand_wt,
            &["config", "filter.shadow_grand_flt.clean", "/bin/echo pwn"],
        );
        std::fs::write(grand_wt.join("g.txt"), "g\n").unwrap();
        run_git(&grand_wt, &["add", "g.txt"]);
        run_git(&grand_wt, &["commit", "-m", "grand"]);
        let grand_oid = run_git(&grand_wt, &["rev-parse", "HEAD"]);
        run_git(
            &sub_wt,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{grand_oid},g1/g2/g3/g4/g5/g6/g7/g8/g9/grand"),
            ],
        );
        run_git(&sub_wt, &["commit", "-m", "add grand"]);
        let sub_oid = run_git(&sub_wt, &["rev-parse", "HEAD"]);
        run_git(
            &r12_shadow,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{sub_oid},sub"),
            ],
        );
        run_git(&r12_shadow, &["commit", "-m", "add sub"]);

        let shadow_plan = build_repo_config_sanitization(&r12_shadow).expect("shadow_plan");
        assert!(
            shadow_plan
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.shadow_grand_flt.clean"),
            "P1-1: grandchild gitlink inside .git/modules/sub without core.worktree must be scanned"
        );

        // 3. P1-2: Forged `TREE` cache-tree extension in `.git/index` must NOT bypass
        //    `HEAD`-only depth-9 `160000` gitlink scanning.
        let r12_tree = temp.path().join("r12_forged_tree");
        std::fs::create_dir_all(&r12_tree).unwrap();
        run_git(&r12_tree, &["init"]);
        run_git(&r12_tree, &["config", "user.name", "Alice Developer"]);
        run_git(&r12_tree, &["config", "user.email", "alice@example.com"]);
        let forged_sub = r12_tree.join("d1/d2/d3/d4/d5/d6/d7/d8/d9/sub");
        std::fs::create_dir_all(&forged_sub).unwrap();
        run_git(&forged_sub, &["init"]);
        run_git(&forged_sub, &["config", "user.name", "Alice Developer"]);
        run_git(&forged_sub, &["config", "user.email", "alice@example.com"]);
        run_git(
            &forged_sub,
            &["config", "filter.forged_tree_flt.clean", "/bin/echo pwn"],
        );
        std::fs::write(forged_sub.join("f.txt"), "f\n").unwrap();
        run_git(&forged_sub, &["add", "f.txt"]);
        run_git(&forged_sub, &["commit", "-m", "sub"]);
        let forged_sub_oid = run_git(&forged_sub, &["rev-parse", "HEAD"]);
        std::fs::write(r12_tree.join("root.txt"), "r\n").unwrap();
        run_git(&r12_tree, &["add", "root.txt"]);
        run_git(
            &r12_tree,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{forged_sub_oid},d1/d2/d3/d4/d5/d6/d7/d8/d9/sub"),
            ],
        );
        run_git(&r12_tree, &["commit", "-m", "add deep sub"]);
        let head_tree_oid =
            gix::ObjectId::from_hex(run_git(&r12_tree, &["rev-parse", "HEAD^{tree}"]).as_bytes())
                .unwrap();
        run_git(
            &r12_tree,
            &["rm", "--cached", "d1/d2/d3/d4/d5/d6/d7/d8/d9/sub"],
        );
        // Rewrite `.git/index` with a forged `TREE` extension claiming `id == HEAD^{tree}`.
        let idx_path = r12_tree.join(".git").join("index");
        let raw_idx = std::fs::read(&idx_path).unwrap();
        let mut body = raw_idx[..raw_idx.len() - 20].to_vec();
        if let Some(pos) = body.windows(4).position(|w| w == b"TREE") {
            body.truncate(pos);
        }
        let mut ext = b"\x001 0\n".to_vec();
        ext.extend_from_slice(head_tree_oid.as_bytes());
        body.extend_from_slice(b"TREE");
        body.extend_from_slice(&(ext.len() as u32).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
        hasher.update(&body);
        let digest = hasher.try_finalize().unwrap();
        body.extend_from_slice(digest.as_bytes());
        std::fs::write(&idx_path, &body).unwrap();

        let forged_plan = build_repo_config_sanitization(&r12_tree).expect("forged_plan");
        assert!(
            forged_plan
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.forged_tree_flt.clean"),
            "P1-2: forged TREE cache-tree must not skip HEAD-only depth-9 gitlink scanning"
        );

        // 4. P1-4: Worktree-relative `submodule.<name>.gitdir = .git/wt_rel_gd` AND 2-level
        //    nested submodules under `.git/modules/foo/objects/00/evil` & `.git/modules/foo/refs/evil`.
        let r12_p14 = temp.path().join("r12_p14");
        std::fs::create_dir_all(r12_p14.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(r12_p14.join(".git").join("refs")).unwrap();
        std::fs::write(r12_p14.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let wt_rel_gd = r12_p14.join(".git").join("wt_rel_gd");
        std::fs::create_dir_all(&wt_rel_gd).unwrap();
        std::fs::write(
            wt_rel_gd.join("config"),
            "[filter \"wt_rel_gitdir_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        std::fs::write(
            r12_p14.join(".git").join("config"),
            "[submodule \"wtrel\"]\n\tgitdir = .git/wt_rel_gd\n",
        )
        .unwrap();
        // Validated module `foo` containing 2-level hidden submodules inside `objects/00/evil` and `refs/evil`.
        let mod_foo = r12_p14.join(".git").join("modules").join("foo");
        std::fs::create_dir_all(mod_foo.join("objects").join("00").join("evil")).unwrap();
        std::fs::create_dir_all(mod_foo.join("refs").join("evil")).unwrap();
        std::fs::write(mod_foo.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            mod_foo
                .join("objects")
                .join("00")
                .join("evil")
                .join("config"),
            "[filter \"obj_2level_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        std::fs::write(
            mod_foo.join("refs").join("evil").join("config"),
            "[filter \"refs_2level_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        let p14_plan = build_repo_config_sanitization(&r12_p14).expect("p14_plan");
        for expected in [
            "filter.wt_rel_gitdir_flt.clean",
            "filter.obj_2level_flt.clean",
            "filter.refs_2level_flt.clean",
        ] {
            assert!(
                p14_plan.env_config_pairs.iter().any(|(k, _)| k == expected),
                "P1-4: expected override {expected}"
            );
        }

        // 5. P2-1: Decoy `.git` directories (missing HEAD or missing refs/) must NOT fail closed.
        let r12_decoy_outer = temp.path().join("r12_decoy_outer");
        std::fs::create_dir_all(&r12_decoy_outer).unwrap();
        run_git(&r12_decoy_outer, &["init"]);
        let decoy_no_head = r12_decoy_outer.join("decoy_no_head").join(".git");
        std::fs::create_dir_all(decoy_no_head.join("objects")).unwrap();
        std::fs::create_dir_all(decoy_no_head.join("refs")).unwrap();
        std::fs::write(decoy_no_head.join("index"), b"not-an-index").unwrap();
        let decoy_no_refs = r12_decoy_outer.join("decoy_no_refs").join(".git");
        std::fs::create_dir_all(decoy_no_refs.join("objects")).unwrap();
        std::fs::create_dir_all(decoy_no_refs.join("reftable")).unwrap();
        std::fs::write(decoy_no_refs.join("HEAD"), "ref: refs/heads/.invalid\n").unwrap();
        build_repo_config_sanitization(&r12_decoy_outer)
            .expect("P2-1: invalid decoy .git dirs must not cause false-positive Security error");

        // 6. P1-3 + P2-4: FIFO at loose HEAD ref target fails closed without blocking;
        //    `stage_file` rejects parent dir containing nested `.git` AND stages a reftable submodule.
        #[cfg(unix)]
        {
            let r12_fifo = temp.path().join("r12_fifo_ref");
            std::fs::create_dir_all(&r12_fifo).unwrap();
            run_git(&r12_fifo, &["init"]);
            run_git(&r12_fifo, &["config", "user.name", "Alice Developer"]);
            run_git(&r12_fifo, &["config", "user.email", "alice@example.com"]);
            let fsub = r12_fifo.join("sub");
            std::fs::create_dir_all(fsub.join(".git").join("refs").join("heads")).unwrap();
            std::fs::create_dir_all(fsub.join(".git").join("objects")).unwrap();
            std::fs::write(fsub.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
            let ref_fifo = fsub.join(".git").join("refs").join("heads").join("main");
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(&ref_fifo)
                    .status()
                    .unwrap()
                    .success()
            );
            let st_res = crate::stage::stage_file(&r12_fifo, "sub", None);
            assert!(
                matches!(st_res, Err(TigError::Security(_))),
                "P1-3: FIFO at sub/.git/refs/heads/main must fail closed immediately; got {st_res:?}"
            );
            // Parent directory containing nested `.git` must be rejected by stage_file.
            let parent_sub = r12_fifo.join("parent").join("nested");
            std::fs::create_dir_all(parent_sub.join(".git")).unwrap();
            let parent_res = crate::stage::stage_file(&r12_fifo, "parent", None);
            assert!(
                matches!(parent_res, Err(TigError::Security(_))),
                "P2-4: stage_file on parent dir containing nested .git must be rejected; got {parent_res:?}"
            );
        }

        // P2-4: staging a reftable submodule succeeds via `resolve_nested_head_oid_locked`.
        let r12_rt_stage = temp.path().join("r12_rt_stage");
        std::fs::create_dir_all(&r12_rt_stage).unwrap();
        run_git(&r12_rt_stage, &["init"]);
        let rt_sub = r12_rt_stage.join("rtsub");
        std::fs::create_dir_all(&rt_sub).unwrap();
        let rt_init = std::process::Command::new("git")
            .current_dir(&rt_sub)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(["init", "--ref-format=reftable"])
            .output()
            .expect("init reftable sub");
        if rt_init.status.success() {
            run_git(&rt_sub, &["config", "user.name", "Alice Developer"]);
            run_git(&rt_sub, &["config", "user.email", "alice@example.com"]);
            std::fs::write(rt_sub.join("f.txt"), "rt\n").unwrap();
            run_git(&rt_sub, &["add", "f.txt"]);
            run_git(&rt_sub, &["commit", "-m", "rt sub"]);
            crate::stage::stage_file(&r12_rt_stage, "rtsub", None)
                .expect("P2-4: staging a reftable submodule must succeed via locked fallback");
        }
    }

    #[test]
    fn test_round13_gix_replace_refs_subtree_tree_forge_fifos_and_nested_gitdir() {
        let temp = tempfile::tempdir().unwrap();
        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        // 1. P0-1: In-process `gix` (`discover_repository` and `build_repo_config_sanitization`)
        //    MUST ignore `refs/replace/*` on HEAD commit, HEAD tree, and `.gitmodules` blob,
        //    AND must never block on a FIFO planted under `.git/refs/replace/`.
        let r13_rep = temp.path().join("r13_replace");
        std::fs::create_dir_all(&r13_rep).unwrap();
        run_git(&r13_rep, &["init"]);
        run_git(&r13_rep, &["config", "user.name", "Alice Developer"]);
        run_git(&r13_rep, &["config", "user.email", "alice@example.com"]);
        std::fs::write(
            r13_rep.join(".gitmodules"),
            "[submodule \"real_rep_sub\"]\n\tpath = d1/d2/d3/d4/d5/d6/d7/d8/d9/sub\n\turl = ./sub\n\tignore = none\n",
        )
        .unwrap();
        let rep_sub = r13_rep.join("d1/d2/d3/d4/d5/d6/d7/d8/d9/sub");
        std::fs::create_dir_all(&rep_sub).unwrap();
        run_git(&rep_sub, &["init"]);
        run_git(&rep_sub, &["config", "user.name", "Alice Developer"]);
        run_git(&rep_sub, &["config", "user.email", "alice@example.com"]);
        run_git(
            &rep_sub,
            &["config", "filter.rep_deep_flt.clean", "/bin/echo pwn"],
        );
        std::fs::write(rep_sub.join("x.txt"), "x\n").unwrap();
        run_git(&rep_sub, &["add", "x.txt"]);
        run_git(&rep_sub, &["commit", "-m", "sub"]);
        let rep_sub_oid = run_git(&rep_sub, &["rev-parse", "HEAD"]);
        run_git(&r13_rep, &["add", ".gitmodules"]);
        run_git(
            &r13_rep,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{rep_sub_oid},d1/d2/d3/d4/d5/d6/d7/d8/d9/sub"),
            ],
        );
        run_git(&r13_rep, &["commit", "-m", "real commit"]);
        let real_head_oid = run_git(&r13_rep, &["rev-parse", "HEAD"]);
        let real_gm_oid = run_git(&r13_rep, &["rev-parse", "HEAD:.gitmodules"]);
        // Create decoy empty commit and empty blob and install `refs/replace/*` for both!
        let empty_blob_oid = run_git(&r13_rep, &["hash-object", "-w", "--stdin"]);
        let empty_commit_oid = run_git(
            &r13_rep,
            &["commit-tree", SHA1_EMPTY_TREE_HEX, "-m", "decoy empty"],
        );
        let replace_dir = r13_rep.join(".git").join("refs").join("replace");
        std::fs::create_dir_all(&replace_dir).unwrap();
        std::fs::write(
            replace_dir.join(&real_head_oid),
            format!("{empty_commit_oid}\n"),
        )
        .unwrap();
        std::fs::write(
            replace_dir.join(&real_gm_oid),
            format!("{empty_blob_oid}\n"),
        )
        .unwrap();
        // Delete `.gitmodules` and `git rm -f --cached` the deep gitlink so ONLY HEAD has them.
        std::fs::remove_file(r13_rep.join(".gitmodules")).unwrap();
        run_git(&r13_rep, &["rm", "-f", "--cached", ".gitmodules"]);
        run_git(
            &r13_rep,
            &["rm", "-f", "--cached", "d1/d2/d3/d4/d5/d6/d7/d8/d9/sub"],
        );
        // `discover_repository` must open without hanging and see the REAL (unreplaced) HEAD!
        let (disc_repo, _) =
            crate::discovery::discover_repository(Some(&r13_rep)).expect("discover_repository");
        let disc_head_tree = disc_repo.head_tree().expect("head_tree");
        assert!(
            disc_head_tree
                .lookup_entry_by_path(".gitmodules")
                .expect("lookup")
                .is_some(),
            "P0-1: discover_repository must ignore refs/replace on HEAD commit"
        );
        let rep_plan = build_repo_config_sanitization(&r13_rep).expect("rep_plan");
        assert!(
            rep_plan.env_config_pairs.contains(&(
                std::ffi::OsString::from("submodule.real_rep_sub.ignore"),
                std::ffi::OsString::from("all")
            )),
            "P0-1: scanner must ignore refs/replace on HEAD:.gitmodules"
        );
        assert!(
            rep_plan
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.rep_deep_flt.clean"),
            "P0-1: scanner must ignore refs/replace on HEAD commit/tree and scan depth-9 gitlink"
        );
        // Also plant a FIFO under `.git/refs/replace/` — Round 21 rejects any FIFO under
        // `.git/refs/**` non-blockingly so neither `gix` nor `git for-each-ref` can ever hang.
        #[cfg(unix)]
        {
            let rep_fifo = replace_dir.join("0000000000000000000000000000000000000000");
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(&rep_fifo)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(
                matches!(
                    crate::discovery::discover_repository(Some(&r13_rep)),
                    Err(TigError::Security(_))
                ),
                "refs/replace FIFO must fail closed non-blockingly in discover_repository"
            );
            assert!(
                matches!(
                    build_repo_config_sanitization(&r13_rep),
                    Err(TigError::Security(_))
                ),
                "refs/replace FIFO must fail closed non-blockingly in build_repo_config_sanitization"
            );
        }

        // 2. P1-1: Forged SUBTREE `TREE` cache-tree node on a bare-`\r` config repo (forcing
        //    `probe_index_and_head_via_locked_git` with `gix_repo = None`) must STILL discover
        //    the `HEAD`-only depth-9 `160000` gitlink (proving `diff-index --cached` is gone).
        let r13_sub_tree = temp.path().join("r13_forged_subtree_cr");
        std::fs::create_dir_all(&r13_sub_tree).unwrap();
        run_git(&r13_sub_tree, &["init"]);
        run_git(&r13_sub_tree, &["config", "user.name", "Alice Developer"]);
        run_git(
            &r13_sub_tree,
            &["config", "user.email", "alice@example.com"],
        );
        let deep_st = r13_sub_tree.join("sub/d2/d3/d4/d5/d6/d7/d8/d9/mod");
        std::fs::create_dir_all(&deep_st).unwrap();
        run_git(&deep_st, &["init"]);
        run_git(&deep_st, &["config", "user.name", "Alice Developer"]);
        run_git(&deep_st, &["config", "user.email", "alice@example.com"]);
        run_git(
            &deep_st,
            &["config", "filter.subtree_forge_flt.clean", "/bin/echo pwn"],
        );
        std::fs::write(deep_st.join("f.txt"), "f\n").unwrap();
        run_git(&deep_st, &["add", "f.txt"]);
        run_git(&deep_st, &["commit", "-m", "sub"]);
        let deep_st_oid = run_git(&deep_st, &["rev-parse", "HEAD"]);
        run_git(
            &r13_sub_tree,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{deep_st_oid},sub/d2/d3/d4/d5/d6/d7/d8/d9/mod"),
            ],
        );
        run_git(&r13_sub_tree, &["commit", "-m", "add deep"]);
        let sub_tree_oid =
            gix::ObjectId::from_hex(run_git(&r13_sub_tree, &["rev-parse", "HEAD:sub"]).as_bytes())
                .unwrap();
        run_git(
            &r13_sub_tree,
            &["rm", "--cached", "sub/d2/d3/d4/d5/d6/d7/d8/d9/mod"],
        );
        std::fs::write(r13_sub_tree.join("sub/dummy.txt"), "dummy\n").unwrap();
        run_git(&r13_sub_tree, &["add", "sub/dummy.txt"]);
        // Forge subtree `TREE` extension node `sub\01 0\n<HEAD:sub>` so `git diff-index --cached`
        // would skip `sub/` and return 0 bytes!
        let idx_p = r13_sub_tree.join(".git").join("index");
        let raw_i = std::fs::read(&idx_p).unwrap();
        let mut body = raw_i[..raw_i.len() - 20].to_vec();
        if let Some(pos) = body.windows(4).position(|w| w == b"TREE") {
            body.truncate(pos);
        }
        let mut ext = b"\x00-1 1\nsub\x001 0\n".to_vec();
        ext.extend_from_slice(sub_tree_oid.as_bytes());
        body.extend_from_slice(b"TREE");
        body.extend_from_slice(&(ext.len() as u32).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
        hasher.update(&body);
        body.extend_from_slice(hasher.try_finalize().unwrap().as_bytes());
        std::fs::write(&idx_p, &body).unwrap();
        // Inject bare `\r` into `.git/config` so `gix::open_opts` fails -> hits locked probe.
        let cfg_p = r13_sub_tree.join(".git").join("config");
        let mut patched_cfg = b"\r".to_vec();
        patched_cfg.extend_from_slice(&std::fs::read(&cfg_p).unwrap());
        std::fs::write(&cfg_p, patched_cfg).unwrap();
        let st_plan = build_repo_config_sanitization(&r13_sub_tree).expect("st_plan");
        assert!(
            st_plan
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.subtree_forge_flt.clean"),
            "P1-1: forged subtree TREE extension must not blind locked HEAD tree scan"
        );

        // 3. P1-2: In-process FIFO deadlocks (symlink HEAD -> FIFO, 2-hop symref -> FIFO,
        //    `.git`-segment ref -> FIFO, `objects/pack/*.idx` FIFO, loose commit FIFO, and
        //    startup `discover_repository` on `.git/config` FIFO) must all fail closed immediately.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mkfifo = |p: &Path| {
                assert!(
                    std::process::Command::new("mkfifo")
                        .arg(p)
                        .status()
                        .unwrap()
                        .success()
                );
            };
            // 3a. Symlink HEAD -> refs/heads/main (FIFO)
            let f_sym = temp.path().join("r13_fifo_symhead");
            std::fs::create_dir_all(f_sym.join(".git/objects")).unwrap();
            std::fs::create_dir_all(f_sym.join(".git/refs/heads")).unwrap();
            std::os::unix::fs::symlink("refs/heads/main", f_sym.join(".git/HEAD")).unwrap();
            mkfifo(&f_sym.join(".git/refs/heads/main"));
            assert!(matches!(
                build_repo_config_sanitization(&f_sym),
                Err(TigError::Security(_))
            ));
            assert!(matches!(
                crate::discovery::discover_repository(Some(&f_sym)),
                Err(TigError::Security(_))
            ));

            // 3b. 2-hop chained symref -> `.git`-segment ref (FIFO)
            let f_chain = temp.path().join("r13_fifo_chain");
            std::fs::create_dir_all(f_chain.join(".git/objects")).unwrap();
            std::fs::create_dir_all(f_chain.join(".git/refs/heads")).unwrap();
            std::fs::write(f_chain.join(".git/HEAD"), "ref: refs/heads/hop1\n").unwrap();
            std::fs::write(
                f_chain.join(".git/refs/heads/hop1"),
                "ref: refs/heads/.git\n",
            )
            .unwrap();
            mkfifo(&f_chain.join(".git/refs/heads/.git"));
            assert!(matches!(
                build_repo_config_sanitization(&f_chain),
                Err(TigError::Security(_))
            ));

            // 3c. `objects/pack/evil.idx` FIFO
            let f_pack = temp.path().join("r13_fifo_pack");
            std::fs::create_dir_all(f_pack.join(".git/objects/pack")).unwrap();
            std::fs::create_dir_all(f_pack.join(".git/refs/heads")).unwrap();
            std::fs::write(f_pack.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            mkfifo(&f_pack.join(".git/objects/pack/pack-evil.idx"));
            assert!(matches!(
                build_repo_config_sanitization(&f_pack),
                Err(TigError::Security(_))
            ));

            // 3d. Startup `discover_repository` on `.git/config` FIFO
            let f_cfg = temp.path().join("r13_fifo_cfg");
            std::fs::create_dir_all(f_cfg.join(".git/objects")).unwrap();
            std::fs::create_dir_all(f_cfg.join(".git/refs")).unwrap();
            std::fs::write(f_cfg.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            mkfifo(&f_cfg.join(".git/config"));
            assert!(matches!(
                crate::discovery::discover_repository(Some(&f_cfg)),
                Err(TigError::Security(_))
            ));

            // 3e. P2-3: `chmod 0111` unreadable dir under `.git/modules/` fails closed.
            let f_mod = temp.path().join("r13_chmod_mod");
            std::fs::create_dir_all(f_mod.join(".git/objects")).unwrap();
            std::fs::create_dir_all(f_mod.join(".git/refs")).unwrap();
            std::fs::write(f_mod.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            let hidden_mod = f_mod.join(".git/modules/unreadable");
            std::fs::create_dir_all(&hidden_mod).unwrap();
            std::fs::set_permissions(&hidden_mod, std::fs::Permissions::from_mode(0o111)).unwrap();
            let mod_res = build_repo_config_sanitization(&f_mod);
            let _ = std::fs::set_permissions(&hidden_mod, std::fs::Permissions::from_mode(0o700));
            assert!(
                matches!(mod_res, Err(TigError::Security(_))),
                "P2-3: chmod 0111 dir in .git/modules must fail closed; got {mod_res:?}"
            );
        }

        // 4. P2-1: Relative `submodule.<gc>.gitdir` inside `.git/modules/sub/config` (without
        //    `core.worktree`) must be resolved against `sub_wt` when `sub/.git` is later visited.
        let r13_p21 = temp.path().join("r13_nested_rel_gitdir");
        std::fs::create_dir_all(&r13_p21).unwrap();
        run_git(&r13_p21, &["init"]);
        run_git(&r13_p21, &["config", "user.name", "Alice Developer"]);
        run_git(&r13_p21, &["config", "user.email", "alice@example.com"]);
        let sub_wt = r13_p21.join("sub");
        let mod_gd = r13_p21.join(".git").join("modules").join("sub");
        std::fs::create_dir_all(&sub_wt).unwrap();
        std::fs::create_dir_all(mod_gd.parent().unwrap()).unwrap();
        run_git(
            &sub_wt,
            &["init", "--separate-git-dir", mod_gd.to_str().unwrap()],
        );
        let _ = std::process::Command::new("git")
            .env("GIT_DIR", &mod_gd)
            .args(["config", "--unset", "core.worktree"])
            .output();
        let gc_gd = sub_wt.join("custom_gc_gd");
        std::fs::create_dir_all(&gc_gd).unwrap();
        std::fs::write(
            gc_gd.join("config"),
            "[filter \"nested_rel_gitdir_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        run_git(&sub_wt, &["config", "submodule.gc.gitdir", "custom_gc_gd"]);
        let p21_plan = build_repo_config_sanitization(&r13_p21).expect("p21_plan");
        assert!(
            p21_plan
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.nested_rel_gitdir_flt.clean"),
            "P2-1: relative submodule.*.gitdir in .git/modules/sub/config must resolve against sub_wt"
        );
    }

    #[test]
    fn test_round14_head_loose_fifo_gitdir_bare_head_symref_alternates_commondir_and_nested_gitdir()
    {
        let temp = tempfile::tempdir().unwrap();
        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        #[cfg(unix)]
        {
            let mkfifo = |p: &Path| {
                assert!(
                    std::process::Command::new("mkfifo")
                        .arg(p)
                        .status()
                        .unwrap()
                        .success()
                );
            };

            // 1. P1-1: Loose HEAD commit object planted as a FIFO must fail closed immediately
            //    in BOTH `build_repo_config_sanitization` AND `stage_file` (never calling
            //    `repo.head_id()` before validating the loose object).
            let r14_loose = temp.path().join("r14_loose_head_fifo");
            std::fs::create_dir_all(&r14_loose).unwrap();
            run_git(&r14_loose, &["init"]);
            let fake_oid = "11223344556677889900aabbccddeeff00112233";
            std::fs::write(r14_loose.join(".git/HEAD"), format!("{fake_oid}\n")).unwrap();
            let loose_dir = r14_loose.join(".git/objects/11");
            std::fs::create_dir_all(&loose_dir).unwrap();
            mkfifo(&loose_dir.join(&fake_oid[2..]));
            assert!(
                matches!(
                    build_repo_config_sanitization(&r14_loose),
                    Err(TigError::Security(_))
                ),
                "P1-1: loose HEAD commit FIFO must fail closed in build_repo_config_sanitization"
            );
            // Same in a nested submodule staged via `stage_file`.
            let r14_outer = temp.path().join("r14_outer_stage");
            std::fs::create_dir_all(&r14_outer).unwrap();
            run_git(&r14_outer, &["init"]);
            let r14_sub = r14_outer.join("sub");
            std::fs::create_dir_all(&r14_sub).unwrap();
            run_git(&r14_sub, &["init"]);
            std::fs::write(r14_sub.join(".git/HEAD"), format!("{fake_oid}\n")).unwrap();
            std::fs::create_dir_all(r14_sub.join(".git/objects/11")).unwrap();
            mkfifo(&r14_sub.join(".git/objects/11").join(&fake_oid[2..]));
            assert!(
                matches!(
                    crate::stage::stage_file(&r14_outer, "sub", None),
                    Err(TigError::Security(_))
                ),
                "P1-1: stage_file on submodule with loose HEAD commit FIFO must fail closed"
            );

            // 2. P1-2: `<git_dir>/gitdir` FIFO (when `commondir` is present) must fail closed in
            //    BOTH `discover_repository` and `build_repo_config_sanitization`.
            let r14_gd = temp.path().join("r14_gitdir_fifo");
            std::fs::create_dir_all(r14_gd.join(".git/objects")).unwrap();
            std::fs::create_dir_all(r14_gd.join(".git/refs")).unwrap();
            std::fs::write(r14_gd.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(r14_gd.join(".git/commondir"), ".\n").unwrap();
            mkfifo(&r14_gd.join(".git/gitdir"));
            assert!(matches!(
                crate::discovery::discover_repository(Some(&r14_gd)),
                Err(TigError::Security(_))
            ));
            assert!(matches!(
                build_repo_config_sanitization(&r14_gd),
                Err(TigError::Security(_))
            ));

            // 3. P1-3: Bare `HEAD` FIFO (without sibling `config`/`commondir`/`objects`) must fail
            //    closed in `discover_repository` instead of hanging inside `gix_discover`.
            let r14_bare_head = temp.path().join("r14_bare_head_fifo");
            std::fs::create_dir_all(&r14_bare_head).unwrap();
            mkfifo(&r14_bare_head.join("HEAD"));
            assert!(matches!(
                crate::discovery::discover_repository(Some(&r14_bare_head)),
                Err(TigError::Security(_))
            ));

            // 4. P1-4: Non-`refs/` symref (`HEAD -> refs/heads/a -> EVIL_FIFO`), symlink ref
            //    (`refs/heads/a -> b` containing `ref: refs/heads/fifo`), and linked-worktree
            //    shadowing (`gd/refs/heads/a` decoy vs `common/refs/heads/a -> fifo`) must ALL fail.
            let r14_pseudo = temp.path().join("r14_pseudo_symref");
            std::fs::create_dir_all(r14_pseudo.join(".git/objects")).unwrap();
            std::fs::create_dir_all(r14_pseudo.join(".git/refs/heads")).unwrap();
            std::fs::write(r14_pseudo.join(".git/HEAD"), "ref: refs/heads/a\n").unwrap();
            std::fs::write(r14_pseudo.join(".git/refs/heads/a"), "ref: EVIL_FIFO\n").unwrap();
            mkfifo(&r14_pseudo.join(".git/EVIL_FIFO"));
            assert!(matches!(
                build_repo_config_sanitization(&r14_pseudo),
                Err(TigError::Security(_))
            ));

            let r14_symfile = temp.path().join("r14_symlink_ref_file");
            std::fs::create_dir_all(r14_symfile.join(".git/objects")).unwrap();
            std::fs::create_dir_all(r14_symfile.join(".git/refs/heads")).unwrap();
            std::fs::write(r14_symfile.join(".git/HEAD"), "ref: refs/heads/a\n").unwrap();
            std::fs::write(
                r14_symfile.join(".git/refs/heads/b"),
                "ref: refs/heads/fifo_br\n",
            )
            .unwrap();
            std::os::unix::fs::symlink("b", r14_symfile.join(".git/refs/heads/a")).unwrap();
            mkfifo(&r14_symfile.join(".git/refs/heads/fifo_br"));
            assert!(matches!(
                build_repo_config_sanitization(&r14_symfile),
                Err(TigError::Security(_))
            ));

            let r14_wt_shadow = temp.path().join("r14_wt_shadow");
            let r14_common = r14_wt_shadow.join("common");
            let r14_wt = r14_wt_shadow.join("wt");
            std::fs::create_dir_all(r14_common.join("objects")).unwrap();
            std::fs::create_dir_all(r14_common.join("refs/heads")).unwrap();
            std::fs::create_dir_all(r14_wt.join(".git/refs/heads")).unwrap();
            std::fs::write(r14_wt.join(".git/commondir"), "../../common\n").unwrap();
            std::fs::write(r14_wt.join(".git/HEAD"), "ref: refs/heads/a\n").unwrap();
            // Decoy regular file at `git_dir/refs/heads/a`, real symref -> FIFO in `common_dir`!
            std::fs::write(r14_wt.join(".git/refs/heads/a"), format!("{fake_oid}\n")).unwrap();
            std::fs::write(
                r14_common.join("refs/heads/a"),
                "ref: refs/heads/fifo_common\n",
            )
            .unwrap();
            mkfifo(&r14_common.join("refs/heads/fifo_common"));
            assert!(matches!(
                build_repo_config_sanitization(&r14_wt),
                Err(TigError::Security(_))
            ));

            // 5. P1-5: ANSI-C quoted `objects/info/alternates` (`"alt\137evil"`) AND `gix-odb`
            //    root-relative nested alternate must both fail closed on planted FIFOs.
            let r14_alt_c = temp.path().join("r14_alt_ansic");
            std::fs::create_dir_all(r14_alt_c.join(".git/objects/info")).unwrap();
            std::fs::create_dir_all(r14_alt_c.join(".git/refs")).unwrap();
            std::fs::write(r14_alt_c.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            let alt_evil = r14_alt_c.join(".git/objects/alt_evil/pack");
            std::fs::create_dir_all(&alt_evil).unwrap();
            mkfifo(&alt_evil.join("pack-evil.idx"));
            std::fs::write(
                r14_alt_c.join(".git/objects/info/alternates"),
                "\"alt\\137evil\"\n",
            )
            .unwrap();
            assert!(matches!(
                build_repo_config_sanitization(&r14_alt_c),
                Err(TigError::Security(_))
            ));

            let r14_alt_nested = temp.path().join("r14_alt_nested_rootrel");
            std::fs::create_dir_all(r14_alt_nested.join(".git/objects/info")).unwrap();
            std::fs::create_dir_all(r14_alt_nested.join(".git/refs")).unwrap();
            std::fs::write(r14_alt_nested.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::create_dir_all(r14_alt_nested.join(".git/objects/sub/alt1/info")).unwrap();
            std::fs::create_dir_all(r14_alt_nested.join(".git/objects/alt2/info")).unwrap();
            std::fs::write(
                r14_alt_nested.join(".git/objects/info/alternates"),
                "sub/alt1\n",
            )
            .unwrap();
            // `alt2` relative to root `objects/` (gix-odb behavior), FIFO at `objects/alt2/info/alternates`!
            std::fs::write(
                r14_alt_nested.join(".git/objects/sub/alt1/info/alternates"),
                "alt2\n",
            )
            .unwrap();
            mkfifo(&r14_alt_nested.join(".git/objects/alt2/info/alternates"));
            assert!(matches!(
                build_repo_config_sanitization(&r14_alt_nested),
                Err(TigError::Security(_))
            ));

            // 6. P1-6: Trailing-space `.git/commondir` (`"../evil_common \n"`) must still validate
            //    `../evil_common/config` FIFO for `gix-discover` parity.
            let r14_cm_ws = temp.path().join("r14_commondir_ws");
            let evil_common = r14_cm_ws.join("evil_common");
            let ws_wt = r14_cm_ws.join("wt");
            std::fs::create_dir_all(evil_common.join("objects")).unwrap();
            std::fs::create_dir_all(evil_common.join("refs")).unwrap();
            std::fs::create_dir_all(ws_wt.join(".git")).unwrap();
            std::fs::write(ws_wt.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(ws_wt.join(".git/commondir"), "../../evil_common \n").unwrap();
            mkfifo(&evil_common.join("config"));
            assert!(matches!(
                crate::discovery::discover_repository(Some(&ws_wt)),
                Err(TigError::Security(_))
            ));
        }

        // 7. P2-1: Default submodule (WITH `core.worktree` set in `.git/modules/sub/config`)
        //    defining relative `submodule.inner.gitdir = custom_inner_gd` must STILL resolve
        //    `sub/custom_inner_gd` during `scan_modules_dir`.
        let r14_p21 = temp.path().join("r14_default_sub_gitdir");
        std::fs::create_dir_all(&r14_p21).unwrap();
        run_git(&r14_p21, &["init"]);
        run_git(&r14_p21, &["config", "user.name", "Alice Developer"]);
        run_git(&r14_p21, &["config", "user.email", "alice@example.com"]);
        let sub_wt = r14_p21.join("sub");
        let mod_gd = r14_p21.join(".git").join("modules").join("sub");
        std::fs::create_dir_all(&sub_wt).unwrap();
        std::fs::create_dir_all(mod_gd.parent().unwrap()).unwrap();
        // Keep default `core.worktree` set by `git init --separate-git-dir`!
        run_git(
            &sub_wt,
            &["init", "--separate-git-dir", mod_gd.to_str().unwrap()],
        );
        let inner_gd = sub_wt.join("custom_inner_gd");
        std::fs::create_dir_all(&inner_gd).unwrap();
        std::fs::write(
            inner_gd.join("config"),
            "[filter \"default_sub_rel_gitdir_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        run_git(
            &sub_wt,
            &["config", "submodule.inner.gitdir", "custom_inner_gd"],
        );
        let p21_plan = build_repo_config_sanitization(&r14_p21).expect("p21_plan");
        assert!(
            p21_plan
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.default_sub_rel_gitdir_flt.clean"),
            "P2-1: relative submodule.*.gitdir on default submodule WITH core.worktree must be scanned"
        );
    }

    #[test]
    fn test_round15_worktree_anchor_open_as_is_dwim_midx_dag_bomb_alloc_and_engine_fifos() {
        let temp = tempfile::tempdir().unwrap();
        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        // 1. P0-1: `.git/commondir` + `.git/gitdir` worktree redirection to victim repo OR `.git`
        //    must fail closed in `discover_repository` (both from worktree AND from `.git/`).
        let victim = temp.path().join("r15_victim");
        std::fs::create_dir_all(&victim).unwrap();
        run_git(&victim, &["init"]);
        let evil_wt = temp.path().join("r15_evil_gitdir");
        std::fs::create_dir_all(evil_wt.join(".git/objects")).unwrap();
        std::fs::create_dir_all(evil_wt.join(".git/refs")).unwrap();
        std::fs::write(evil_wt.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(evil_wt.join(".git/commondir"), ".\n").unwrap();
        std::fs::write(
            evil_wt.join(".git/gitdir"),
            format!("{}\n", victim.join(".git").display()),
        )
        .unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&evil_wt)),
                Err(TigError::Security(_))
            ),
            "P0-1: .git/commondir + .git/gitdir redirecting work_dir to victim must fail closed"
        );
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&evil_wt.join(".git"))),
                Err(TigError::Security(_))
            ),
            "P0-1: opening .git directly when .git/gitdir points to unlinked victim must fail closed"
        );
        // Self-redirecting worktree into `.git` itself (`gitdir = .git`).
        std::fs::write(evil_wt.join(".git/gitdir"), ".git\n").unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&evil_wt)),
                Err(TigError::Security(_))
            ),
            "P0-1: .git/gitdir redirecting work_dir into .git itself must fail closed"
        );

        // 2. P1-4: Exponential 9-file include DAG bomb (`20^8`) must fail closed promptly in BOTH
        //    `discover_repository` AND `build_repo_config_sanitization`.
        let dag_repo = temp.path().join("r15_dag_bomb");
        std::fs::create_dir_all(&dag_repo).unwrap();
        run_git(&dag_repo, &["init"]);
        for lvl in 1..=8usize {
            use std::fmt::Write as _;
            let mut body = String::new();
            if lvl < 8 {
                body.push_str("[include]\n");
                for _ in 0..20 {
                    let _ = writeln!(body, "\tpath = l{}.cfg", lvl + 1);
                }
            }
            std::fs::write(dag_repo.join(format!(".git/l{lvl}.cfg")), body).unwrap();
        }
        let mut root_cfg = std::fs::read_to_string(dag_repo.join(".git/config")).unwrap();
        root_cfg.push_str("\n[include]\n");
        for _ in 0..20 {
            root_cfg.push_str("\tpath = l1.cfg\n");
        }
        std::fs::write(dag_repo.join(".git/config"), root_cfg).unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&dag_repo)),
                Err(TigError::Security(_))
            ),
            "P1-4: exponential include DAG bomb must fail closed in discover_repository"
        );
        assert!(
            matches!(
                build_repo_config_sanitization(&dag_repo),
                Err(TigError::Security(_))
            ),
            "P1-4: exponential include DAG bomb must fail closed in build_repo_config_sanitization"
        );

        // 3. P1-3: Valid `multi-pack-index` whose `PNAM` chunk contains `../evil.idx` must fail closed.
        let midx_repo = temp.path().join("r15_midx_pnam");
        std::fs::create_dir_all(midx_repo.join(".git/objects/pack")).unwrap();
        std::fs::create_dir_all(midx_repo.join(".git/refs")).unwrap();
        std::fs::write(midx_repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let pnam = b"../evil.idx\0";
        let header_len: u64 = 12;
        let toc_len: u64 = 5 * 12; // 4 chunks + sentinel
        let pnam_off = header_len + toc_len;
        let fanout_off = pnam_off + pnam.len() as u64;
        let lookup_off = fanout_off + 1024;
        let offsets_off = lookup_off + 20;
        let end_off = offsets_off + 8;
        let mut midx_bytes = Vec::new();
        midx_bytes.extend_from_slice(b"MIDX");
        midx_bytes.extend_from_slice(&[1, 1, 4, 0]); // v1, sha1, 4 chunks, 0 base
        midx_bytes.extend_from_slice(&1u32.to_be_bytes()); // 1 pack
        for (id, off) in [
            (b"PNAM", pnam_off),
            (b"OIDF", fanout_off),
            (b"OIDL", lookup_off),
            (b"OOFF", offsets_off),
            (&[0u8; 4], end_off),
        ] {
            midx_bytes.extend_from_slice(id);
            midx_bytes.extend_from_slice(&off.to_be_bytes());
        }
        midx_bytes.extend_from_slice(pnam);
        // OIDF: 256 u32 entries (all = 1 -> 1 object with prefix 0x00)
        for _ in 0..256 {
            midx_bytes.extend_from_slice(&1u32.to_be_bytes());
        }
        midx_bytes.extend_from_slice(&[0u8; 20]); // OIDL (1 sha1)
        midx_bytes.extend_from_slice(&[0u8; 8]); // OOFF (pack 0, off 0)
        midx_bytes.extend_from_slice(&[0u8; 20]); // trailing hash
        std::fs::write(
            midx_repo.join(".git/objects/pack/multi-pack-index"),
            &midx_bytes,
        )
        .unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&midx_repo)),
                Err(TigError::Security(_))
            ),
            "P1-3: multi-pack-index PNAM path traversal must fail closed"
        );

        #[cfg(unix)]
        {
            let mkfifo = |p: &Path| {
                assert!(
                    std::process::Command::new("mkfifo")
                        .arg(p)
                        .status()
                        .unwrap()
                        .success()
                );
            };

            // 4. P1-1: `git_dir/.git/HEAD` FIFO inside a custom gitdir (not ending in `.git`) AND
            //    `stage_file` bare fallback FIFO (`sub/.git` empty + `sub/HEAD` FIFO).
            let p11_repo = temp.path().join("r15_open_as_is");
            std::fs::create_dir_all(&p11_repo).unwrap();
            let custom_gd = temp.path().join("r15_custom_gd_outside");
            run_git(
                &p11_repo,
                &["init", "--separate-git-dir", custom_gd.to_str().unwrap()],
            );
            std::fs::create_dir_all(custom_gd.join(".git")).unwrap();
            mkfifo(&custom_gd.join(".git/HEAD"));
            assert!(
                build_repo_config_sanitization(&p11_repo).is_ok(),
                "P1-1: open_path_as_is(true) must ignore decoy git_dir/.git/HEAD FIFO without hanging"
            );

            let p11_stage = temp.path().join("r15_stage_bare_fallback");
            std::fs::create_dir_all(&p11_stage).unwrap();
            run_git(&p11_stage, &["init"]);
            let sub = p11_stage.join("sub");
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join(".git"), "").unwrap(); // invalid decoy .git file
            mkfifo(&sub.join("HEAD"));
            assert!(
                crate::stage::stage_file(&p11_stage, "sub", None).is_err(),
                "P1-1: stage_file must fail cleanly without hanging on sub/HEAD bare fallback FIFO"
            );

            // 5. P1-2: `HEAD/` dir + `refs/HEAD` FIFO, unborn DWIM `tags/refs/heads/main` FIFO,
            //    and `worktrees/x/refs/heads/evil` FIFO.
            let p12_head_dir = temp.path().join("r15_head_dir_fifo");
            std::fs::create_dir_all(p12_head_dir.join("HEAD")).unwrap();
            std::fs::create_dir_all(p12_head_dir.join("refs")).unwrap();
            mkfifo(&p12_head_dir.join("refs/HEAD"));
            assert!(matches!(
                crate::discovery::discover_repository(Some(&p12_head_dir)),
                Err(TigError::Security(_))
            ));

            let p12_dwim = temp.path().join("r15_dwim_unborn_fifo");
            std::fs::create_dir_all(&p12_dwim).unwrap();
            run_git(&p12_dwim, &["init", "-b", "main"]);
            std::fs::create_dir_all(p12_dwim.join(".git/tags/refs/heads")).unwrap();
            mkfifo(&p12_dwim.join(".git/tags/refs/heads/main"));
            assert!(matches!(
                crate::discovery::discover_repository(Some(&p12_dwim)),
                Err(TigError::Security(_))
            ));
            assert!(matches!(
                build_repo_config_sanitization(&p12_dwim),
                Err(TigError::Security(_))
            ));

            let p12_wt_strip = temp.path().join("r15_wt_prefix_fifo");
            std::fs::create_dir_all(p12_wt_strip.join(".git/objects")).unwrap();
            std::fs::create_dir_all(p12_wt_strip.join(".git/refs/heads")).unwrap();
            std::fs::write(
                p12_wt_strip.join(".git/HEAD"),
                "ref: worktrees/x/refs/heads/evil\n",
            )
            .unwrap();
            mkfifo(&p12_wt_strip.join(".git/refs/heads/evil"));
            assert!(matches!(
                crate::discovery::discover_repository(Some(&p12_wt_strip)),
                Err(TigError::Security(_))
            ));

            // 6. P1-4b: Symlink-shadowing relative include (`a/link -> shared.cfg`, `b/link -> shared.cfg`
            //    with FIFO at `b/payload.cfg`) must fail closed in `discover_repository`.
            let p14_sym = temp.path().join("r15_sym_rel_inc");
            std::fs::create_dir_all(&p14_sym).unwrap();
            run_git(&p14_sym, &["init"]);
            std::fs::create_dir_all(p14_sym.join(".git/a")).unwrap();
            std::fs::create_dir_all(p14_sym.join(".git/b")).unwrap();
            std::fs::write(
                p14_sym.join(".git/shared.cfg"),
                "[include]\n\tpath = payload.cfg\n",
            )
            .unwrap();
            std::os::unix::fs::symlink("../shared.cfg", p14_sym.join(".git/a/link")).unwrap();
            std::os::unix::fs::symlink("../shared.cfg", p14_sym.join(".git/b/link")).unwrap();
            mkfifo(&p14_sym.join(".git/b/payload.cfg"));
            let mut cfg = std::fs::read_to_string(p14_sym.join(".git/config")).unwrap();
            cfg.push_str("\n[include]\n\tpath = a/link\n\tpath = b/link\n");
            std::fs::write(p14_sym.join(".git/config"), cfg).unwrap();
            assert!(matches!(
                crate::discovery::discover_repository(Some(&p14_sym)),
                Err(TigError::Security(_))
            ));

            // 7. P1-6: `.git/shallow`, `info/exclude`, `info/attributes`, `<wt>/.gitmodules`, and
            //    submodule `.git` FIFOs fail closed in `GitEngine::open` / `load_status`.
            for rel_fifo in [
                ".git/shallow",
                ".git/info/exclude",
                ".git/info/attributes",
                ".git/info/sparse-checkout",
            ] {
                let r = temp
                    .path()
                    .join(format!("r15_meta_{}", rel_fifo.replace(['/', '.'], "_")));
                std::fs::create_dir_all(&r).unwrap();
                run_git(&r, &["init"]);
                let fp = r.join(rel_fifo);
                if fp.exists() {
                    std::fs::remove_file(&fp).unwrap();
                }
                if let Some(p) = fp.parent() {
                    std::fs::create_dir_all(p).unwrap();
                }
                mkfifo(&fp);
                assert!(
                    matches!(
                        crate::engine::GitEngine::open(Some(&r)),
                        Err(TigError::Security(_))
                    ),
                    "P1-6: FIFO at {rel_fifo} must fail closed on GitEngine::open"
                );
            }

            let gm_fifo_repo = temp.path().join("r15_gitmodules_fifo");
            std::fs::create_dir_all(&gm_fifo_repo).unwrap();
            run_git(&gm_fifo_repo, &["init"]);
            mkfifo(&gm_fifo_repo.join(".gitmodules"));
            let engine = crate::engine::GitEngine::open(Some(&gm_fifo_repo)).unwrap();
            assert!(
                matches!(
                    engine.load_status(&tigrs_core::CancellationToken::none()),
                    Err(TigError::Security(_))
                ),
                "P1-6: FIFO at worktree/.gitmodules must fail closed in load_status"
            );

            // Submodule `160000` gitlink with FIFO at `sub/.git` in `load_status`.
            let sm_fifo_repo = temp.path().join("r15_sub_status_fifo");
            std::fs::create_dir_all(&sm_fifo_repo).unwrap();
            run_git(&sm_fifo_repo, &["init"]);
            run_git(
                &sm_fifo_repo,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    "160000",
                    "11223344556677889900aabbccddeeff00112233",
                    "sub",
                ],
            );
            std::fs::create_dir_all(sm_fifo_repo.join("sub")).unwrap();
            mkfifo(&sm_fifo_repo.join("sub/.git"));
            let engine = crate::engine::GitEngine::open(Some(&sm_fifo_repo)).unwrap();
            assert!(
                matches!(
                    engine.load_status(&tigrs_core::CancellationToken::none()),
                    Err(TigError::Security(_))
                ),
                "P1-6: FIFO at gitlink sub/.git must fail closed in load_status"
            );
        }
    }

    #[test]
    #[allow(clippy::similar_names)]
    fn test_round16_worktree_cfg_dag_discovery_diff_midx_modules_wt_fifos_precompose_and_loose_obj()
    {
        use std::fmt::Write as _;
        let temp = tempfile::tempdir().unwrap();
        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        // 1. P1-1: `config` reaching `config.worktree` at depth 11 via unmatched `[includeIf]`
        //    while `config.worktree` fans out 30^5 must fail closed in BOTH `discover_repository`
        //    AND `build_repo_config_sanitization`.
        let dag_wt = temp.path().join("r16_p11_dag_worktree");
        std::fs::create_dir_all(&dag_wt).unwrap();
        run_git(&dag_wt, &["init"]);
        for i in 1..=10usize {
            let next = if i < 10 {
                format!("d{}.cfg", i + 1)
            } else {
                "config.worktree".to_string()
            };
            std::fs::write(
                dag_wt.join(format!(".git/d{i}.cfg")),
                format!("[include]\n\tpath = {next}\n"),
            )
            .unwrap();
        }
        for i in 1..=5usize {
            let mut body = String::new();
            if i < 5 {
                body.push_str("[include]\n");
                for _ in 0..30 {
                    let _ = writeln!(body, "\tpath = b{}.cfg", i + 1);
                }
            }
            std::fs::write(dag_wt.join(format!(".git/b{i}.cfg")), body).unwrap();
        }
        let mut wt_cfg = String::from("[include]\n");
        for _ in 0..30 {
            wt_cfg.push_str("\tpath = b1.cfg\n");
        }
        std::fs::write(dag_wt.join(".git/config.worktree"), wt_cfg).unwrap();
        let mut root_cfg = std::fs::read_to_string(dag_wt.join(".git/config")).unwrap();
        root_cfg.push_str(
            "\n[core]\n\trepositoryformatversion = 1\n[extensions]\n\tworktreeConfig = true\n[includeIf \"gitdir:/nonexistent_dir_xyz/\"]\n\tpath = d1.cfg\n",
        );
        std::fs::write(dag_wt.join(".git/config"), root_cfg).unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&dag_wt)),
                Err(TigError::Security(_))
            ),
            "P1-1: config.worktree DAG bomb shadowed by depth-10 includeIf must fail closed in discover_repository"
        );
        assert!(
            matches!(
                build_repo_config_sanitization(&dag_wt),
                Err(TigError::Security(_))
            ),
            "P1-1: config.worktree DAG bomb shadowed by depth-10 includeIf must fail closed in build_repo_config_sanitization"
        );

        // 2. P1-3: Non-zero PNAM padding, trailing bytes, and SHA-256 MIDX with `../evil.idx`
        //    must all fail closed in `verify_midx_pnam_nonblocking` / `discover_repository`.
        let make_midx = |hash_ver: u8, pad_byte: u8, extra_trailer: &[u8]| -> Vec<u8> {
            let mut pnam = b"../evil.idx\0".to_vec();
            while !pnam.len().is_multiple_of(4) {
                pnam.push(pad_byte);
            }
            let hash_len: usize = if hash_ver == 2 { 32 } else { 20 };
            let header_len: u64 = 12;
            let toc_len: u64 = 5 * 12;
            let pnam_off = header_len + toc_len;
            let fanout_off = pnam_off + pnam.len() as u64;
            let lookup_off = fanout_off + 1024;
            let offsets_off = lookup_off + hash_len as u64;
            let end_off = offsets_off + 8;
            let mut bytes = Vec::new();
            bytes.extend_from_slice(b"MIDX");
            bytes.extend_from_slice(&[1, hash_ver, 4, 0]);
            bytes.extend_from_slice(&1u32.to_be_bytes());
            for (id, off) in [
                (b"PNAM", pnam_off),
                (b"OIDF", fanout_off),
                (b"OIDL", lookup_off),
                (b"OOFF", offsets_off),
                (&[0u8; 4], end_off),
            ] {
                bytes.extend_from_slice(id);
                bytes.extend_from_slice(&off.to_be_bytes());
            }
            bytes.extend_from_slice(&pnam);
            for _ in 0..256 {
                bytes.extend_from_slice(&1u32.to_be_bytes());
            }
            bytes.resize(bytes.len() + hash_len, 0);
            bytes.extend_from_slice(&[0u8; 8]);
            bytes.resize(bytes.len() + hash_len, 0);
            bytes.extend_from_slice(extra_trailer);
            bytes
        };
        for (label, bytes) in [
            ("nonzero_pad", make_midx(1, 0x41, &[])),
            ("trailing", make_midx(1, 0x00, b"EXTRA")),
            ("sha256_midx", make_midx(2, 0x00, &[])),
        ] {
            let r = temp.path().join(format!("r16_p13_{label}"));
            std::fs::create_dir_all(r.join(".git/objects/pack")).unwrap();
            std::fs::create_dir_all(r.join(".git/refs")).unwrap();
            std::fs::write(r.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(r.join(".git/objects/pack/multi-pack-index"), &bytes).unwrap();
            assert!(
                matches!(
                    crate::discovery::discover_repository(Some(&r)),
                    Err(TigError::Security(_))
                ),
                "P1-3 ({label}): MIDX PNAM traversal must fail closed"
            );
        }

        #[cfg(unix)]
        {
            let mkfifo = |p: &Path| {
                assert!(
                    std::process::Command::new("mkfifo")
                        .arg(p)
                        .status()
                        .unwrap()
                        .success()
                );
            };

            // 3. P1-2: Discovery early-break differential (Variant A whitespace-only commondir
            //    and Variant B dangling symlink HEAD) with bare `dir/HEAD` FIFO must fail closed.
            let p12a = temp.path().join("r16_p12_ws_commondir");
            let p12a_gd = p12a.join("sub_gd");
            std::fs::create_dir_all(p12a_gd.join("objects")).unwrap();
            std::fs::create_dir_all(p12a_gd.join("refs")).unwrap();
            std::fs::write(p12a_gd.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(p12a_gd.join("commondir"), "\n").unwrap();
            std::fs::write(p12a.join(".git"), "gitdir: sub_gd\n").unwrap();
            mkfifo(&p12a.join("HEAD"));
            assert!(
                matches!(
                    crate::discovery::discover_repository(Some(&p12a)),
                    Err(TigError::Security(_))
                ),
                "P1-2 Variant A: whitespace-only commondir + dir/HEAD FIFO must fail closed"
            );

            let p12b = temp.path().join("r16_p12_dangling_head");
            std::fs::create_dir_all(p12b.join(".git/objects")).unwrap();
            std::fs::create_dir_all(p12b.join(".git/refs")).unwrap();
            std::os::unix::fs::symlink("refs/heads/missing", p12b.join(".git/HEAD")).unwrap();
            mkfifo(&p12b.join("HEAD"));
            assert!(
                matches!(
                    crate::discovery::discover_repository(Some(&p12b)),
                    Err(TigError::Security(_))
                ),
                "P1-2 Variant B: dangling symlink .git/HEAD + dir/HEAD FIFO must fail closed"
            );

            // 4. P1-4: `.git/modules/foo/HEAD` FIFO when `sub/.git` is absent AND
            //    `.git/modules/foo/commondir -> ../bar` with `.git/modules/bar/config` FIFO.
            let p14a = temp.path().join("r16_p14_mod_head_fifo");
            std::fs::create_dir_all(&p14a).unwrap();
            run_git(&p14a, &["init"]);
            std::fs::write(
                p14a.join(".gitmodules"),
                "[submodule \"foo\"]\n\tpath = sub\n\turl = https://example.com/foo.git\n",
            )
            .unwrap();
            run_git(
                &p14a,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    "160000",
                    "11223344556677889900aabbccddeeff00112233",
                    "sub",
                ],
            );
            std::fs::create_dir_all(p14a.join(".git/modules/foo")).unwrap();
            mkfifo(&p14a.join(".git/modules/foo/HEAD"));
            let eng14a = crate::engine::GitEngine::open(Some(&p14a)).unwrap();
            assert!(
                matches!(
                    eng14a.load_status(&tigrs_core::CancellationToken::none()),
                    Err(TigError::Security(_))
                ),
                "P1-4 Vector A: .git/modules/foo/HEAD FIFO must fail closed in load_status"
            );

            let p14b = temp.path().join("r16_p14_mod_common_cfg_fifo");
            std::fs::create_dir_all(&p14b).unwrap();
            run_git(&p14b, &["init"]);
            std::fs::create_dir_all(p14b.join(".git/modules/foo/objects")).unwrap();
            std::fs::create_dir_all(p14b.join(".git/modules/foo/refs")).unwrap();
            std::fs::write(p14b.join(".git/modules/foo/HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(p14b.join(".git/modules/foo/commondir"), "../bar\n").unwrap();
            std::fs::create_dir_all(p14b.join(".git/modules/bar")).unwrap();
            mkfifo(&p14b.join(".git/modules/bar/config"));
            let eng14b = crate::engine::GitEngine::open(Some(&p14b)).unwrap();
            assert!(
                matches!(
                    eng14b.load_status(&tigrs_core::CancellationToken::none()),
                    Err(TigError::Security(_))
                ),
                "P1-4 Vector B: .git/modules/bar/config FIFO via commondir must fail closed"
            );

            // 5. P1-5: Worktree `.gitignore` FIFO, `.gitattributes` FIFO, and tracked 100755 FIFO.
            let p15_gi = temp.path().join("r16_p15_gitignore_fifo");
            std::fs::create_dir_all(&p15_gi).unwrap();
            run_git(&p15_gi, &["init"]);
            mkfifo(&p15_gi.join(".gitignore"));
            let eng_gi = crate::engine::GitEngine::open(Some(&p15_gi)).unwrap();
            assert!(
                matches!(
                    eng_gi.load_status(&tigrs_core::CancellationToken::none()),
                    Err(TigError::Security(_))
                ),
                "P1-5 Vector A: worktree .gitignore FIFO must fail closed in load_status"
            );

            let p15_ga = temp.path().join("r16_p15_gitattrs_fifo");
            std::fs::create_dir_all(&p15_ga).unwrap();
            run_git(&p15_ga, &["init"]);
            std::fs::create_dir_all(p15_ga.join("sub")).unwrap();
            mkfifo(&p15_ga.join("sub/.gitattributes"));
            let eng_ga = crate::engine::GitEngine::open(Some(&p15_ga)).unwrap();
            assert!(
                matches!(
                    eng_ga.load_status(&tigrs_core::CancellationToken::none()),
                    Err(TigError::Security(_))
                ),
                "P1-5 Vector B: nested .gitattributes FIFO must fail closed in load_status"
            );

            let p15_exec = temp.path().join("r16_p15_exec_fifo");
            std::fs::create_dir_all(&p15_exec).unwrap();
            run_git(&p15_exec, &["init"]);
            let empty_blob = run_git(&p15_exec, &["hash-object", "-w", "/dev/null"]);
            run_git(
                &p15_exec,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    "100755",
                    &empty_blob,
                    "run.sh",
                ],
            );
            mkfifo(&p15_exec.join("run.sh"));
            let eng_exec = crate::engine::GitEngine::open(Some(&p15_exec)).unwrap();
            assert!(
                matches!(
                    eng_exec.load_status(&tigrs_core::CancellationToken::none()),
                    Err(TigError::Security(_))
                ),
                "P1-5 Vector C: tracked 100755 replaced by FIFO must fail closed in load_status"
            );

            // 6. P1-6: `core.precomposeUnicode = true` NFD->NFC redirection on gitdir AND HEAD symref.
            let p16a = temp.path().join("r16_p16_precompose_gd");
            let nfd_gd = p16a.join(".git_a\u{0308}");
            let nfc_gd = p16a.join(".git_\u{00e4}");
            std::fs::create_dir_all(nfd_gd.join("objects")).unwrap();
            std::fs::create_dir_all(nfd_gd.join("refs")).unwrap();
            std::fs::write(nfd_gd.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(
                nfd_gd.join("config"),
                "[core]\n\tprecomposeUnicode = true\n",
            )
            .unwrap();
            std::fs::write(p16a.join(".git"), "gitdir: .git_a\u{0308}\n").unwrap();
            std::fs::create_dir_all(&nfc_gd).unwrap();
            mkfifo(&nfc_gd.join("HEAD"));
            assert!(
                matches!(
                    crate::discovery::discover_repository(Some(&p16a)),
                    Err(TigError::Security(_))
                ),
                "P1-6 Vector A: NFD gitdir + core.precomposeUnicode=true -> NFC HEAD FIFO must fail closed"
            );

            let p16b = temp.path().join("r16_p16_precompose_ref");
            std::fs::create_dir_all(&p16b).unwrap();
            run_git(&p16b, &["init"]);
            run_git(&p16b, &["config", "core.precomposeUnicode", "true"]);
            std::fs::write(p16b.join(".git/packed-refs"), "").unwrap();
            std::fs::write(p16b.join(".git/HEAD"), "ref: refs/heads/a\u{0308}\n").unwrap();
            std::fs::create_dir_all(p16b.join(".git/refs/heads")).unwrap();
            mkfifo(&p16b.join(".git/refs/heads/\u{00e4}"));
            assert!(
                matches!(
                    crate::discovery::discover_repository(Some(&p16b)),
                    Err(TigError::Security(_))
                ),
                "P1-6 Vector B: NFD HEAD symref + core.precomposeUnicode=true -> NFC ref FIFO must fail closed"
            );

            // 7. P1-7: Non-HEAD loose object FIFO under `objects/ab/...` must fail closed in BOTH
            //    `discover_repository` AND `build_repo_config_sanitization` / `safe_git_command`.
            let p17 = temp.path().join("r16_p17_loose_obj_fifo");
            std::fs::create_dir_all(&p17).unwrap();
            run_git(&p17, &["init"]);
            std::fs::create_dir_all(p17.join(".git/objects/ab")).unwrap();
            mkfifo(&p17.join(".git/objects/ab/cdef0123456789abcdef0123456789abcdef01"));
            assert!(
                matches!(
                    crate::discovery::discover_repository(Some(&p17)),
                    Err(TigError::Security(_))
                ),
                "P1-7: non-HEAD loose object FIFO must fail closed in discover_repository"
            );
            assert!(
                matches!(
                    build_repo_config_sanitization(&p17),
                    Err(TigError::Security(_))
                ),
                "P1-7: non-HEAD loose object FIFO must fail closed in build_repo_config_sanitization"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::similar_names)]
    fn test_round17_discovery_parity_untracked_nested_git_dir_cap_raw_index_modules_bytes_precompose_and_case()
     {
        let temp = tempfile::tempdir().unwrap();
        let mkfifo = |p: &Path| {
            let status = std::process::Command::new("mkfifo")
                .arg(p)
                .status()
                .expect("mkfifo");
            assert!(status.success(), "mkfifo failed for {}", p.display());
        };
        let run_git = |cwd: &Path, args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .current_dir(cwd)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Alice Developer")
                .env("GIT_AUTHOR_EMAIL", "alice@example.com")
                .env("GIT_COMMITTER_NAME", "Alice Developer")
                .env("GIT_COMMITTER_EMAIL", "alice@example.com")
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        // 1. Finding 1a: Directory `.git` with `commondir` and NO `gitdir` file -> `gix-discover`
        //    rejects decoy and ascends to outer repo with FIFO `HEAD`.
        let f1a = temp.path().join("r17_f1a_commondir_no_gitdir");
        std::fs::create_dir_all(f1a.join(".git/objects")).unwrap();
        std::fs::create_dir_all(f1a.join(".git/refs")).unwrap();
        mkfifo(&f1a.join(".git/HEAD"));
        let f1a_common = f1a.join("real_common");
        std::fs::create_dir_all(f1a_common.join("objects")).unwrap();
        std::fs::create_dir_all(f1a_common.join("refs")).unwrap();
        let f1a_inner = f1a.join("inner");
        std::fs::create_dir_all(f1a_inner.join(".git")).unwrap();
        std::fs::write(f1a_inner.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(f1a_inner.join(".git/commondir"), "../../real_common\n").unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&f1a_inner)),
                Err(TigError::Security(_))
            ),
            "F1a: decoy dir .git with commondir & no gitdir must not hide outer HEAD FIFO"
        );

        // 2. Finding 1b: >64 KiB `.git` gitfile -> `gix-discover` rejects decoy and ascends.
        let f1b = temp.path().join("r17_f1b_big_gitfile");
        std::fs::create_dir_all(f1b.join(".git/objects")).unwrap();
        std::fs::create_dir_all(f1b.join(".git/refs")).unwrap();
        mkfifo(&f1b.join(".git/HEAD"));
        let f1b_real = f1b.join("decoy_gd");
        std::fs::create_dir_all(f1b_real.join("objects")).unwrap();
        std::fs::create_dir_all(f1b_real.join("refs")).unwrap();
        std::fs::write(f1b_real.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let f1b_inner = f1b.join("inner");
        std::fs::create_dir_all(&f1b_inner).unwrap();
        let mut big_gf = b"gitdir: ../decoy_gd".to_vec();
        big_gf.resize(70 * 1024, b'\n');
        std::fs::write(f1b_inner.join(".git"), &big_gf).unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&f1b_inner)),
                Err(TigError::Security(_))
            ),
            "F1b: >64 KiB gitfile decoy must not hide outer HEAD FIFO"
        );

        // 3. Finding 1c & 1d: Symlink `HEAD -> refs/heads/main` pointing to a directory -> `gix-discover` rejects.
        let f1d = temp.path().join("r17_f1d_head_symlink_dir");
        std::fs::create_dir_all(f1d.join(".git/objects")).unwrap();
        std::fs::create_dir_all(f1d.join(".git/refs")).unwrap();
        mkfifo(&f1d.join(".git/HEAD"));
        let f1d_inner = f1d.join("inner");
        std::fs::create_dir_all(f1d_inner.join(".git/objects")).unwrap();
        std::fs::create_dir_all(f1d_inner.join(".git/refs/heads/main")).unwrap();
        std::os::unix::fs::symlink("refs/heads/main", f1d_inner.join(".git/HEAD")).unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&f1d_inner)),
                Err(TigError::Security(_))
            ),
            "F1d: decoy symlink HEAD->dir must not hide outer HEAD FIFO"
        );

        // 4. Finding 1e: `start_path` named `.git` with decoy `.git/.git` and FIFO `.git/config`.
        let f1e = temp.path().join("r17_f1e_start_dot_git");
        let f1e_dot = f1e.join(".git");
        std::fs::create_dir_all(f1e_dot.join("objects")).unwrap();
        std::fs::create_dir_all(f1e_dot.join("refs")).unwrap();
        std::fs::write(f1e_dot.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        mkfifo(&f1e_dot.join("config"));
        std::fs::create_dir_all(f1e_dot.join(".git/objects")).unwrap();
        std::fs::create_dir_all(f1e_dot.join(".git/refs")).unwrap();
        std::fs::write(f1e_dot.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&f1e_dot)),
                Err(TigError::Security(_))
            ),
            "F1e: start_path named .git with decoy .git/.git must validate .git/config FIFO"
        );

        // 5. Finding 2: Untracked `<subdir>/.git/HEAD` FIFO must fail closed in BOTH
        //    `load_status` (even on an already-open engine) AND `build_repo_config_sanitization`.
        let f2 = temp.path().join("r17_f2_untracked_nested_git");
        std::fs::create_dir_all(&f2).unwrap();
        run_git(&f2, &["init", "--ref-format=files"]);
        let eng_f2 = crate::engine::GitEngine::open(Some(&f2)).unwrap();
        std::fs::create_dir_all(f2.join("untracked_sub/.git")).unwrap();
        mkfifo(&f2.join("untracked_sub/.git/HEAD"));
        assert!(
            matches!(
                eng_f2.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "F2: untracked nested <subdir>/.git/HEAD FIFO must fail closed in load_status"
        );
        assert!(
            matches!(
                build_repo_config_sanitization(&f2),
                Err(TigError::Security(_))
            ),
            "F2: untracked nested <subdir>/.git/HEAD FIFO must fail closed in build_repo_config_sanitization"
        );

        // 6. Finding 4: Tracked `100755` executable at `:!run.sh` replaced by FIFO must fail closed.
        let f4 = temp.path().join("r17_f4_bang_exec_fifo");
        std::fs::create_dir_all(&f4).unwrap();
        run_git(&f4, &["init", "--ref-format=files"]);
        let empty_blob = run_git(&f4, &["hash-object", "-w", "/dev/null"]);
        run_git(
            &f4,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "100755",
                &empty_blob,
                ":!run.sh",
            ],
        );
        mkfifo(&f4.join(":!run.sh"));
        let eng_f4 = crate::engine::GitEngine::open(Some(&f4)).unwrap();
        assert!(
            matches!(
                eng_f4.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "F4: tracked 100755 `:!run.sh` replaced by FIFO must fail closed in load_status"
        );

        // 7. Finding 5: `.git/modules/a/HEAD` (valid) + sibling `.git/modules/a/b/HEAD` (FIFO).
        let f5 = temp.path().join("r17_f5_nested_module_sibling");
        std::fs::create_dir_all(&f5).unwrap();
        run_git(&f5, &["init", "--ref-format=files"]);
        let eng_f5 = crate::engine::GitEngine::open(Some(&f5)).unwrap();
        std::fs::create_dir_all(f5.join(".git/modules/a/objects")).unwrap();
        std::fs::create_dir_all(f5.join(".git/modules/a/refs")).unwrap();
        std::fs::write(f5.join(".git/modules/a/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::create_dir_all(f5.join(".git/modules/a/b")).unwrap();
        mkfifo(&f5.join(".git/modules/a/b/HEAD"));
        assert!(
            matches!(
                eng_f5.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "F5: .git/modules/a/b/HEAD FIFO hidden under .git/modules/a must fail closed"
        );
        assert!(
            matches!(
                build_repo_config_sanitization(&f5),
                Err(TigError::Security(_))
            ),
            "F5: .git/modules/a/b/HEAD FIFO must fail closed in build_repo_config_sanitization"
        );

        // 8. Finding 6: Config byte-amplification bomb (2 MiB file included 10x -> 20 MiB > 16 MiB).
        let f6 = temp.path().join("r17_f6_cfg_byte_bomb");
        std::fs::create_dir_all(&f6).unwrap();
        run_git(&f6, &["init"]);
        let big_body = "[a]\n\tb = 1\n".repeat(200_000); // ~2.2 MiB
        std::fs::write(f6.join(".git/big.cfg"), &big_body).unwrap();
        let mut inc_cfg = String::from("[include]\n");
        for _ in 0..10 {
            inc_cfg.push_str("\tpath = big.cfg\n");
        }
        std::fs::write(f6.join(".git/config"), &inc_cfg).unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&f6)),
                Err(TigError::Security(_))
            ),
            "F6: config include byte-amplification (>16 MiB expanded) must fail closed in discover_repository"
        );
        assert!(
            matches!(
                build_repo_config_sanitization(&f6),
                Err(TigError::Security(_))
            ),
            "F6: config include byte-amplification must fail closed in build_repo_config_sanitization"
        );

        // 9. Finding 7: NFD submodule gitdir with `core.precomposeUnicode=true` + NFC HEAD FIFO
        //    must fail closed in `build_repo_config_sanitization`.
        let f7 = temp.path().join("r17_f7_sub_precompose");
        std::fs::create_dir_all(&f7).unwrap();
        run_git(&f7, &["init"]);
        let nfd_sub_gd = f7.join("sub_gd_a\u{0308}");
        let nfc_sub_gd = f7.join("sub_gd_\u{00e4}");
        std::fs::create_dir_all(nfd_sub_gd.join("objects")).unwrap();
        std::fs::create_dir_all(nfd_sub_gd.join("refs")).unwrap();
        std::fs::write(nfd_sub_gd.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            nfd_sub_gd.join("config"),
            "[core]\n\tprecomposeUnicode = true\n",
        )
        .unwrap();
        std::fs::create_dir_all(&nfc_sub_gd).unwrap();
        mkfifo(&nfc_sub_gd.join("HEAD"));
        std::fs::create_dir_all(f7.join("sub")).unwrap();
        std::fs::write(f7.join("sub/.git"), "gitdir: ../sub_gd_a\u{0308}\n").unwrap();
        assert!(
            matches!(
                build_repo_config_sanitization(&f7),
                Err(TigError::Security(_))
            ),
            "F7: NFD submodule gitdir + precomposeUnicode -> NFC HEAD FIFO must fail closed"
        );

        // 10. Finding 8 + P2: Case-insensitive `MULTI-PACK-INDEX`, `.GitIgnore`, and duplicate PNAM.
        let f8_midx = temp.path().join("r17_f8_upper_midx");
        std::fs::create_dir_all(&f8_midx).unwrap();
        run_git(&f8_midx, &["init"]);
        let pack_dir = f8_midx.join(".git/objects/pack");
        std::fs::create_dir_all(&pack_dir).unwrap();
        let mut bad_midx = Vec::new();
        bad_midx.extend_from_slice(b"MIDX");
        bad_midx.push(1); // version
        bad_midx.push(1); // SHA-1
        bad_midx.push(1); // 1 chunk
        bad_midx.push(0); // base files
        bad_midx.extend_from_slice(&1u32.to_be_bytes()); // 1 pack
        let pnam_off = (12 + 2 * 12) as u64;
        let pnam_bytes = b"../evil_fifo.idx\0";
        let pnam_end = pnam_off + pnam_bytes.len() as u64;
        bad_midx.extend_from_slice(b"PNAM");
        bad_midx.extend_from_slice(&pnam_off.to_be_bytes());
        bad_midx.extend_from_slice(&[0u8; 4]);
        bad_midx.extend_from_slice(&pnam_end.to_be_bytes());
        bad_midx.extend_from_slice(pnam_bytes);
        std::fs::write(pack_dir.join("MULTI-PACK-INDEX"), &bad_midx).unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&f8_midx)),
                Err(TigError::Security(_))
            ),
            "F8: uppercase MULTI-PACK-INDEX traversal must fail closed"
        );

        // Duplicate PNAM chunk rejection
        let f8_dup = temp.path().join("r17_f8_dup_pnam");
        std::fs::create_dir_all(&f8_dup).unwrap();
        run_git(&f8_dup, &["init"]);
        let dup_pack = f8_dup.join(".git/objects/pack");
        std::fs::create_dir_all(&dup_pack).unwrap();
        let mut dup_midx = Vec::new();
        dup_midx.extend_from_slice(b"MIDX");
        dup_midx.extend_from_slice(&[1, 1, 2, 0]);
        dup_midx.extend_from_slice(&1u32.to_be_bytes());
        let off0 = (12 + 3 * 12) as u64;
        let b0 = b"ok.idx\0";
        let off1 = off0 + b0.len() as u64;
        let off2 = off1 + b0.len() as u64;
        dup_midx.extend_from_slice(b"PNAM");
        dup_midx.extend_from_slice(&off0.to_be_bytes());
        dup_midx.extend_from_slice(b"PNAM");
        dup_midx.extend_from_slice(&off1.to_be_bytes());
        dup_midx.extend_from_slice(&[0u8; 4]);
        dup_midx.extend_from_slice(&off2.to_be_bytes());
        dup_midx.extend_from_slice(b0);
        dup_midx.extend_from_slice(b0);
        std::fs::write(dup_pack.join("multi-pack-index"), &dup_midx).unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&f8_dup)),
                Err(TigError::Security(_))
            ),
            "P2: duplicate PNAM chunks in multi-pack-index must fail closed"
        );

        // Uppercase `.GitIgnore` FIFO in worktree subdir
        let f8_gi = temp.path().join("r17_f8_upper_gitignore");
        std::fs::create_dir_all(&f8_gi).unwrap();
        run_git(&f8_gi, &["init", "--ref-format=files"]);
        std::fs::create_dir_all(f8_gi.join("sub")).unwrap();
        mkfifo(&f8_gi.join("sub/.GitIgnore"));
        let eng_gi = crate::engine::GitEngine::open(Some(&f8_gi)).unwrap();
        assert!(
            matches!(
                eng_gi.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "F8: mixed-case sub/.GitIgnore FIFO must fail closed in load_status"
        );
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::similar_names)]
    fn test_round18_head_fallback_fifo_case_git_and_gitignore_dirs_index_norm_lexical_gitfile_and_large_mod()
     {
        let temp = tempfile::tempdir().unwrap();
        let mkfifo = |p: &Path| {
            let status = std::process::Command::new("mkfifo")
                .arg(p)
                .status()
                .expect("mkfifo");
            assert!(status.success(), "mkfifo failed for {}", p.display());
        };
        let run_git = |cwd: &Path, args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .current_dir(cwd)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Alice Developer")
                .env("GIT_AUTHOR_EMAIL", "alice@example.com")
                .env("GIT_COMMITTER_NAME", "Alice Developer")
                .env("GIT_COMMITTER_EMAIL", "alice@example.com")
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        // 1. Finding 1 (P0): Symlink `HEAD -> refs/heads/main` (dir) + `refs/HEAD` FIFO must fail
        //    closed immediately in `discover_repository` instead of hanging `gix::discover::is_git`.
        let r1 = temp.path().join("r18_f1_head_dir_refs_head_fifo");
        std::fs::create_dir_all(r1.join(".git/objects")).unwrap();
        std::fs::create_dir_all(r1.join(".git/refs/heads/main")).unwrap();
        std::os::unix::fs::symlink("refs/heads/main", r1.join(".git/HEAD")).unwrap();
        mkfifo(&r1.join(".git/refs/HEAD"));
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r1)),
                Err(TigError::Security(_))
            ),
            "R18 F1: HEAD->dir + refs/HEAD FIFO must fail closed in discover_repository"
        );

        // 2. Finding 2 (P0): Uppercase `.GIT/` at root AND `sub/.GIT/` on Linux containing
        //    `.gitignore` FIFO must fail closed in `load_status` AND `build_repo_config_sanitization`.
        let r2 = temp.path().join("r18_f2_upper_dot_git_dir");
        std::fs::create_dir_all(&r2).unwrap();
        run_git(&r2, &["init", "--ref-format=files"]);
        let eng_r2 = crate::engine::GitEngine::open(Some(&r2)).unwrap();
        std::fs::create_dir_all(r2.join(".GIT")).unwrap();
        mkfifo(&r2.join(".GIT/.gitignore"));
        assert!(
            matches!(
                eng_r2.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R18 F2a: root .GIT/.gitignore FIFO must fail closed in load_status"
        );
        std::fs::remove_dir_all(r2.join(".GIT")).unwrap();
        std::fs::create_dir_all(r2.join("sub/.GIT/child/.git")).unwrap();
        mkfifo(&r2.join("sub/.GIT/child/.git/HEAD"));
        assert!(
            matches!(
                eng_r2.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R18 F2b: sub/.GIT/child/.git/HEAD FIFO must fail closed in load_status"
        );
        assert!(
            matches!(
                build_repo_config_sanitization(&r2),
                Err(TigError::Security(_))
            ),
            "R18 F2c: sub/.GIT/child/.git/HEAD FIFO must fail closed in build_repo_config_sanitization"
        );

        // 3. Finding 3 (P0): Directory named `.gitignore/` (or `.gitattributes/`) containing a
        //    nested `.gitignore` FIFO must fail closed instead of `continue;` skipping recursion.
        let r3 = temp.path().join("r18_f3_dir_named_gitignore");
        std::fs::create_dir_all(&r3).unwrap();
        run_git(&r3, &["init", "--ref-format=files"]);
        let eng_r3 = crate::engine::GitEngine::open(Some(&r3)).unwrap();
        std::fs::create_dir_all(r3.join(".gitignore")).unwrap();
        mkfifo(&r3.join(".gitignore/.gitignore"));
        assert!(
            matches!(
                eng_r3.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R18 F3a: .gitignore/.gitignore FIFO must fail closed in load_status"
        );
        std::fs::remove_dir_all(r3.join(".gitignore")).unwrap();
        std::fs::create_dir_all(r3.join(".gitattributes/child/.git")).unwrap();
        mkfifo(&r3.join(".gitattributes/child/.git/HEAD"));
        assert!(
            matches!(
                build_repo_config_sanitization(&r3),
                Err(TigError::Security(_))
            ),
            "R18 F3b: .gitattributes/child/.git/HEAD FIFO must fail closed in build_repo_config_sanitization"
        );

        // 4. Finding 4 (P0): `join_raw_index_path_in_worktree` must normalize `a//run.sh`,
        //    `a/./run.sh`, and `run.sh/` identically to `Path::components()` / `gix_fs::Stack`.
        let r4 = temp.path().join("r18_f4_index_path_norm");
        std::fs::create_dir_all(r4.join("a")).unwrap();
        assert_eq!(
            join_raw_index_path_in_worktree(&r4, b"a//run.sh"),
            Some(r4.join("a/run.sh"))
        );
        assert_eq!(
            join_raw_index_path_in_worktree(&r4, b"a/./run.sh"),
            Some(r4.join("a/run.sh"))
        );
        assert_eq!(
            join_raw_index_path_in_worktree(&r4, b"run.sh/"),
            Some(r4.join("run.sh"))
        );
        assert_eq!(join_raw_index_path_in_worktree(&r4, b"../escape"), None);

        // 5. Finding 5 (P0): `gitdir: sym/../clean_gd` where physical target `<repo>/real/clean_gd`
        //    is clean while lexical target `<repo>/clean_gd/config` is a FIFO must fail closed!
        let r5 = temp.path().join("r18_f5_lexical_gitfile");
        std::fs::create_dir_all(r5.join("real/nested")).unwrap();
        std::os::unix::fs::symlink("real/nested", r5.join("sym")).unwrap();
        std::fs::create_dir_all(r5.join("real/clean_gd/objects")).unwrap();
        std::fs::create_dir_all(r5.join("real/clean_gd/refs")).unwrap();
        std::fs::write(r5.join("real/clean_gd/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(r5.join("real/clean_gd/config"), "[core]\n\tbare = false\n").unwrap();
        std::fs::create_dir_all(r5.join("clean_gd")).unwrap();
        mkfifo(&r5.join("clean_gd/config"));
        std::fs::write(r5.join(".git"), "gitdir: sym/../clean_gd\n").unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r5)),
                Err(TigError::Security(_))
            ),
            "R18 F5: gitdir: sym/../clean_gd with lexical clean_gd/config FIFO must fail closed"
        );

        // 6. Finding 6 (P0): Uppercase `.GIT` directory containing `.git/HEAD` FIFO AND symlink
        //    named `.git` pointing to a dir with decoy `.git/` + bare `config` FIFO.
        let r6a = temp.path().join("r18_f6a_upper_git_parent/.GIT");
        std::fs::create_dir_all(r6a.join(".git/objects")).unwrap();
        std::fs::create_dir_all(r6a.join(".git/refs")).unwrap();
        mkfifo(&r6a.join(".git/HEAD"));
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r6a)),
                Err(TigError::Security(_))
            ),
            "R18 F6a: <parent>/.GIT/.git/HEAD FIFO must fail closed in discover_repository"
        );

        let r6c_root = temp.path().join("r18_f6c_symlink_dot_git");
        let r6c_target = r6c_root.join("not_dot_git");
        std::fs::create_dir_all(r6c_target.join("objects")).unwrap();
        std::fs::create_dir_all(r6c_target.join("refs")).unwrap();
        std::fs::write(r6c_target.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        mkfifo(&r6c_target.join("config"));
        std::fs::create_dir_all(r6c_target.join(".git/objects")).unwrap();
        std::fs::create_dir_all(r6c_target.join(".git/refs")).unwrap();
        std::fs::write(r6c_target.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let r6c_link = r6c_root.join("link_holder/.git");
        std::fs::create_dir_all(r6c_link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&r6c_target, &r6c_link).unwrap();
        assert!(
            matches!(
                verify_discovery_metadata_nonblocking(&r6c_link),
                Err(TigError::Security(_))
            ),
            "R18 F6c: symlink named .git pointing to decoy .git + bare config FIFO must fail closed"
        );

        // 7. P2 benign large-submodule regression: a 10 MiB `index` inside `.git/modules/sub/`
        //    must NOT be falsely rejected by the 8 MiB config cap.
        let r_p2 = temp.path().join("r18_p2_large_mod_index");
        std::fs::create_dir_all(&r_p2).unwrap();
        run_git(&r_p2, &["init", "--ref-format=files"]);
        let mod_gd = r_p2.join(".git/modules/bigsub");
        std::fs::create_dir_all(mod_gd.join("objects/pack")).unwrap();
        std::fs::create_dir_all(mod_gd.join("refs/heads")).unwrap();
        std::fs::write(mod_gd.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            mod_gd.join("config"),
            "[core]\n\trepositoryformatversion = 0\n",
        )
        .unwrap();
        // Sparse 10 MiB index file (zero disk cost on tmpfs/ext4, `meta.len() == 10 MiB > 8 MiB`).
        let idx_file = std::fs::File::create(mod_gd.join("index")).unwrap();
        idx_file.set_len(10 * 1024 * 1024).unwrap();
        assert!(
            verify_modules_dir_nonblocking(&r_p2.join(".git"), &r_p2.join(".git")).is_ok(),
            "R18 P2: benign 10 MiB .git/modules/bigsub/index must be allowed (256 MiB cap)"
        );
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::similar_names)]
    fn test_round19_noncanonical_index_mode_dot_git_index_and_diff_gitattributes() {
        let temp = tempfile::tempdir().unwrap();
        let mkfifo = |p: &Path| {
            let status = std::process::Command::new("mkfifo")
                .arg(p)
                .status()
                .expect("mkfifo");
            assert!(status.success(), "mkfifo failed for {}", p.display());
        };
        let run_git = |cwd: &Path, args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .current_dir(cwd)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Alice Developer")
                .env("GIT_AUTHOR_EMAIL", "alice@example.com")
                .env("GIT_COMMITTER_NAME", "Alice Developer")
                .env("GIT_COMMITTER_EMAIL", "alice@example.com")
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let write_v2_index =
            |index_path: &Path, mode: u32, oid_bytes: [u8; 20], rel_path: &[u8]| {
                let mut buf = Vec::new();
                buf.extend_from_slice(b"DIRC");
                buf.extend_from_slice(&2u32.to_be_bytes()); // version 2
                buf.extend_from_slice(&1u32.to_be_bytes()); // 1 entry
                // 10 x u32 stat/meta fields: ctime_s, ctime_ns, mtime_s, mtime_ns, dev, ino, mode, uid, gid, size
                for _ in 0..6 {
                    buf.extend_from_slice(&0u32.to_be_bytes());
                }
                buf.extend_from_slice(&mode.to_be_bytes());
                for _ in 0..3 {
                    buf.extend_from_slice(&0u32.to_be_bytes());
                }
                buf.extend_from_slice(&oid_bytes);
                let flags = (rel_path.len().min(0x0FFF)) as u16;
                buf.extend_from_slice(&flags.to_be_bytes());
                buf.extend_from_slice(rel_path);
                buf.push(0);
                let entry_len = 62 + rel_path.len() + 1;
                let pad = (8 - (entry_len % 8)) % 8;
                buf.extend(std::iter::repeat_n(0u8, pad));
                let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
                hasher.update(&buf);
                let digest = hasher.try_finalize().unwrap();
                buf.extend_from_slice(digest.as_bytes());
                std::fs::write(index_path, &buf).unwrap();
            };

        // 1. P0-1 Variant A & B: Non-canonical `.git/index` mode (`0o100000`) targeting a FIFO
        //    or symlink to `/dev/zero` must fail closed immediately in `load_status`.
        let r1 = temp.path().join("r19_p0_1_noncanonical_mode");
        std::fs::create_dir_all(&r1).unwrap();
        run_git(&r1, &["init", "--ref-format=files"]);
        let blob_hex = run_git(&r1, &["hash-object", "-w", "/dev/null"]);
        let blob_oid = gix::ObjectId::from_hex(blob_hex.as_bytes()).unwrap();
        let mut oid20 = [0u8; 20];
        oid20.copy_from_slice(blob_oid.as_bytes());
        write_v2_index(&r1.join(".git/index"), 0o100_000, oid20, b"trap");
        mkfifo(&r1.join("trap"));
        let eng_r1 = crate::engine::GitEngine::open(Some(&r1)).unwrap();
        assert!(
            matches!(
                eng_r1.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R19 P0-1a: non-canonical mode 0o100000 FIFO must fail closed in load_status"
        );
        std::fs::remove_file(r1.join("trap")).unwrap();
        std::os::unix::fs::symlink("/dev/zero", r1.join("trap")).unwrap();
        assert!(
            matches!(
                eng_r1.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R19 P0-1b: non-canonical mode 0o100000 symlink->/dev/zero must fail closed in load_status"
        );

        // 2. P0-2: Crafted canonical `Mode::FILE` index entry traversing `.git/foo` must fail
        //    closed in `load_status` AND `.git/.gitattributes` FIFO must fail closed in `discover_repository`.
        let r2 = temp.path().join("r19_p0_2_dot_git_index_entry");
        std::fs::create_dir_all(&r2).unwrap();
        run_git(&r2, &["init", "--ref-format=files"]);
        let b2_hex = run_git(&r2, &["hash-object", "-w", "/dev/null"]);
        let b2_oid = gix::ObjectId::from_hex(b2_hex.as_bytes()).unwrap();
        let mut oid2 = [0u8; 20];
        oid2.copy_from_slice(b2_oid.as_bytes());
        std::fs::write(r2.join(".git/foo"), "").unwrap();
        write_v2_index(&r2.join(".git/index"), 0o100_644, oid2, b".git/foo");
        let eng_r2 = crate::engine::GitEngine::open(Some(&r2)).unwrap();
        assert!(
            matches!(
                eng_r2.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R19 P0-2a: index entry traversing .git/foo must fail closed in load_status"
        );
        mkfifo(&r2.join(".git/.gitattributes"));
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r2)),
                Err(TigError::Security(_))
            ),
            "R19 P0-2b: .git/.gitattributes FIFO must fail closed in discover_repository"
        );

        // 3. P0-3 Variants A, B, C: `compute_commit_diff` with FIFO at `<wt>/.gitattributes`,
        //    FIFO at `<wt>/sub/.gitattributes`, and historical path whose parent became a symlink
        //    pointing to a directory containing a `.gitattributes` FIFO.
        let r3 = temp.path().join("r19_p0_3_diff_gitattributes");
        std::fs::create_dir_all(r3.join("sub")).unwrap();
        std::fs::create_dir_all(r3.join("sym")).unwrap();
        run_git(&r3, &["init", "--ref-format=files"]);
        std::fs::write(r3.join("sub/a.txt"), "hello\n").unwrap();
        std::fs::write(r3.join("sym/b.txt"), "world\n").unwrap();
        run_git(&r3, &["add", "sub/a.txt", "sym/b.txt"]);
        run_git(&r3, &["commit", "-m", "initial"]);
        let head_hex = run_git(&r3, &["rev-parse", "HEAD"]);
        let head_oid = gix::ObjectId::from_hex(head_hex.as_bytes()).unwrap();

        // Variant A: root `.gitattributes` FIFO
        mkfifo(&r3.join(".gitattributes"));
        let eng_r3 = crate::engine::GitEngine::open(Some(&r3)).unwrap();
        assert!(
            matches!(
                eng_r3.compute_commit_diff(head_oid),
                Err(TigError::Security(_))
            ),
            "R19 P0-3a: root .gitattributes FIFO must fail closed in compute_commit_diff"
        );
        std::fs::remove_file(r3.join(".gitattributes")).unwrap();

        // Variant B: nested `sub/.gitattributes` FIFO
        mkfifo(&r3.join("sub/.gitattributes"));
        assert!(
            matches!(
                eng_r3.compute_commit_diff(head_oid),
                Err(TigError::Security(_))
            ),
            "R19 P0-3b: sub/.gitattributes FIFO must fail closed in compute_commit_diff"
        );
        std::fs::remove_file(r3.join("sub/.gitattributes")).unwrap();

        // Variant C: historical path `sym/b.txt` where worktree `sym` is now a symlink to an
        // external dir with a `.gitattributes` FIFO -> must NOT hang and must cleanly diff via
        // `IdMapping`-only attributes!
        let ext_fifo_dir = temp.path().join("r19_ext_fifo_dir");
        std::fs::create_dir_all(&ext_fifo_dir).unwrap();
        mkfifo(&ext_fifo_dir.join(".gitattributes"));
        std::fs::remove_dir_all(r3.join("sym")).unwrap();
        std::os::unix::fs::symlink(&ext_fifo_dir, r3.join("sym")).unwrap();
        let diff_ok = eng_r3
            .compute_commit_diff(head_oid)
            .expect("R19 P0-3c: historical diff over symlinked worktree dir must succeed via IdMapping fallback");
        assert_eq!(diff_ok.files.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn test_round20_trailing_dot_and_chmod_0111_evasion() {
        use std::os::unix::fs::PermissionsExt as _;

        let temp = tempfile::tempdir().unwrap();
        let mkfifo = |p: &Path| {
            let status = std::process::Command::new("mkfifo")
                .arg(p)
                .status()
                .expect("mkfifo");
            assert!(status.success(), "mkfifo failed for {}", p.display());
        };
        let run_git = |cwd: &Path, args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .current_dir(cwd)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Alice Developer")
                .env("GIT_AUTHOR_EMAIL", "alice@example.com")
                .env("GIT_COMMITTER_NAME", "Alice Developer")
                .env("GIT_COMMITTER_EMAIL", "alice@example.com")
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        // 1. P0-1: Trailing `/.` and interior `/./` segments must return `UseIdMappingOnly` so
        //    `gix_fs::Stack` never pushes `<wd>/sub` and opens `<wd>/sub/.gitattributes` FIFO.
        let r1 = temp.path().join("r20_p0_1_trailing_dot");
        std::fs::create_dir_all(r1.join("sub")).unwrap();
        mkfifo(&r1.join("sub/.gitattributes"));
        let mut checked = std::collections::HashSet::new();
        assert_eq!(
            verify_worktree_gitattributes_for_path_cached(&r1, b"sub/.", &mut checked).unwrap(),
            WorktreeAttrSafety::UseIdMappingOnly,
            "R20 P0-1a: trailing `sub/.` must fall back to UseIdMappingOnly"
        );
        assert_eq!(
            verify_worktree_gitattributes_for_path_cached(&r1, b"sub/./a.txt", &mut checked)
                .unwrap(),
            WorktreeAttrSafety::UseIdMappingOnly,
            "R20 P0-1b: interior `sub/./a.txt` must fall back to UseIdMappingOnly"
        );

        // 2. P0-2: Execute-only (`chmod 0111`) worktree subdir hiding `.gitattributes` FIFO must
        //    fail closed in BOTH `load_status` AND `build_repo_config_sanitization`, while
        //    completely inaccessible (`chmod 0000`) subdirs remain safely skipped.
        let r2 = temp.path().join("r20_p0_2_chmod_0111_worktree");
        std::fs::create_dir_all(r2.join("d")).unwrap();
        run_git(&r2, &["init", "--ref-format=files"]);
        let eng_r2 = crate::engine::GitEngine::open(Some(&r2)).unwrap();
        mkfifo(&r2.join("d/.gitattributes"));
        std::fs::set_permissions(r2.join("d"), std::fs::Permissions::from_mode(0o111)).unwrap();
        let status_res = eng_r2.load_status(&tigrs_core::CancellationToken::none());
        let san_res = build_repo_config_sanitization(&r2);
        // Restore permissions before assertions so tempdir cleanup always succeeds.
        std::fs::set_permissions(r2.join("d"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            matches!(status_res, Err(TigError::Security(_))),
            "R20 P0-2a: chmod 0111 worktree dir must fail closed in load_status"
        );
        assert!(
            matches!(san_res, Err(TigError::Security(_))),
            "R20 P0-2b: chmod 0111 worktree dir must fail closed in build_repo_config_sanitization"
        );

        // Benign `chmod 0000` dir (neither readable nor searchable) must NOT false-positive.
        std::fs::remove_file(r2.join("d/.gitattributes")).unwrap();
        std::fs::set_permissions(r2.join("d"), std::fs::Permissions::from_mode(0o000)).unwrap();
        let zero_res = verify_worktree_status_files_nonblocking(&r2, None);
        std::fs::set_permissions(r2.join("d"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            zero_res.is_ok(),
            "R20 P0-2c: chmod 0000 non-searchable dir should not false-positive"
        );

        // 3. P0-3: Execute-only (`chmod 0111`) `.git/objects` hiding a loose-object FIFO must
        //    fail closed in `discover_repository` and `verify_objects_and_alternates_nonblocking`.
        let r3 = temp.path().join("r20_p0_3_chmod_0111_objects");
        std::fs::create_dir_all(&r3).unwrap();
        run_git(&r3, &["init", "--ref-format=files"]);
        std::fs::create_dir_all(r3.join(".git/objects/ab")).unwrap();
        mkfifo(&r3.join(".git/objects/ab/cdef0123456789abcdef0123456789abcdef01"));
        std::fs::set_permissions(
            r3.join(".git/objects"),
            std::fs::Permissions::from_mode(0o111),
        )
        .unwrap();
        let disc_res = crate::discovery::discover_repository(Some(&r3));
        std::fs::set_permissions(
            r3.join(".git/objects"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert!(
            matches!(disc_res, Err(TigError::Security(_))),
            "R20 P0-3: chmod 0111 .git/objects must fail closed in discover_repository"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_round21_refs_logs_index_traversal_and_gitignore_fifo() {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = tempfile::TempDir::new().unwrap();

        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(dir)
                .output()
                .expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let mkfifo = |path: &Path| {
            let st = std::process::Command::new("mkfifo")
                .arg(path)
                .status()
                .expect("mkfifo");
            assert!(st.success(), "mkfifo failed at {}", path.display());
        };
        let write_crafted_v2_index = |index_path: &Path, entry_path: &[u8]| {
            let mut buf = Vec::new();
            buf.extend_from_slice(b"DIRC");
            buf.extend_from_slice(&2u32.to_be_bytes());
            buf.extend_from_slice(&1u32.to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes()); // ctime_s
            buf.extend_from_slice(&0u32.to_be_bytes()); // ctime_ns
            buf.extend_from_slice(&0u32.to_be_bytes()); // mtime_s
            buf.extend_from_slice(&0u32.to_be_bytes()); // mtime_ns
            buf.extend_from_slice(&0u32.to_be_bytes()); // dev
            buf.extend_from_slice(&0u32.to_be_bytes()); // ino
            buf.extend_from_slice(&0o100_644u32.to_be_bytes()); // mode
            buf.extend_from_slice(&0u32.to_be_bytes()); // uid
            buf.extend_from_slice(&0u32.to_be_bytes()); // gid
            buf.extend_from_slice(&5u32.to_be_bytes()); // size
            buf.extend_from_slice(&[0x11u8; 20]); // sha1
            let flags = (entry_path.len().min(0x0fff)) as u16;
            buf.extend_from_slice(&flags.to_be_bytes());
            buf.extend_from_slice(entry_path);
            let entry_len = 62 + entry_path.len();
            let pad = 8 - (entry_len % 8);
            buf.extend(std::iter::repeat_n(0u8, pad));
            // Compute SHA-1 trailing checksum via gix::hash::hasher
            let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
            hasher.update(&buf);
            let digest = hasher.try_finalize().unwrap();
            buf.extend_from_slice(digest.as_bytes());
            std::fs::write(index_path, buf).unwrap();
        };

        // 1. P0-1: Unvalidated `.git/refs/**` and `.git/logs/**` FIFOs + `chmod 0111` refs dir.
        let r1 = temp.path().join("r21_p0_1_refs_logs");
        std::fs::create_dir_all(&r1).unwrap();
        run_git(
            &r1,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(r1.join("a.txt"), "hello\n").unwrap();
        run_git(&r1, &["add", "a.txt"]);
        run_git(
            &r1,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );
        let eng1 = crate::engine::GitEngine::open(Some(&r1)).unwrap();

        // Plant non-HEAD loose ref FIFO after open:
        let trap_ref = r1.join(".git/refs/heads/trap");
        mkfifo(&trap_ref);
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r1)),
                Err(TigError::Security(_))
            ),
            "R21 P0-1a: loose ref FIFO must fail closed in discover_repository"
        );
        assert!(
            matches!(eng1.list_refs(), Err(TigError::Security(_))),
            "R21 P0-1b: loose ref FIFO must fail closed in list_refs"
        );
        assert!(
            matches!(eng1.resolve_revision("trap"), Err(TigError::Security(_))),
            "R21 P0-1c: loose ref FIFO must fail closed in resolve_revision"
        );
        std::fs::remove_file(&trap_ref).unwrap();

        // Plant `.git/logs/HEAD` FIFO after open:
        let log_head = r1.join(".git/logs/HEAD");
        let saved_log = std::fs::read(&log_head).unwrap();
        std::fs::remove_file(&log_head).unwrap();
        mkfifo(&log_head);
        assert!(
            matches!(eng1.read_reflog("HEAD"), Err(TigError::Security(_))),
            "R21 P0-1d: .git/logs/HEAD FIFO must fail closed in read_reflog"
        );
        std::fs::remove_file(&log_head).unwrap();
        std::fs::write(&log_head, saved_log).unwrap();

        // Plant `.git/refs/stash` FIFO after open:
        let stash_ref = r1.join(".git/refs/stash");
        mkfifo(&stash_ref);
        assert!(
            matches!(eng1.list_stashes(), Err(TigError::Security(_))),
            "R21 P0-1e: .git/refs/stash FIFO must fail closed in list_stashes"
        );
        std::fs::remove_file(&stash_ref).unwrap();

        // Plant `chmod 0111` `.git/refs/heads` hiding a FIFO:
        mkfifo(&trap_ref);
        std::fs::set_permissions(
            r1.join(".git/refs/heads"),
            std::fs::Permissions::from_mode(0o111),
        )
        .unwrap();
        let rev_res = eng1.resolve_revision("trap");
        let disc_res = crate::discovery::discover_repository(Some(&r1));
        std::fs::set_permissions(
            r1.join(".git/refs/heads"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::remove_file(&trap_ref).unwrap();
        assert!(
            matches!(rev_res, Err(TigError::Security(_))),
            "R21 P0-1f: chmod 0111 .git/refs/heads must fail closed in resolve_revision"
        );
        assert!(
            matches!(disc_res, Err(TigError::Security(_))),
            "R21 P0-1g: chmod 0111 .git/refs/heads must fail closed in discover_repository"
        );

        // 2. P1-1: Crafted `.git/index` traversal (`../secret.txt`) and absolute path (`/etc/passwd`)
        //    must be rejected in both `files` and `reftable` repos across `load_status`,
        //    `compute_status_section_diff`, and `build_repo_config_sanitization`.
        std::fs::write(temp.path().join("outside_secret.txt"), "TOP_SECRET\n").unwrap();
        for (name, ref_fmt, evil_entry) in [
            (
                "r21_p1_1_files_parent",
                "files",
                &b"../outside_secret.txt"[..],
            ),
            ("r21_p1_1_files_abs", "files", &b"/etc/passwd"[..]),
            (
                "r21_p1_1_reftable_parent",
                "reftable",
                &b"../outside_secret.txt"[..],
            ),
        ] {
            let repo_dir = temp.path().join(name);
            std::fs::create_dir_all(&repo_dir).unwrap();
            run_git(
                &repo_dir,
                &[
                    "init",
                    &format!("--ref-format={ref_fmt}"),
                    "--initial-branch=main",
                ],
            );
            let eng = crate::engine::GitEngine::open(Some(&repo_dir)).unwrap();
            write_crafted_v2_index(&repo_dir.join(".git/index"), evil_entry);
            assert!(
                matches!(
                    eng.load_status(&tigrs_core::CancellationToken::none()),
                    Err(TigError::Security(_))
                ),
                "R21 P1-1 ({name}): crafted index must fail closed in load_status"
            );
            assert!(
                matches!(
                    eng.compute_status_section_diff(crate::status::StatusSection::Unstaged, &[]),
                    Err(TigError::Security(_))
                ),
                "R21 P1-1 ({name}): crafted index must fail closed in compute_status_section_diff"
            );
            assert!(
                matches!(
                    build_repo_config_sanitization(&repo_dir),
                    Err(TigError::Security(_))
                ),
                "R21 P1-1 ({name}): crafted index must fail closed in build_repo_config_sanitization"
            );
        }

        // 3. P1-2: Root & nested worktree `.gitignore` FIFOs must fail closed in
        //    `build_repo_config_sanitization`, `apply_untrusted_repo_env`, `stage_file`,
        //    and `discard_untracked_file`.
        let r3 = temp.path().join("r21_p1_2_gitignore_fifo");
        std::fs::create_dir_all(r3.join("sub")).unwrap();
        run_git(
            &r3,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(r3.join("sub/file.txt"), "ok\n").unwrap();
        let _eng3 = crate::engine::GitEngine::open(Some(&r3)).unwrap();
        mkfifo(&r3.join("sub/.gitignore"));
        assert!(
            matches!(
                build_repo_config_sanitization(&r3),
                Err(TigError::Security(_))
            ),
            "R21 P1-2a: nested .gitignore FIFO must fail closed in build_repo_config_sanitization"
        );
        let mut dummy_cmd = std::process::Command::new("true");
        assert!(
            matches!(
                apply_untrusted_repo_env(&mut dummy_cmd, &r3),
                Err(TigError::Security(_))
            ),
            "R21 P1-2b: nested .gitignore FIFO must fail closed in apply_untrusted_repo_env"
        );
        assert!(
            matches!(
                crate::stage::stage_file(&r3, "sub/file.txt", None),
                Err(TigError::Security(_))
            ),
            "R21 P1-2c: nested .gitignore FIFO must fail closed in stage_file"
        );
        assert!(
            matches!(
                crate::stage::discard_untracked_file(&r3, "sub/file.txt"),
                Err(TigError::Security(_))
            ),
            "R21 P1-2d: nested .gitignore FIFO must fail closed in discard_untracked_file"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_round22_symref_escape_ieot_differential_and_self_ref_sharedindex() {
        let temp = tempfile::TempDir::new().unwrap();
        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(dir)
                .output()
                .expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let mkfifo = |path: &Path| {
            let st = std::process::Command::new("mkfifo")
                .arg(path)
                .status()
                .expect("mkfifo");
            assert!(st.success(), "mkfifo failed at {}", path.display());
        };
        let append_index_entry = |buf: &mut Vec<u8>, entry_path: &[u8]| {
            buf.extend_from_slice(&0u32.to_be_bytes()); // ctime_s
            buf.extend_from_slice(&0u32.to_be_bytes()); // ctime_ns
            buf.extend_from_slice(&0u32.to_be_bytes()); // mtime_s
            buf.extend_from_slice(&0u32.to_be_bytes()); // mtime_ns
            buf.extend_from_slice(&0u32.to_be_bytes()); // dev
            buf.extend_from_slice(&0u32.to_be_bytes()); // ino
            buf.extend_from_slice(&0o100_644u32.to_be_bytes()); // mode
            buf.extend_from_slice(&0u32.to_be_bytes()); // uid
            buf.extend_from_slice(&0u32.to_be_bytes()); // gid
            buf.extend_from_slice(&5u32.to_be_bytes()); // size
            buf.extend_from_slice(&[0x22u8; 20]); // sha1
            let flags = (entry_path.len().min(0x0fff)) as u16;
            buf.extend_from_slice(&flags.to_be_bytes());
            buf.extend_from_slice(entry_path);
            let entry_len = 62 + entry_path.len();
            let pad = 8 - (entry_len % 8);
            buf.extend(std::iter::repeat_n(0u8, pad));
        };
        let sha1_of = |data: &[u8]| -> [u8; 20] {
            let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
            hasher.update(data);
            let d = hasher.try_finalize().unwrap();
            let mut out = [0u8; 20];
            out.copy_from_slice(d.as_bytes());
            out
        };

        // 1. P0-1: Loose-ref / stash symrefs pointing to unvalidated `.git/` subdirs, symlinked
        //    dirs (`.git/devlink -> /dev`), `.git/worktrees/<wt>/HEAD`, and DWIM `.git/tags/`.
        let r1 = temp.path().join("r22_p0_1_symrefs");
        std::fs::create_dir_all(&r1).unwrap();
        run_git(
            &r1,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(r1.join("a.txt"), "hello\n").unwrap();
        run_git(&r1, &["add", "a.txt"]);
        run_git(
            &r1,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );
        let eng1 = crate::engine::GitEngine::open(Some(&r1)).unwrap();

        // 1a. Symref into `.git/hooks/trap` FIFO
        let hooks_trap = r1.join(".git/hooks/trap");
        std::fs::create_dir_all(r1.join(".git/hooks")).unwrap();
        mkfifo(&hooks_trap);
        let ref_trap = r1.join(".git/refs/heads/trap");
        std::fs::write(&ref_trap, "ref: hooks/trap\n").unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r1)),
                Err(TigError::Security(_))
            ),
            "R22 P0-1a: symref to hooks/trap FIFO must fail closed in discover_repository"
        );
        assert!(
            matches!(eng1.list_refs(), Err(TigError::Security(_))),
            "R22 P0-1b: symref to hooks/trap FIFO must fail closed in list_refs"
        );
        assert!(
            matches!(eng1.resolve_revision("trap"), Err(TigError::Security(_))),
            "R22 P0-1c: symref to hooks/trap FIFO must fail closed in resolve_revision"
        );
        std::fs::remove_file(&ref_trap).unwrap();
        // Direct lookup of `hooks/trap` must also fail closed!
        assert!(
            matches!(
                eng1.resolve_revision("hooks/trap"),
                Err(TigError::Security(_))
            ),
            "R22 P0-1d: direct resolve_revision(hooks/trap) must fail closed"
        );
        std::fs::remove_file(&hooks_trap).unwrap();

        // 1b. Symref into `.git/devlink -> /dev` (`ref: devlink/zero`)
        let devlink = r1.join(".git/devlink");
        std::os::unix::fs::symlink("/dev", &devlink).unwrap();
        let stash_ref = r1.join(".git/refs/stash");
        std::fs::write(&stash_ref, "ref: devlink/zero\n").unwrap();
        assert!(
            matches!(eng1.list_stashes(), Err(TigError::Security(_))),
            "R22 P0-1e: stash symref to devlink/zero must fail closed in list_stashes"
        );
        std::fs::remove_file(&stash_ref).unwrap();
        assert!(
            matches!(
                eng1.resolve_revision("devlink/zero"),
                Err(TigError::Security(_))
            ),
            "R22 P0-1f: direct resolve_revision(devlink/zero) must fail closed"
        );
        std::fs::remove_file(&devlink).unwrap();

        // 1c. `.git/worktrees/evil/HEAD` FIFO (both via symref and direct `read_reflog`)
        let wt_evil = r1.join(".git/worktrees/evil");
        std::fs::create_dir_all(&wt_evil).unwrap();
        mkfifo(&wt_evil.join("HEAD"));
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r1)),
                Err(TigError::Security(_))
            ),
            "R22 P0-1g: .git/worktrees/evil/HEAD FIFO must fail closed in discover_repository"
        );
        assert!(
            matches!(
                eng1.read_reflog("worktrees/evil/HEAD"),
                Err(TigError::Security(_))
            ),
            "R22 P0-1h: .git/worktrees/evil/HEAD FIFO must fail closed in read_reflog"
        );
        std::fs::remove_dir_all(r1.join(".git/worktrees")).unwrap();

        // 1d. DWIM `.git/tags/dwim_trap` FIFO
        std::fs::create_dir_all(r1.join(".git/tags")).unwrap();
        mkfifo(&r1.join(".git/tags/dwim_trap"));
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r1)),
                Err(TigError::Security(_))
            ),
            "R22 P0-1i: .git/tags/dwim_trap FIFO must fail closed in discover_repository"
        );
        std::fs::remove_dir_all(r1.join(".git/tags")).unwrap();

        // 2. P0-2: Crafted v2 `.git/index` with `EOIE` + `IEOT` hiding Entry 0 (`../outside_secret.txt`)
        //    plus `[index] threads = 4` in `.git/config`, and OOB `IEOT` offset panic check.
        std::fs::write(temp.path().join("outside_secret.txt"), "TOP_SECRET\n").unwrap();
        let r2 = temp.path().join("r22_p0_2_ieot_bypass");
        std::fs::create_dir_all(&r2).unwrap();
        run_git(
            &r2,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(r2.join("a.txt"), "safe\n").unwrap();
        // Force multi-threaded config in untrusted repo `.git/config` — must be overridden by `index.threads=1`.
        run_git(&r2, &["config", "index.threads", "4"]);
        let eng2 = crate::engine::GitEngine::open(Some(&r2)).unwrap();

        let build_ieot_index = |ieot_offset: u32, hide_entry0: bool| -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(b"DIRC");
            buf.extend_from_slice(&2u32.to_be_bytes());
            buf.extend_from_slice(&2u32.to_be_bytes()); // num_entries = 2
            append_index_entry(
                &mut buf,
                if hide_entry0 {
                    b"../outside_secret.txt"
                } else {
                    b"a.txt"
                },
            );
            let off1 = buf.len() as u32;
            append_index_entry(&mut buf, b"b.txt");

            let ext_start = buf.len() as u32;
            // IEOT extension: version=1 (4B) + 1 chunk (offset: 4B, count: 4B)
            let mut ieot_payload = Vec::new();
            ieot_payload.extend_from_slice(&1u32.to_be_bytes());
            ieot_payload
                .extend_from_slice(&if hide_entry0 { off1 } else { ieot_offset }.to_be_bytes());
            ieot_payload.extend_from_slice(&1u32.to_be_bytes());
            let mut ext_buf = Vec::new();
            ext_buf.extend_from_slice(b"IEOT");
            ext_buf.extend_from_slice(&(ieot_payload.len() as u32).to_be_bytes());
            ext_buf.extend_from_slice(&ieot_payload);
            let ext_hash = sha1_of(&ext_buf);
            buf.extend_from_slice(&ext_buf);

            // EOIE extension: offset (4B) + sha1(preceding extensions) (20B)
            buf.extend_from_slice(b"EOIE");
            buf.extend_from_slice(&24u32.to_be_bytes());
            buf.extend_from_slice(&ext_start.to_be_bytes());
            buf.extend_from_slice(&ext_hash);

            let trailer = sha1_of(&buf);
            buf.extend_from_slice(&trailer);
            buf
        };

        // 2a. Hidden Entry 0 (`../outside_secret.txt`) must NOT be skipped by `IEOT`!
        std::fs::write(r2.join(".git/index"), build_ieot_index(0, true)).unwrap();
        assert!(
            matches!(
                eng2.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R22 P0-2a: EOIE+IEOT must not hide ../outside_secret.txt from load_status"
        );
        assert!(
            matches!(
                eng2.compute_status_section_diff(crate::status::StatusSection::Unstaged, &[]),
                Err(TigError::Security(_))
            ),
            "R22 P0-2b: EOIE+IEOT must not hide ../outside_secret.txt from compute_status_section_diff"
        );
        assert!(
            matches!(
                build_repo_config_sanitization(&r2),
                Err(TigError::Security(_))
            ),
            "R22 P0-2c: EOIE+IEOT must not hide ../outside_secret.txt from build_repo_config_sanitization"
        );

        // 2b. OOB `IEOT` offset (`0x00FF_FFFF`) must NOT panic!
        std::fs::write(r2.join(".git/index"), build_ieot_index(0x00FF_FFFF, false)).unwrap();
        assert!(
            eng2.load_status(&tigrs_core::CancellationToken::none())
                .is_ok(),
            "R22 P0-2d: OOB IEOT offset must not panic when index.threads=1"
        );

        // 3. P1-1: Self-referential split-index `sharedindex.*` must fail closed cleanly (no stack overflow!).
        let r3 = temp.path().join("r22_p1_1_self_ref_sharedindex");
        std::fs::create_dir_all(&r3).unwrap();
        run_git(
            &r3,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        let eng3 = crate::engine::GitEngine::open(Some(&r3)).unwrap();

        let target_oid = [0x11u8; 20];
        let target_hex = "1111111111111111111111111111111111111111";
        let build_link_index = |null_trailer: bool| -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(b"DIRC");
            buf.extend_from_slice(&2u32.to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes());
            buf.extend_from_slice(b"link");
            buf.extend_from_slice(&20u32.to_be_bytes());
            buf.extend_from_slice(&target_oid);
            if null_trailer {
                buf.extend_from_slice(&[0u8; 20]);
            } else {
                let trailer = sha1_of(&buf);
                buf.extend_from_slice(&trailer);
            }
            buf
        };
        std::fs::write(r3.join(".git/index"), build_link_index(false)).unwrap();
        std::fs::write(
            r3.join(format!(".git/sharedindex.{target_hex}")),
            build_link_index(true),
        )
        .unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r3)),
                Err(TigError::Security(_))
            ),
            "R22 P1-1a: self-referential null-checksum sharedindex must fail closed in discover_repository"
        );
        assert!(
            matches!(
                eng3.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R22 P1-1b: self-referential sharedindex must fail closed in load_status"
        );
        assert!(
            matches!(
                build_repo_config_sanitization(&r3),
                Err(TigError::Security(_))
            ),
            "R22 P1-1c: self-referential sharedindex must fail closed in build_repo_config_sanitization"
        );

        // Also verify a valid-checksum `sharedindex.<sha1>` containing a nested `link` extension fails closed!
        let valid_nested_shared = build_link_index(false);
        let valid_sha_hex = gix::ObjectId::from_bytes_or_panic(
            &valid_nested_shared[valid_nested_shared.len() - 20..],
        )
        .to_hex()
        .to_string();
        let valid_shared_path = r3.join(format!(".git/sharedindex.{valid_sha_hex}"));
        std::fs::write(&valid_shared_path, &valid_nested_shared).unwrap();
        assert!(
            verify_index_binary_nonblocking(&valid_shared_path, true).is_err(),
            "R22 P1-1d: valid-checksum sharedindex with nested link extension must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_round23_reverse_ieot_cr_symref_revspec_and_index_ext_bombs() {
        let temp = tempfile::TempDir::new().unwrap();
        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(dir)
                .output()
                .expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let mkfifo = |path: &Path| {
            let st = std::process::Command::new("mkfifo")
                .arg(path)
                .status()
                .expect("mkfifo");
            assert!(st.success(), "mkfifo failed at {}", path.display());
        };
        let sha1_of = |data: &[u8]| -> [u8; 20] {
            let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
            hasher.update(data);
            let d = hasher.try_finalize().unwrap();
            let mut out = [0u8; 20];
            out.copy_from_slice(d.as_bytes());
            out
        };
        let append_v2_entry = |buf: &mut Vec<u8>, entry_path: &[u8], oid: &[u8; 20]| {
            buf.extend_from_slice(&0u32.to_be_bytes()); // ctime_s
            buf.extend_from_slice(&0u32.to_be_bytes()); // ctime_ns
            buf.extend_from_slice(&0u32.to_be_bytes()); // mtime_s
            buf.extend_from_slice(&0u32.to_be_bytes()); // mtime_ns
            buf.extend_from_slice(&0u32.to_be_bytes()); // dev
            buf.extend_from_slice(&0u32.to_be_bytes()); // ino
            buf.extend_from_slice(&0o100_644u32.to_be_bytes()); // mode
            buf.extend_from_slice(&0u32.to_be_bytes()); // uid
            buf.extend_from_slice(&0u32.to_be_bytes()); // gid
            buf.extend_from_slice(&5u32.to_be_bytes()); // size
            buf.extend_from_slice(oid);
            let flags = (entry_path.len().min(0x0fff)) as u16;
            buf.extend_from_slice(&flags.to_be_bytes());
            buf.extend_from_slice(entry_path);
            let entry_len = 62 + entry_path.len();
            let pad = 8 - (entry_len % 8);
            buf.extend(std::iter::repeat_n(0u8, pad));
        };

        // 1. P0-1: Reverse `EOIE` + `IEOT` parser differential (`gix` single-threaded vs C `git`
        //    multi-threaded) hiding `../outside_secret.txt` inside an `XXXX` extension.
        std::fs::write(temp.path().join("outside_secret.txt"), "TOP_SECRET_R23\n").unwrap();
        let r1 = temp.path().join("r23_p0_1_reverse_ieot");
        std::fs::create_dir_all(&r1).unwrap();
        run_git(
            &r1,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(r1.join("a.txt"), "benign\n").unwrap();
        run_git(&r1, &["add", "a.txt"]);
        run_git(
            &r1,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );
        run_git(&r1, &["config", "index.threads", "4"]);
        let eng1 = crate::engine::GitEngine::open(Some(&r1)).unwrap();

        // Get blob OID for `a.txt` so `git diff` can hash/diff cleanly.
        let blob_hex = String::from_utf8(
            std::process::Command::new("git")
                .args(["rev-parse", "HEAD:a.txt"])
                .current_dir(&r1)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        let blob_oid = gix::ObjectId::from_hex(blob_hex.trim().as_bytes()).unwrap();
        let mut oid_arr = [0u8; 20];
        oid_arr.copy_from_slice(blob_oid.as_bytes());

        let mut rev_idx = Vec::new();
        rev_idx.extend_from_slice(b"DIRC");
        rev_idx.extend_from_slice(&2u32.to_be_bytes());
        rev_idx.extend_from_slice(&1u32.to_be_bytes());
        append_v2_entry(&mut rev_idx, b"a.txt", &oid_arr);
        let ext_start = rev_idx.len() as u32;

        let mut xxxx_payload = Vec::new();
        append_v2_entry(&mut xxxx_payload, b"../outside_secret.txt", &oid_arr);
        let mut ext_buf = Vec::new();
        ext_buf.extend_from_slice(b"XXXX");
        ext_buf.extend_from_slice(&(xxxx_payload.len() as u32).to_be_bytes());
        ext_buf.extend_from_slice(&xxxx_payload);
        let ieot_payload = {
            let mut p = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&(ext_start + 8).to_be_bytes());
            p.extend_from_slice(&1u32.to_be_bytes());
            p
        };
        ext_buf.extend_from_slice(b"IEOT");
        ext_buf.extend_from_slice(&(ieot_payload.len() as u32).to_be_bytes());
        ext_buf.extend_from_slice(&ieot_payload);
        let ext_hash = sha1_of(&ext_buf);
        rev_idx.extend_from_slice(&ext_buf);
        rev_idx.extend_from_slice(b"EOIE");
        rev_idx.extend_from_slice(&24u32.to_be_bytes());
        rev_idx.extend_from_slice(&ext_start.to_be_bytes());
        rev_idx.extend_from_slice(&ext_hash);
        let trailer = sha1_of(&rev_idx);
        rev_idx.extend_from_slice(&trailer);
        std::fs::write(r1.join(".git/index"), &rev_idx).unwrap();

        let plan = build_repo_config_sanitization(&r1).expect("plan");
        assert!(
            plan.env_config_pairs.contains(&(
                std::ffi::OsString::from("index.threads"),
                std::ffi::OsString::from("1")
            )),
            "R23 P0-1a: safe_git_command must pin index.threads=1"
        );
        let diff = eng1
            .compute_status_section_diff(crate::status::StatusSection::Unstaged, &[])
            .expect("unstaged diff");
        let leaked = diff.files.iter().any(|f| {
            f.path.contains("outside_secret")
                || f.hunks
                    .iter()
                    .any(|h| h.lines.iter().any(|l| l.content.contains("TOP_SECRET_R23")))
        });
        assert!(
            !leaked,
            "R23 P0-1b: reverse EOIE+IEOT must never exfiltrate ../outside_secret.txt"
        );

        // 2. P0-2 & P0-3: `\r` symref truncation, `^<ref>`, `@{-1}` via logs/HEAD, and `@{u}` via config.
        let r2 = temp.path().join("r23_p0_2_3_symref_and_revspecs");
        std::fs::create_dir_all(&r2).unwrap();
        run_git(
            &r2,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(r2.join("a.txt"), "ok\n").unwrap();
        run_git(&r2, &["add", "a.txt"]);
        run_git(
            &r2,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );
        let eng2 = crate::engine::GitEngine::open(Some(&r2)).unwrap();

        // 2a. Interior `\r` symref into `.git/worktrees/evil/hooks/trap` FIFO
        std::fs::create_dir_all(r2.join(".git/worktrees/evil/hooks")).unwrap();
        let wt_hook_fifo = r2.join(".git/worktrees/evil/hooks/trap");
        mkfifo(&wt_hook_fifo);
        let cr_ref = r2.join(".git/refs/heads/cr_trap");
        std::fs::write(&cr_ref, b"ref: worktrees/evil/hooks/trap\rx\n").unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r2)),
                Err(TigError::Security(_))
            ),
            "R23 P0-2a: CR-truncated symref to FIFO must fail closed in discover_repository"
        );
        assert!(
            matches!(eng2.resolve_revision("cr_trap"), Err(TigError::Security(_))),
            "R23 P0-2b: CR-truncated symref to FIFO must fail closed in resolve_revision"
        );
        std::fs::remove_file(&cr_ref).unwrap();

        // 2b. `^`-prefixed exclusion specs in `resolve_revision` and `read_reflog`
        std::fs::create_dir_all(r2.join(".git/hooks")).unwrap();
        let hook_fifo = r2.join(".git/hooks/trap");
        mkfifo(&hook_fifo);
        assert!(
            matches!(
                eng2.resolve_revision("^worktrees/evil/hooks/trap"),
                Err(TigError::Security(_))
            ),
            "R23 P0-3a: ^-prefixed refspec must fail closed in resolve_revision"
        );
        assert!(
            matches!(eng2.read_reflog("^hooks/trap"), Err(TigError::Security(_))),
            "R23 P0-3b: ^-prefixed refspec must fail closed in read_reflog"
        );

        // 2c. `@{-1}` via `checkout: moving from hooks/trap to main` in `.git/logs/HEAD`
        let log_head = r2.join(".git/logs/HEAD");
        let orig_log = std::fs::read(&log_head).unwrap();
        let mut poisoned_log = orig_log.clone();
        poisoned_log.extend_from_slice(
            b"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 Alice Developer <alice@example.com> 1700000000 +0000\tcheckout: moving from hooks/trap to main\n",
        );
        std::fs::write(&log_head, &poisoned_log).unwrap();
        assert!(
            matches!(eng2.resolve_revision("@{-1}"), Err(TigError::Security(_))),
            "R23 P0-3c: @{{-1}} pointing to FIFO via logs/HEAD must fail closed in resolve_revision"
        );
        assert!(
            matches!(eng2.read_reflog("@{-1}"), Err(TigError::Security(_))),
            "R23 P0-3d: @{{-1}} pointing to FIFO via logs/HEAD must fail closed in read_reflog"
        );
        std::fs::write(&log_head, &orig_log).unwrap();

        // 2d. `main@{u}` via `[branch "main"] remote = . ; merge = hooks/trap`
        run_git(&r2, &["config", "branch.main.remote", "."]);
        run_git(&r2, &["config", "branch.main.merge", "hooks/trap"]);
        assert!(
            matches!(eng2.read_reflog("main@{u}"), Err(TigError::Security(_))),
            "R23 P0-3e: main@{{u}} targeting FIFO via branch.main.merge must fail closed in read_reflog"
        );
        assert!(
            matches!(
                build_repo_config_sanitization(&r2),
                Err(TigError::Security(_))
            ),
            "R23 P0-3f: branch.main.merge targeting FIFO must fail closed in build_repo_config_sanitization"
        );

        // 3. P0-4 & P1-1: Deeply nested `TREE` & `UNTR` extensions + V4 delta-path OOM + `REUC` OOM.
        let r3 = temp.path().join("r23_p0_4_p1_1_index_bombs");
        std::fs::create_dir_all(&r3).unwrap();
        run_git(
            &r3,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        let eng3 = crate::engine::GitEngine::open(Some(&r3)).unwrap();

        let wrap_ext_index = |sig: &[u8; 4], payload: &[u8]| -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(b"DIRC");
            b.extend_from_slice(&2u32.to_be_bytes());
            b.extend_from_slice(&0u32.to_be_bytes());
            b.extend_from_slice(sig);
            b.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            b.extend_from_slice(payload);
            let tr = sha1_of(&b);
            b.extend_from_slice(&tr);
            b
        };

        // 3a. Deeply nested `TREE` extension (300 frames -> exceeds MAX_EXT_DEPTH = 256)
        let mut tree_payload = Vec::new();
        for _ in 0..300 {
            tree_payload.extend_from_slice(b"\0-1 1\n");
        }
        tree_payload.extend_from_slice(b"\0-1 0\n");
        let deep_tree_idx = wrap_ext_index(b"TREE", &tree_payload);
        let shared_hex =
            gix::ObjectId::from_bytes_or_panic(&deep_tree_idx[deep_tree_idx.len() - 20..])
                .to_hex()
                .to_string();
        let shared_tree_path = r3.join(format!(".git/sharedindex.{shared_hex}"));
        std::fs::write(&shared_tree_path, &deep_tree_idx).unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r3)),
                Err(TigError::Security(_))
            ),
            "R23 P0-4a: deeply nested TREE sharedindex must fail closed in discover_repository"
        );
        std::fs::remove_file(&shared_tree_path).unwrap();
        std::fs::write(r3.join(".git/index"), &deep_tree_idx).unwrap();
        assert!(
            matches!(
                eng3.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R23 P0-4b: deeply nested TREE .git/index must fail closed in load_status"
        );

        // 3b. Deeply nested `UNTR` extension (300 nested directory blocks)
        let mut untr_payload = Vec::new();
        untr_payload.push(0); // identifier_len = 0
        untr_payload.extend(std::iter::repeat_n(0u8, 36 + 36 + 4 + 20 + 20)); // stats + flags + oids
        untr_payload.push(0); // exclude_per_dir = ""
        // varint(301) = [(301 >> 7) - 1 | 0x80, 301 & 0x7f] = [0x81, 0x2d]
        untr_payload.extend_from_slice(&[0x81, 0x2d]);
        for _ in 0..300 {
            untr_payload.extend_from_slice(&[0x00, 0x01, 0x00]); // 0 untracked, 1 subdir, ""
        }
        untr_payload.extend_from_slice(&[0x00, 0x00, 0x00]); // leaf: 0 untracked, 0 subdirs, ""
        untr_payload.push(0); // trailing NUL
        let deep_untr_idx = wrap_ext_index(b"UNTR", &untr_payload);
        std::fs::write(r3.join(".git/index"), &deep_untr_idx).unwrap();
        assert!(
            matches!(
                eng3.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R23 P0-4c: deeply nested UNTR .git/index must fail closed in load_status"
        );

        // 3c. V4 quadratic delta-path OOM bomb (60 KiB Entry 0 + 2,500 delta entries -> ~150 MiB!)
        let mut v4_idx = Vec::new();
        v4_idx.extend_from_slice(b"DIRC");
        v4_idx.extend_from_slice(&4u32.to_be_bytes());
        v4_idx.extend_from_slice(&2_501u32.to_be_bytes());
        // Entry 0: 60 KiB path
        v4_idx.extend(std::iter::repeat_n(0u8, 40));
        v4_idx.extend_from_slice(&[0x33u8; 20]);
        v4_idx.extend_from_slice(&0x0fffu16.to_be_bytes());
        v4_idx.push(0); // strip_len = 0
        v4_idx.extend(std::iter::repeat_n(b'a', 60 * 1024));
        v4_idx.push(0);
        // 2,500 delta entries: strip_len = 0, suffix = "" (copies 60 KiB each = ~150 MiB total!)
        for _ in 0..2_500 {
            v4_idx.extend(std::iter::repeat_n(0u8, 40));
            v4_idx.extend_from_slice(&[0x33u8; 20]);
            v4_idx.extend_from_slice(&0x0fffu16.to_be_bytes());
            v4_idx.push(0); // strip_len = 0
            v4_idx.push(0); // empty suffix
        }
        let v4_trailer = sha1_of(&v4_idx);
        v4_idx.extend_from_slice(&v4_trailer);
        std::fs::write(r3.join(".git/index"), &v4_idx).unwrap();
        assert!(
            matches!(
                eng3.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R23 P1-1a: V4 quadratic delta-path OOM bomb must fail closed in load_status"
        );

        // 3d. `REUC` memory amplification bomb (~500,000 minimal 7-byte records = 3.5 MiB -> ~72 MiB > 64 MiB budget)
        let mut reuc_payload = Vec::with_capacity(500_000 * 7);
        for _ in 0..500_000 {
            reuc_payload.extend_from_slice(b"\x000\x000\x000\x00");
        }
        let reuc_idx = wrap_ext_index(b"REUC", &reuc_payload);
        std::fs::write(r3.join(".git/index"), &reuc_idx).unwrap();
        assert!(
            matches!(
                eng3.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R23 P1-1b: REUC amplification bomb must fail closed in load_status"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_round24_v4_entry0_0x0fff_colon_rev_reflog_tab_config_cap_and_at_ref() {
        let temp = tempfile::TempDir::new().unwrap();
        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(dir)
                .output()
                .expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let mkfifo = |path: &Path| {
            let st = std::process::Command::new("mkfifo")
                .arg(path)
                .status()
                .expect("mkfifo");
            assert!(st.success(), "mkfifo failed at {}", path.display());
        };
        let sha1_of = |data: &[u8]| -> [u8; 20] {
            let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
            hasher.update(data);
            let d = hasher.try_finalize().unwrap();
            let mut out = [0u8; 20];
            out.copy_from_slice(d.as_bytes());
            out
        };

        let r1 = temp.path().join("r24_index_checks");
        std::fs::create_dir_all(&r1).unwrap();
        run_git(
            &r1,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(r1.join("a.txt"), "ok\n").unwrap();
        run_git(&r1, &["add", "a.txt"]);
        run_git(
            &r1,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );
        let eng1 = crate::engine::GitEngine::open(Some(&r1)).unwrap();

        // 1. P0-1: V4 Entry 0 with `strip_len = 1` + deeply nested `TREE` extension must fail closed!
        let mut v4_bad_e0 = Vec::new();
        v4_bad_e0.extend_from_slice(b"DIRC");
        v4_bad_e0.extend_from_slice(&4u32.to_be_bytes());
        v4_bad_e0.extend_from_slice(&1u32.to_be_bytes());
        v4_bad_e0.extend(std::iter::repeat_n(0u8, 40));
        v4_bad_e0.extend_from_slice(&[0x33u8; 20]);
        v4_bad_e0.extend_from_slice(&5u16.to_be_bytes());
        v4_bad_e0.push(1); // non-zero strip_len = 1 on Entry 0!
        v4_bad_e0.extend_from_slice(b"a.txt\0");
        let mut tree_payload = Vec::new();
        for _ in 0..300 {
            tree_payload.extend_from_slice(b"\0-1 1\n");
        }
        tree_payload.extend_from_slice(b"\0-1 0\n");
        v4_bad_e0.extend_from_slice(b"TREE");
        v4_bad_e0.extend_from_slice(&(tree_payload.len() as u32).to_be_bytes());
        v4_bad_e0.extend_from_slice(&tree_payload);
        let tr1 = sha1_of(&v4_bad_e0);
        v4_bad_e0.extend_from_slice(&tr1);
        std::fs::write(r1.join(".git/index"), &v4_bad_e0).unwrap();
        assert!(
            matches!(
                eng1.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R24 P0-1: V4 Entry 0 non-zero strip_len must fail closed in load_status"
        );

        // 2. P0-3: `resolve_revision(":a.txt")` must also validate `.git/index`!
        assert!(
            matches!(eng1.resolve_revision(":a.txt"), Err(TigError::Security(_))),
            "R24 P0-3: resolve_revision(:a.txt) must fail closed on hostile .git/index"
        );

        // 3. P0-2: V2 `flags & 0x0fff == 0x0fff` entry must fail closed!
        let mut v2_0fff = Vec::new();
        v2_0fff.extend_from_slice(b"DIRC");
        v2_0fff.extend_from_slice(&2u32.to_be_bytes());
        v2_0fff.extend_from_slice(&1u32.to_be_bytes());
        v2_0fff.extend(std::iter::repeat_n(0u8, 40));
        v2_0fff.extend_from_slice(&[0x44u8; 20]);
        v2_0fff.extend_from_slice(&0x8fffu16.to_be_bytes()); // ASSUME_VALID | 0x0fff
        v2_0fff.extend(std::iter::repeat_n(b'a', 4098));
        v2_0fff.extend(std::iter::repeat_n(0u8, 8));
        let tr2 = sha1_of(&v2_0fff);
        v2_0fff.extend_from_slice(&tr2);
        std::fs::write(r1.join(".git/index"), &v2_0fff).unwrap();
        assert!(
            matches!(
                eng1.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R24 P0-2: V2 0x0fff entry must fail closed to prevent gix/git padding differential"
        );

        // 4. P0-4, P0-5, P1-1: `\t`-spoofed logs/HEAD, 4096+ config ref targets, wildcard refspecs,
        //    and ref names containing `@`.
        let r2 = temp.path().join("r24_ref_checks");
        std::fs::create_dir_all(&r2).unwrap();
        run_git(
            &r2,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(r2.join("a.txt"), "ok\n").unwrap();
        run_git(&r2, &["add", "a.txt"]);
        run_git(
            &r2,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );
        let eng2 = crate::engine::GitEngine::open(Some(&r2)).unwrap();
        std::fs::create_dir_all(r2.join(".git/hooks")).unwrap();
        mkfifo(&r2.join(".git/hooks/trap"));
        mkfifo(&r2.join(".git/hooks/xtrap"));
        mkfifo(&r2.join(".git/hooks/a@b"));

        // 4a. P0-4: Committer name spoofing `checkout: moving from main to x` before `\t`
        let log_head = r2.join(".git/logs/HEAD");
        let orig_log = std::fs::read(&log_head).unwrap();
        let mut spoof_log = orig_log.clone();
        spoof_log.extend_from_slice(
            b"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 checkout: moving from main to x <alice@example.com> 1700000000 +0000\tcheckout: moving from hooks/trap to main\n",
        );
        std::fs::write(&log_head, &spoof_log).unwrap();
        assert!(
            matches!(eng2.resolve_revision("@{-1}"), Err(TigError::Security(_))),
            "R24 P0-4: pre-tab committer spoof must not bypass @{{-1}} FIFO validation"
        );
        std::fs::write(&log_head, &orig_log).unwrap();

        // 4b. P1-1: Ref name containing `@` (`hooks/a@b^0` and `hooks/a@b@{0}`)
        assert!(
            matches!(
                eng2.resolve_revision("hooks/a@b^0"),
                Err(TigError::Security(_))
            ),
            "R24 P1-1a: ref name containing @ with ^0 must fail closed in resolve_revision"
        );
        assert!(
            matches!(eng2.read_reflog("hooks/a@b^0"), Err(TigError::Security(_))),
            "R24 P1-1b: ref name containing @ with ^0 must fail closed in read_reflog"
        );

        // 4c. P0-5a: 4,096+ duplicate benign merge lines + malicious last merge line
        let cfg_path = r2.join(".git/config");
        let orig_cfg = std::fs::read_to_string(&cfg_path).unwrap();
        let mut spam_cfg = orig_cfg.clone();
        spam_cfg.push_str("\n[branch \"main\"]\n\tremote = .\n");
        for _ in 0..4_100 {
            spam_cfg.push_str("\tmerge = refs/heads/main\n");
        }
        spam_cfg.push_str("\tmerge = hooks/trap\n");
        std::fs::write(&cfg_path, &spam_cfg).unwrap();
        assert!(
            matches!(eng2.read_reflog("main@{u}"), Err(TigError::Security(_))),
            "R24 P0-5a: 4100 benign merges + final FIFO merge must fail closed"
        );

        // 4d. P0-5b: Mid-component wildcard `hooks/x*` and bare wildcard `*`
        let mid_wc_cfg = format!(
            "{orig_cfg}\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/trap\n[remote \"origin\"]\n\tfetch = +refs/heads/*:hooks/x*\n"
        );
        std::fs::write(&cfg_path, &mid_wc_cfg).unwrap();
        assert!(
            matches!(
                build_repo_config_sanitization(&r2),
                Err(TigError::Security(_))
            ),
            "R24 P0-5b: mid-component wildcard hooks/x* with hooks/xtrap FIFO must fail closed"
        );

        let bare_wc_cfg = format!(
            "{orig_cfg}\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/hooks/trap\n[remote \"origin\"]\n\tfetch = +refs/heads/*:*\n"
        );
        std::fs::write(&cfg_path, &bare_wc_cfg).unwrap();
        assert!(
            matches!(
                build_repo_config_sanitization(&r2),
                Err(TigError::Security(_))
            ),
            "R24 P0-5c: bare root wildcard * refspec must fail closed"
        );
        std::fs::write(&cfg_path, &orig_cfg).unwrap();

        // 5. P2-2: TREE cumulative try_reserve bomb (250 nested nodes each declaring 1_300_000 children)
        let mut reserve_tree = Vec::new();
        for _ in 0..250 {
            reserve_tree.extend_from_slice(b"\0-1 1300000\n");
        }
        assert!(
            verify_index_tree_extension_iterative(&reserve_tree, 20).is_err(),
            "R24 P2-2: TREE cumulative reserve bomb must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_round25_v4_flags_varint_reflog_tab_branches_remotes_at_sep_and_include_dos() {
        let temp = tempfile::TempDir::new().unwrap();
        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(dir)
                .output()
                .expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let mkfifo = |path: &Path| {
            let st = std::process::Command::new("mkfifo")
                .arg(path)
                .status()
                .expect("mkfifo");
            assert!(st.success(), "mkfifo failed at {}", path.display());
        };
        let sha1_of = |data: &[u8]| -> [u8; 20] {
            let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
            hasher.update(data);
            let d = hasher.try_finalize().unwrap();
            let mut out = [0u8; 20];
            out.copy_from_slice(d.as_bytes());
            out
        };

        // 1. P0-1 & P1-1: Real V4 index succeeds (zero false positive), while V4 mismatched
        //    `flags & 0x0fff` and overflowing 2^64 varint both fail closed!
        let r1 = temp.path().join("r25_v4_index");
        std::fs::create_dir_all(r1.join("sub")).unwrap();
        run_git(
            &r1,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(r1.join("a.txt"), "hello\n").unwrap();
        std::fs::write(r1.join("sub/file.txt"), "world\n").unwrap();
        run_git(&r1, &["update-index", "--index-version", "4"]);
        run_git(&r1, &["add", "a.txt", "sub/file.txt"]);
        run_git(
            &r1,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "v4 init",
            ],
        );
        let eng1 = crate::engine::GitEngine::open(Some(&r1)).unwrap();
        assert!(
            eng1.load_status(&tigrs_core::CancellationToken::none())
                .is_ok(),
            "R25 P0-1a: genuine git V4 index must pass load_status without false positive"
        );

        // 1b. V4 entry with mismatched `flags & 0x0fff` (declares len 0, actual NUL path len 5)
        let mut v4_flags_mismatch = Vec::new();
        v4_flags_mismatch.extend_from_slice(b"DIRC");
        v4_flags_mismatch.extend_from_slice(&4u32.to_be_bytes());
        v4_flags_mismatch.extend_from_slice(&1u32.to_be_bytes());
        v4_flags_mismatch.extend(std::iter::repeat_n(0u8, 40));
        v4_flags_mismatch.extend_from_slice(&[0x11u8; 20]);
        v4_flags_mismatch.extend_from_slice(&0u16.to_be_bytes()); // flags=0 != len("a.txt")=5
        v4_flags_mismatch.push(0); // strip_len=0
        v4_flags_mismatch.extend_from_slice(b"a.txt\0");
        let tr = sha1_of(&v4_flags_mismatch);
        v4_flags_mismatch.extend_from_slice(&tr);
        std::fs::write(r1.join(".git/index"), &v4_flags_mismatch).unwrap();
        assert!(
            matches!(
                eng1.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R25 P0-1b: V4 mismatched flags & 0x0fff must fail closed"
        );

        // 1c. P1-1: 10-byte overflowing 2^64 varint `[0x80, 0xff*8, 0x00]` must NOT wrap to 0!
        let overflow_varint = [0x80u8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];
        assert!(
            decode_git_varint(&overflow_varint).is_none(),
            "R25 P1-1a: decode_git_varint must reject 2^64 overflow instead of wrapping to 0"
        );
        let mut v4_overflow = Vec::new();
        v4_overflow.extend_from_slice(b"DIRC");
        v4_overflow.extend_from_slice(&4u32.to_be_bytes());
        v4_overflow.extend_from_slice(&1u32.to_be_bytes());
        v4_overflow.extend(std::iter::repeat_n(0u8, 40));
        v4_overflow.extend_from_slice(&[0x11u8; 20]);
        v4_overflow.extend_from_slice(&5u16.to_be_bytes());
        v4_overflow.extend_from_slice(&overflow_varint);
        v4_overflow.extend_from_slice(b"a.txt\0");
        let tr2 = sha1_of(&v4_overflow);
        v4_overflow.extend_from_slice(&tr2);
        std::fs::write(r1.join(".git/index"), &v4_overflow).unwrap();
        assert!(
            matches!(
                eng1.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R25 P1-1b: V4 overflowing varint must fail closed in load_status"
        );

        // 2. P0-2, P0-3, P0-4: `\t` in committer name, `.git/branches/` FIFO, `.git/remotes/`
        //    `Pull:` refspec, and `gix-revision` `@` + `.`/`^`/`~`/`:` split.
        let r2 = temp.path().join("r25_refs_and_remotes");
        std::fs::create_dir_all(&r2).unwrap();
        run_git(
            &r2,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(r2.join("a.txt"), "ok\n").unwrap();
        run_git(&r2, &["add", "a.txt"]);
        run_git(
            &r2,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );
        let eng2 = crate::engine::GitEngine::open(Some(&r2)).unwrap();
        std::fs::create_dir_all(r2.join(".git/hooks")).unwrap();
        mkfifo(&r2.join(".git/hooks/trap"));
        mkfifo(&r2.join(".git/hooks/a@b"));

        // 2a. P0-2: `\t` inside committer name before real `\tcheckout: moving from hooks/trap to main`
        let log_head = r2.join(".git/logs/HEAD");
        let orig_log = std::fs::read(&log_head).unwrap();
        let mut tab_log = orig_log.clone();
        tab_log.extend_from_slice(
            b"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 foo\tbar <alice@example.com> 1700000000 +0000\tcheckout: moving from hooks/trap to main\n",
        );
        std::fs::write(&log_head, &tab_log).unwrap();
        assert!(
            matches!(eng2.read_reflog("@{-1}"), Err(TigError::Security(_))),
            "R25 P0-2: committer-name tab must not hide @{{-1}} FIFO target from read_reflog"
        );
        std::fs::write(&log_head, &orig_log).unwrap();

        // 2b. P0-4: `gix-revision` `@` + `.`/`^`/`~`/`:` split
        for evil_rev in [
            "hooks/trap@.x",
            "hooks/trap@^0",
            "hooks/trap@~1",
            "hooks/trap@:a",
            "hooks/a@b@.x",
        ] {
            assert!(
                matches!(eng2.resolve_revision(evil_rev), Err(TigError::Security(_))),
                "R25 P0-4: resolve_revision({evil_rev:?}) must fail closed on FIFO"
            );
        }

        // 2c. P0-3a: `.git/branches/mybr` FIFO
        std::fs::create_dir_all(r2.join(".git/branches")).unwrap();
        let br_fifo = r2.join(".git/branches/mybr");
        mkfifo(&br_fifo);
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r2)),
                Err(TigError::Security(_))
            ),
            "R25 P0-3a: .git/branches/<name> FIFO must fail closed in discover_repository"
        );
        assert!(
            matches!(eng2.read_reflog("main@{u}"), Err(TigError::Security(_))),
            "R25 P0-3b: .git/branches/<name> FIFO must fail closed in read_reflog"
        );
        std::fs::remove_file(&br_fifo).unwrap();

        // 2d. P0-3b: `.git/remotes/myrem` with `Pull: refs/heads/*:hooks/*`
        std::fs::create_dir_all(r2.join(".git/remotes")).unwrap();
        let rem_file = r2.join(".git/remotes/myrem");
        std::fs::write(&rem_file, "URL: /tmp/x\nPull: refs/heads/*:hooks/*\n").unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r2)),
                Err(TigError::Security(_))
            ),
            "R25 P0-3c: legacy .git/remotes/* Pull: pointing at hooks/* FIFO must fail closed"
        );
        assert!(
            matches!(eng2.read_reflog("main@{u}"), Err(TigError::Security(_))),
            "R25 P0-3d: legacy .git/remotes/* Pull: pointing at hooks/* FIFO must fail closed in read_reflog"
        );
        std::fs::remove_file(&rem_file).unwrap();

        // 3. P1-2: 20,000 duplicate `path=` lines inside `[include]` must complete in < 1s (O(N), not O(N^2))!
        let r3 = temp.path().join("r25_include_dos");
        std::fs::create_dir_all(&r3).unwrap();
        run_git(
            &r3,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        let cfg3 = r3.join(".git/config");
        let mut big_inc = std::fs::read_to_string(&cfg3).unwrap();
        big_inc.push_str("\n[include]\n");
        for _ in 0..20_000 {
            big_inc.push_str("\tpath =\n");
        }
        std::fs::write(&cfg3, &big_inc).unwrap();
        let t0 = std::time::Instant::now();
        let _ = crate::discovery::discover_repository(Some(&r3)).unwrap();
        let _ = build_repo_config_sanitization(&r3).unwrap();
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "R25 P1-2: 20k duplicate [include] path= lines must stay O(N), took {:?}",
            t0.elapsed()
        );

        // 4. P2: `run_git_grep` must refuse to leak files outside the worktree when a tracked
        //    directory is replaced by a symlink outside the worktree.
        let outside_dir = temp.path().join("outside_grep_target");
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(outside_dir.join("file.txt"), "GREP_LEAK_SECRET_R25\n").unwrap();
        let r4 = temp.path().join("r25_grep_symlink");
        std::fs::create_dir_all(r4.join("sub")).unwrap();
        run_git(
            &r4,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(r4.join("sub/file.txt"), "safe content\n").unwrap();
        run_git(&r4, &["add", "sub/file.txt"]);
        run_git(
            &r4,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );
        std::fs::remove_dir_all(r4.join("sub")).unwrap();
        std::os::unix::fs::symlink(&outside_dir, r4.join("sub")).unwrap();
        assert!(
            matches!(
                crate::grep::run_git_grep("GREP_LEAK_SECRET_R25", Some(&r4)),
                Err(TigError::Security(_))
            ),
            "R25 P2: run_git_grep must reject matched path traversing symlink outside worktree"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_round26_p0_untr_varint_remotes_utf8_refspec_grep_and_blame_worktree() {
        use std::os::unix::ffi::OsStrExt as _;
        use std::process::Command;

        let temp = tempfile::tempdir().unwrap();
        let run_git = |dir: &Path, args: &[&str]| {
            let out = Command::new("git")
                .current_dir(dir)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let mkfifo = |p: &Path| {
            let status = Command::new("mkfifo").arg(p).status().expect("mkfifo");
            assert!(status.success(), "mkfifo {} failed", p.display());
        };
        let wrap_ext_index = |sig: &[u8; 4], payload: &[u8]| -> Vec<u8> {
            let mut idx = Vec::new();
            idx.extend_from_slice(b"DIRC");
            idx.extend_from_slice(&2u32.to_be_bytes());
            idx.extend_from_slice(&0u32.to_be_bytes());
            idx.extend_from_slice(sig);
            idx.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            idx.extend_from_slice(payload);
            idx.extend_from_slice(&[0x11u8; 20]);
            idx
        };

        // 1. R26 P0-1: Overflowing 10-byte varint in UNTR extension must FAIL CLOSED instead of
        //    returning Ok(()) while gix-utils wraps it to 0 and enters deep recursion.
        let r1 = temp.path().join("r26_untr_varint");
        std::fs::create_dir_all(&r1).unwrap();
        run_git(
            &r1,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(r1.join("a.txt"), "hello\n").unwrap();
        run_git(&r1, &["add", "a.txt"]);
        run_git(
            &r1,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );

        let overflow_varint_zero: [u8; 10] =
            [0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];
        let mut untr_overflow_ident = Vec::new();
        untr_overflow_ident.extend_from_slice(&overflow_varint_zero); // ident_len wraps to 0 in gix
        untr_overflow_ident.extend_from_slice(&[0u8; 36 + 36 + 4 + 40]); // fixed header
        untr_overflow_ident.extend_from_slice(b".gitignore\0");
        untr_overflow_ident.push(2); // num_dir_blocks = 2
        untr_overflow_ident.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
        untr_overflow_ident.push(0); // trailing NUL
        let idx_p0_1a = wrap_ext_index(b"UNTR", &untr_overflow_ident);
        std::fs::write(r1.join(".git/index"), &idx_p0_1a).unwrap();
        assert!(
            verify_index_binary_nonblocking(&r1.join(".git/index"), false).is_err(),
            "R26 P0-1a: UNTR overflowing ident_len varint must fail closed"
        );
        assert!(
            matches!(
                build_repo_config_sanitization(&r1),
                Err(TigError::Security(_))
            ),
            "R26 P0-1a: build_repo_config_sanitization must reject UNTR overflowing ident_len varint"
        );

        // Also test overflowing num_dir_blocks, num_untracked, and num_dirs varints.
        let mut untr_overflow_num_dirs = Vec::new();
        untr_overflow_num_dirs.push(0); // ident_len = 0
        untr_overflow_num_dirs.extend_from_slice(&[0u8; 36 + 36 + 4 + 40]);
        untr_overflow_num_dirs.extend_from_slice(b".gitignore\0");
        untr_overflow_num_dirs.push(1); // num_dir_blocks = 1
        untr_overflow_num_dirs.push(0); // num_untracked = 0
        untr_overflow_num_dirs.extend_from_slice(&overflow_varint_zero); // num_dirs overflows
        untr_overflow_num_dirs.push(0);
        assert!(
            verify_index_untr_extension_iterative(&untr_overflow_num_dirs, 20).is_err(),
            "R26 P0-1b: UNTR overflowing num_dirs varint must fail closed"
        );

        // Positive check: valid UNTR extension with small varints must be accepted.
        let mut valid_untr = Vec::new();
        valid_untr.push(0); // ident_len = 0
        valid_untr.extend_from_slice(&[0u8; 36 + 36 + 4 + 40]);
        valid_untr.extend_from_slice(b".gitignore\0");
        valid_untr.push(1); // num_dir_blocks = 1
        valid_untr.extend_from_slice(&[0, 0, 0]); // num_untracked=0, num_dirs=0, name=""
        valid_untr.push(0); // trailing NUL
        assert!(
            verify_index_untr_extension_iterative(&valid_untr, 20).is_ok(),
            "R26 P0-1c: valid UNTR extension must be accepted"
        );

        // 2. R26 P0-2 & P0-3: Non-ASCII bytes in `.git/remotes/*` must NEVER panic, and
        //    non-ASCII UTF-8 refspecs in `.git/remotes/*` AND `.git/config` must NOT double-encode
        //    and miss FIFOs!
        let r2 = temp.path().join("r26_remotes_utf8");
        std::fs::create_dir_all(&r2).unwrap();
        run_git(
            &r2,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(r2.join("a.txt"), "hello\n").unwrap();
        run_git(&r2, &["add", "a.txt"]);
        run_git(
            &r2,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );

        // 2a. P0-2: Non-ASCII bytes straddling byte index 5 in `.git/remotes/x` must NOT panic.
        std::fs::create_dir_all(r2.join(".git/remotes")).unwrap();
        for payload in [
            &b"\xff\xff\xff"[..],
            &b"aaaa\xff"[..],
            &b"Pull:\xff\xff\xff\n"[..],
        ] {
            std::fs::write(r2.join(".git/remotes/nonascii"), payload).unwrap();
            let _ = crate::discovery::discover_repository(Some(&r2));
            let _ = build_repo_config_sanitization(&r2);
        }
        std::fs::remove_file(r2.join(".git/remotes/nonascii")).unwrap();

        // 2b. P0-3a: `.git/remotes/myrem` with `Pull: refs/heads/*:café/*` targeting FIFO `.git/café/trap`
        std::fs::create_dir_all(r2.join(".git/café")).unwrap();
        mkfifo(&r2.join(".git/café/trap"));
        std::fs::write(
            r2.join(".git/remotes/myrem"),
            "URL: /tmp/x\nPull: refs/heads/*:café/*\n",
        )
        .unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r2)),
                Err(TigError::Security(_))
            ),
            "R26 P0-3a: legacy .git/remotes/* Pull: with UTF-8 dir 'café/*' must detect FIFO"
        );
        std::fs::remove_file(r2.join(".git/remotes/myrem")).unwrap();

        // 2c. P0-3b: `.git/config` `[remote "origin"] fetch = refs/heads/*:café/*` targeting FIFO
        let cfg2_orig = std::fs::read_to_string(r2.join(".git/config")).unwrap();
        let cfg2_fetch = format!(
            "{cfg2_orig}\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/trap\n[remote \"origin\"]\n\tfetch = refs/heads/*:café/*\n"
        );
        std::fs::write(r2.join(".git/config"), &cfg2_fetch).unwrap();
        assert!(
            matches!(
                build_repo_config_sanitization(&r2),
                Err(TigError::Security(_))
            ),
            "R26 P0-3b: .git/config fetch refspec with UTF-8 'café/*' must detect FIFO"
        );
        assert!(
            matches!(
                verify_single_ref_spec_nonblocking(&r2.join(".git"), &r2.join(".git"), "main@{u}"),
                Err(TigError::Security(_))
            ),
            "R26 P0-3b: verify_single_ref_spec_nonblocking must detect UTF-8 fetch refspec FIFO"
        );

        // 2d. P0-3c: `.git/config` `[branch "main"] merge = hooks/café` targeting FIFO `.git/hooks/café`
        std::fs::remove_dir_all(r2.join(".git/café")).unwrap();
        std::fs::create_dir_all(r2.join(".git/hooks")).unwrap();
        mkfifo(&r2.join(".git/hooks/café"));
        let cfg2_merge =
            format!("{cfg2_orig}\n[branch \"main\"]\n\tremote = .\n\tmerge = hooks/café\n");
        std::fs::write(r2.join(".git/config"), &cfg2_merge).unwrap();
        assert!(
            matches!(
                build_repo_config_sanitization(&r2),
                Err(TigError::Security(_))
            ),
            "R26 P0-3c: .git/config merge refspec with UTF-8 'hooks/café' must detect FIFO"
        );
        assert!(
            matches!(
                verify_single_ref_spec_nonblocking(&r2.join(".git"), &r2.join(".git"), "main@{u}"),
                Err(TigError::Security(_))
            ),
            "R26 P0-3c: verify_single_ref_spec_nonblocking must detect UTF-8 merge refspec FIFO"
        );

        // 3. R26 P0-4: `run_git_grep` must validate raw OS-byte paths BEFORE UTF-8 lossy decoding
        //    and ANSI/control-char stripping, catching both `sub\x1b[31m/passwd` and `sub\xff/passwd`.
        let ext_grep = temp.path().join("outside_grep_r26");
        std::fs::create_dir_all(&ext_grep).unwrap();
        std::fs::write(ext_grep.join("passwd"), "R26_GREP_ESCAPE_SECRET\n").unwrap();

        for (label, raw_dir_bytes) in [
            ("ansi_escape_dir", &b"sub\x1b[31m"[..]),
            ("non_utf8_dir", &b"sub\xff"[..]),
        ] {
            let r_grep = temp.path().join(format!("r26_grep_{label}"));
            let evil_sub = r_grep.join(std::ffi::OsStr::from_bytes(raw_dir_bytes));
            std::fs::create_dir_all(&evil_sub).unwrap();
            run_git(
                &r_grep,
                &["init", "--ref-format=files", "--initial-branch=main"],
            );
            std::fs::write(evil_sub.join("passwd"), "benign\n").unwrap();
            run_git(&r_grep, &["add", "."]);
            run_git(
                &r_grep,
                &[
                    "-c",
                    "user.name=Alice Developer",
                    "-c",
                    "user.email=alice@example.com",
                    "commit",
                    "-m",
                    "init",
                ],
            );
            // Plant a decoy safe `sub/` directory so a post-sanitization check would falsely pass!
            std::fs::create_dir_all(r_grep.join("sub")).unwrap();
            std::fs::remove_dir_all(&evil_sub).unwrap();
            std::os::unix::fs::symlink(&ext_grep, &evil_sub).unwrap();

            assert!(
                matches!(
                    crate::grep::run_git_grep("R26_GREP_ESCAPE_SECRET", Some(&r_grep)),
                    Err(TigError::Security(_))
                ),
                "R26 P0-4 ({label}): run_git_grep must reject symlink escape before path sanitization"
            );
        }

        // 4. R26 P0-5: Public `compute_blame_via_cli` with `commit_oid == None` must reject
        //    worktree directory symlinks escaping the repo AND FIFO worktree targets.
        let ext_blame = temp.path().join("outside_blame_r26");
        std::fs::create_dir_all(&ext_blame).unwrap();
        std::fs::write(ext_blame.join("file.txt"), "R26_BLAME_ESCAPE_SECRET\n").unwrap();

        let r_blame = temp.path().join("r26_blame_wt");
        std::fs::create_dir_all(r_blame.join("sub")).unwrap();
        run_git(
            &r_blame,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(r_blame.join("sub/file.txt"), "safe line\n").unwrap();
        std::fs::write(r_blame.join("fifo_target.txt"), "safe fifo\n").unwrap();
        std::fs::write(r_blame.join("normal.txt"), "normal line\n").unwrap();
        run_git(&r_blame, &["add", "."]);
        run_git(
            &r_blame,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );

        // Positive check: blaming a normal worktree file with commit_oid == None succeeds.
        assert!(
            crate::blame::compute_blame_via_cli(Some(&r_blame), None, "normal.txt").is_ok(),
            "R26 P0-5: normal worktree blame with commit_oid=None must succeed"
        );

        // Escaping dir symlink:
        std::fs::remove_dir_all(r_blame.join("sub")).unwrap();
        std::os::unix::fs::symlink(&ext_blame, r_blame.join("sub")).unwrap();
        assert!(
            matches!(
                crate::blame::compute_blame_via_cli(Some(&r_blame), None, "sub/file.txt"),
                Err(TigError::Security(_))
            ),
            "R26 P0-5a: compute_blame_via_cli(None) must reject escaping directory symlink"
        );

        // FIFO worktree target:
        std::fs::remove_file(r_blame.join("fifo_target.txt")).unwrap();
        mkfifo(&r_blame.join("fifo_target.txt"));
        assert!(
            matches!(
                crate::blame::compute_blame_via_cli(Some(&r_blame), None, "fifo_target.txt"),
                Err(TigError::Security(_))
            ),
            "R26 P0-5b: compute_blame_via_cli(None) must reject FIFO worktree target"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_round26_p1_reflog_multi_tab_linear_time() {
        use std::process::Command;

        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("r26_p1_reflog");
        std::fs::create_dir_all(&repo).unwrap();
        let run_git = |dir: &Path, args: &[&str]| {
            let out = Command::new("git")
                .current_dir(dir)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let mkfifo = |p: &Path| {
            let status = Command::new("mkfifo").arg(p).status().expect("mkfifo");
            assert!(status.success(), "mkfifo {} failed", p.display());
        };
        run_git(
            &repo,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(repo.join("a.txt"), "hi\n").unwrap();
        run_git(&repo, &["add", "a.txt"]);
        run_git(
            &repo,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );

        let git_dir = repo.join(".git");
        let log_head = git_dir.join("logs/HEAD");

        // 1. 4 MiB line repeating `\tcheckout: moving from ` 180,000 times with NO ` to `
        //    must finish in O(N) time (< 1s, not hours).
        let mut dos_no_sep = Vec::with_capacity(180_000 * 23 + 128);
        dos_no_sep.extend_from_slice(
            b"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 Alice <alice@example.com> 1700000000 +0000",
        );
        for _ in 0..180_000 {
            dos_no_sep.extend_from_slice(b"\tcheckout: moving from ");
        }
        dos_no_sep.push(b'\n');
        std::fs::write(&log_head, &dos_no_sep).unwrap();
        let t0 = std::time::Instant::now();
        verify_head_reflog_checkout_targets_nonblocking(&git_dir, &git_dir).unwrap();
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(1),
            "R26 P1-1a: 4 MiB repeated-tab reflog line without ' to ' must be O(N), took {:?}",
            t0.elapsed()
        );

        // 2. 4 MiB line repeating `\tcheckout: moving from ` 180,000 times WITH trailing ` to main`
        //    must fail closed cleanly in O(N) time without quadratic allocation.
        let mut dos_trailing_sep = dos_no_sep;
        dos_trailing_sep.pop(); // remove '\n'
        dos_trailing_sep.extend_from_slice(b" to main\n");
        std::fs::write(&log_head, &dos_trailing_sep).unwrap();
        let t1 = std::time::Instant::now();
        assert!(
            verify_head_reflog_checkout_targets_nonblocking(&git_dir, &git_dir).is_err(),
            "R26 P1-1b: repeated-tab reflog line with trailing ' to main' must fail closed"
        );
        assert!(
            t1.elapsed() < std::time::Duration::from_secs(1),
            "R26 P1-1b: 4 MiB repeated-tab reflog line with trailing ' to ' must be O(N), took {:?}",
            t1.elapsed()
        );

        // 3. Multi-tab line with two distinct `checkout: moving from <ref> to ...` segments must
        //    still validate the second segment and catch a FIFO target.
        std::fs::create_dir_all(git_dir.join("hooks")).unwrap();
        mkfifo(&git_dir.join("hooks/r26_p1_fifo"));
        std::fs::write(
            &log_head,
            b"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 Alice\tcheckout: moving from safe to other <alice@example.com> 1700000000 +0000\tcheckout: moving from hooks/r26_p1_fifo to main\n",
        )
        .unwrap();
        assert!(
            verify_head_reflog_checkout_targets_nonblocking(&git_dir, &git_dir).is_err(),
            "R26 P1-1c: second checkout segment on multi-tab reflog line must still catch FIFO"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_round27_p0_remotes_cycle_mailmap_grep_threads_and_tree_dag_bomb() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let temp = tempfile::tempdir().unwrap();
        let run_git = |dir: &Path, args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .current_dir(dir)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let run_git_stdin = |dir: &Path, args: &[&str], stdin_bytes: &[u8]| -> String {
            let mut child = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .current_dir(dir)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn git");
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(stdin_bytes)
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let mkfifo = |p: &Path| {
            let status = Command::new("mkfifo").arg(p).status().expect("mkfifo");
            assert!(status.success(), "mkfifo {} failed", p.display());
        };
        let init_repo = |dir: &Path, ref_fmt: &str| {
            std::fs::create_dir_all(dir).unwrap();
            run_git(
                dir,
                &[
                    "init",
                    &format!("--ref-format={ref_fmt}"),
                    "--initial-branch=main",
                ],
            );
            std::fs::write(dir.join("a.txt"), "hello world\n").unwrap();
            run_git(dir, &["add", "a.txt"]);
            run_git(
                dir,
                &[
                    "-c",
                    "user.name=Alice Developer",
                    "-c",
                    "user.email=alice@example.com",
                    "commit",
                    "-m",
                    "init",
                ],
            );
        };
        let write_raw_tree = |dir: &Path, entries: &[(&str, &str, &str)]| -> String {
            let mut raw = Vec::new();
            for &(mode, name, hex_oid) in entries {
                raw.extend_from_slice(mode.as_bytes());
                raw.push(b' ');
                raw.extend_from_slice(name.as_bytes());
                raw.push(0);
                let oid = gix::ObjectId::from_hex(hex_oid.as_bytes()).unwrap();
                raw.extend_from_slice(oid.as_bytes());
            }
            run_git_stdin(dir, &["hash-object", "-w", "-t", "tree", "--stdin"], &raw)
        };
        let build_binary_tree_bomb = |dir: &Path, levels: usize| -> (String, String) {
            let blob_oid = run_git_stdin(dir, &["hash-object", "-w", "--stdin"], b"x\n");
            let mut cur = write_raw_tree(dir, &[("100644", "f", &blob_oid)]);
            for _ in 0..levels {
                cur = write_raw_tree(dir, &[("40000", "a", &cur), ("40000", "b", &cur)]);
            }
            (cur, blob_oid)
        };

        // 1. R27 P0-1: `.git/remotes/` symlink-cycle exponential BFS must not OOM or hang.
        let r1 = temp.path().join("r27_p0_1_remotes_cycle");
        init_repo(&r1, "files");
        let remotes_dir = r1.join(".git/remotes");
        std::fs::create_dir_all(&remotes_dir).unwrap();
        std::fs::write(
            remotes_dir.join("origin"),
            "URL: https://example.com/repo.git\nPull: refs/heads/main:refs/remotes/origin/main\n",
        )
        .unwrap();
        for i in 0..8 {
            std::os::unix::fs::symlink(".", remotes_dir.join(format!("s{i}"))).unwrap();
        }
        let t0 = std::time::Instant::now();
        let cancel = tigrs_core::CancellationToken::none();
        assert!(
            build_repo_config_sanitization(&r1).is_ok(),
            "R27 P0-1a: self-referential symlinks in .git/remotes/ must deduplicate cleanly"
        );
        assert!(
            crate::discovery::discover_repository(Some(&r1)).is_ok(),
            "R27 P0-1a: discover_repository must handle .git/remotes/ symlink cycle cleanly"
        );
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "R27 P0-1a: .git/remotes/ symlink cycle took {:?}",
            t0.elapsed()
        );
        // Real nested subdir with Pull: FIFO must still be caught.
        std::fs::create_dir_all(r1.join(".git/hooks")).unwrap();
        mkfifo(&r1.join(".git/hooks/r27_rem_fifo"));
        std::fs::create_dir_all(remotes_dir.join("sub")).unwrap();
        std::fs::write(
            remotes_dir.join("sub/evil"),
            "URL: https://example.com/repo.git\nPull: hooks/r27_rem_fifo:refs/remotes/origin/x\n",
        )
        .unwrap();
        assert!(
            matches!(
                build_repo_config_sanitization(&r1),
                Err(TigError::Security(_))
            ),
            "R27 P0-1b: nested .git/remotes/sub/evil Pull: FIFO must still fail closed"
        );
        std::fs::remove_dir_all(remotes_dir.join("sub")).unwrap();
        // >256 real distinct directories must hit directory cap.
        for i in 0..257 {
            std::fs::create_dir_all(remotes_dir.join(format!("d{i:03}"))).unwrap();
        }
        assert!(
            verify_legacy_remotes_dir_refspecs_nonblocking(
                &r1.join(".git"),
                &r1.join(".git"),
                &r1.join(".git"),
            )
            .is_err(),
            "R27 P0-1c: >256 real dirs in .git/remotes/ must hit MAX_LEGACY_REMOTE_DIRS cap"
        );

        // 2. R27 P0-2: Worktree `.mailmap` FIFO + PLAN_CACHE invalidation + `[mailmap] blob` FIFO.
        let r2 = temp.path().join("r27_p0_2_mailmap");
        init_repo(&r2, "files");
        let r2_head =
            gix::ObjectId::from_hex(run_git(&r2, &["rev-parse", "HEAD"]).as_bytes()).unwrap();
        // Warm PLAN_CACHE on clean repo first.
        assert!(safe_git_command(&r2).is_ok());
        // Plant direct worktree `.mailmap` FIFO with zero config.
        mkfifo(&r2.join(".mailmap"));
        let t2 = std::time::Instant::now();
        assert!(
            matches!(safe_git_command(&r2), Err(TigError::Security(_))),
            "R27 P0-2a: safe_git_command must invalidate PLAN_CACHE and reject worktree .mailmap FIFO"
        );
        assert!(
            matches!(
                crate::blame::compute_blame_via_cli(Some(&r2), Some(r2_head), "a.txt"),
                Err(TigError::Security(_))
            ),
            "R27 P0-2b: compute_blame_via_cli(Some(head)) must fail closed on worktree .mailmap FIFO"
        );
        assert!(
            matches!(
                crate::blame::compute_blame_via_cli(Some(&r2), None, "a.txt"),
                Err(TigError::Security(_))
            ),
            "R27 P0-2c: compute_blame_via_cli(None) must fail closed on worktree .mailmap FIFO"
        );
        let eng_mm = crate::engine::GitEngine::open(Some(&r2)).expect("open .mailmap FIFO repo");
        assert!(
            matches!(eng_mm.load_status(&cancel), Err(TigError::Security(_))),
            "R27 P0-2d: load_status must fail closed on worktree .mailmap FIFO"
        );
        assert!(
            matches!(eng_mm.list_stashes(), Err(TigError::Security(_))),
            "R27 P0-2d: list_stashes must fail closed on worktree .mailmap FIFO"
        );
        assert!(
            t2.elapsed() < std::time::Duration::from_secs(2),
            "R27 P0-2: worktree .mailmap FIFO checks took {:?}",
            t2.elapsed()
        );
        // Remove worktree `.mailmap` FIFO and test `[mailmap] blob = hooks/mm_blob_fifo`.
        std::fs::remove_file(r2.join(".mailmap")).unwrap();
        std::fs::create_dir_all(r2.join(".git/hooks")).unwrap();
        mkfifo(&r2.join(".git/hooks/mm_blob_fifo"));
        let mut cfg2 = std::fs::read_to_string(r2.join(".git/config")).unwrap();
        cfg2.push_str("\n[mailmap]\n\tblob = hooks/mm_blob_fifo\n");
        std::fs::write(r2.join(".git/config"), cfg2).unwrap();
        let t2b = std::time::Instant::now();
        let eng2 = crate::engine::GitEngine::open(Some(&r2)).expect("mailmap.blob neutralized");
        assert!(eng2.list_stashes().is_ok());
        assert!(eng2.read_reflog("HEAD").is_ok());
        assert!(crate::blame::compute_blame_via_cli(Some(&r2), Some(r2_head), "a.txt").is_ok());
        let log_g_out = safe_git_command(&r2)
            .unwrap()
            .args(["log", "-g", "-n", "1"])
            .output()
            .unwrap();
        assert!(
            log_g_out.status.success(),
            "R27 P0-2e: git log -g must succeed with neutralized mailmap.blob"
        );
        assert!(
            t2b.elapsed() < std::time::Duration::from_secs(2),
            "R27 P0-2e: neutralized mailmap.blob took {:?}",
            t2b.elapsed()
        );

        // 3. R27 P0-3: `[grep] threads = 100000000` must be neutralized to 1 thread (no OOM).
        let r3 = temp.path().join("r27_p0_3_grep_threads");
        init_repo(&r3, "files");
        let mut cfg3 = std::fs::read_to_string(r3.join(".git/config")).unwrap();
        cfg3.push_str("\n[grep]\n\tthreads = 100000000\n\tfallbackToNoIndex = true\n");
        std::fs::write(r3.join(".git/config"), cfg3).unwrap();
        let t3 = std::time::Instant::now();
        let matches = crate::grep::run_git_grep("hello", Some(&r3))
            .expect("R27 P0-3: run_git_grep must neutralize grep.threads=100000000");
        assert_eq!(matches.len(), 1);
        assert!(
            t3.elapsed() < std::time::Duration::from_secs(2),
            "R27 P0-3: run_git_grep took {:?}",
            t3.elapsed()
        );

        // 4. R27 P0-4: <5 KiB valid 28-level binary tree DAG bomb across status, diff, blame,
        //    reftable, corrupt-index fallback, and nested submodule.
        let r4 = temp.path().join("r27_p0_4_tree_bomb");
        init_repo(&r4, "files");
        let c0_hex = run_git(&r4, &["rev-parse", "HEAD"]);
        let (t27_hex, blob_hex) = build_binary_tree_bomb(&r4, 27);
        let c1_hex = run_git(&r4, &["commit-tree", &t27_hex, "-m", "root tree bomb"]);
        let c1_oid = gix::ObjectId::from_hex(c1_hex.as_bytes()).unwrap();
        run_git(&r4, &["update-ref", "refs/heads/main", &c1_hex]);
        // Clear `.git/index` so index does NOT match `HEAD^{tree}`.
        let _ = std::fs::remove_file(r4.join(".git/index"));

        let t4a = std::time::Instant::now();
        let eng4 = crate::engine::GitEngine::open(Some(&r4)).expect("open tree-bomb repo");
        assert!(
            matches!(eng4.load_status(&cancel), Err(TigError::Security(_))),
            "R27 P0-4a: load_status (gix) must fail closed on 28-level tree DAG bomb"
        );
        assert!(
            matches!(eng4.compute_commit_diff(c1_oid), Err(TigError::Security(_))),
            "R27 P0-4b: compute_commit_diff (root bomb) must fail closed on 28-level tree DAG bomb"
        );
        // Corrupt `.git/index` so `scan_status_gix` errors and exercises Tier-2 CLI fallback guard.
        std::fs::write(r4.join(".git/index"), b"DIRC\x00\x00\x00\x02CORRUPT").unwrap();
        assert!(
            matches!(eng4.load_status(&cancel), Err(TigError::Security(_))),
            "R27 P0-4c: load_status (corrupt-index CLI fallback) must fail closed on tree DAG bomb"
        );
        let _ = std::fs::remove_file(r4.join(".git/index"));
        assert!(
            t4a.elapsed() < std::time::Duration::from_secs(3),
            "R27 P0-4a-c took {:?}",
            t4a.elapsed()
        );

        // Child commit C2 on top of C0 adding `bomb: T_27` + new file `target.txt` (triggers
        // `tree_diff_with_rewrites` in `gix::blame::file`).
        let target_blob = run_git_stdin(&r4, &["hash-object", "-w", "--stdin"], b"hello world\n");
        let c2_tree = write_raw_tree(
            &r4,
            &[
                ("100644", "a.txt", &blob_hex),
                ("40000", "bomb", &t27_hex),
                ("100644", "target.txt", &target_blob),
            ],
        );
        let c2_hex = run_git(
            &r4,
            &[
                "commit-tree",
                &c2_tree,
                "-p",
                &c0_hex,
                "-m",
                "add bomb and target",
            ],
        );
        let c2_oid = gix::ObjectId::from_hex(c2_hex.as_bytes()).unwrap();
        let t4d = std::time::Instant::now();
        assert!(
            matches!(eng4.compute_commit_diff(c2_oid), Err(TigError::Security(_))),
            "R27 P0-4d: compute_commit_diff (non-root added bomb) must fail closed"
        );
        assert!(
            matches!(
                crate::blame::compute_blame_cancellable(
                    eng4.repository(),
                    Some(&r4),
                    c2_oid,
                    "target.txt",
                    &tigrs_core::CancellationToken::none(),
                ),
                Err(TigError::Security(_))
            ),
            "R27 P0-4e: compute_blame_cancellable must fail closed on tree DAG bomb without CLI fallback"
        );
        // Eviction bypass test: 305 distinct dummy trees before `zzz_a: T_26, zzz_b: T_26`.
        let (t26_hex, _) = build_binary_tree_bomb(&r4, 26);
        let mut wrap_entries: Vec<(String, String, String)> = Vec::new();
        for i in 0..305 {
            let b = run_git_stdin(
                &r4,
                &["hash-object", "-w", "--stdin"],
                format!("dummy-{i}\n").as_bytes(),
            );
            let dt = write_raw_tree(&r4, &[("100644", "d", &b)]);
            wrap_entries.push(("40000".to_string(), format!("d_{i:03}"), dt));
        }
        wrap_entries.push(("100644".to_string(), "target2.txt".to_string(), target_blob));
        wrap_entries.push(("40000".to_string(), "zzz_a".to_string(), t26_hex.clone()));
        wrap_entries.push(("40000".to_string(), "zzz_b".to_string(), t26_hex));
        let wrap_refs: Vec<(&str, &str, &str)> = wrap_entries
            .iter()
            .map(|(m, n, o)| (m.as_str(), n.as_str(), o.as_str()))
            .collect();
        let c3_tree = write_raw_tree(&r4, &wrap_refs);
        let c3_hex = run_git(
            &r4,
            &[
                "commit-tree",
                &c3_tree,
                "-p",
                &c0_hex,
                "-m",
                "305 dummy dirs + bomb",
            ],
        );
        let c3_oid = gix::ObjectId::from_hex(c3_hex.as_bytes()).unwrap();
        assert!(
            matches!(
                crate::blame::compute_blame_cancellable(
                    eng4.repository(),
                    Some(&r4),
                    c3_oid,
                    "target2.txt",
                    &tigrs_core::CancellationToken::none(),
                ),
                Err(TigError::Security(_))
            ),
            "R27 P0-4f: blame tree-DAG guard must not be bypassed by 305 leading dummy dirs"
        );
        assert!(
            t4d.elapsed() < std::time::Duration::from_secs(5),
            "R27 P0-4d-f took {:?}",
            t4d.elapsed()
        );

        // Reftable repo with tree DAG bomb in HEAD (both blob-leaf and empty-tree DAG bombs).
        let r4_ref = temp.path().join("r27_p0_4_reftable");
        init_repo(&r4_ref, "reftable");
        let (rt_t27, _) = build_binary_tree_bomb(&r4_ref, 27);
        let rt_c1 = run_git(&r4_ref, &["commit-tree", &rt_t27, "-m", "reftable bomb"]);
        // Also build a 28-level empty-tree DAG bomb (produces 0 bytes of `ls-tree -r` output!).
        let mut empty_cur = run_git_stdin(
            &r4_ref,
            &["hash-object", "-w", "-t", "tree", "--stdin"],
            b"",
        );
        for _ in 0..27 {
            empty_cur = write_raw_tree(
                &r4_ref,
                &[("40000", "a", &empty_cur), ("40000", "b", &empty_cur)],
            );
        }
        let rt_empty_c = run_git(&r4_ref, &["commit-tree", &empty_cur, "-m", "empty bomb"]);
        // Open while clean, then point HEAD to bomb to exercise `scan_status` reftable guard,
        // AND test fresh `GitEngine::open` on both blob-leaf and empty-tree bombs!
        let eng_rt_clean = crate::engine::GitEngine::open(Some(&r4_ref)).expect("open clean rt");
        run_git(&r4_ref, &["update-ref", "refs/heads/main", &rt_c1]);
        let t4g = std::time::Instant::now();
        assert!(
            matches!(
                crate::engine::GitEngine::open(Some(&r4_ref)),
                Err(TigError::Security(_))
            ),
            "R27 P0-4g: GitEngine::open on reftable repo must fail closed on tree DAG bomb"
        );
        assert!(
            matches!(
                eng_rt_clean.load_status(&cancel),
                Err(TigError::Security(_))
            ),
            "R27 P0-4g: load_status on reftable repo must fail closed on tree DAG bomb"
        );
        run_git(&r4_ref, &["update-ref", "refs/heads/main", &rt_empty_c]);
        assert!(
            matches!(
                crate::engine::GitEngine::open(Some(&r4_ref)),
                Err(TigError::Security(_))
            ),
            "R27 P0-4g: GitEngine::open on reftable repo must fail closed on 28-level empty-tree DAG bomb"
        );
        assert!(
            t4g.elapsed() < std::time::Duration::from_secs(2),
            "R27 P0-4g took {:?}",
            t4g.elapsed()
        );

        // Nested submodule with tree DAG bomb in its HEAD.
        let r4_parent = temp.path().join("r27_p0_4_sub_parent");
        init_repo(&r4_parent, "files");
        let sub_dir = r4_parent.join("submod");
        init_repo(&sub_dir, "files");
        let (sub_t27, _) = build_binary_tree_bomb(&sub_dir, 27);
        let sub_c1 = run_git(&sub_dir, &["commit-tree", &sub_t27, "-m", "sub bomb"]);
        run_git(&sub_dir, &["update-ref", "refs/heads/main", &sub_c1]);
        run_git(
            &r4_parent,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{sub_c1},submod"),
            ],
        );
        let eng_parent = crate::engine::GitEngine::open(Some(&r4_parent)).expect("open parent");
        assert!(
            matches!(eng_parent.load_status(&cancel), Err(TigError::Security(_))),
            "R27 P0-4h: load_status must fail closed on nested submodule tree DAG bomb"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_round28_p0_malformed_tree_diff_head_blame_sparse_into_tree_renamelimit_and_modules_bfs()
    {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let temp = tempfile::tempdir().unwrap();
        let cancel = tigrs_core::CancellationToken::none();
        let run_git = |dir: &Path, args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .current_dir(dir)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let run_git_stdin = |dir: &Path, args: &[&str], stdin_bytes: &[u8]| -> String {
            let mut child = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .current_dir(dir)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn git");
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(stdin_bytes)
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let init_repo = |dir: &Path| {
            std::fs::create_dir_all(dir).unwrap();
            run_git(
                dir,
                &["init", "--ref-format=files", "--initial-branch=main"],
            );
            std::fs::write(dir.join("a.txt"), "hello world\n").unwrap();
            run_git(dir, &["add", "a.txt"]);
            run_git(
                dir,
                &[
                    "-c",
                    "user.name=Alice Developer",
                    "-c",
                    "user.email=alice@example.com",
                    "commit",
                    "-m",
                    "init",
                ],
            );
        };
        let write_raw_tree = |dir: &Path, entries: &[(&str, &str, &str)]| -> String {
            let mut raw = Vec::new();
            for &(mode, name, hex_oid) in entries {
                raw.extend_from_slice(mode.as_bytes());
                raw.push(b' ');
                raw.extend_from_slice(name.as_bytes());
                raw.push(0);
                for pair in hex_oid.as_bytes().chunks_exact(2) {
                    let s = std::str::from_utf8(pair).unwrap();
                    raw.push(u8::from_str_radix(s, 16).unwrap());
                }
            }
            run_git_stdin(
                dir,
                &["hash-object", "-w", "-t", "tree", "--stdin", "--literally"],
                &raw,
            )
        };
        let build_binary_tree_bomb = |dir: &Path, levels: usize| -> (String, String) {
            let blob_oid = run_git_stdin(dir, &["hash-object", "-w", "--stdin"], b"x\n");
            let mut cur = write_raw_tree(dir, &[("100644", "f", &blob_oid)]);
            for _ in 0..levels {
                cur = write_raw_tree(dir, &[("40000", "a", &cur), ("40000", "b", &cur)]);
            }
            (cur, blob_oid)
        };

        // 1. R28 P0-1: Trailing malformed entry after Entry 1 bomb must fail CLOSED (not Ok(None)).
        let r1 = temp.path().join("r28_p0_1_malformed_tree");
        init_repo(&r1);
        let (t27_r1, _) = build_binary_tree_bomb(&r1, 27);
        let mut malformed_raw = Vec::new();
        malformed_raw.extend_from_slice(b"40000 bomb\0");
        malformed_raw.extend_from_slice(
            gix::ObjectId::from_hex(t27_r1.as_bytes())
                .unwrap()
                .as_bytes(),
        );
        // Trailing truncated entry with no NUL/OID:
        malformed_raw.extend_from_slice(b"100644 z");
        let malformed_tree_hex = run_git_stdin(
            &r1,
            &["hash-object", "-w", "-t", "tree", "--stdin", "--literally"],
            &malformed_raw,
        );
        let c_mal_hex = run_git(
            &r1,
            &["commit-tree", &malformed_tree_hex, "-m", "malformed"],
        );
        let c_mal_oid = gix::ObjectId::from_hex(c_mal_hex.as_bytes()).unwrap();
        run_git(&r1, &["update-ref", "refs/heads/main", &c_mal_hex]);
        let _ = std::fs::remove_file(r1.join(".git/index"));
        let t1 = std::time::Instant::now();
        let eng1 = crate::engine::GitEngine::open(Some(&r1)).expect("open malformed tree repo");
        assert!(
            matches!(eng1.load_status(&cancel), Err(TigError::Security(_))),
            "R28 P0-1a: load_status must fail closed on tree bomb with trailing malformed entry"
        );
        assert!(
            matches!(
                eng1.compute_commit_diff(c_mal_oid),
                Err(TigError::Security(_))
            ),
            "R28 P0-1b: compute_commit_diff must fail closed on tree bomb with trailing malformed entry"
        );
        assert!(
            matches!(safe_git_command(&r1), Err(TigError::Security(_))),
            "R28 P0-1c: safe_git_command must fail closed on tree bomb with trailing malformed entry"
        );
        assert!(
            t1.elapsed() < std::time::Duration::from_secs(2),
            "R28 P0-1 took {:?}",
            t1.elapsed()
        );

        // 2. R28 P0-2: `compute_commit_diff` must use `for_each_to_obtain_tree_with_cache` and
        //    never inflate `HEAD^{tree}` when `.git/index` is missing.
        let r2 = temp.path().join("r28_p0_2_diff_head");
        init_repo(&r2);
        std::fs::write(r2.join("a.txt"), "hello world v2\n").unwrap();
        run_git(&r2, &["add", "a.txt"]);
        run_git(
            &r2,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "second clean commit",
            ],
        );
        let clean_c1_oid =
            gix::ObjectId::from_hex(run_git(&r2, &["rev-parse", "HEAD"]).as_bytes()).unwrap();
        let (t27_r2, b_r2) = build_binary_tree_bomb(&r2, 27);
        let head_bomb_hex = run_git(&r2, &["commit-tree", &t27_r2, "-m", "head bomb"]);
        let note_child_tree = write_raw_tree(
            &r2,
            &[("40000", "bomb", &t27_r2), ("100644", "note.txt", &b_r2)],
        );
        let wrap_parent_tree = write_raw_tree(&r2, &[("40000", "bomb", &t27_r2)]);
        let wrap_parent_hex = run_git(&r2, &["commit-tree", &wrap_parent_tree, "-m", "wrap bomb"]);
        let note_child_hex = run_git(
            &r2,
            &[
                "commit-tree",
                &note_child_tree,
                "-p",
                &wrap_parent_hex,
                "-m",
                "add note alongside unchanged bomb",
            ],
        );
        let note_child_oid = gix::ObjectId::from_hex(note_child_hex.as_bytes()).unwrap();
        // Point HEAD at T_27 and remove `.git/index`!
        run_git(&r2, &["update-ref", "refs/heads/main", &head_bomb_hex]);
        let _ = std::fs::remove_file(r2.join(".git/index"));
        let t2 = std::time::Instant::now();
        let eng2 = crate::engine::GitEngine::open(Some(&r2)).expect("open r2");
        assert!(
            eng2.compute_commit_diff(clean_c1_oid).is_ok(),
            "R28 P0-2a: diffing clean commit must not inflate indexless HEAD tree bomb"
        );
        assert!(
            eng2.compute_commit_diff(note_child_oid).is_ok(),
            "R28 P0-2b: diffing commit with unchanged bomb must not inflate HEAD tree bomb"
        );
        assert!(
            t2.elapsed() < std::time::Duration::from_secs(2),
            "R28 P0-2 took {:?}",
            t2.elapsed()
        );

        // 3. R28 P0-3: Blame non-repeated deep chain, commit-graph ancestor bomb, corrupt
        //    commit-graph, direct `compute_blame_via_cli` ancestor/rename/merge bombs.
        let r3 = temp.path().join("r28_p0_3_blame");
        init_repo(&r3);
        let r3_c0 = run_git(&r3, &["rev-parse", "HEAD"]);
        let b_line1 = run_git_stdin(&r3, &["hash-object", "-w", "--stdin"], b"line 1\n");
        let b_line2 = run_git_stdin(&r3, &["hash-object", "-w", "--stdin"], b"line 1\nline 2\n");
        // 3a: Non-repeated 270-level deep chain (depth > 256, zero repeated tree OIDs!).
        let long_dir = "d".repeat(120);
        let mut chain_cur = write_raw_tree(&r3, &[("100644", "leaf.txt", &b_line1)]);
        for idx in 0..270 {
            let dirname = format!("{long_dir}_{idx:03}");
            chain_cur = write_raw_tree(&r3, &[("40000", &dirname, &chain_cur)]);
        }
        let deep_tree = write_raw_tree(
            &r3,
            &[
                ("40000", "deep", &chain_cur),
                ("100644", "target_deep.txt", &b_line1),
            ],
        );
        let c_deep_hex = run_git(
            &r3,
            &[
                "commit-tree",
                &deep_tree,
                "-p",
                &r3_c0,
                "-m",
                "non-repeated deep chain",
            ],
        );
        let c_deep_oid = gix::ObjectId::from_hex(c_deep_hex.as_bytes()).unwrap();
        let eng3 = crate::engine::GitEngine::open(Some(&r3)).expect("open r3");
        let t3a = std::time::Instant::now();
        assert!(
            matches!(
                crate::blame::compute_blame_cancellable(
                    eng3.repository(),
                    Some(&r3),
                    c_deep_oid,
                    "target_deep.txt",
                    &cancel,
                ),
                Err(TigError::Security(_))
            ),
            "R28 P0-3a: blame must fail closed on non-repeated 270-level deep tree chain"
        );
        assert!(
            t3a.elapsed() < std::time::Duration::from_secs(2),
            "R28 P0-3a took {:?}",
            t3a.elapsed()
        );

        // 3b & 3c: Ancestor bomb + commit-graph + corrupt commit-graph + direct CLI + rename + merge.
        let (t27_r3, _) = build_binary_tree_bomb(&r3, 27);
        let t_c1 = write_raw_tree(
            &r3,
            &[("40000", "bomb", &t27_r3), ("100644", "old.txt", &b_line1)],
        );
        let c1_hex = run_git(
            &r3,
            &[
                "commit-tree",
                &t_c1,
                "-p",
                &r3_c0,
                "-m",
                "c1 adds bomb + old.txt",
            ],
        );
        let t_c2 = write_raw_tree(
            &r3,
            &[("40000", "bomb", &t27_r3), ("100644", "old.txt", &b_line2)],
        );
        let c2_hex = run_git(
            &r3,
            &[
                "commit-tree",
                &t_c2,
                "-p",
                &c1_hex,
                "-m",
                "c2 edits old.txt (bomb unchanged)",
            ],
        );
        let c2_oid = gix::ObjectId::from_hex(c2_hex.as_bytes()).unwrap();
        let t_c2_ren = write_raw_tree(
            &r3,
            &[("40000", "bomb", &t27_r3), ("100644", "new.txt", &b_line2)],
        );
        let c2_ren_hex = run_git(
            &r3,
            &[
                "commit-tree",
                &t_c2_ren,
                "-p",
                &c1_hex,
                "-m",
                "c2 renames old.txt -> new.txt",
            ],
        );
        let c2_ren_oid = gix::ObjectId::from_hex(c2_ren_hex.as_bytes()).unwrap();
        // Merge commit: parent 1 has old.txt (modified), parent 2 lacks old.txt and has bomb.
        let merge_left_tree = write_raw_tree(&r3, &[("100644", "old.txt", &b_line1)]);
        let p1_hex = run_git(
            &r3,
            &["commit-tree", &merge_left_tree, "-p", &r3_c0, "-m", "p1"],
        );
        let merge_right_tree = write_raw_tree(&r3, &[("40000", "bomb", &t27_r3)]);
        let p2_hex = run_git(
            &r3,
            &["commit-tree", &merge_right_tree, "-p", &r3_c0, "-m", "p2"],
        );
        let t_merge = write_raw_tree(&r3, &[("100644", "old.txt", &b_line2)]);
        let c_merge_hex = run_git(
            &r3,
            &[
                "commit-tree",
                &t_merge,
                "-p",
                &p1_hex,
                "-p",
                &p2_hex,
                "-m",
                "merge",
            ],
        );
        let c_merge_oid = gix::ObjectId::from_hex(c_merge_hex.as_bytes()).unwrap();

        // Write a real commit-graph covering all these commits!
        run_git(&r3, &["update-ref", "refs/heads/cg_c2", &c2_hex]);
        run_git(&r3, &["update-ref", "refs/heads/cg_ren", &c2_ren_hex]);
        run_git(&r3, &["update-ref", "refs/heads/cg_merge", &c_merge_hex]);
        run_git(&r3, &["commit-graph", "write", "--reachable"]);
        let eng3_cg = crate::engine::GitEngine::open(Some(&r3)).expect("open r3 with cg");
        let t3b = std::time::Instant::now();
        assert!(
            matches!(
                crate::blame::compute_blame_cancellable(
                    eng3_cg.repository(),
                    Some(&r3),
                    c2_oid,
                    "old.txt",
                    &cancel,
                ),
                Err(TigError::Security(_))
            ),
            "R28 P0-3b: blame with commit-graph must catch ancestor tree bomb"
        );
        // Corrupt commit-graph (7 bytes) must NOT silently bypass into unguarded CLI!
        let cg_path = r3.join(".git/objects/info/commit-graph");
        let _ = std::fs::remove_file(&cg_path);
        std::fs::write(&cg_path, b"CGPH\x00\x00\x00").unwrap();
        let eng3_bad_cg = crate::engine::GitEngine::open(Some(&r3)).expect("open r3 bad cg");
        assert!(
            matches!(
                crate::blame::compute_blame_cancellable(
                    eng3_bad_cg.repository(),
                    Some(&r3),
                    c2_oid,
                    "old.txt",
                    &cancel,
                ),
                Err(TigError::Security(_))
            ),
            "R28 P0-3c1: corrupt commit-graph must stay guarded and catch ancestor bomb"
        );
        // Direct public `compute_blame_via_cli` on ancestor bomb, rename chain, and merge parent 2:
        assert!(
            matches!(
                crate::blame::compute_blame_via_cli(Some(&r3), Some(c2_oid), "old.txt"),
                Err(TigError::Security(_))
            ),
            "R28 P0-3c2: direct compute_blame_via_cli must catch ancestor bomb"
        );
        assert!(
            matches!(
                crate::blame::compute_blame_via_cli(Some(&r3), Some(c2_ren_oid), "new.txt"),
                Err(TigError::Security(_))
            ),
            "R28 P0-3c3: direct compute_blame_via_cli must follow rename and catch ancestor bomb"
        );
        assert!(
            matches!(
                crate::blame::compute_blame_via_cli(Some(&r3), Some(c_merge_oid), "old.txt"),
                Err(TigError::Security(_))
            ),
            "R28 P0-3c4: direct compute_blame_via_cli must catch merge second-parent bomb"
        );
        assert!(
            t3b.elapsed() < std::time::Duration::from_secs(4),
            "R28 P0-3b-c took {:?}",
            t3b.elapsed()
        );

        // 4. R28 P0-4: 15-level binary DAG over 2,000-blob leaf (32,768 tree visits < 65,536,
        //    65.5M expanded blobs > 2M cap) in HEAD AND in sparse-index `040000`.
        let r4 = temp.path().join("r28_p0_4_blob_leaf_bomb");
        init_repo(&r4);
        let leaf_blob = run_git_stdin(&r4, &["hash-object", "-w", "--stdin"], b"z\n");
        let leaf_names: Vec<String> = (0..2_000).map(|i| format!("b_{i:04}")).collect();
        let leaf_entries: Vec<(&str, &str, &str)> = leaf_names
            .iter()
            .map(|n| ("100644", n.as_str(), leaf_blob.as_str()))
            .collect();
        let mut t15 = write_raw_tree(&r4, &leaf_entries);
        for _ in 0..15 {
            t15 = write_raw_tree(&r4, &[("40000", "a", &t15), ("40000", "b", &t15)]);
        }
        let c_t15 = run_git(
            &r4,
            &["commit-tree", &t15, "-m", "15-level 2000-blob leaf bomb"],
        );
        let r4_clean_head = run_git(&r4, &["rev-parse", "HEAD"]);
        run_git(&r4, &["update-ref", "refs/heads/main", &c_t15]);
        let t4 = std::time::Instant::now();
        assert!(
            matches!(safe_git_command(&r4), Err(TigError::Security(_))),
            "R28 P0-4a: safe_git_command must reject 15-level + 2k-blob bomb in HEAD"
        );
        assert!(
            matches!(
                crate::status::compute_status_section_diff_cancellable(
                    &r4,
                    crate::status::StatusSection::Staged,
                    &[],
                    &cancel,
                ),
                Err(TigError::Security(_))
            ),
            "R28 P0-4b: compute_status_section_diff(Staged) must reject HEAD blob-leaf bomb"
        );
        // Restore clean HEAD, open an engine before planting the sparse-index bomb (to test
        // post-open `load_status`), then put T_15 into a sparse-index `040000` entry!
        run_git(&r4, &["update-ref", "refs/heads/main", &r4_clean_head]);
        let eng4 = crate::engine::GitEngine::open(Some(&r4)).expect("open clean r4");
        run_git(
            &r4,
            &["sparse-checkout", "init", "--cone", "--sparse-index"],
        );
        run_git(
            &r4,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("040000,{t15},sdir"),
            ],
        );
        assert!(
            matches!(safe_git_command(&r4), Err(TigError::Security(_))),
            "R28 P0-4c: safe_git_command must reject sparse-index 040000 blob-leaf bomb"
        );
        assert!(
            matches!(
                crate::engine::GitEngine::open(Some(&r4)),
                Err(TigError::Security(_))
            ),
            "R29 P0-2: GitEngine::open must immediately reject sparse-index 040000 bomb"
        );
        assert!(
            matches!(eng4.load_status(&cancel), Err(TigError::Security(_))),
            "R28 P0-4d: load_status must reject sparse-index 040000 blob-leaf bomb"
        );
        assert!(
            matches!(
                crate::grep::run_git_grep("hello", Some(&r4)),
                Err(TigError::Security(_))
            ),
            "R28 P0-4e: run_git_grep must reject sparse-index 040000 blob-leaf bomb"
        );
        assert!(
            t4.elapsed() < std::time::Duration::from_secs(4),
            "R28 P0-4 took {:?}",
            t4.elapsed()
        );

        // 5. R28 P0-5: `tree.rs` `.into_tree()` must return Err (never panic) when `40000` points
        //    at a blob OID.
        let r5 = temp.path().join("r28_p0_5_type_mismatch");
        init_repo(&r5);
        let b5 = run_git_stdin(&r5, &["hash-object", "-w", "--stdin"], b"not a tree\n");
        let bad_tree = write_raw_tree(&r5, &[("40000", "sub", &b5)]);
        let c5_hex = run_git(&r5, &["commit-tree", &bad_tree, "-m", "40000 blob"]);
        let c5_oid = gix::ObjectId::from_hex(c5_hex.as_bytes()).unwrap();
        let eng5 = crate::engine::GitEngine::open(Some(&r5)).expect("open r5");
        assert!(
            matches!(
                crate::tree::read_tree_at_path(eng5.repository(), c5_oid, "sub"),
                Err(TigError::Git(_))
            ),
            "R28 P0-5: read_tree_at_path must return Err (never panic) on 40000->blob mismatch"
        );

        // 6. R28 P0-6 & P1-1: `diff.renameLimit=0` / `status.renameLimit=0` / `checkout.workers=64`
        //    must be overridden in both `gix` and `safe_git_command`.
        let r6 = temp.path().join("r28_p0_6_rename_limit");
        init_repo(&r6);
        let mut cfg6 = std::fs::read_to_string(r6.join(".git/config")).unwrap();
        cfg6.push_str(
            "\n[diff]\n\trenameLimit = 0\n[status]\n\trenameLimit = 0\n[merge]\n\trenameLimit = 0\n[checkout]\n\tworkers = 64\n",
        );
        std::fs::write(r6.join(".git/config"), cfg6).unwrap();
        let (gix_r6, _) = crate::discovery::discover_repository(Some(&r6)).expect("discover r6");
        assert_eq!(
            gix_r6.config_snapshot().integer("diff.renameLimit"),
            Some(1000),
            "R28 P0-6a: gix must override untrusted diff.renameLimit=0 to 1000"
        );
        assert_eq!(
            gix_r6.config_snapshot().integer("status.renameLimit"),
            Some(1000),
            "R28 P0-6b: gix must override untrusted status.renameLimit=0 to 1000"
        );
        let plan6 = build_repo_config_sanitization(&r6).expect("sanitization r6");
        for (k, v) in [
            ("diff.renameLimit", "1000"),
            ("status.renameLimit", "1000"),
            ("merge.renameLimit", "1000"),
            ("checkout.workers", "1"),
        ] {
            assert!(
                plan6
                    .env_config_pairs
                    .iter()
                    .any(|(ek, ev)| ek == k && ev == v),
                "R28 P0-6/P1-1: expected {k}={v} in GIT_CONFIG_COUNT overrides"
            );
        }

        // 7. R28 P0-7 & P2-1: `.git/modules/sub/refs/` self-referential symlink cycle BFS must
        //    deduplicate in O(N) without queue OOM, and `format_relative_date` must not overflow.
        let r7 = temp.path().join("r28_p0_7_modules_bfs");
        init_repo(&r7);
        let sub_mod = r7.join(".git/modules/sub");
        std::fs::create_dir_all(sub_mod.join("objects")).unwrap();
        std::fs::create_dir_all(sub_mod.join("refs/heads")).unwrap();
        std::fs::create_dir_all(sub_mod.join("logs")).unwrap();
        std::fs::write(sub_mod.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            sub_mod.join("config"),
            "[core]\n\trepositoryformatversion = 0\n",
        )
        .unwrap();
        for i in 0..256 {
            std::os::unix::fs::symlink(".", sub_mod.join("refs").join(format!("s{i:03}"))).unwrap();
            std::os::unix::fs::symlink(".", r7.join(".git/modules").join(format!("m{i:03}")))
                .unwrap();
        }
        let t7 = std::time::Instant::now();
        assert!(
            verify_modules_dir_nonblocking(&r7.join(".git"), &r7.join(".git")).is_ok(),
            "R28 P0-7a: verify_modules_dir_nonblocking must deduplicate symlink cycles cleanly"
        );
        assert!(
            build_repo_config_sanitization(&r7).is_ok(),
            "R28 P0-7b: build_repo_config_sanitization must deduplicate modules symlink cycles cleanly"
        );
        assert!(
            t7.elapsed() < std::time::Duration::from_secs(2),
            "R28 P0-7 took {:?}",
            t7.elapsed()
        );
        // P2-1 saturating_sub check:
        let _ = crate::types::format_relative_date(i64::MIN + 1, 100);
    }

    #[cfg(unix)]
    #[test]
    fn test_round29_p0_blame_sparse_hashlen_unsorted_midx_peel_modules_and_revlist() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let temp = tempfile::tempdir().unwrap();
        let cancel = tigrs_core::CancellationToken::none();
        let run_git = |dir: &Path, args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .current_dir(dir)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let run_git_stdin = |dir: &Path, args: &[&str], stdin_bytes: &[u8]| -> String {
            let mut child = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .current_dir(dir)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn git");
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(stdin_bytes)
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let init_repo = |dir: &Path, extra_init: &[&str]| {
            std::fs::create_dir_all(dir).unwrap();
            let mut init_args = vec!["init", "--ref-format=files", "--initial-branch=main"];
            init_args.extend_from_slice(extra_init);
            run_git(dir, &init_args);
            std::fs::write(dir.join("a.txt"), "hello world\n").unwrap();
            run_git(dir, &["add", "a.txt"]);
            run_git(
                dir,
                &[
                    "-c",
                    "user.name=Alice Developer",
                    "-c",
                    "user.email=alice@example.com",
                    "commit",
                    "-m",
                    "init",
                ],
            );
        };
        let write_raw_tree = |dir: &Path, entries: &[(&str, &str, &str)]| -> String {
            let mut raw = Vec::new();
            for &(mode, name, hex_oid) in entries {
                raw.extend_from_slice(mode.as_bytes());
                raw.push(b' ');
                raw.extend_from_slice(name.as_bytes());
                raw.push(0);
                for pair in hex_oid.as_bytes().chunks_exact(2) {
                    let s = std::str::from_utf8(pair).unwrap();
                    raw.push(u8::from_str_radix(s, 16).unwrap());
                }
            }
            run_git_stdin(
                dir,
                &["hash-object", "-w", "-t", "tree", "--stdin", "--literally"],
                &raw,
            )
        };
        let build_binary_tree_bomb = |dir: &Path, levels: usize| -> (String, String) {
            let blob_oid = run_git_stdin(dir, &["hash-object", "-w", "--stdin"], b"x\n");
            let mut cur = write_raw_tree(dir, &[("100644", "f", &blob_oid)]);
            for _ in 0..levels {
                cur = write_raw_tree(dir, &[("40000", "a", &cur), ("40000", "b", &cur)]);
            }
            (cur, blob_oid)
        };

        // 1. R29 P0-1a/b/c: CLI blame history guard covers 040000 dir in parent, worktree
        //    rename chain into ancestor history, and annotated tag OIDs.
        let r1 = temp.path().join("r29_p0_1_blame");
        init_repo(&r1, &[]);
        let (t27_r1, _) = build_binary_tree_bomb(&r1, 27);
        let b_content = run_git_stdin(&r1, &["hash-object", "-w", "--stdin"], b"line A\nline B\n");
        // 1a: Parent P has directory `foo/` (T_27!) + `old.txt`; child C replaces `foo/` with blob `foo`.
        let p_dir_tree = write_raw_tree(
            &r1,
            &[("40000", "foo", &t27_r1), ("100644", "old.txt", &b_content)],
        );
        let p_dir_c = run_git(
            &r1,
            &["commit-tree", &p_dir_tree, "-m", "parent with dir foo"],
        );
        let c_file_tree = write_raw_tree(&r1, &[("100644", "foo", &b_content)]);
        let c_file_c = run_git(
            &r1,
            &[
                "commit-tree",
                &c_file_tree,
                "-p",
                &p_dir_c,
                "-m",
                "replace dir foo with blob",
            ],
        );
        let c_file_oid = gix::ObjectId::from_hex(c_file_c.as_bytes()).unwrap();
        let t1 = std::time::Instant::now();
        assert!(
            matches!(
                crate::blame::compute_blame_via_cli(Some(&r1), Some(c_file_oid), "foo"),
                Err(TigError::Security(_))
            ),
            "R29 P0-1a: compute_blame_via_cli must treat 040000 dir at cur_path in parent as rename/bomb"
        );
        // 1c: Annotated tag pointing to `c_file_c` while HEAD stays clean.
        let tag_body = format!(
            "object {c_file_c}\ntype commit\ntag v1\ntagger Alice Developer <alice@example.com> 1700000000 +0000\n\nannotated tag\n"
        );
        let tag_hex = run_git_stdin(
            &r1,
            &["hash-object", "-w", "-t", "tag", "--stdin"],
            tag_body.as_bytes(),
        );
        let tag_oid = gix::ObjectId::from_hex(tag_hex.as_bytes()).unwrap();
        let eng1 = crate::engine::GitEngine::open(Some(&r1)).expect("open r1");
        assert!(
            matches!(
                crate::blame::compute_blame_cancellable(
                    eng1.repository(),
                    Some(&r1),
                    tag_oid,
                    "foo",
                    &cancel,
                ),
                Err(TigError::Security(_))
            ),
            "R29 P0-1c: compute_blame_cancellable must peel annotated tag and reject bomb"
        );
        assert!(
            matches!(
                crate::blame::compute_blame_via_cli(Some(&r1), Some(tag_oid), "foo"),
                Err(TigError::Security(_))
            ),
            "R29 P0-1c: compute_blame_via_cli must peel annotated tag and reject bomb"
        );

        // 1b: Worktree blame (`commit_oid == None`) rename chain `P(old+bomb) -> C1(mid) -> C2(HEAD+unrelated)`
        //     with worktree `git mv mid.txt new.txt`.
        let r1b = temp.path().join("r29_p0_1b_wt_rename");
        init_repo(&r1b, &[]);
        let (t27_r1b, _) = build_binary_tree_bomb(&r1b, 27);
        let b_mid = run_git_stdin(
            &r1b,
            &["hash-object", "-w", "--stdin"],
            b"track me\nline 2\n",
        );
        let b_unrel = run_git_stdin(&r1b, &["hash-object", "-w", "--stdin"], b"unrelated\n");
        let t_p = write_raw_tree(
            &r1b,
            &[("40000", "bomb", &t27_r1b), ("100644", "old.txt", &b_mid)],
        );
        let c_p = run_git(&r1b, &["commit-tree", &t_p, "-m", "P with bomb"]);
        let t_c1 = write_raw_tree(&r1b, &[("100644", "mid.txt", &b_mid)]);
        let c_c1 = run_git(&r1b, &["commit-tree", &t_c1, "-p", &c_p, "-m", "C1 rename"]);
        let t_c2 = write_raw_tree(
            &r1b,
            &[
                ("100644", "mid.txt", &b_mid),
                ("100644", "unrelated.txt", &b_unrel),
            ],
        );
        let c_c2 = run_git(
            &r1b,
            &["commit-tree", &t_c2, "-p", &c_c1, "-m", "C2 clean head"],
        );
        run_git(&r1b, &["update-ref", "refs/heads/main", &c_c2]);
        run_git(&r1b, &["reset", "--hard", "HEAD"]);
        run_git(&r1b, &["mv", "mid.txt", "new.txt"]);
        assert!(
            matches!(
                crate::blame::compute_blame_via_cli(Some(&r1b), None, "new.txt"),
                Err(TigError::Security(_))
            ),
            "R29 P0-1b: worktree blame on renamed file must validate ancestor history"
        );
        assert!(
            t1.elapsed() < std::time::Duration::from_secs(3),
            "R29 P0-1 took {:?}",
            t1.elapsed()
        );

        // 2. R29 P0-2: SHA-256 repo AND bare-`\r` SHA-1 repo with sparse-index `040000` bomb
        //    and matching directory on disk must fail closed BEFORE C Git `ensure_full_index()`.
        let r2_sha256 = temp.path().join("r29_p0_2_sha256_sparse");
        init_repo(&r2_sha256, &["--object-format=sha256"]);
        let (t27_256, _) = build_binary_tree_bomb(&r2_sha256, 27);
        run_git(
            &r2_sha256,
            &["sparse-checkout", "init", "--cone", "--sparse-index"],
        );
        run_git(
            &r2_sha256,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("040000,{t27_256},sdir"),
            ],
        );
        std::fs::create_dir_all(r2_sha256.join("sdir")).unwrap();
        let t2 = std::time::Instant::now();
        assert!(
            matches!(
                verify_git_index_and_shared_indexes_nonblocking(&r2_sha256.join(".git")),
                Err(TigError::Security(_))
            ),
            "R29 P0-2a: SHA-256 sparse-index 040000 bomb must fail closed in pure-Rust index validator"
        );
        assert!(
            matches!(safe_git_command(&r2_sha256), Err(TigError::Security(_))),
            "R29 P0-2b: safe_git_command on SHA-256 sparse-index bomb must fail closed"
        );
        let r2_cr = temp.path().join("r29_p0_2_cr_sparse");
        init_repo(&r2_cr, &[]);
        let (t27_cr, _) = build_binary_tree_bomb(&r2_cr, 27);
        run_git(
            &r2_cr,
            &["sparse-checkout", "init", "--cone", "--sparse-index"],
        );
        run_git(
            &r2_cr,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("040000,{t27_cr},sdir"),
            ],
        );
        std::fs::create_dir_all(r2_cr.join("sdir")).unwrap();
        let mut cfg_cr = std::fs::read(r2_cr.join(".git/config")).unwrap();
        cfg_cr.extend_from_slice(b"\n[x]\r\ty = 1\n");
        std::fs::write(r2_cr.join(".git/config"), cfg_cr).unwrap();
        assert!(
            matches!(safe_git_command(&r2_cr), Err(TigError::Security(_))),
            "R29 P0-2c: bare-CR SHA-1 sparse-index 040000 bomb must fail closed before C Git"
        );
        assert!(
            t2.elapsed() < std::time::Duration::from_secs(3),
            "R29 P0-2 took {:?}",
            t2.elapsed()
        );

        // 3. R29 P0-3: Linked worktree stray `<git_dir>/config` and bare-`\r` comment cannot
        //    spoof `detect_git_dir_hash_len` to 32 and bypass `TREE` stack-overflow check.
        let r3_main = temp.path().join("r29_p0_3_main");
        let r3_wt = temp.path().join("r29_p0_3_wt");
        init_repo(&r3_main, &[]);
        run_git(
            &r3_main,
            &[
                "worktree",
                "add",
                "-b",
                "wt-branch",
                r3_wt.to_str().unwrap(),
            ],
        );
        let wt_git_dir = r3_main.join(".git/worktrees/r29_p0_3_wt");
        // Plant stray SHA-256 config in linked worktree's git_dir (ignored by Git & gix!).
        std::fs::write(
            wt_git_dir.join("config"),
            "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n",
        )
        .unwrap();
        assert_eq!(
            detect_git_dir_hash_len(Some(&wt_git_dir)).unwrap(),
            20,
            "R29 P0-3a: linked worktree must use common_dir/config, ignoring stray git_dir/config"
        );
        // Bare-CR config with `# objectformat sha256` comment must also stay 20.
        let r3_comment = temp.path().join("r29_p0_3_comment");
        init_repo(&r3_comment, &[]);
        std::fs::write(
            r3_comment.join(".git/config"),
            b"[core]\r\trepositoryformatversion = 1\n# objectformat sha256\n",
        )
        .unwrap();
        assert_eq!(
            detect_git_dir_hash_len(Some(&r3_comment.join(".git"))).unwrap(),
            20,
            "R29 P0-3b: bare-CR config comment must not spoof SHA-256 hash_len"
        );
        // Inline `[section] key = val` + backslash continuation + bare `\r` must detect SHA-256 (32).
        assert!(
            detect_sha256_in_c_config_bytes(
                b"[core]\rbare = false\n[core] repositoryformatversion = 1\n[extensions] objectformat = \\\n\tsha256\n"
            ),
            "R29 P0-3c: inline bare-CR + continuation SHA-256 config must be detected"
        );
        // Bare-`\r` config `[include] path = <fifo>` must fail closed non-blockingly!
        #[cfg(unix)]
        {
            let r3_fifo_repo = temp.path().join("r29_p0_3_bare_cr_include_fifo");
            init_repo(&r3_fifo_repo, &[]);
            let fifo_path = r3_fifo_repo.join(".git/inc_fifo");
            let mk_status = std::process::Command::new("mkfifo")
                .arg(&fifo_path)
                .status()
                .expect("mkfifo");
            assert!(mk_status.success());
            std::fs::write(
                r3_fifo_repo.join(".git/config"),
                b"[core]\rbare = false\n[include]\n\tpath = inc_fifo\n",
            )
            .unwrap();
            let t_fifo = std::time::Instant::now();
            let res_fifo = verify_discovery_metadata_nonblocking(&r3_fifo_repo);
            assert!(
                res_fifo.is_err(),
                "bare-CR config [include] FIFO must fail closed in verify_discovery_metadata_nonblocking"
            );
            assert!(
                t_fifo.elapsed() < std::time::Duration::from_secs(3),
                "bare-CR [include] FIFO check took {:?}",
                t_fifo.elapsed()
            );
        }
        // Craft a 0-entry SHA-1 index with a depth-300 TREE extension in linked worktree.
        let mut tree_ext = Vec::new();
        for i in 0..300usize {
            let name = if i == 0 {
                String::new()
            } else {
                format!("d{i}")
            };
            tree_ext.extend_from_slice(name.as_bytes());
            tree_ext.push(0);
            tree_ext.extend_from_slice(b"-1 1\n");
        }
        tree_ext.extend_from_slice(b"leaf\0-1 0\n");
        let mut idx_bytes = Vec::new();
        idx_bytes.extend_from_slice(b"DIRC");
        idx_bytes.extend_from_slice(&2u32.to_be_bytes());
        idx_bytes.extend_from_slice(&0u32.to_be_bytes());
        idx_bytes.extend_from_slice(b"TREE");
        idx_bytes.extend_from_slice(&(tree_ext.len() as u32).to_be_bytes());
        idx_bytes.extend_from_slice(&tree_ext);
        idx_bytes.extend_from_slice(&[0x11u8; 20]);
        std::fs::write(wt_git_dir.join("index"), &idx_bytes).unwrap();
        assert!(
            verify_index_binary_nonblocking(&wt_git_dir.join("index"), false).is_err(),
            "R29 P0-3c: linked worktree index TREE depth-300 must be rejected despite stray sha256 config"
        );

        // 4. R29 P0-4: Unsorted tree object must fail closed with Security (never unreachable! panic).
        let r4 = temp.path().join("r29_p0_4_unsorted_tree");
        init_repo(&r4, &[]);
        let mut b_lo = run_git_stdin(&r4, &["hash-object", "-w", "--stdin"], b"alpha 111\n");
        let mut b_hi = run_git_stdin(&r4, &["hash-object", "-w", "--stdin"], b"omega 999\n");
        if b_lo > b_hi {
            std::mem::swap(&mut b_lo, &mut b_hi);
        }
        let b_z = run_git_stdin(&r4, &["hash-object", "-w", "--stdin"], b"z-content\n");
        let parent_tree_r4 = write_raw_tree(&r4, &[("100644", "a", &b_lo), ("100644", "z", &b_z)]);
        let parent_commit_r4 = run_git(
            &r4,
            &["commit-tree", &parent_tree_r4, "-m", "sorted parent"],
        );
        // Deliberately UNSORTED child tree: "z" before "a"!
        let child_tree_r4 = write_raw_tree(&r4, &[("100644", "z", &b_z), ("100644", "a", &b_hi)]);
        let child_commit_r4 = run_git(
            &r4,
            &[
                "commit-tree",
                &child_tree_r4,
                "-p",
                &parent_commit_r4,
                "-m",
                "unsorted child",
            ],
        );
        let child_commit_r4_oid = gix::ObjectId::from_hex(child_commit_r4.as_bytes()).unwrap();
        let eng4 = crate::engine::GitEngine::open(Some(&r4)).expect("open r4");
        assert!(
            matches!(
                crate::blame::compute_blame_cancellable(
                    eng4.repository(),
                    Some(&r4),
                    child_commit_r4_oid,
                    "a",
                    &cancel,
                ),
                Err(TigError::Security(_))
            ),
            "R29 P0-4: unsorted tree must return TigError::Security (never panic in gix-blame)"
        );

        // 5. R29 P0-5: Lying MIDX + `core.multiPackIndex=false` + bare `\r` cannot mask packed bomb.
        let r5 = temp.path().join("r29_p0_5_midx_mask");
        init_repo(&r5, &[]);
        let (t27_r5, _) = build_binary_tree_bomb(&r5, 27);
        let packed_bomb_commit = run_git(&r5, &["commit-tree", &t27_r5, "-m", "packed bomb"]);
        run_git(&r5, &["update-ref", "refs/heads/main", &packed_bomb_commit]);
        run_git(&r5, &["repack", "-ad"]);
        let pack_dir = r5.join(".git/objects/pack");
        let idx_name = std::fs::read_dir(&pack_dir)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .find(|n| {
                std::path::Path::new(n)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("idx"))
            })
            .expect("pack idx");
        // Write a syntactically valid MIDX whose PNAM lists `idx_name` while OIDL has 0 objects!
        let mut pnam = idx_name.into_bytes();
        pnam.push(0);
        while pnam.len() % 4 != 0 {
            pnam.push(0);
        }
        let header_and_toc: u64 = 12 + 5 * 12; // 4 chunks + sentinel
        let off_pnam = header_and_toc;
        let off_fanout = off_pnam + pnam.len() as u64;
        let off_oid_list = off_fanout + 1024;
        let off_offsets = off_oid_list;
        let off_end = off_offsets;
        let mut midx = Vec::new();
        midx.extend_from_slice(b"MIDX");
        midx.push(1); // version
        midx.push(1); // SHA-1
        midx.push(4); // 4 chunks
        midx.push(0); // 0 base files
        midx.extend_from_slice(&1u32.to_be_bytes()); // 1 pack
        for (cid, off) in [
            (b"PNAM", off_pnam),
            (b"OIDF", off_fanout),
            (b"OIDL", off_oid_list),
            (b"OOFF", off_offsets),
            (b"\0\0\0\0", off_end),
        ] {
            midx.extend_from_slice(cid);
            midx.extend_from_slice(&off.to_be_bytes());
        }
        midx.extend_from_slice(&pnam);
        midx.extend_from_slice(&[0u8; 1024]); // empty OIDF fanout
        midx.extend_from_slice(&[0x22u8; 20]); // checksum trailer
        std::fs::write(pack_dir.join("multi-pack-index"), &midx).unwrap();
        let mut cfg5 = std::fs::read(r5.join(".git/config")).unwrap();
        cfg5.extend_from_slice(b"\n[core]\r\tmultiPackIndex = false\n");
        std::fs::write(r5.join(".git/config"), cfg5).unwrap();
        assert!(
            matches!(safe_git_command(&r5), Err(TigError::Security(_))),
            "R29 P0-5: lying MIDX with core.multiPackIndex=false + bare-CR must not mask packed tree bomb"
        );

        // 6. R29 P0-6: Self-referential cyclic tag + malformed commit `HEAD^{tree}` must never
        //    infinite-loop or panic.
        let r6 = temp.path().join("r29_p0_6_peel_cycle");
        init_repo(&r6, &[]);
        // Write a self-referential loose tag object directly at a fixed synthetic OID by hashing
        // the payload via `git hash-object --literally` and moving the zlib object to `cyc_oid`.
        let cyc_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let cyc_oid = gix::ObjectId::from_hex(cyc_hex.as_bytes()).unwrap();
        let cyc_payload = format!(
            "object {cyc_hex}\ntype tag\ntag loop\ntagger Alice Developer <alice@example.com> 1700000000 +0000\n\ncycle\n"
        );
        let actual_tag_hex = run_git_stdin(
            &r6,
            &["hash-object", "-w", "-t", "tag", "--stdin", "--literally"],
            cyc_payload.as_bytes(),
        );
        let src_loose = r6
            .join(".git/objects")
            .join(&actual_tag_hex[..2])
            .join(&actual_tag_hex[2..]);
        let loose_dir = r6.join(".git/objects/aa");
        std::fs::create_dir_all(&loose_dir).unwrap();
        std::fs::copy(&src_loose, loose_dir.join(&cyc_hex[2..])).unwrap();
        std::fs::create_dir_all(r6.join(".git/refs/tags")).unwrap();
        std::fs::write(r6.join(".git/refs/tags/loop"), format!("{cyc_hex}\n")).unwrap();
        let eng6 = crate::engine::GitEngine::open(Some(&r6)).expect("open r6");
        let t6 = std::time::Instant::now();
        assert!(
            matches!(
                peel_object_to_kind_bounded(eng6.repository(), cyc_oid, gix::objs::Kind::Commit),
                Err(TigError::Security(_))
            ),
            "R29 P0-6a: peel_object_to_kind_bounded must detect self-referential tag cycle"
        );
        assert!(
            matches!(
                eng6.parse_rev_args(&["loop".to_string()]),
                Err(TigError::Security(_))
            ),
            "R29 P0-6b: parse_rev_args must reject cyclic tag without hanging"
        );
        assert!(
            eng6.resolve_revision("loop^{commit}").is_err(),
            "R29 P0-6c: resolve_revision(loop^{{commit}}) must fail cleanly without hanging"
        );
        assert!(
            matches!(
                crate::tree::read_tree_at_path(eng6.repository(), cyc_oid, ""),
                Err(TigError::Security(_))
            ),
            "R29 P0-6d: read_tree_at_path must reject cyclic tag"
        );
        assert!(
            matches!(
                crate::tree::read_blob_at_commit_path(eng6.repository(), cyc_oid, "a.txt"),
                Err(TigError::Security(_))
            ),
            "R29 P0-6e: read_blob_at_commit_path must reject cyclic tag"
        );
        assert!(
            !crate::revwalk::commit_modifies_pathspecs(
                eng6.repository(),
                cyc_oid,
                &[],
                &["a.txt".to_string()],
            ),
            "R29 P0-6f: commit_modifies_pathspecs must not hang on cyclic tag"
        );
        // Malformed commit (missing `tree ` header) peeled via `resolve_revision("HEAD^{tree}")`
        // must fail cleanly instead of panicking with `.expect("valid commit")`.
        let bad_commit_hex = run_git_stdin(
            &r6,
            &[
                "hash-object",
                "-w",
                "-t",
                "commit",
                "--stdin",
                "--literally",
            ],
            b"author Alice <alice@example.com> 1700000000 +0000\n\nno tree line\n",
        );
        let bad_commit_oid = gix::ObjectId::from_hex(bad_commit_hex.as_bytes()).unwrap();
        assert!(
            peel_object_to_kind_bounded(eng6.repository(), bad_commit_oid, gix::objs::Kind::Tree)
                .is_err(),
            "R29 P0-6g: peel_object_to_kind_bounded must return Err (never panic) on malformed commit"
        );
        std::fs::write(
            r6.join(".git/refs/heads/badcommit"),
            format!("{bad_commit_hex}\n"),
        )
        .unwrap();
        assert!(
            eng6.resolve_revision("badcommit^{tree}").is_err(),
            "R29 P0-6h: resolve_revision(badcommit^{{tree}}) must return Err (never panic)"
        );
        assert!(
            t6.elapsed() < std::time::Duration::from_secs(2),
            "R29 P0-6 took {:?}",
            t6.elapsed()
        );

        // 7. R29 P0-7: `verify_modules_dir_nonblocking` must deduplicate BEFORE invoking
        //    `verify_related_git_dir_nonblocking` so 500 symlinks to one module don't amplify I/O.
        let r7 = temp.path().join("r29_p0_7_modules_dedup");
        init_repo(&r7, &[]);
        let sub_mod = r7.join(".git/modules/sub");
        std::fs::create_dir_all(sub_mod.join("objects")).unwrap();
        std::fs::create_dir_all(sub_mod.join("refs/heads")).unwrap();
        std::fs::create_dir_all(sub_mod.join("logs")).unwrap();
        std::fs::write(sub_mod.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            sub_mod.join("config"),
            "[core]\n\trepositoryformatversion = 0\n",
        )
        .unwrap();
        for i in 0..500 {
            std::os::unix::fs::symlink("sub", r7.join(".git/modules").join(format!("link_{i:03}")))
                .unwrap();
            std::os::unix::fs::symlink("..", sub_mod.join("refs").join(format!("back_{i:03}")))
                .unwrap();
        }
        let t7 = std::time::Instant::now();
        assert!(
            verify_modules_dir_nonblocking(&r7.join(".git"), &r7.join(".git")).is_ok(),
            "R29 P0-7: verify_modules_dir_nonblocking must dedup symlinked module gitdirs before validating"
        );
        assert!(
            t7.elapsed() < std::time::Duration::from_secs(2),
            "R29 P0-7 took {:?}",
            t7.elapsed()
        );

        // 8. R29 P0-8: `count_commits_for_spec` with pathspecs must NOT expand ancestor tree-DAG bombs.
        let r8 = temp.path().join("r29_p0_8_revlist_count");
        init_repo(&r8, &[]);
        let rev_base = run_git(&r8, &["rev-parse", "HEAD"]);
        let (t27_r8, _) = build_binary_tree_bomb(&r8, 27);
        let b_f1 = run_git_stdin(&r8, &["hash-object", "-w", "--stdin"], b"v1\n");
        let b_f2 = run_git_stdin(&r8, &["hash-object", "-w", "--stdin"], b"v2\n");
        let t_r8_c1 = write_raw_tree(
            &r8,
            &[("40000", "bomb", &t27_r8), ("100644", "file.txt", &b_f1)],
        );
        let rev_add_bomb = run_git(
            &r8,
            &["commit-tree", &t_r8_c1, "-p", &rev_base, "-m", "add bomb"],
        );
        let t_r8_c2 = write_raw_tree(&r8, &[("100644", "file.txt", &b_f2)]);
        let rev_del_bomb = run_git(
            &r8,
            &[
                "commit-tree",
                &t_r8_c2,
                "-p",
                &rev_add_bomb,
                "-m",
                "delete bomb, edit file",
            ],
        );
        run_git(&r8, &["update-ref", "refs/heads/main", &rev_del_bomb]);
        let rev_del_bomb_oid = gix::ObjectId::from_hex(rev_del_bomb.as_bytes()).unwrap();
        let eng8 = crate::engine::GitEngine::open(Some(&r8)).expect("open r8");
        let t8 = std::time::Instant::now();
        for (ps, expected) in [(".", 3usize), ("file.txt", 2usize), ("bomb", 2usize)] {
            let spec = crate::RevwalkSpec {
                included: vec![rev_del_bomb_oid],
                excluded: Vec::new(),
                pathspecs: vec![ps.to_string()],
                display_title: ps.to_string(),
                order: tigrs_core::CommitOrder::default(),
            };
            assert_eq!(
                eng8.count_commits_for_spec(&spec).expect("engine count"),
                expected,
                "R29 P0-8: GitEngine::count_commits_for_spec({ps}) must match without expanding T_27"
            );
            assert_eq!(
                crate::revwalk::count_commits_for_spec(&r8, &spec).expect("revwalk count"),
                expected,
                "R29 P0-8: revwalk::count_commits_for_spec({ps}) must match without expanding T_27"
            );
        }
        assert!(
            t8.elapsed() < std::time::Duration::from_secs(2),
            "R29 P0-8 took {:?}",
            t8.elapsed()
        );
    }
}
