// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Git repository discovery and format detection.

use crate::types::RepoInfo;
use std::path::Path;
use tigrs_core::error::{Result, TigError};

/// Refuses every configuration source on disk or in the environment for `gix`'s
/// security-sensitive lookups, accepting *only* programmatic [`gix::config::Source::Api`]
/// overrides injected by `tigrs` itself (such as `core.useReplaceRefs=false`).
///
/// `gix` defaults to `gix::config::section::is_trusted`, which accepts
/// `.git/config` (and `.git/config.worktree`, plus anything they `include`)
/// whenever the repository directory is owned by the current user. That
/// ownership check says nothing about provenance: a repository cloned or
/// unpacked from a hostile source is owned by whoever cloned it.
///
/// `gix` consults this predicate at the points where configuration can name an
/// external program, a network endpoint, or certain filesystem/ignore paths:
/// `filter.<driver>.clean`/`.smudge`/`.process`, `diff.<driver>.command`/
/// `.textconv`, `merge.<driver>.command`, `core.sshCommand`, `ssh.variant`,
/// `credential.helper`, remote URLs, `core.worktree`,
/// `gitoxide.core.shallowFile`, `core.useReplaceRefs`, `core.symlinks`, and
/// `core.excludesFile`. Allowing only `Source::Api` leaves `gix_filter::Pipeline`
/// and the `gix_diff`/`gix_merge` driver tables empty while allowing our
/// explicit `Source::Api` overrides (`core.useReplaceRefs=false`, plus the safe
/// non-executable `core.symlinks` and trusted non-repo `core.excludesFile`
/// promoted by [`promote_safe_gix_config`]).
///
/// Two distinct zero-click attacks are closed by this, both triggered merely by
/// rendering the status or diff view of a non-reftable repository:
///
/// 1. A worktree `.gitattributes` saying `* filter=evil` combined with a
///    repository-local `[filter "evil"] clean = <command>`.
/// 2. A worktree `.gitattributes` binding every path to a driver the *user*
///    legitimately defined in `~/.gitconfig`, which lets the repository choose
///    which of the user's external programs is fed attacker-controlled bytes
///    and an attacker-chosen `%f` path.
///
/// Disabling `core.useReplaceRefs` via `Source::Api` additionally eliminates
/// both `refs/replace/*` scanner/subprocess differentials and blocking
/// `File::open` deadlocks on FIFOs planted under `.git/refs/replace/`.
fn allow_only_api_config_source(meta: &gix::config::file::Metadata) -> bool {
    meta.source == gix::config::Source::Api
}

/// Accepts configuration originating from trusted non-repository scopes
/// (`GitInstallation`, `System`, `Git` (`$XDG_CONFIG_HOME/git/config`), `User`
/// (`~/.gitconfig` / `GIT_CONFIG_GLOBAL`), `Env`, `Cli`, `EnvOverride`) while
/// unconditionally rejecting repository-local `.git/config` (`Local`),
/// `.git/config.worktree` (`Worktree`), and any files they `[include]`/`[includeIf]`.
fn is_trusted_non_repo_config_source(meta: &gix::config::file::Metadata) -> bool {
    matches!(
        meta.source,
        gix::config::Source::GitInstallation
            | gix::config::Source::System
            | gix::config::Source::Git
            | gix::config::Source::User
            | gix::config::Source::Env
            | gix::config::Source::Cli
            | gix::config::Source::EnvOverride
    )
}

/// Returns the platform default `core.symlinks=<bool>` override without performing
/// any filesystem write probe.
fn default_core_symlinks_override() -> &'static str {
    if gix::fs::Capabilities::default().symlink {
        "core.symlinks=true"
    } else {
        "core.symlinks=false"
    }
}

/// Security-hardening `Source::Api` config overrides shared across every `gix` repository open
/// (main repositories, related submodules/worktrees, and isolated validation handles) so
/// validators and consumers share identical object-lookup and disambiguation semantics:
/// - `core.useReplaceRefs=false`: disables `refs/replace/*` substitution and FIFO traps.
/// - `core.multiPackIndex=false`: prevents lying `multi-pack-index` files from masking or
///   redirecting packed objects between validators and consumers.
/// - `core.commitGraph=false`: prevents forged `.git/objects/info/commit-graph` files from
///   injecting unvalidated parents or `root_tree_id`s across `gix` and C Git.
/// - `core.disambiguate=none`: prevents untrusted `.git/config` from forcing `peel_to_kind`
///   during prefix resolution in `rev_parse_single`.
/// - `diff.renames=true` / `status.renames=true`: prevents untrusted `.git/config` from enabling
///   exhaustive `copies` mode (`FromSetOfModifiedFilesAndAllSources`).
/// - `gitoxide.objects.allocLimit=134217728`: bounds per-object/index/pack allocation to 128 MiB.
/// - `index.threads=1`: eliminates `IEOT` multi-threaded index parser differentials.
/// - `{diff,status,merge}.renameLimit=1000`: bounds rename matrices against untrusted `= 0`.
/// - `status.showUntrackedFiles=all`: ensures Tier-1 `gix` status matches Tier-2 CLI `-uall`
///   even when user `~/.gitconfig` or repo `.git/config` sets `status.showUntrackedFiles=no`.
const HARDENED_GIX_CONFIG_OVERRIDES: &[&str] = &[
    "core.useReplaceRefs=false",
    "core.multiPackIndex=false",
    "core.commitGraph=false",
    "core.disambiguate=none",
    "diff.renames=true",
    "status.renames=true",
    "status.showUntrackedFiles=all",
    "gitoxide.objects.allocLimit=134217728",
    "index.threads=1",
    "diff.renameLimit=1000",
    "status.renameLimit=1000",
    "merge.renameLimit=1000",
];

/// Hardens `gix` open options for related repositories (submodules and linked worktrees)
/// initiated by an opened repository, validating target gitdir metadata non-blockingly before
/// `gix` opens any files inside it.
///
/// Always injects `core.symlinks=<platform_default>` under `Source::Api` so `gix` never
/// creates/unlinks temporary `__file_link*` probe symlinks inside submodule worktrees, and
/// optionally forwards a trusted non-repo `core.excludesFile` promoted from the parent open.
fn guard_related_repository(
    related: gix::open::RelatedRepository<'_>,
    options: gix::open::Options,
    promoted_excludes: Option<&gix::bstr::BStr>,
) -> gix::Result<std::ops::ControlFlow<(), gix::open::Options>> {
    use gix::bstr::ByteSlice;

    if let Err(err) = crate::path_security::verify_related_git_dir_nonblocking(
        related.git_dir,
        related.inferred_worktree,
    ) {
        return Err(gix::error::Message::new(err.to_string()).into());
    }
    let mut overrides: Vec<gix::bstr::BString> = HARDENED_GIX_CONFIG_OVERRIDES
        .iter()
        .copied()
        .chain(std::iter::once(default_core_symlinks_override()))
        .map(gix::bstr::BString::from)
        .collect();
    if let Some(excludes) = promoted_excludes {
        // `gix::open::Options::config_overrides` trims ASCII whitespace around `=`,
        // so only forward values that round-trip verbatim.
        if !excludes.is_empty() && excludes.trim() == excludes.as_bytes() {
            let mut kv = gix::bstr::BString::from("core.excludesFile=");
            kv.extend_from_slice(excludes.as_bytes());
            overrides.push(kv);
        }
    }
    Ok(std::ops::ControlFlow::Continue(
        options
            .filter_config_section(allow_only_api_config_source)
            .config_overrides(overrides),
    ))
}

/// Shared holder for the promoted trusted non-repository `core.excludesFile` path,
/// refreshed whenever [`crate::invalidation::CacheInvalidator::purge_caches`] reloads
/// the primary repository so related submodule opens inherit the latest value.
pub(crate) type SharedPromotedExcludes =
    std::sync::Arc<parking_lot::RwLock<Option<gix::bstr::BString>>>;

/// Hardens the `gix` open options used for every repository `tigrs` opens in-process.
///
/// The per-trust-level defaults are preserved (so a repository owned by another
/// user stays on `gix`'s reduced-permission profile), security-sensitive
/// configuration lookups accept only programmatic `Source::Api` overrides,
/// `core.useReplaceRefs=false` disables `refs/replace/*` unconditionally,
/// `core.multiPackIndex=false` eliminates MIDX validator/consumer differentials,
/// `core.disambiguate=none` prevents config-triggered `peel_to_kind` loops/panics,
/// `gitoxide.objects.allocLimit=134217728` (128 MiB) bounds object/index/pack
/// allocations against untrusted OOM bombs, and `configure_related_repository`
/// validates related submodules/worktrees non-blockingly before opening them.
///
/// Note that `core.symlinks` is intentionally NOT pinned here so
/// [`promote_safe_gix_config`] can read an explicit `core.symlinks` from
/// repository/user config immediately after open and promote it (or the platform
/// default) into `Source::Api` before any status/diff call runs.
fn harden_open_options_with_related_excludes(
    options: gix::open::Options,
    _trust: gix::sec::Trust,
    promoted_excludes: SharedPromotedExcludes,
) -> gix::open::Options {
    options
        .filter_config_section(allow_only_api_config_source)
        .config_overrides(HARDENED_GIX_CONFIG_OVERRIDES.iter().copied())
        .configure_related_repository(move |related, related_opts| {
            let guard = promoted_excludes.read();
            let excludes = guard.as_deref().map(gix::bstr::BStr::new);
            guard_related_repository(related, related_opts, excludes)
        })
}

/// Promotes safe, non-executable configuration values into a programmatic
/// [`gix::config::Source::Api`] section on `repo` so `allow_only_api_config_source`
/// neither triggers worktree-mutating symlink probes nor discards trusted user
/// global ignore files:
///
/// 1. `core.symlinks`: When `filter_config_section` rejects all non-API sources,
///    `gix::Repository::filesystem_options()` and `gix::diff::resource_cache()`
///    fall back to `gix_fs::Capabilities::probe_symlink()`, which creates and
///    unlinks a dangling symlink (`__file_link<rand>`) in the worktree root on
///    every status refresh — even under `--read-only`, breaking read-only
///    worktrees (`EACCES` -> `symlink = false`) and overriding `core.symlinks = false`.
///    Promoting the configured boolean (or platform default, with zero disk I/O)
///    into `Source::Api` eliminates all probe writes while honoring `core.symlinks`.
/// 2. `core.excludesFile`: `gix`'s `excludes_file()` also filters through
///    `filter_config_section`, causing Tier-1 status to ignore user-global
///    `core.excludesFile` from `~/.gitconfig` or `$XDG_CONFIG_HOME/git/config`.
///    Promoting only trusted non-repository sources (never `Local` or `Worktree`)
///    restores parity with Tier-2 `git` while keeping repo-local `core.excludesFile`
///    neutralized.
pub(crate) fn promote_safe_gix_config(
    repo: &mut gix::Repository,
) -> Result<Option<gix::bstr::BString>> {
    let symlinks = repo
        .config_snapshot()
        .boolean("core.symlinks")
        .unwrap_or_else(|| gix::fs::Capabilities::default().symlink);

    let trusted_excludes = repo
        .config_snapshot()
        .plumbing()
        .raw_value_filter_by(
            "core",
            None,
            "excludesFile",
            is_trusted_non_repo_config_source,
        )
        .ok()
        .filter(|v| !v.is_empty());

    let mut cfg = repo.config_snapshot_mut();
    {
        let mut section = cfg
            .new_section_with_meta("core", None, gix::config::file::Metadata::api())
            .map_err(|err| {
                TigError::Git(format!(
                    "Failed to initialize API core config section: {err}"
                ))
            })?;
        let symlinks_val: &[u8] = if symlinks { b"true" } else { b"false" };
        section
            .push("symlinks", Some(gix::bstr::BStr::new(symlinks_val)))
            .map_err(|err| {
                TigError::Git(format!("Failed to promote core.symlinks config: {err}"))
            })?;
        if let Some(ref excludes) = trusted_excludes {
            section
                .push("excludesFile", Some(excludes.as_ref()))
                .map_err(|err| {
                    TigError::Git(format!("Failed to promote core.excludesFile config: {err}"))
                })?;
        }
    }
    cfg.commit()
        .map_err(|err| TigError::Git(format!("Failed to commit promoted gix config: {err}")))?;

    Ok(trusted_excludes)
}

/// Returns isolated, hardened `gix` open options that ignore global/system config,
/// reject all non-API security-sensitive configuration sources, disable `refs/replace/*` and
/// `multi-pack-index`, pin `core.disambiguate=none` and `core.symlinks=<platform_default>`
/// (preventing worktree symlink probes), bound `gix` object/index/pack allocations to
/// 128 MiB, pin `index.threads=1` to eliminate `IEOT` multi-threaded parser differentials, and
/// guard related repository opens.
pub(crate) fn isolated_hardened_open_options() -> gix::open::Options {
    gix::open::Options::isolated()
        .filter_config_section(allow_only_api_config_source)
        .config_overrides(
            HARDENED_GIX_CONFIG_OVERRIDES
                .iter()
                .copied()
                .chain(std::iter::once(default_core_symlinks_override())),
        )
        .configure_related_repository(|related, options| {
            guard_related_repository(related, options, None)
        })
}

/// Reopens a worktree-backed repository from its working directory using the same hardened
/// discovery options as [`discover_repository_with_shared_excludes`], preserving
/// `repo.workdir()` for submodules and `--separate-git-dir` repositories where
/// `gix::Repository::reload()` (which opens `self.git_dir()` with `open_path_as_is(true)`
/// while `allow_only_api_config_source` filters local `core.worktree`) would otherwise
/// discard the worktree.
///
/// Returns `Err(TigError::Security(_))` if discovery metadata validation fails, `core.worktree`
/// escapes the worktree, or the reopened repository redirects its worktree away from `work_dir`.
/// Returns `Ok(None)` if reopening fails non-fatally, the reopened repository does not retain a
/// worktree, or its canonical `git_dir` no longer matches `expected_git_dir`.
pub(crate) fn reopen_worktree_repository(
    work_dir: &Path,
    expected_git_dir: &Path,
    promoted_excludes: Option<SharedPromotedExcludes>,
) -> Result<Option<gix::Repository>> {
    crate::path_security::verify_discovery_metadata_nonblocking(work_dir)?;
    let shared =
        promoted_excludes.unwrap_or_else(|| std::sync::Arc::new(parking_lot::RwLock::new(None)));
    let related = std::sync::Arc::clone(&shared);
    let Ok(ts_repo) = gix::ThreadSafeRepository::discover_opts(
        work_dir,
        gix::discover::upwards::Options::default(),
        move |options, trust| {
            harden_open_options_with_related_excludes(
                options,
                trust,
                std::sync::Arc::clone(&related),
            )
        },
    ) else {
        return Ok(None);
    };
    let reopened: gix::Repository = ts_repo.into();

    let Some(reopened_wd) = reopened.workdir() else {
        return Ok(None);
    };
    let expected_wd_canon = resolve_path_even_if_missing(work_dir)?;
    let actual_wd_canon = resolve_path_even_if_missing(reopened_wd)?;
    if actual_wd_canon != expected_wd_canon {
        return Err(TigError::Security(format!(
            "Untrusted repository reload redirected worktree from '{}' to '{}'",
            expected_wd_canon.display(),
            actual_wd_canon.display()
        )));
    }
    verify_untrusted_core_worktree(
        reopened.git_dir(),
        reopened.common_dir(),
        Some(&expected_wd_canon),
    )?;
    let expected_canon = resolve_path_even_if_missing(expected_git_dir)?;
    let actual_canon = resolve_path_even_if_missing(reopened.git_dir())?;
    if actual_canon != expected_canon {
        return Ok(None);
    }
    Ok(Some(reopened))
}

/// Discovers and opens a Git repository starting from `path` (or current working directory).
///
/// Traverses parent directories upwards until a `.git` directory or gitfile is found.
/// Inspects the repository structure to detect if `--ref-format=reftable` is in use.
///
/// The repository is opened with hardened `gix` open options (see
/// `allow_only_api_config_source`), and `work_dir` is canonicalized and pinned via
/// [`crate::path_security::safe_git_command`] (`GIT_WORK_TREE` and `GIT_CONFIG_COUNT`
/// `core.worktree`), ensuring that neither repository configuration nor `.gitattributes`
/// can introduce external commands or worktree path differentials between `gix` and the
/// `git` CLI.
pub fn discover_repository(path: Option<&Path>) -> Result<(gix::Repository, RepoInfo)> {
    discover_repository_with_shared_excludes(path).map(|(repo, info, _)| (repo, info))
}

/// Discovers and opens a Git repository while also returning the shared promoted
/// `core.excludesFile` slot so [`crate::invalidation::CacheInvalidator::purge_caches`]
/// can keep related-repository opens synchronized across `gix::Repository::reload()`.
pub(crate) fn discover_repository_with_shared_excludes(
    path: Option<&Path>,
) -> Result<(gix::Repository, RepoInfo, SharedPromotedExcludes)> {
    let cwd = std::env::current_dir()?;
    let start_path = match path {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => cwd.join(p),
        None => cwd.clone(),
    };

    let effective_start = start_path
        .canonicalize()
        .unwrap_or_else(|_| start_path.clone());
    let discover_start = if effective_start.is_file() {
        effective_start.parent().unwrap_or(&effective_start)
    } else {
        effective_start.as_path()
    };

    // Validate `.git` / bare metadata (HEAD symref chain, config + includes, packed-refs,
    // reftable, alternates, and packfiles) non-blockingly BEFORE `gix` opens any file so
    // planted FIFOs or procfs symlinks fail closed immediately instead of hanging startup.
    crate::path_security::verify_discovery_metadata_nonblocking(discover_start)?;

    let promoted_excludes: SharedPromotedExcludes =
        std::sync::Arc::new(parking_lot::RwLock::new(None));
    let related_excludes = std::sync::Arc::clone(&promoted_excludes);
    let mut repo: gix::Repository = gix::ThreadSafeRepository::discover_opts(
        discover_start,
        gix::discover::upwards::Options::default(),
        move |options, trust| {
            harden_open_options_with_related_excludes(
                options,
                trust,
                std::sync::Arc::clone(&related_excludes),
            )
        },
    )
    .map_err(|err| {
        if gix::discover::upwards(discover_start).is_err() {
            TigError::RepoNotFound(start_path.clone())
        } else {
            let mut detail = err.to_string();
            let mut source = std::error::Error::source(&err);
            while let Some(cause) = source {
                let msg = cause.to_string();
                if !msg.is_empty() && !detail.contains(&msg) {
                    detail.push_str(": ");
                    detail.push_str(&msg);
                }
                source = cause.source();
            }
            TigError::Git(format!(
                "Failed to open repository at '{}': {detail}",
                start_path.display()
            ))
        }
    })?
    .into();

    let excludes = promote_safe_gix_config(&mut repo)?;
    *promoted_excludes.write() = excludes;

    let raw_git_dir = repo.git_dir();
    let git_dir = if raw_git_dir.is_absolute() {
        raw_git_dir.to_path_buf()
    } else {
        cwd.join(raw_git_dir)
    };
    let raw_common_dir = repo.common_dir();
    let common_dir = if raw_common_dir.is_absolute() {
        raw_common_dir.to_path_buf()
    } else {
        cwd.join(raw_common_dir)
    };
    let work_dir = repo
        .workdir()
        .map(|wd| wd.canonicalize().unwrap_or_else(|_| cwd.join(wd)));
    let is_bare = repo.is_bare();

    verify_discovered_worktree_anchor(
        &effective_start,
        &git_dir,
        &common_dir,
        work_dir.as_deref(),
    )?;
    verify_untrusted_core_worktree(&git_dir, &common_dir, work_dir.as_deref())?;

    let is_reftable = detect_reftable(&git_dir, &common_dir);
    if !is_reftable {
        crate::path_security::verify_repo_head_objects_nonblocking(&repo, &git_dir, &common_dir)?;
    }

    let canon_git_dir = git_dir.canonicalize().unwrap_or_else(|_| git_dir.clone());
    let start_dir = if effective_start.is_dir() {
        effective_start.as_path()
    } else {
        effective_start.parent().unwrap_or(&effective_start)
    };
    let prefix = if start_dir.starts_with(&canon_git_dir) {
        std::path::PathBuf::new()
    } else {
        work_dir
            .as_deref()
            .and_then(|wd| start_dir.strip_prefix(wd).ok())
            .filter(|rel| {
                !rel.components().any(|c| {
                    matches!(c, std::path::Component::Normal(s) if s.eq_ignore_ascii_case(".git"))
                })
            })
            .map(Path::to_path_buf)
            .unwrap_or_default()
    };

    let info = RepoInfo {
        git_dir,
        common_dir,
        work_dir,
        prefix,
        is_reftable,
        is_bare,
    };

    Ok((repo, info, promoted_excludes))
}

/// Resolves `path` component-by-component following symlinks (including dangling symlinks)
/// *before* folding `..` segments, preventing symlink-before-`..` escapes (`../escape/../missing`)
/// and dangling-symlink escapes (`../dangling -> /outside/missing`).
///
/// Fails closed with [`TigError::Security`] if symlink resolution exceeds 40 hops.
pub(crate) fn resolve_path_even_if_missing(path: &Path) -> Result<std::path::PathBuf> {
    use std::collections::VecDeque;
    use std::path::{Component, PathBuf};

    let abs_path = if path.is_relative() {
        std::env::current_dir()
            .map_err(|e| {
                TigError::Security(format!(
                    "Failed to determine current directory while resolving '{}': {e}",
                    path.display()
                ))
            })?
            .join(path)
    } else {
        path.to_path_buf()
    };

    let mut pending: VecDeque<PathBuf> = abs_path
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
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(meta) = std::fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    symlink_hops += 1;
                    if symlink_hops > 40 {
                        return Err(TigError::Security(format!(
                            "Symlink loop or excessive symlink depth resolving '{}'",
                            path.display()
                        )));
                    }
                    let target = std::fs::read_link(&cur).map_err(|e| {
                        TigError::Security(format!(
                            "Failed to read symlink '{}' while validating core.worktree: {e}",
                            cur.display()
                        ))
                    })?;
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

    Ok(cur)
}

/// Returns `true` if any path component inside `rel` equals `.git` (ASCII case-insensitive),
/// catching `.git`, `.GIT` on case-insensitive volumes, and nested `sub/.git`.
fn has_dot_git_component(rel: &Path) -> bool {
    rel.components().any(|comp| {
        matches!(
            comp,
            std::path::Component::Normal(seg) if seg.to_string_lossy().eq_ignore_ascii_case(".git")
        )
    })
}

/// Validates that the discovered `work_dir` is anchored to `start_path` / `git_dir` and was not
/// hijacked by an untrusted `.git/commondir` + `.git/gitdir` pair into another directory or
/// inside `.git/` metadata itself.
fn verify_discovered_worktree_anchor(
    start_path: &Path,
    git_dir: &Path,
    common_dir: &Path,
    work_dir: Option<&Path>,
) -> Result<()> {
    let Some(wd) = work_dir else {
        return Ok(());
    };
    let canon_git_dir = resolve_path_even_if_missing(git_dir)?;
    let canon_common_dir = resolve_path_even_if_missing(common_dir)?;
    let canon_wd = resolve_path_even_if_missing(wd)?;

    // 1. Worktree may never equal or lie inside git metadata, nor be named `.git`.
    if canon_wd.starts_with(&canon_git_dir)
        || canon_wd.starts_with(&canon_common_dir)
        || canon_wd
            .file_name()
            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(".git"))
    {
        return Err(TigError::Security(format!(
            "Untrusted repository worktree '{}' points inside Git metadata '{}'",
            canon_wd.display(),
            canon_git_dir.display()
        )));
    }

    let start_dir = if start_path.is_dir() {
        start_path
    } else {
        start_path.parent().unwrap_or(start_path)
    };
    let canon_start = resolve_path_even_if_missing(start_dir)?;

    // 2. If discovery began inside `git_dir` itself (e.g. `tigrs /repo/.git` or
    //    `tigrs /repo/.git/worktrees/wt`), require a verified bidirectional link from
    //    `<work_dir>/.git` (directory or gitfile) back to `canon_git_dir`.
    if canon_start.starts_with(&canon_git_dir) {
        let dot_git_in_wd = canon_wd.join(".git");
        if std::fs::symlink_metadata(&dot_git_in_wd).is_ok() {
            if dot_git_in_wd.is_dir() {
                if resolve_path_even_if_missing(&dot_git_in_wd)? == canon_git_dir {
                    return Ok(());
                }
            } else if let Some(target) =
                crate::path_security::parse_gitfile_target_nonblocking(&dot_git_in_wd, &canon_wd)?
                && resolve_path_even_if_missing(&target)? == canon_git_dir
            {
                return Ok(());
            }
        }
        return Err(TigError::Security(format!(
            "Untrusted repository gitdir '{}' redirects worktree to unlinked directory '{}'",
            canon_git_dir.display(),
            canon_wd.display()
        )));
    }

    // 3. Otherwise discovery walked upward from `start_dir` and found `<expected_wt>/.git`.
    //    Require `canon_wd == expected_wt`, rejecting `.git/commondir` + `.git/gitdir`
    //    redirection into arbitrary external directories.
    let mut cursor = Some(canon_start.as_path());
    while let Some(anc) = cursor {
        let cand_dot_git = anc.join(".git");
        if std::fs::symlink_metadata(&cand_dot_git).is_ok() {
            let matches_git_dir = if cand_dot_git.is_dir() {
                resolve_path_even_if_missing(&cand_dot_git).ok().as_deref()
                    == Some(canon_git_dir.as_path())
            } else {
                crate::path_security::parse_gitfile_target_nonblocking(&cand_dot_git, anc)?
                    .and_then(|t| resolve_path_even_if_missing(&t).ok())
                    .as_deref()
                    == Some(canon_git_dir.as_path())
            };
            if matches_git_dir {
                if canon_wd == anc {
                    return Ok(());
                }
                return Err(TigError::Security(format!(
                    "Untrusted repository '.git/gitdir' redirects worktree from '{}' to '{}'",
                    anc.display(),
                    canon_wd.display()
                )));
            }
        }
        cursor = anc.parent();
    }

    Err(TigError::Security(format!(
        "Untrusted repository worktree '{}' is not anchored to discovery path '{}'",
        canon_wd.display(),
        canon_start.display()
    )))
}

/// Validates that `.git/config`, `config.worktree`, and any recursively included config files
/// (`[include]` / `[includeIf]`) do not specify a `core.worktree` pointing outside the
/// discovered `work_dir` (or inside `.git` metadata), preventing differential worktree
/// resolution between in-process `gix` (`reject_all_config_sources`) and external `git` CLI
/// subprocesses.
pub(crate) fn verify_untrusted_core_worktree(
    git_dir: &Path,
    common_dir: &Path,
    work_dir: Option<&Path>,
) -> Result<()> {
    let canon_git_dir = resolve_path_even_if_missing(git_dir)?;
    let canon_common_dir = resolve_path_even_if_missing(common_dir)?;

    for resolved in crate::path_security::collect_core_worktree_targets(git_dir, common_dir)? {
        let Some(repo_root) = work_dir else {
            return Err(TigError::Security(format!(
                "Bare repository config specifies forbidden core.worktree '{}'",
                resolved.display()
            )));
        };
        let configured_tree = resolve_path_even_if_missing(&resolved)?;
        let escapes_or_dot_git = match configured_tree.strip_prefix(repo_root) {
            Ok(rel) => has_dot_git_component(rel),
            Err(_) => true,
        };
        if escapes_or_dot_git
            || configured_tree.starts_with(&canon_git_dir)
            || configured_tree.starts_with(&canon_common_dir)
        {
            return Err(TigError::Security(format!(
                "Repository config core.worktree '{}' escapes worktree '{}'",
                configured_tree.display(),
                repo_root.display()
            )));
        }
    }
    Ok(())
}

/// Detects whether the repository uses the reftable format.
///
/// Checks:
/// 1. Presence of `.git/reftable/` or `common_dir/reftable/` directory.
/// 2. Or `.git/HEAD` containing `ref: refs/heads/.invalid`.
fn detect_reftable(git_dir: &Path, common_dir: &Path) -> bool {
    if git_dir.join("reftable").is_dir() || common_dir.join("reftable").is_dir() {
        return true;
    }

    let head_file = git_dir.join("HEAD");
    if let Ok(buf) = crate::path_security::read_bounded_regular_file(&head_file, 4096)
        && buf.trim_ascii() == b"ref: refs/heads/.invalid"
    {
        return true;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_no_config_source_is_trusted_for_command_executing_keys() {
        use gix::config::Source;
        // Every source `gix` knows about. `filter.<drv>.clean`, `diff.<drv>.textconv`,
        // `core.sshCommand` and friends must not be honoured from any of them,
        // Every on-disk and environment config source must be refused; ONLY programmatic
        // `Source::Api` overrides injected by `tigrs` (e.g. `core.useReplaceRefs=false`) are allowed.
        for source in [
            Source::GitInstallation,
            Source::System,
            Source::Git,
            Source::User,
            Source::Local,
            Source::Worktree,
            Source::Env,
            Source::Cli,
            Source::Api,
            Source::EnvOverride,
        ] {
            let meta = gix::config::file::Metadata {
                path: None,
                source,
                level: 0,
                trust: gix::sec::Trust::Full,
            };
            let expected = source == Source::Api;
            assert_eq!(
                allow_only_api_config_source(&meta),
                expected,
                "source {source:?} trust mismatch"
            );
        }
    }

    #[test]
    fn test_detect_reftable_false_on_empty_dir() {
        let temp = tempfile::tempdir().unwrap();
        assert!(!detect_reftable(temp.path(), temp.path()));
    }

    #[test]
    fn test_detect_reftable_true_with_dir() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("reftable")).unwrap();
        assert!(detect_reftable(temp.path(), temp.path()));
    }

    #[test]
    fn test_detect_reftable_true_with_common_dir_on_linked_worktree() {
        let git_dir = tempfile::tempdir().unwrap();
        let common_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(common_dir.path().join("reftable")).unwrap();
        assert!(detect_reftable(git_dir.path(), common_dir.path()));
    }

    #[test]
    fn test_detect_reftable_true_with_invalid_head() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("HEAD"), "ref: refs/heads/.invalid\n").unwrap();
        assert!(detect_reftable(temp.path(), temp.path()));
    }

    #[test]
    fn test_discover_repository_nonexistent_path() {
        let nonexistent = Path::new("/nonexistent/fake/directory/for/testing");
        let res = discover_repository(Some(nonexistent));
        assert!(matches!(res, Err(TigError::RepoNotFound(_))));
    }

    #[test]
    fn test_discover_repository_from_nested_subdir() {
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().canonicalize().unwrap();

        // Initialize git repo using gix or git
        let _ = gix::init(&repo_root).expect("init git repo");

        let nested = repo_root.join("a/b/c/d");
        std::fs::create_dir_all(&nested).unwrap();

        let (repo, info) = discover_repository(Some(&nested)).expect("discovery from subdir");
        assert!(!info.is_bare);
        assert!(!info.is_reftable);
        assert_eq!(info.work_dir.as_deref().unwrap(), repo_root.as_path());
        assert!(repo.workdir().is_some());
    }

    #[test]
    fn test_discover_repository_rejects_nonexistent_parent_traversal_and_dot_git_worktree() {
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().join("repo");
        let _ = gix::init(&repo_root).expect("init git repo");

        // 1. Nonexistent path escaping via `..` must NOT pass `starts_with(repo_root)`.
        std::fs::write(
            repo_root.join(".git").join("config"),
            "[core]\n\tworktree = ../../outside_nonexistent_dir\n",
        )
        .unwrap();
        let err = discover_repository(Some(&repo_root))
            .expect_err("nonexistent parent-traversal core.worktree must be rejected");
        assert!(matches!(err, TigError::Security(_)), "got: {err:?}");

        // 2. `core.worktree` targeting `.git/hooks` inside the repo must be rejected.
        std::fs::write(
            repo_root.join(".git").join("config"),
            "[core]\n\tworktree = .git/hooks\n",
        )
        .unwrap();
        let err = discover_repository(Some(&repo_root))
            .expect_err("core.worktree inside .git must be rejected");
        assert!(matches!(err, TigError::Security(_)), "got: {err:?}");

        // 3. Config bomb must fail closed rather than silently returning empty targets.
        let mut bomb = String::new();
        for i in 0..4500 {
            let _ = std::fmt::Write::write_fmt(
                &mut bomb,
                format_args!("[filter \"bomb_{i:05}\"]\n\tclean = true\n"),
            );
        }
        bomb.push_str("[core]\n\tworktree = /etc\n");
        std::fs::write(repo_root.join(".git").join("config"), &bomb).unwrap();
        let err = discover_repository(Some(&repo_root))
            .expect_err("config bomb in discovery must fail closed");
        assert!(matches!(err, TigError::Security(_)), "got: {err:?}");

        // 4. Case-insensitive `.GIT/hooks` and nested `sub/.git` must be rejected.
        for bad_wt in ["../.GIT/hooks", "../sub/.git"] {
            std::fs::write(
                repo_root.join(".git").join("config"),
                format!("[core]\n\tworktree = {bad_wt}\n"),
            )
            .unwrap();
            let err = discover_repository(Some(&repo_root))
                .expect_err("case-insensitive or nested .git worktree must be rejected");
            assert!(
                matches!(err, TigError::Security(_)),
                "wt={bad_wt} got: {err:?}"
            );
        }

        // 5. Symlink-before-`..` and dangling symlink escapes must be rejected.
        #[cfg(unix)]
        {
            let outside_sub = temp.path().join("outside").join("sub");
            std::fs::create_dir_all(&outside_sub).unwrap();
            std::os::unix::fs::symlink(&outside_sub, repo_root.join("escape")).unwrap();
            std::fs::write(
                repo_root.join(".git").join("config"),
                "[core]\n\tworktree = ../escape/../nonexistent_outside\n",
            )
            .unwrap();
            let err = discover_repository(Some(&repo_root))
                .expect_err("symlink-before-.. escape must be rejected");
            assert!(matches!(err, TigError::Security(_)), "got: {err:?}");

            std::os::unix::fs::symlink(
                temp.path().join("outside").join("dangling_target"),
                repo_root.join("dangling"),
            )
            .unwrap();
            std::fs::write(
                repo_root.join(".git").join("config"),
                "[core]\n\tworktree = ../dangling\n",
            )
            .unwrap();
            let err = discover_repository(Some(&repo_root))
                .expect_err("dangling symlink worktree escape must be rejected");
            assert!(matches!(err, TigError::Security(_)), "got: {err:?}");
        }

        // 6. Relative path resolution: `[core] worktree = ..` with a relative `git_dir`
        //    resolves against the canonical absolute repo root instead of collapsing to "".
        let valid_wt_rel = resolve_path_even_if_missing(Path::new(".")).expect("resolve '.'");
        assert!(valid_wt_rel.is_absolute(), "relative '.' must absolutize");
        std::fs::write(
            repo_root.join(".git").join("config"),
            "[core]\n\tworktree = ..\n",
        )
        .unwrap();
        let (_, info) = discover_repository(Some(&repo_root))
            .expect("valid core.worktree = .. pointing at repo root must succeed");
        assert!(info.git_dir.is_absolute());
        assert!(info.common_dir.is_absolute());
    }

    #[test]
    fn test_is_trusted_non_repo_config_source() {
        use gix::config::Source;
        for source in [
            Source::GitInstallation,
            Source::System,
            Source::Git,
            Source::User,
            Source::Local,
            Source::Worktree,
            Source::Env,
            Source::Cli,
            Source::Api,
            Source::EnvOverride,
        ] {
            let meta = gix::config::file::Metadata {
                path: None,
                source,
                level: 0,
                trust: gix::sec::Trust::Full,
            };
            let expected = !matches!(source, Source::Local | Source::Worktree | Source::Api);
            assert_eq!(
                is_trusted_non_repo_config_source(&meta),
                expected,
                "source {source:?} trusted non-repo mismatch"
            );
        }
    }

    #[test]
    fn test_load_status_does_not_probe_worktree_and_honors_core_symlinks_and_trusted_excludes() {
        use std::process::Command;

        #[cfg(unix)]
        struct RestorePermissions {
            path: std::path::PathBuf,
            mode: u32,
        }
        #[cfg(unix)]
        impl Drop for RestorePermissions {
            fn drop(&mut self) {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    &self.path,
                    std::fs::Permissions::from_mode(self.mode),
                );
            }
        }

        let run_git = |dir: &Path, args: &[&str]| {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "Alice Developer")
                .env("GIT_AUTHOR_EMAIL", "alice@example.com")
                .env("GIT_COMMITTER_NAME", "Alice Developer")
                .env("GIT_COMMITTER_EMAIL", "alice@example.com")
                .current_dir(dir)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} in {} failed: {}",
                args,
                dir.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        };

        let temp = tempfile::tempdir().unwrap();

        // 1. Read-only worktree with a tracked symlink: `load_status` must NOT probe
        //    the worktree with `__file_link*` (which would hit EACCES on 0555 and flip
        //    `filesystem_options().symlink` to false, falsely marking `link` dirty).
        let ro_repo = temp.path().join("ro_repo");
        std::fs::create_dir_all(&ro_repo).unwrap();
        run_git(&ro_repo, &["init", "-b", "main"]);
        std::fs::write(ro_repo.join("a.txt"), "hello\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("a.txt", ro_repo.join("link")).unwrap();
        #[cfg(unix)]
        run_git(&ro_repo, &["add", "a.txt", "link"]);
        #[cfg(not(unix))]
        run_git(&ro_repo, &["add", "a.txt"]);
        run_git(&ro_repo, &["commit", "-m", "initial"]);

        {
            #[cfg(unix)]
            let _ro_guard = {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&ro_repo, std::fs::Permissions::from_mode(0o555)).unwrap();
                RestorePermissions {
                    path: ro_repo.clone(),
                    mode: 0o755,
                }
            };

            let engine = crate::engine::GitEngine::open(Some(&ro_repo)).expect("open ro_repo");
            engine.set_read_only(true);
            assert_eq!(
                engine.repository().filesystem_options().unwrap().symlink,
                gix::fs::Capabilities::default().symlink,
                "read-only worktree must keep platform default symlink capability without probing"
            );
            let report = engine
                .load_status(&tigrs_core::CancellationToken::none())
                .expect("load_status on read-only worktree");
            assert!(
                report.staged.is_empty()
                    && report.unstaged.is_empty()
                    && report.untracked.is_empty()
                    && report.unmerged.is_empty(),
                "clean read-only repo with symlink must report clean status, got: {report:?}"
            );

            // Isolated hardened open must also avoid probing read-only worktrees.
            let iso = gix::open_opts(&ro_repo, isolated_hardened_open_options())
                .expect("isolated open on read-only worktree");
            assert_eq!(
                iso.filesystem_options().unwrap().symlink,
                gix::fs::Capabilities::default().symlink,
                "isolated_hardened_open_options must not probe read-only worktrees"
            );
        }

        // 2. Explicit `core.symlinks = false` in `.git/config` must be honored rather than
        //    overridden by `probe_symlink()`.
        run_git(&ro_repo, &["config", "core.symlinks", "false"]);
        let (repo_no_sym, _) =
            discover_repository(Some(&ro_repo)).expect("discover repo with core.symlinks=false");
        assert!(
            !repo_no_sym.filesystem_options().unwrap().symlink,
            "core.symlinks=false must be preserved in filesystem_options()"
        );

        // 3. Trusted non-repo `core.excludesFile` (`User` / `Git`) must be honored in Tier-1
        //    `scan_status_gix`, while repo-local `Source::Local` `core.excludesFile` stays blocked
        //    and an empty higher-priority `User` override suppresses a lower-priority `System` file.
        let global_ignore = temp.path().join("global_ignore");
        let hostile_ignore = temp.path().join("hostile_ignore");
        std::fs::write(&global_ignore, "*.local\n").unwrap();
        std::fs::write(&hostile_ignore, "*.hostile\n").unwrap();

        let excl_repo = temp.path().join("excl_repo");
        std::fs::create_dir_all(&excl_repo).unwrap();
        run_git(&excl_repo, &["init", "-b", "main"]);
        std::fs::write(excl_repo.join("tracked.txt"), "v1\n").unwrap();
        run_git(&excl_repo, &["add", "tracked.txt"]);
        run_git(&excl_repo, &["commit", "-m", "init"]);
        run_git(
            &excl_repo,
            &[
                "config",
                "core.excludesFile",
                hostile_ignore.to_str().unwrap(),
            ],
        );
        std::fs::write(excl_repo.join("secret.local"), "ignored globally\n").unwrap();
        std::fs::write(excl_repo.join("evil.hostile"), "must not be ignored\n").unwrap();
        std::fs::write(excl_repo.join("plain.txt"), "visible untracked\n").unwrap();

        let open_unpromoted = || -> gix::Repository {
            let slot: SharedPromotedExcludes = std::sync::Arc::new(parking_lot::RwLock::new(None));
            gix::ThreadSafeRepository::discover_opts(
                &excl_repo,
                gix::discover::upwards::Options::default(),
                move |mut opts, trust| {
                    // Isolate from the test host's `~/.gitconfig` / `/etc/gitconfig` so only
                    // `.git/config` (`Local`) and the sections explicitly added below are present.
                    opts.permissions.config.git_binary = false;
                    opts.permissions.config.system = false;
                    opts.permissions.config.git = false;
                    opts.permissions.config.user = false;
                    opts.permissions.config.env = false;
                    harden_open_options_with_related_excludes(
                        opts,
                        trust,
                        std::sync::Arc::clone(&slot),
                    )
                },
            )
            .expect("open excl_repo")
            .into()
        };

        // 3a. Without trusted global `core.excludesFile`, repo-local `hostile_ignore` stays ignored.
        {
            let mut repo = open_unpromoted();
            let promoted = promote_safe_gix_config(&mut repo).expect("promote local-only");
            assert!(
                promoted.is_none(),
                "repo-local core.excludesFile must never be promoted"
            );
            let (_, _, untracked, _) =
                crate::status::scan_status_gix(&repo, &tigrs_core::CancellationToken::none())
                    .expect("scan local-only");
            let paths: Vec<&str> = untracked.iter().map(|i| i.path.as_str()).collect();
            assert!(
                paths.contains(&"evil.hostile"),
                "repo-local core.excludesFile must stay blocked, got: {paths:?}"
            );
            assert!(paths.contains(&"secret.local"), "got: {paths:?}");
            assert!(paths.contains(&"plain.txt"), "got: {paths:?}");
        }

        // 3b. Trusted `Source::User` and `Source::Git` (`$XDG_CONFIG_HOME/git/config`)
        //     `core.excludesFile` are promoted and honored while `Source::Local` stays blocked.
        for trusted_source in [gix::config::Source::User, gix::config::Source::Git] {
            let mut repo = open_unpromoted();
            {
                let mut cfg = repo.config_snapshot_mut();
                let mut sec = cfg
                    .new_section_with_meta(
                        "core",
                        None,
                        gix::config::file::Metadata::from(trusted_source),
                    )
                    .expect("add trusted core section");
                sec.push(
                    "excludesFile",
                    Some(gix::bstr::BStr::new(
                        global_ignore.as_os_str().as_encoded_bytes(),
                    )),
                )
                .expect("push trusted excludesFile");
                cfg.commit().expect("commit trusted config");
            }
            let promoted = promote_safe_gix_config(&mut repo).expect("promote trusted");
            assert!(
                promoted.is_some(),
                "trusted {trusted_source:?} core.excludesFile must be promoted"
            );
            let (_, _, untracked, _) =
                crate::status::scan_status_gix(&repo, &tigrs_core::CancellationToken::none())
                    .expect("scan with trusted excludesFile");
            let paths: Vec<&str> = untracked.iter().map(|i| i.path.as_str()).collect();
            assert!(
                !paths.contains(&"secret.local"),
                "trusted {trusted_source:?} core.excludesFile must hide secret.local, got: {paths:?}"
            );
            assert!(
                paths.contains(&"evil.hostile"),
                "repo-local core.excludesFile must stay blocked alongside {trusted_source:?}, got: {paths:?}"
            );
            assert!(paths.contains(&"plain.txt"), "got: {paths:?}");
        }

        // 3c. Higher-priority empty `User` value overrides lower-priority `System` value.
        {
            let mut repo = open_unpromoted();
            {
                let mut cfg = repo.config_snapshot_mut();
                let mut sys = cfg
                    .new_section_with_meta(
                        "core",
                        None,
                        gix::config::file::Metadata::from(gix::config::Source::System),
                    )
                    .expect("add system section");
                sys.push(
                    "excludesFile",
                    Some(gix::bstr::BStr::new(
                        global_ignore.as_os_str().as_encoded_bytes(),
                    )),
                )
                .expect("push system excludesFile");
                let mut usr = cfg
                    .new_section_with_meta(
                        "core",
                        None,
                        gix::config::file::Metadata::from(gix::config::Source::User),
                    )
                    .expect("add user section");
                usr.push("excludesFile", Some(gix::bstr::BStr::new(b"")))
                    .expect("push empty user excludesFile");
                cfg.commit().expect("commit system+user config");
            }
            let promoted = promote_safe_gix_config(&mut repo).expect("promote empty override");
            assert!(
                promoted.is_none(),
                "empty higher-priority User excludesFile must suppress lower-priority System file"
            );
            let (_, _, untracked, _) =
                crate::status::scan_status_gix(&repo, &tigrs_core::CancellationToken::none())
                    .expect("scan with empty user override");
            let paths: Vec<&str> = untracked.iter().map(|i| i.path.as_str()).collect();
            assert!(
                paths.contains(&"secret.local"),
                "secret.local should remain untracked when User sets empty excludesFile, got: {paths:?}"
            );
        }

        // 4. Related submodule worktree (0555) with a tracked symlink must also remain clean
        //    under `guard_related_repository` without probing the submodule worktree.
        #[cfg(unix)]
        {
            let sub_origin = temp.path().join("sub_origin");
            std::fs::create_dir_all(&sub_origin).unwrap();
            run_git(&sub_origin, &["init", "-b", "main"]);
            std::fs::write(sub_origin.join("sub.txt"), "sub\n").unwrap();
            std::os::unix::fs::symlink("sub.txt", sub_origin.join("sublink")).unwrap();
            run_git(&sub_origin, &["add", "sub.txt", "sublink"]);
            run_git(&sub_origin, &["commit", "-m", "sub init"]);

            let parent_repo = temp.path().join("parent_repo");
            std::fs::create_dir_all(&parent_repo).unwrap();
            run_git(&parent_repo, &["init", "-b", "main"]);
            std::fs::write(parent_repo.join("root.txt"), "root\n").unwrap();
            run_git(&parent_repo, &["add", "root.txt"]);
            run_git(&parent_repo, &["commit", "-m", "parent init"]);
            run_git(
                &parent_repo,
                &[
                    "-c",
                    "protocol.file.allow=always",
                    "submodule",
                    "add",
                    sub_origin.to_str().unwrap(),
                    "sub",
                ],
            );
            run_git(&parent_repo, &["commit", "-m", "add sub"]);

            let sub_wt = parent_repo.join("sub");
            let _sub_ro_guard = {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&sub_wt, std::fs::Permissions::from_mode(0o555)).unwrap();
                RestorePermissions {
                    path: sub_wt,
                    mode: 0o755,
                }
            };

            let mut parent_engine =
                crate::engine::GitEngine::open(Some(&parent_repo)).expect("open parent_repo");
            let report = parent_engine
                .load_status(&tigrs_core::CancellationToken::none())
                .expect("load_status with read-only submodule");
            assert!(
                report.unstaged.is_empty() && report.untracked.is_empty(),
                "read-only submodule with tracked symlink must stay clean, got: {report:?}"
            );

            // 5. Cache reloads (`purge_worktree_caches` / `purge_caches`) call `gix::Repository::reload()`,
            //    which discards in-memory config edits; verify promoted `core.symlinks` and
            //    read-only worktree cleanliness survive reloads without probing the worktree.
            parent_engine
                .purge_worktree_caches()
                .expect("purge_worktree_caches on parent_repo");
            let post_reload_parent = parent_engine
                .load_status(&tigrs_core::CancellationToken::none())
                .expect("load_status after reload with read-only submodule");
            assert!(
                post_reload_parent.unstaged.is_empty() && post_reload_parent.untracked.is_empty(),
                "read-only submodule must stay clean after purge_worktree_caches, got: {post_reload_parent:?}"
            );
        }

        // 6. Explicit `core.symlinks = false` and read-only `0555` worktree with tracked symlink
        //    must both survive `GitEngine::purge_worktree_caches()` and `purge_caches()`.
        {
            let mut no_sym_engine =
                crate::engine::GitEngine::open(repo_no_sym.workdir()).expect("open repo_no_sym");
            assert!(
                !no_sym_engine
                    .repository()
                    .filesystem_options()
                    .expect("fs opts before reload")
                    .symlink
            );
            no_sym_engine
                .purge_worktree_caches()
                .expect("purge_worktree_caches on repo_no_sym");
            assert!(
                !no_sym_engine
                    .repository()
                    .filesystem_options()
                    .expect("fs opts after purge_worktree_caches")
                    .symlink,
                "core.symlinks = false must remain honored after purge_worktree_caches()"
            );
            no_sym_engine
                .purge_caches()
                .expect("purge_caches on repo_no_sym");
            assert!(
                !no_sym_engine
                    .repository()
                    .filesystem_options()
                    .expect("fs opts after purge_caches")
                    .symlink,
                "core.symlinks = false must remain honored after purge_caches()"
            );
        }

        #[cfg(unix)]
        {
            let ro_reload_repo = temp.path().join("ro_reload_repo");
            std::fs::create_dir_all(&ro_reload_repo).unwrap();
            run_git(&ro_reload_repo, &["init", "-b", "main"]);
            std::fs::write(ro_reload_repo.join("target.txt"), "hello\n").unwrap();
            std::os::unix::fs::symlink("target.txt", ro_reload_repo.join("link")).unwrap();
            run_git(&ro_reload_repo, &["add", "target.txt", "link"]);
            run_git(&ro_reload_repo, &["commit", "-m", "init"]);

            let _ro_guard = {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&ro_reload_repo, std::fs::Permissions::from_mode(0o555))
                    .unwrap();
                RestorePermissions {
                    path: ro_reload_repo.clone(),
                    mode: 0o755,
                }
            };

            let mut ro_engine =
                crate::engine::GitEngine::open(Some(&ro_reload_repo)).expect("open ro_reload_repo");
            let before = ro_engine
                .load_status(&tigrs_core::CancellationToken::none())
                .expect("status before reload");
            assert!(before.unstaged.is_empty() && before.staged.is_empty());

            ro_engine
                .purge_worktree_caches()
                .expect("purge_worktree_caches on 0555 worktree");
            let after = ro_engine
                .load_status(&tigrs_core::CancellationToken::none())
                .expect("status after reload on 0555 worktree");
            assert!(
                after.unstaged.is_empty() && after.staged.is_empty() && after.untracked.is_empty(),
                "0555 worktree with tracked symlink must stay clean after reload, got: {after:?}"
            );
        }

        // 7. Opening `GitEngine` directly inside a Git submodule (`parent/sub/.git` ->
        //    `../.git/modules/sub`) OR a `--separate-git-dir` repository must preserve
        //    `repo.workdir()`, `!repo.is_bare()`, and Tier-1 `scan_status_gix` across
        //    `purge_worktree_caches()` and `purge_caches()`.
        {
            let sub_src = temp.path().join("sub_reload_src");
            std::fs::create_dir_all(&sub_src).unwrap();
            run_git(&sub_src, &["init", "-b", "main"]);
            std::fs::write(sub_src.join("inside.txt"), "v1\n").unwrap();
            run_git(&sub_src, &["add", "inside.txt"]);
            run_git(&sub_src, &["commit", "-m", "sub init"]);

            let host_repo = temp.path().join("host_reload_repo");
            std::fs::create_dir_all(&host_repo).unwrap();
            run_git(&host_repo, &["init", "-b", "main"]);
            std::fs::write(host_repo.join("root.txt"), "root\n").unwrap();
            run_git(&host_repo, &["add", "root.txt"]);
            run_git(&host_repo, &["commit", "-m", "host init"]);
            run_git(
                &host_repo,
                &[
                    "-c",
                    "protocol.file.allow=always",
                    "submodule",
                    "add",
                    sub_src.to_str().unwrap(),
                    "sub",
                ],
            );
            run_git(&host_repo, &["commit", "-m", "add sub"]);

            let sub_dir = host_repo.join("sub");
            let mut sub_engine =
                crate::engine::GitEngine::open(Some(&sub_dir)).expect("open submodule directly");
            assert!(sub_engine.repository().workdir().is_some());
            assert!(!sub_engine.repository().is_bare());

            // Modify a tracked file inside the submodule, then reload caches.
            std::fs::write(sub_dir.join("inside.txt"), "v2\n").unwrap();
            sub_engine
                .purge_worktree_caches()
                .expect("purge_worktree_caches inside submodule");
            assert!(
                sub_engine.repository().workdir().is_some(),
                "submodule repo.workdir() must not become None after purge_worktree_caches"
            );
            assert!(
                !sub_engine.repository().is_bare(),
                "submodule repo.is_bare() must remain false after purge_worktree_caches"
            );
            let (_, unstaged, _, _) = crate::status::scan_status_gix(
                sub_engine.repository(),
                &tigrs_core::CancellationToken::none(),
            )
            .expect("Tier-1 scan_status_gix must still work inside submodule after reload");
            assert!(
                unstaged.iter().any(|i| i.path == "inside.txt"),
                "Tier-1 status inside reloaded submodule must detect modified inside.txt, got: {unstaged:?}"
            );

            sub_engine
                .purge_caches()
                .expect("purge_caches inside submodule");
            assert!(sub_engine.repository().workdir().is_some());
            assert!(!sub_engine.repository().is_bare());
        }

        {
            let sep_git = temp.path().join("separate_gitdir_store");
            let sep_wt = temp.path().join("separate_gitdir_wt");
            std::fs::create_dir_all(&sep_wt).unwrap();
            run_git(
                &sep_wt,
                &[
                    "init",
                    "-b",
                    "main",
                    "--separate-git-dir",
                    sep_git.to_str().unwrap(),
                ],
            );
            std::fs::write(sep_wt.join("alpha.txt"), "one\n").unwrap();
            run_git(&sep_wt, &["add", "alpha.txt"]);
            run_git(&sep_wt, &["commit", "-m", "separate init"]);

            let mut sep_engine = crate::engine::GitEngine::open(Some(&sep_wt))
                .expect("open --separate-git-dir repo");
            assert!(sep_engine.repository().workdir().is_some());
            std::fs::write(sep_wt.join("alpha.txt"), "two\n").unwrap();
            sep_engine
                .purge_worktree_caches()
                .expect("purge_worktree_caches on --separate-git-dir repo");
            assert!(
                sep_engine.repository().workdir().is_some(),
                "--separate-git-dir repo.workdir() must remain Some after reload"
            );
            assert!(!sep_engine.repository().is_bare());
            let (_, unstaged, _, _) = crate::status::scan_status_gix(
                sep_engine.repository(),
                &tigrs_core::CancellationToken::none(),
            )
            .expect("Tier-1 scan_status_gix must still work on --separate-git-dir after reload");
            assert!(
                unstaged.iter().any(|i| i.path == "alpha.txt"),
                "Tier-1 status on reloaded --separate-git-dir must detect alpha.txt, got: {unstaged:?}"
            );
        }
    }

    #[test]
    fn test_discovery_from_file_dot_git_bare_core_worktree_symlink_loop_and_reopen_mismatch() {
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().join("repo");
        std::fs::create_dir_all(repo_root.join("sub/nested")).unwrap();
        let _ = gix::init(&repo_root).expect("init repo");
        let file_path = repo_root.join("sub/nested/hello.txt");
        std::fs::write(&file_path, "hello\n").unwrap();

        // 1. Discovering from a file path uses its parent dir and computes `prefix`.
        let (_repo, info_file) = discover_repository(Some(&file_path)).expect("discover from file");
        assert_eq!(info_file.prefix, std::path::PathBuf::from("sub/nested"));

        // 2. Discovering directly from `.git` passes bidirectional worktree anchor check with empty prefix.
        let (_repo_gd, info_gd) =
            discover_repository(Some(&repo_root.join(".git"))).expect("discover from .git");
        assert_eq!(info_gd.prefix, std::path::PathBuf::new());
        assert_eq!(
            info_gd.work_dir.as_deref(),
            Some(repo_root.canonicalize().unwrap().as_path())
        );

        // 3. `reopen_worktree_repository` returns Ok(None) when `expected_git_dir` does not match.
        let wrong_git_dir = temp.path().join("wrong_git");
        std::fs::create_dir_all(&wrong_git_dir).unwrap();
        assert!(matches!(
            reopen_worktree_repository(&repo_root, &wrong_git_dir, None),
            Ok(None)
        ));

        // 4. Bare repository specifying `core.worktree` fails closed with Security error.
        let bare_root = temp.path().join("bare.git");
        let _ = gix::init_bare(&bare_root).expect("init bare");
        let bare_cfg = bare_root.join("config");
        let existing = std::fs::read_to_string(&bare_cfg).unwrap_or_default();
        std::fs::write(
            &bare_cfg,
            format!("{existing}\n[core]\n\tworktree = /tmp\n"),
        )
        .unwrap();
        let bare_err = discover_repository(Some(&bare_root))
            .expect_err("bare repo with core.worktree must fail closed");
        assert!(
            matches!(bare_err, TigError::Security(_)),
            "got: {bare_err:?}"
        );

        // 5. `resolve_path_even_if_missing` fails closed on symlink loops (> 40 hops).
        #[cfg(unix)]
        {
            let loop_a = temp.path().join("loop_a");
            let loop_b = temp.path().join("loop_b");
            std::os::unix::fs::symlink(&loop_b, &loop_a).unwrap();
            std::os::unix::fs::symlink(&loop_a, &loop_b).unwrap();
            let loop_err =
                resolve_path_even_if_missing(&loop_a).expect_err("symlink loop must fail closed");
            assert!(
                matches!(loop_err, TigError::Security(_)),
                "got: {loop_err:?}"
            );
        }
    }
}
