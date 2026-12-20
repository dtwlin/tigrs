// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Persistent command and search history manager for `tigrs`.
//!
//! Manages historical command and search prompt inputs with deduplication,
//! bounded capacity, interactive navigation (`Up`/`Down`), and persistent
//! disk storage at `$TIGRS_HISTORY`, `$XDG_DATA_HOME/tigrs/history`, or
//! `$HOME/.local/share/tigrs/history`.

use crate::error::{Result, TigError};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::env;
use std::path::{Path, PathBuf};

/// Default maximum number of history entries retained in memory and on disk.
pub(crate) const DEFAULT_HISTORY_SIZE: usize = 500;

/// Maximum allowed history file size (4 MiB) to prevent OOM or special-file hangs.
const MAX_HISTORY_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Manages interactive command and search prompt history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryManager {
    entries: Vec<String>,
    max_entries: usize,
    /// Navigation cursor index:
    /// `None` when at the prompt draft line.
    /// `Some(idx)` when browsing entry at `entries[idx]`.
    cursor: Option<usize>,
    /// Saved draft input before user started pressing Up.
    draft: String,
    /// Path to file where history is persisted.
    path: Option<PathBuf>,
    /// Set when `load_from_path` fails on an existing file so `save()` does not overwrite it.
    load_failed: bool,
}

impl Default for HistoryManager {
    fn default() -> Self {
        Self::new(DEFAULT_HISTORY_SIZE)
    }
}

impl HistoryManager {
    /// Creates a new in-memory [`HistoryManager`] with the given capacity limit (`0` disables history).
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            max_entries,
            cursor: None,
            draft: String::new(),
            path: None,
            load_failed: false,
        }
    }

    /// Creates a [`HistoryManager`] bound to a persistent file path (`max_entries == 0` disables history).
    pub fn with_path(path: PathBuf, max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            max_entries,
            cursor: None,
            draft: String::new(),
            path: Some(path),
            load_failed: false,
        }
    }

    /// Updates the maximum retained history entry count, trimming oldest entries if needed.
    ///
    /// Setting `max_entries` to `0` clears in-memory history and disables further recording/saving.
    pub fn set_max_entries(&mut self, max_entries: usize) {
        self.max_entries = max_entries;
        if self.entries.len() > max_entries {
            let excess = self.entries.len() - max_entries;
            self.entries.drain(0..excess);
            self.cursor = None;
            self.draft.clear();
        }
    }

    /// Resolves the default persistent history file path using `tigrs`-specific locations only:
    ///
    /// 1. `$TIGRS_HISTORY` if set to an absolute path.
    /// 2. `$XDG_DATA_HOME/tigrs/history` if `$XDG_DATA_HOME` is set to an absolute path.
    /// 3. `$HOME/.local/share/tigrs/history` if `$HOME` is set to an absolute path.
    #[must_use]
    pub fn default_history_path() -> Option<PathBuf> {
        let tigrs_hist = env::var("TIGRS_HISTORY").ok();
        let xdg_data_home = env::var("XDG_DATA_HOME").ok();
        let home = env::var("HOME").ok();
        Self::default_history_path_from(
            tigrs_hist.as_deref(),
            xdg_data_home.as_deref(),
            home.as_deref(),
        )
    }

    fn default_history_path_from(
        tigrs_history: Option<&str>,
        xdg_data_home: Option<&str>,
        home: Option<&str>,
    ) -> Option<PathBuf> {
        if let Some(raw) = tigrs_history {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.is_absolute() {
                    return Some(p);
                }
            }
        }

        if let Some(raw) = xdg_data_home {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let base = PathBuf::from(trimmed);
                if base.is_absolute() {
                    return Some(base.join("tigrs").join("history"));
                }
            }
        }

        if let Some(raw) = home {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let home_path = PathBuf::from(trimmed);
                if home_path.is_absolute() {
                    return Some(
                        home_path
                            .join(".local")
                            .join("share")
                            .join("tigrs")
                            .join("history"),
                    );
                }
            }
        }

        None
    }

    /// Returns the active persistent file path, if any.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Returns all history entries from oldest to newest.
    #[cfg(test)]
    fn entries(&self) -> &[String] {
        &self.entries
    }

    /// Returns the number of history entries.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true if the history is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Clears all history entries and resets navigation.
    #[cfg(test)]
    fn clear(&mut self) {
        self.entries.clear();
        self.cursor = None;
        self.draft.clear();
    }

    /// Adds a new command or search query to the history.
    ///
    /// - Sanitizes ANSI escapes, C0/C1 controls, DEL, and `BiDi` overrides.
    /// - Strips embedded `\r` and `\n` characters so entries remain single-line.
    /// - Trims leading and trailing whitespace.
    /// - Ignores empty entries.
    /// - Deduplicates consecutive identical entries.
    /// - Discards oldest entries if `max_entries` is exceeded.
    /// - Resets navigation state.
    pub fn add(&mut self, entry: &str) {
        if self.max_entries == 0 {
            self.cursor = None;
            self.draft.clear();
            return;
        }
        let sanitized = crate::ansi::strip_control_chars(entry);
        let single_line: Cow<'_, str> = if sanitized.contains('\n') {
            Cow::Owned(sanitized.chars().filter(|&c| c != '\n').collect())
        } else {
            sanitized
        };
        let trimmed = single_line.trim();
        if trimmed.is_empty() {
            return;
        }

        // Avoid duplicate consecutive entries
        if self.entries.last().map(String::as_str) == Some(trimmed) {
            self.cursor = None;
            self.draft.clear();
            return;
        }

        self.entries.push(trimmed.to_string());
        if self.entries.len() > self.max_entries {
            self.entries.remove(0);
        }

        self.cursor = None;
        self.draft.clear();
    }

    /// Navigates to the previous (older) history entry.
    ///
    /// If currently at the draft line, saves `current_input` and navigates to the
    /// most recent entry. Subsequent calls move progressively backward.
    pub fn prev(&mut self, current_input: &str) -> Option<&str> {
        if self.entries.is_empty() {
            return None;
        }

        match self.cursor {
            None => {
                self.draft = current_input.to_string();
                let last_idx = self.entries.len() - 1;
                self.cursor = Some(last_idx);
                Some(&self.entries[last_idx])
            }
            Some(0) => {
                // Already at oldest entry
                Some(&self.entries[0])
            }
            Some(idx) => {
                let prev_idx = idx - 1;
                self.cursor = Some(prev_idx);
                Some(&self.entries[prev_idx])
            }
        }
    }

    /// Navigates to the next (newer) history entry.
    ///
    /// If returning past the newest entry, restores the saved draft input.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<&str> {
        if self.entries.is_empty() {
            return None;
        }

        match self.cursor {
            None => None,
            Some(idx) if idx + 1 < self.entries.len() => {
                let next_idx = idx + 1;
                self.cursor = Some(next_idx);
                Some(&self.entries[next_idx])
            }
            Some(_) => {
                // Return to draft input
                self.cursor = None;
                Some(&self.draft)
            }
        }
    }

    /// Resets the navigation cursor back to the draft line.
    pub fn reset_navigation(&mut self) {
        self.cursor = None;
        self.draft.clear();
    }

    /// Loads history entries from the configured persistent file path, sanitizing ANSI and control sequences.
    pub fn load(&mut self) -> Result<()> {
        if let Some(path) = self.path.clone() {
            self.load_from_path(&path)
        } else {
            Ok(())
        }
    }

    /// Loads history entries from a specific file path.
    fn load_from_path(&mut self, path: &Path) -> Result<()> {
        if self.max_entries == 0 {
            self.entries.clear();
            self.cursor = None;
            self.draft.clear();
            self.load_failed = false;
            return Ok(());
        }
        let bytes = match crate::fs::read_bounded_file(path, MAX_HISTORY_FILE_BYTES, "history") {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.load_failed = false;
                return Ok(());
            }
            Err(err) => {
                self.load_failed = true;
                return Err(TigError::Io(err));
            }
        };

        let mut loaded = VecDeque::with_capacity(self.max_entries.min(1024));
        for raw_line in bytes.split(|&b| b == b'\n') {
            if raw_line.is_empty() {
                continue;
            }
            let decoded = String::from_utf8_lossy(raw_line);
            let sanitized = crate::ansi::strip_control_chars(&decoded);
            let trimmed = sanitized.trim();
            if !trimmed.is_empty() && loaded.back().map(String::as_str) != Some(trimmed) {
                if loaded.len() == self.max_entries {
                    loaded.pop_front();
                }
                loaded.push_back(trimmed.to_string());
            }
        }

        self.entries = Vec::from(loaded);
        self.cursor = None;
        self.draft.clear();
        self.load_failed = false;
        Ok(())
    }

    /// Saves the current history entries atomically to the configured persistent file path.
    pub fn save(&self) -> Result<()> {
        if self.max_entries == 0 || self.load_failed {
            return Ok(());
        }
        if let Some(path) = &self.path {
            self.save_to_path(path)
        } else {
            Ok(())
        }
    }

    /// Saves the current history entries atomically to a specific file path with `0600` permissions
    /// (creating missing parent directories with mode `0700` on Unix).
    fn save_to_path(&self, path: &Path) -> Result<()> {
        let mut buf = String::new();
        for entry in &self.entries {
            for ch in entry.chars() {
                if ch != '\r' && ch != '\n' {
                    buf.push(ch);
                }
            }
            buf.push('\n');
        }
        crate::fs::atomic_write_private(path, buf.as_bytes(), "history", "history")
            .map_err(TigError::Io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};

    #[test]
    fn test_history_dedup_and_bounds() {
        let mut hist = HistoryManager::new(3);
        hist.add("cmd1");
        hist.add("cmd1"); // consecutive duplicate ignored
        assert_eq!(hist.len(), 1);

        hist.add("cmd2");
        hist.add("cmd3");
        assert_eq!(hist.len(), 3);
        assert_eq!(hist.entries(), &["cmd1", "cmd2", "cmd3"]);

        hist.add("cmd4"); // exceeds capacity 3, drops cmd1
        assert_eq!(hist.len(), 3);
        assert_eq!(hist.entries(), &["cmd2", "cmd3", "cmd4"]);
    }

    #[test]
    fn test_history_navigation_and_draft() {
        let mut hist = HistoryManager::new(10);
        hist.add("alpha");
        hist.add("beta");
        hist.add("gamma");

        // Start typing a draft and press Up
        assert_eq!(hist.prev("my-draft"), Some("gamma"));
        assert_eq!(hist.prev("gamma"), Some("beta"));
        assert_eq!(hist.prev("beta"), Some("alpha"));
        // Oldest entry reached, stays at alpha
        assert_eq!(hist.prev("alpha"), Some("alpha"));

        // Now press Down to navigate back forward
        assert_eq!(hist.next(), Some("beta"));
        assert_eq!(hist.next(), Some("gamma"));
        // Returning past gamma restores original draft
        assert_eq!(hist.next(), Some("my-draft"));
        // Past draft returns None
        assert_eq!(hist.next(), None);
    }

    #[test]
    fn test_history_file_roundtrip_and_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let nested_dir = dir.path().join("tigrs_data");
        let hist_file = nested_dir.join("history");

        let mut hist = HistoryManager::with_path(hist_file.clone(), 5);
        hist.add("echo hello");
        hist.add("git status");
        hist.add("git log");
        hist.save().unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "history dir must be created with 0o700");
            let file_mode = fs::metadata(&hist_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "history file must be created with 0o600");
        }

        let mut reloaded = HistoryManager::with_path(hist_file, 5);
        reloaded.load().unwrap();
        assert_eq!(reloaded.entries(), &["echo hello", "git status", "git log"]);
    }

    #[test]
    fn test_history_strips_newlines_on_add_and_sanitizes_ansi_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let hist_file = dir.path().join("history");

        let mut hist = HistoryManager::with_path(hist_file.clone(), 10);
        hist.add("first\r\nline");
        hist.add("second\npart");
        assert_eq!(hist.entries(), &["firstline", "secondpart"]);
        hist.save().unwrap();

        // Poison the on-disk history file with ANSI escapes, OSC title injection, and BiDi overrides.
        fs::write(
            &hist_file,
            "clean cmd\n\x1b[31mred\x1b[2J\x1b]0;pwn\x07\u{202E}bidi\x00nul\n",
        )
        .unwrap();

        let mut loaded = HistoryManager::with_path(hist_file, 10);
        loaded.load().unwrap();
        assert_eq!(loaded.entries(), &["clean cmd", "redbidinul"]);
    }

    #[test]
    fn test_default_history_path_precedence_and_tigrs_only_paths() {
        // 1. $TIGRS_HISTORY wins over XDG_DATA_HOME and HOME
        assert_eq!(
            HistoryManager::default_history_path_from(
                Some("/var/tmp/custom_hist"),
                Some("/xdg/data"),
                Some("/home/alice"),
            ),
            Some(PathBuf::from("/var/tmp/custom_hist"))
        );

        // 2. $XDG_DATA_HOME/tigrs/history wins over HOME
        assert_eq!(
            HistoryManager::default_history_path_from(None, Some("/xdg/data"), Some("/home/alice")),
            Some(PathBuf::from("/xdg/data/tigrs/history"))
        );

        // 3. $HOME/.local/share/tigrs/history (even when dir does not yet exist; never ~/.tigrs_history)
        assert_eq!(
            HistoryManager::default_history_path_from(None, None, Some("/home/alice")),
            Some(PathBuf::from("/home/alice/.local/share/tigrs/history"))
        );

        // 4. Relative paths are rejected (CWE-114)
        assert_eq!(
            HistoryManager::default_history_path_from(
                Some("relative/hist"),
                Some(".local/share"),
                Some("."),
            ),
            None
        );

        // 5. All unset returns None
        assert_eq!(
            HistoryManager::default_history_path_from(None, None, None),
            None
        );
    }

    #[test]
    fn test_empty_history_and_whitespace_handling() {
        let mut hist = HistoryManager::new(5);
        assert!(hist.is_empty());
        assert_eq!(hist.len(), 0);

        // Blank and empty entries must be ignored
        hist.add("");
        hist.add("   \t\r\n  ");
        assert!(hist.is_empty());

        // Navigation on empty history
        assert_eq!(hist.prev("draft"), None);
        assert_eq!(hist.next(), None);
    }

    #[test]
    fn test_history_reset_cursor_and_no_path() {
        let mut hist = HistoryManager::new(5);
        hist.add("entry1");
        hist.add("entry2");

        assert_eq!(hist.prev("draft"), Some("entry2"));
        hist.reset_navigation();
        assert_eq!(hist.next(), None);

        // Saving without path is a clean no-op
        assert!(hist.save().is_ok());
        // Loading without path is a clean no-op
        assert!(hist.load().is_ok());
    }

    #[test]
    fn test_history_capacity_one() {
        let mut hist = HistoryManager::new(1);
        hist.add("first");
        hist.add("second");
        assert_eq!(hist.len(), 1);
        assert_eq!(hist.entries(), &["second"]);
    }

    #[test]
    fn test_history_default_path_and_clear() {
        let _ = HistoryManager::default_history_path();

        let new_path = PathBuf::from("/tmp/custom_history_test");
        let mut hist = HistoryManager::with_path(new_path.clone(), 10);
        hist.add("cmd1");
        hist.add("cmd2");
        assert_eq!(hist.len(), 2);
        assert!(!hist.is_empty());
        assert_eq!(hist.path(), Some(new_path.as_path()));

        hist.clear();
        assert_eq!(hist.len(), 0);
        assert!(hist.is_empty());
        assert_eq!(hist.next(), None);
    }

    #[test]
    fn test_history_load_exceeds_max_entries() {
        let dir = tempfile::tempdir().unwrap();
        let hist_file = dir.path().join("history");

        // Write 10 entries to the file directly
        let entries = (0..10)
            .map(|i| format!("command_{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&hist_file, entries).unwrap();

        // Load with max_entries = 3
        let mut hist = HistoryManager::with_path(hist_file, 3);
        hist.load().unwrap();
        assert_eq!(hist.len(), 3);
        assert_eq!(hist.entries(), &["command_7", "command_8", "command_9"]);
    }

    #[test]
    fn test_history_io_errors() {
        let dir = tempfile::tempdir().unwrap();
        let temp_dir = dir.path();

        // Loading from a directory instead of a file produces an error
        let mut hist_dir = HistoryManager::with_path(temp_dir.to_path_buf(), 5);
        assert!(hist_dir.load().is_err());

        // Saving to an invalid path (where a parent component is a file, not a directory)
        let blocker_file = temp_dir.join("blocker");
        fs::write(&blocker_file, "not a dir").unwrap();
        let invalid_save_path = blocker_file.join("sub").join("history");
        let mut hist_invalid = HistoryManager::with_path(invalid_save_path, 5);
        hist_invalid.add("test entry");
        assert!(hist_invalid.save().is_err());

        // Oversized history file (> 4 MiB) is rejected before reading into memory
        let oversize_path = temp_dir.join("oversize_history");
        let f = File::create(&oversize_path).unwrap();
        f.set_len(MAX_HISTORY_FILE_BYTES + 1).unwrap();
        drop(f);
        let mut hist_oversize = HistoryManager::with_path(oversize_path, 5);
        let err = hist_oversize.load().unwrap_err();
        assert!(err.to_string().contains("exceeds 4 MiB limit"));

        // Non-existent file is a clean no-op
        let mut hist_missing = HistoryManager::with_path(temp_dir.join("missing_history"), 5);
        assert!(hist_missing.load().is_ok());
    }

    #[test]
    fn test_history_add_sanitizes_ansi_bidi_and_load_handles_invalid_utf8_and_relative_env() {
        let mut hist = HistoryManager::new(10);
        hist.add("\x1b]0;pwn\x07\u{202E}cmd\x00");
        assert_eq!(hist.prev(""), Some("cmd"));
        // Control-only entry must be ignored.
        hist.add("\x1b[31m\x1b[0m\u{202E}");
        assert_eq!(hist.len(), 1);
        // Post-sanitization duplicate collapses immediately in memory.
        hist.add("\x1b[31mcmd\x1b[0m");
        assert_eq!(hist.len(), 1);

        // Invalid UTF-8 bytes in history file load cleanly via lossy decoding + sanitization.
        let dir = tempfile::tempdir().unwrap();
        let raw_file = dir.path().join("raw_history");
        fs::write(&raw_file, b"ok_\xff_line\n\x1b[31mdup\x1b[0m\ndup\n").unwrap();
        let mut loaded = HistoryManager::with_path(raw_file, 10);
        loaded.load().unwrap();
        assert_eq!(loaded.entries(), &["ok_\u{FFFD}_line", "dup"]);

        // Relative TIGRS_HISTORY falls through to absolute XDG_DATA_HOME / HOME.
        let p = HistoryManager::default_history_path_from(
            Some("relative/history"),
            Some("/xdg/data"),
            Some("/home/user"),
        );
        assert_eq!(p, Some(PathBuf::from("/xdg/data/tigrs/history")));
    }

    #[test]
    fn test_round23_p0_1_failed_load_preserves_history_until_successful_reload() {
        let dir = tempfile::tempdir().unwrap();
        let hist_path = dir.path().join("history");
        fs::write(&hist_path, "keep_me\nstill_here\n").unwrap();

        let bad_dir = dir.path().join("not_a_file_dir");
        fs::create_dir(&bad_dir).unwrap();

        // Simulate a non-NotFound load failure (loading from a directory).
        let mut hist = HistoryManager::with_path(bad_dir, 10);
        assert!(hist.load().is_err());
        assert!(hist.load_failed);

        // Even after pointing back to the real history path and adding a new command,
        // `save()` must refuse to overwrite the on-disk file while `load_failed` is set.
        hist.path = Some(hist_path.clone());
        hist.add("transient_cmd");
        hist.save().unwrap();
        assert_eq!(
            fs::read_to_string(&hist_path).unwrap(),
            "keep_me\nstill_here\n",
            "P0-1: save() must not wipe existing history after failed load"
        );

        // A clean reload clears `load_failed`, allowing subsequent saves again.
        hist.load().unwrap();
        assert!(!hist.load_failed);
        hist.add("newly_persisted");
        hist.save().unwrap();
        let saved = fs::read_to_string(&hist_path).unwrap();
        assert!(saved.contains("keep_me"));
        assert!(saved.contains("newly_persisted"));
    }

    #[test]
    fn test_history_set_max_entries_shrink_grow_and_disable_zero() {
        let dir = tempfile::tempdir().unwrap();
        let hist_path = dir.path().join("history");
        fs::write(&hist_path, "persisted_1\npersisted_2\n").unwrap();

        // Default capacity matches DEFAULT_HISTORY_SIZE
        let default_hist = HistoryManager::default();
        assert_eq!(default_hist.max_entries, DEFAULT_HISTORY_SIZE);
        assert!(default_hist.is_empty());

        let mut hist = HistoryManager::with_path(hist_path.clone(), 5);
        hist.add("a");
        hist.add("b");
        hist.add("c");
        hist.add("d");
        assert_eq!(hist.prev("draft_val"), Some("d"));

        // Growing max_entries keeps existing entries and active navigation cursor
        hist.set_max_entries(10);
        assert_eq!(hist.entries(), &["a", "b", "c", "d"]);
        assert_eq!(hist.prev("d"), Some("c"));

        // Shrinking max_entries trims oldest entries and resets navigation cursor/draft
        hist.set_max_entries(2);
        assert_eq!(hist.entries(), &["c", "d"]);
        assert_eq!(hist.next(), None);

        // Adding a consecutive duplicate while browsing resets navigation cursor & draft
        assert_eq!(hist.prev("in_progress"), Some("d"));
        hist.add("d");
        assert_eq!(hist.entries(), &["c", "d"]);
        assert_eq!(hist.next(), None);

        // Setting max_entries to 0 clears memory, disables add/save, and preserves disk file
        hist.set_max_entries(0);
        assert!(hist.is_empty());
        hist.add("ignored_when_disabled");
        assert!(hist.is_empty());
        hist.save().unwrap();
        assert_eq!(
            fs::read_to_string(&hist_path).unwrap(),
            "persisted_1\npersisted_2\n",
            "save() with max_entries == 0 must not overwrite existing history file"
        );

        // load() with max_entries == 0 clears load_failed and entries even if path is a directory
        let mut dir_hist = HistoryManager::with_path(dir.path().to_path_buf(), 5);
        assert!(dir_hist.load().is_err());
        assert!(dir_hist.load_failed);
        dir_hist.set_max_entries(0);
        dir_hist.load().unwrap();
        assert!(!dir_hist.load_failed);
        assert!(dir_hist.is_empty());
    }

    #[test]
    fn test_history_default_path_whitespace_trimming_and_fallthrough() {
        // Whitespace-only TIGRS_HISTORY falls through to trimmed XDG_DATA_HOME
        assert_eq!(
            HistoryManager::default_history_path_from(
                Some("   \t  "),
                Some("  /xdg/data  "),
                Some("/home/user"),
            ),
            Some(PathBuf::from("/xdg/data/tigrs/history"))
        );

        // Whitespace-only XDG_DATA_HOME falls through to trimmed HOME
        assert_eq!(
            HistoryManager::default_history_path_from(None, Some("   "), Some("  /home/user  ")),
            Some(PathBuf::from("/home/user/.local/share/tigrs/history"))
        );

        // Whitespace-only HOME returns None
        assert_eq!(
            HistoryManager::default_history_path_from(None, None, Some("   ")),
            None
        );

        // Trimmed absolute TIGRS_HISTORY is accepted directly
        assert_eq!(
            HistoryManager::default_history_path_from(Some("  /var/hist  "), None, None),
            Some(PathBuf::from("/var/hist"))
        );
    }
}
