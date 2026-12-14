// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! View navigation stack, split-window pairing, and polymorphic `View` lookup (`ViewManager`).
//!
//! All view slots and stack metadata are private so every mutation enforces the
//! core invariants by construction:
//! - Every [`ViewKind`] present in [`ViewManager::stack`] corresponds to a live view instance.
//! - [`ViewManager::stack`] contains no duplicates and its top entry is [`ViewManager::active_view`].
//! - `split_base` and `maximized` are reconciled automatically whenever views are pushed,
//!   hidden, popped, or cleared.

use super::layout::ViewKind;
use crate::view::{
    BlameView, BlobView, DiffView, GrepView, HelpView, LogView, MainView, PagerView, ReflogView,
    RefsView, StashView, StatusView, TreeView, View,
};

/// Unsizes a concrete view reference to `&dyn View`.
#[inline]
fn as_view<V: View>(view: &V) -> &dyn View {
    view
}

/// Unsizes a concrete view reference to `&mut dyn View`.
#[inline]
fn as_view_mut<V: View>(view: &mut V) -> &mut dyn View {
    view
}

/// Owned manager for all 13 canonical views, view navigation stack, and split-window layout flags.
#[derive(Default)]
pub struct ViewManager {
    main_view: Option<MainView>,
    diff_view: Option<DiffView>,
    status_view: Option<StatusView>,
    tree_view: Option<TreeView>,
    blob_view: Option<BlobView>,
    blame_view: Option<BlameView>,
    help_view: Option<HelpView>,
    refs_view: Option<RefsView>,
    stash_view: Option<StashView>,
    grep_view: Option<GrepView>,
    reflog_view: Option<ReflogView>,
    log_view: Option<LogView>,
    pager_view: Option<PagerView>,
    view_stack: Vec<ViewKind>,
    /// Primary view that opened the live `DiffView` split pane, if any.
    diff_owner: Option<ViewKind>,
    /// Primary view that opened the live `PagerView` split pane, if any.
    pager_owner: Option<ViewKind>,
    /// Primary view that opened the live `BlobView` split pane, if any.
    blob_owner: Option<ViewKind>,
    maximized: bool,
}

macro_rules! view_slot_accessors {
    ($(
        $(#[$doc:meta])*
        $get:ident, $get_mut:ident, $set:ident, $open:ident => $field:ident : $ty:ty, $kind:expr
    );* $(;)?) => {
        $(
            /// Returns an immutable reference to this view slot, if instantiated.
            #[inline]
            #[must_use]
            pub fn $get(&self) -> Option<&$ty> {
                self.$field.as_ref()
            }

            /// Returns a mutable reference to this view slot, if instantiated.
            #[inline]
            #[must_use]
            pub fn $get_mut(&mut self) -> Option<&mut $ty> {
                self.$field.as_mut()
            }

            /// Installs or replaces this view slot.
            ///
            /// If the view is already present on the navigation stack its stack order
            /// is preserved; otherwise it is pushed onto the stack to maintain the
            /// stack invariant.
            pub fn $set(&mut self, view: $ty) {
                self.$field = Some(view);
                if !self.view_stack.contains(&$kind) {
                    self.push_view($kind);
                } else if Self::is_split_secondary($kind) {
                    self.reconcile_split_state();
                }
            }

            /// Installs or replaces this view slot and focuses it at the top of the stack.
            pub fn $open(&mut self, view: $ty) {
                self.$field = Some(view);
                self.push_view($kind);
            }
        )*
    };
}

impl ViewManager {
    view_slot_accessors! {
        main, main_mut, set_main, open_main => main_view: MainView, ViewKind::Main;
        diff, diff_mut, set_diff, open_diff => diff_view: DiffView, ViewKind::Diff;
        status, status_mut, set_status, open_status => status_view: StatusView, ViewKind::Status;
        tree, tree_mut, set_tree, open_tree => tree_view: TreeView, ViewKind::Tree;
        blob, blob_mut, set_blob, open_blob => blob_view: BlobView, ViewKind::Blob;
        blame, blame_mut, set_blame, open_blame => blame_view: BlameView, ViewKind::Blame;
        help, help_mut, set_help, open_help => help_view: HelpView, ViewKind::Help;
        refs, refs_mut, set_refs, open_refs => refs_view: RefsView, ViewKind::Refs;
        stash, stash_mut, set_stash, open_stash => stash_view: StashView, ViewKind::Stash;
        grep, grep_mut, set_grep, open_grep => grep_view: GrepView, ViewKind::Grep;
        reflog, reflog_mut, set_reflog, open_reflog => reflog_view: ReflogView, ViewKind::Reflog;
        log, log_mut, set_log, open_log => log_view: LogView, ViewKind::Log;
        pager, pager_mut, set_pager, open_pager => pager_view: PagerView, ViewKind::Pager;
    }

    /// Returns the ordered navigation stack of live views (top is focused).
    #[inline]
    #[must_use]
    pub fn stack(&self) -> &[ViewKind] {
        &self.view_stack
    }

    /// Returns the number of views currently on the navigation stack.
    #[inline]
    #[must_use]
    pub fn stack_len(&self) -> usize {
        self.view_stack.len()
    }

    /// Returns `true` if `kind` is currently present on the navigation stack.
    #[inline]
    #[must_use]
    pub fn stack_contains(&self, kind: ViewKind) -> bool {
        self.view_stack.contains(&kind)
    }

    /// Returns the primary view anchored for the active split-window layout, if any.
    #[inline]
    #[must_use]
    pub fn split_base(&self) -> Option<ViewKind> {
        self.split_views().map(|(primary, _)| primary)
    }

    /// Returns `true` when the active pane is temporarily maximized over a split layout.
    #[inline]
    #[must_use]
    pub const fn is_maximized(&self) -> bool {
        self.maximized
    }

    /// Sets whether the active view is maximized over a split layout.
    ///
    /// Only applies when an owned split layout is currently active.
    pub fn set_maximized(&mut self, maximized: bool) {
        self.maximized = maximized && self.split_views().is_some();
    }

    /// Toggles maximized mode when an owned split layout is currently active, returning
    /// `Some(new_state)` or `None` if no split layout is available (leaving any buried
    /// split maximization state intact).
    pub fn toggle_maximized(&mut self) -> Option<bool> {
        if self.split_views().is_some() {
            self.maximized = !self.maximized;
            Some(self.maximized)
        } else {
            None
        }
    }

    /// Returns whether the view of `kind` is currently instantiated.
    #[must_use]
    pub fn has_view(&self, kind: ViewKind) -> bool {
        self.view_ref(kind).is_some()
    }

    /// Returns a borrowed reference to the view corresponding to `kind`, if active.
    #[must_use]
    pub fn view_ref(&self, kind: ViewKind) -> Option<&dyn View> {
        match kind {
            ViewKind::Main => self.main_view.as_ref().map(as_view),
            ViewKind::Diff => self.diff_view.as_ref().map(as_view),
            ViewKind::Status => self.status_view.as_ref().map(as_view),
            ViewKind::Tree => self.tree_view.as_ref().map(as_view),
            ViewKind::Blob => self.blob_view.as_ref().map(as_view),
            ViewKind::Blame => self.blame_view.as_ref().map(as_view),
            ViewKind::Help => self.help_view.as_ref().map(as_view),
            ViewKind::Refs => self.refs_view.as_ref().map(as_view),
            ViewKind::Stash => self.stash_view.as_ref().map(as_view),
            ViewKind::Grep => self.grep_view.as_ref().map(as_view),
            ViewKind::Reflog => self.reflog_view.as_ref().map(as_view),
            ViewKind::Log => self.log_view.as_ref().map(as_view),
            ViewKind::Pager => self.pager_view.as_ref().map(as_view),
        }
    }

    /// Returns a mutable reference to the view corresponding to `kind`, if active.
    #[must_use]
    pub fn view_mut(&mut self, kind: ViewKind) -> Option<&mut dyn View> {
        match kind {
            ViewKind::Main => self.main_view.as_mut().map(as_view_mut),
            ViewKind::Diff => self.diff_view.as_mut().map(as_view_mut),
            ViewKind::Status => self.status_view.as_mut().map(as_view_mut),
            ViewKind::Tree => self.tree_view.as_mut().map(as_view_mut),
            ViewKind::Blob => self.blob_view.as_mut().map(as_view_mut),
            ViewKind::Blame => self.blame_view.as_mut().map(as_view_mut),
            ViewKind::Help => self.help_view.as_mut().map(as_view_mut),
            ViewKind::Refs => self.refs_view.as_mut().map(as_view_mut),
            ViewKind::Stash => self.stash_view.as_mut().map(as_view_mut),
            ViewKind::Grep => self.grep_view.as_mut().map(as_view_mut),
            ViewKind::Reflog => self.reflog_view.as_mut().map(as_view_mut),
            ViewKind::Log => self.log_view.as_mut().map(as_view_mut),
            ViewKind::Pager => self.pager_view.as_mut().map(as_view_mut),
        }
    }

    /// Clears the active view instance of `kind`, removes it from the stack, and
    /// reconciles split/maximized invariants.
    pub fn clear_view(&mut self, kind: ViewKind) {
        match kind {
            ViewKind::Main => self.main_view = None,
            ViewKind::Diff => self.diff_view = None,
            ViewKind::Status => self.status_view = None,
            ViewKind::Tree => self.tree_view = None,
            ViewKind::Blob => self.blob_view = None,
            ViewKind::Blame => self.blame_view = None,
            ViewKind::Help => self.help_view = None,
            ViewKind::Refs => self.refs_view = None,
            ViewKind::Stash => self.stash_view = None,
            ViewKind::Grep => self.grep_view = None,
            ViewKind::Reflog => self.reflog_view = None,
            ViewKind::Log => self.log_view = None,
            ViewKind::Pager => self.pager_view = None,
        }
        self.view_stack.retain(|&v| v != kind);
        self.reconcile_split_state();
    }

    /// Removes `kind` from the active navigation stack while keeping its cached view
    /// slot intact (used by `ViewPager` to hide and later re-open piped output).
    pub fn hide_view(&mut self, kind: ViewKind) {
        if self.view_stack.len() > 1 {
            self.view_stack.retain(|&v| v != kind);
            self.reconcile_split_state();
        }
    }

    /// Returns the currently active view at the top of the stack.
    #[inline]
    #[must_use]
    pub fn active_view(&self) -> Option<ViewKind> {
        self.view_stack.last().copied()
    }

    /// Returns the *parent* of the active view: the view it was opened from.
    #[must_use]
    pub fn parent_view(&self) -> Option<ViewKind> {
        if self.view_stack.len() < 2 {
            return None;
        }
        Some(self.view_stack[self.view_stack.len() - 2])
    }

    /// Returns `true` if `kind` can act as the secondary (bottom/right) pane of a split layout.
    #[inline]
    const fn is_split_secondary(kind: ViewKind) -> bool {
        matches!(kind, ViewKind::Diff | ViewKind::Pager | ViewKind::Blob)
    }

    /// Returns `true` when `owner` is a valid primary split pane for `secondary`.
    ///
    /// For [`ViewKind::Diff`], a live working-tree staging diff (`status_item().is_some()`)
    /// can only be owned by [`ViewKind::Status`] so commit-list views (`Main`, `Log`, `Refs`,
    /// `Stash`, `Reflog`, `Blame`) never claim ownership when re-focusing a staging diff.
    #[inline]
    fn can_own_secondary(&self, owner: ViewKind, secondary: ViewKind) -> bool {
        match secondary {
            ViewKind::Diff => {
                if self
                    .diff_view
                    .as_ref()
                    .is_some_and(|d| d.status_item().is_some())
                {
                    owner == ViewKind::Status
                } else {
                    matches!(
                        owner,
                        ViewKind::Main
                            | ViewKind::Status
                            | ViewKind::Log
                            | ViewKind::Refs
                            | ViewKind::Stash
                            | ViewKind::Reflog
                            | ViewKind::Blame
                    )
                }
            }
            ViewKind::Blob => matches!(
                owner,
                ViewKind::Tree
                    | ViewKind::Grep
                    | ViewKind::Status
                    | ViewKind::Log
                    | ViewKind::Blame
            ),
            ViewKind::Pager => !Self::is_split_secondary(owner),
            _ => false,
        }
    }

    /// Returns the split owner of `ViewKind::Diff`, if any.
    #[inline]
    #[must_use]
    pub const fn diff_owner(&self) -> Option<ViewKind> {
        self.diff_owner
    }

    #[inline]
    const fn secondary_owner(&self, kind: ViewKind) -> Option<ViewKind> {
        match kind {
            ViewKind::Diff => self.diff_owner,
            ViewKind::Pager => self.pager_owner,
            ViewKind::Blob => self.blob_owner,
            _ => None,
        }
    }

    #[inline]
    fn set_secondary_owner(&mut self, kind: ViewKind, owner: Option<ViewKind>) {
        match kind {
            ViewKind::Diff => self.diff_owner = owner,
            ViewKind::Pager => self.pager_owner = owner,
            ViewKind::Blob => self.blob_owner = owner,
            _ => {}
        }
    }

    /// Returns the `(primary, secondary)` views for dual split-window display, if the
    /// top two views on the stack form an owned split pair.
    #[must_use]
    pub fn split_views(&self) -> Option<(ViewKind, ViewKind)> {
        let len = self.view_stack.len();
        if len < 2 {
            return None;
        }
        let top = self.view_stack[len - 1];
        let below = self.view_stack[len - 2];

        if Self::is_split_secondary(top) && self.secondary_owner(top) == Some(below) {
            return Some((below, top));
        }
        if Self::is_split_secondary(below) && self.secondary_owner(below) == Some(top) {
            return Some((top, below));
        }
        None
    }

    /// Pushes an instantiated `kind` to the top of the navigation stack.
    ///
    /// No-ops if `kind` is not currently instantiated, preserving the stack invariant.
    /// Pushing a secondary view (`Diff`, `Pager`, `Blob`) binds its split ownership to the
    /// currently focused view when that view is a valid primary owner (and preserves existing
    /// ownership if `kind` is already the active view).
    pub fn push_view(&mut self, kind: ViewKind) {
        if !self.has_view(kind) {
            return;
        }
        if Self::is_split_secondary(kind) && self.active_view() != Some(kind) {
            let owner = self
                .active_view()
                .filter(|&v| self.can_own_secondary(v, kind));
            self.set_secondary_owner(kind, owner);
        }
        self.view_stack.retain(|&v| v != kind);
        self.view_stack.push(kind);
    }

    /// Replaces the navigation stack with `[kind]` (if instantiated) and resets split state.
    pub fn focus_only(&mut self, kind: ViewKind) {
        if !self.has_view(kind) {
            return;
        }
        self.view_stack.clear();
        self.view_stack.push(kind);
        self.diff_owner = None;
        self.pager_owner = None;
        self.blob_owner = None;
        self.maximized = false;
    }

    /// Pops the active view from the stack, clears its slot, and reconciles split state.
    pub fn pop_active_view(&mut self) -> Option<ViewKind> {
        let popped = self.view_stack.pop()?;
        self.clear_view(popped);
        Some(popped)
    }

    /// Cycles active pane focus across the visible split panes or rotates the view stack.
    ///
    /// Returns `true` if focus changed.
    pub fn cycle_next(&mut self) -> bool {
        if !self.maximized
            && let Some((primary, secondary)) = self.split_views()
        {
            let next = if self.active_view() == Some(primary) {
                secondary
            } else {
                primary
            };
            self.view_stack.retain(|&v| v != next);
            self.view_stack.push(next);
            return true;
        }
        if self.view_stack.len() > 1 {
            let first = self.view_stack.remove(0);
            self.view_stack.push(first);
            return true;
        }
        false
    }

    /// Reconciles per-secondary split ownership and `maximized` after stack removals or slot clears.
    fn reconcile_split_state(&mut self) {
        if self.diff_owner.is_some_and(|owner| {
            !self.view_stack.contains(&owner)
                || !self.view_stack.contains(&ViewKind::Diff)
                || !self.can_own_secondary(owner, ViewKind::Diff)
        }) {
            self.diff_owner = None;
        }
        if self.pager_owner.is_some_and(|owner| {
            !self.view_stack.contains(&owner) || !self.view_stack.contains(&ViewKind::Pager)
        }) {
            self.pager_owner = None;
        }
        if self.blob_owner.is_some_and(|owner| {
            !self.view_stack.contains(&owner) || !self.view_stack.contains(&ViewKind::Blob)
        }) {
            self.blob_owner = None;
        }
        let has_split_secondary = self.view_stack.iter().any(|&v| Self::is_split_secondary(v));
        if self.view_stack.len() < 2 || !has_split_secondary {
            self.maximized = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AppState;
    use crate::view::{MainView, PagerView};

    #[test]
    fn test_view_stack_push_pop_parent_and_split_base_invariants() {
        let mut app = AppState::default();
        app.views.set_main(MainView::new("main".to_string()));
        assert_eq!(app.active_view(), Some(ViewKind::Main));
        assert_eq!(app.parent_view(), None);

        // Opening Pager (or Diff) over Main records Main as split_base and resolves Main as parent_view
        app.views
            .open_pager(PagerView::new("Pager".to_string(), Vec::new()));
        assert_eq!(app.active_view(), Some(ViewKind::Pager));
        assert_eq!(app.parent_view(), Some(ViewKind::Main));
        assert_eq!(app.views.split_base(), Some(ViewKind::Main));

        // Re-pushing an existing view deduplicates it and moves it to the top of the stack
        app.push_view(ViewKind::Main);
        assert_eq!(app.views.stack(), &[ViewKind::Pager, ViewKind::Main]);

        // Popping active view restores previous view and clears split_base when < 2 views remain
        assert_eq!(app.pop_active_view(), Some(ViewKind::Main));
        assert_eq!(app.active_view(), Some(ViewKind::Pager));
        assert_eq!(app.views.split_base(), None);
        assert!(!app.views.is_maximized());
    }

    #[test]
    fn test_view_manager_enforces_invariants_without_ensure_view_stack() {
        let mut vm = ViewManager::default();
        // Pushing an uninstantiated view is a safe no-op
        vm.push_view(ViewKind::Diff);
        assert!(vm.stack().is_empty());
        assert_eq!(vm.active_view(), None);

        // Installing a view immediately populates the stack
        vm.set_main(MainView::new("main".to_string()));
        assert_eq!(vm.stack(), &[ViewKind::Main]);

        // Clearing a view removes it from the stack and resets split/maximized flags
        vm.open_pager(PagerView::new("Pager".to_string(), Vec::new()));
        vm.set_maximized(true);
        assert!(vm.is_maximized());
        vm.clear_view(ViewKind::Pager);
        assert_eq!(vm.stack(), &[ViewKind::Main]);
        assert!(!vm.is_maximized());
        assert_eq!(vm.split_base(), None);
        assert!(!vm.has_view(ViewKind::Pager));
    }
}
