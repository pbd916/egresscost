//! What the interactive view remembers between frames.
//!
//! Kept apart from drawing so navigation can be tested by pressing keys and
//! asserting on state, with no terminal involved.

use egresscost_core::{Dimension, Node, Pivot, Snapshot};
use egresscost_pricing::Confidence;

/// A row as it appears on screen: a node plus where it sits in the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibleRow {
    pub path: Vec<String>,
    pub depth: usize,
    pub label: String,
    pub detail: Option<String>,
    pub bytes: u64,
    pub cost_nano_usd: i128,
    pub confidence: Confidence,
    pub has_children: bool,
    pub expanded: bool,
}

/// What a key press asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    Quit,
    Reset,
    Export,
}

/// Pivots the view can cycle through, in the order `p` visits them.
const PIVOTS: &[(&str, &[Dimension])] = &[
    (
        "process",
        &[
            Dimension::Process,
            Dimension::PathClass,
            Dimension::Destination,
        ],
    ),
    (
        "destination",
        &[Dimension::Region, Dimension::Service, Dimension::Process],
    ),
    (
        "path",
        &[
            Dimension::PathClass,
            Dimension::Process,
            Dimension::Destination,
        ],
    ),
    (
        "container",
        &[
            Dimension::Container,
            Dimension::Process,
            Dimension::Destination,
        ],
    ),
];

/// The view's state.
#[derive(Debug)]
pub struct UiState {
    /// Index into the visible rows.
    selected: usize,
    /// Paths of expanded nodes, as label paths from the roots so expansion
    /// follows a row when the tree reorders.
    expanded: std::collections::HashSet<Vec<String>>,
    pivot_index: usize,
    filter: String,
    /// Whether the filter box is taking key presses.
    editing_filter: bool,
    /// A frozen view keeps its numbers while the collector keeps running, so a
    /// row can be read without it moving.
    frozen: bool,
    show_help: bool,
    /// Set when the last export succeeded or failed, shown in the footer.
    pub status: Option<String>,
}

impl Default for UiState {
    fn default() -> Self {
        Self::new()
    }
}

impl UiState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            selected: 0,
            expanded: std::collections::HashSet::new(),
            pivot_index: 0,
            filter: String::new(),
            editing_filter: false,
            frozen: false,
            show_help: false,
            status: None,
        }
    }

    #[must_use]
    pub fn pivot(&self) -> Pivot {
        Pivot::new(PIVOTS[self.pivot_index].1.to_vec())
    }

    #[must_use]
    pub fn pivot_name(&self) -> &'static str {
        PIVOTS[self.pivot_index].0
    }

    #[must_use]
    pub const fn is_frozen(&self) -> bool {
        self.frozen
    }

    #[must_use]
    pub const fn show_help(&self) -> bool {
        self.show_help
    }

    #[must_use]
    pub const fn editing_filter(&self) -> bool {
        self.editing_filter
    }

    #[must_use]
    pub fn filter(&self) -> &str {
        &self.filter
    }

    #[must_use]
    pub const fn selected(&self) -> usize {
        self.selected
    }

    /// Flattens the tree into the rows currently on screen.
    #[must_use]
    pub fn visible_rows(&self, snapshot: &Snapshot) -> Vec<VisibleRow> {
        let mut rows = Vec::new();
        self.walk(&snapshot.roots, &mut Vec::new(), 0, &mut rows);
        rows
    }

    fn walk(
        &self,
        nodes: &[Node],
        path: &mut Vec<String>,
        depth: usize,
        out: &mut Vec<VisibleRow>,
    ) {
        for node in nodes {
            path.push(node.label.clone());

            // The filter applies to top-level rows only. Filtering deeper
            // levels would hide the children of a row that matched, which is
            // the opposite of what someone typing a process name wants.
            let keep = depth > 0 || self.matches_filter(node);
            if keep {
                let expanded = self.expanded.contains(path.as_slice());
                out.push(VisibleRow {
                    path: path.clone(),
                    depth,
                    label: node.label.clone(),
                    detail: node.detail.clone(),
                    bytes: node.bytes,
                    cost_nano_usd: node.total_cost().as_nano_usd(),
                    confidence: node.confidence,
                    has_children: !node.children.is_empty(),
                    expanded,
                });
                if expanded {
                    self.walk(&node.children, path, depth + 1, out);
                }
            }
            path.pop();
        }
    }

    fn matches_filter(&self, node: &Node) -> bool {
        if self.filter.is_empty() {
            return true;
        }
        let needle = self.filter.to_lowercase();
        node.label.to_lowercase().contains(&needle)
            || node
                .detail
                .as_deref()
                .is_some_and(|d| d.to_lowercase().contains(&needle))
    }

    /// Applies a key press. Returns what the caller must act on.
    pub fn on_key(&mut self, key: Key, snapshot: &Snapshot) -> Action {
        self.status = None;

        if self.editing_filter {
            return self.on_filter_key(key);
        }

        let rows = self.visible_rows(snapshot);
        match key {
            Key::Char('q') | Key::Esc if !self.show_help => return Action::Quit,
            Key::Char('q') | Key::Esc => self.show_help = false,
            Key::Char('?') => self.show_help = !self.show_help,
            Key::Down | Key::Char('j') => {
                self.selected = (self.selected + 1).min(rows.len().saturating_sub(1));
            }
            Key::Up | Key::Char('k') => self.selected = self.selected.saturating_sub(1),
            Key::Home => self.selected = 0,
            Key::End => self.selected = rows.len().saturating_sub(1),
            Key::PageDown => {
                self.selected = (self.selected + 10).min(rows.len().saturating_sub(1));
            }
            Key::PageUp => self.selected = self.selected.saturating_sub(10),
            Key::Right | Key::Enter | Key::Char('l') => self.expand(&rows),
            Key::Left | Key::Char('h') => self.collapse(&rows),
            Key::Char('p') => {
                self.pivot_index = (self.pivot_index + 1) % PIVOTS.len();
                // The old paths mean nothing in a differently shaped tree.
                self.expanded.clear();
                self.selected = 0;
            }
            Key::Char('f') => self.frozen = !self.frozen,
            Key::Char('/') => {
                self.editing_filter = true;
                self.filter.clear();
            }
            Key::Char('r') => return Action::Reset,
            Key::Char('e') => return Action::Export,
            _ => {}
        }
        Action::None
    }

    fn on_filter_key(&mut self, key: Key) -> Action {
        match key {
            Key::Enter => self.editing_filter = false,
            Key::Esc => {
                self.editing_filter = false;
                self.filter.clear();
            }
            Key::Backspace => {
                self.filter.pop();
            }
            Key::Char(c) => self.filter.push(c),
            _ => {}
        }
        // Whatever the filter now shows, the old selection may be gone.
        self.selected = 0;
        Action::None
    }

    fn expand(&mut self, rows: &[VisibleRow]) {
        if let Some(row) = rows.get(self.selected) {
            if row.has_children {
                self.expanded.insert(row.path.clone());
            }
        }
    }

    /// Collapses the selected row, or moves to its parent when it is already
    /// collapsed, as ncdu does with the left arrow.
    fn collapse(&mut self, rows: &[VisibleRow]) {
        let Some(row) = rows.get(self.selected) else {
            return;
        };
        if row.expanded {
            self.expanded.remove(&row.path);
            return;
        }
        if row.depth == 0 {
            return;
        }
        let parent = &row.path[..row.path.len() - 1];
        if let Some(index) = rows.iter().position(|r| r.path == parent) {
            self.selected = index;
        }
    }

    /// Clears navigation and expansion state after a counter reset.
    pub fn reset(&mut self) {
        self.expanded.clear();
        self.selected = 0;
    }

    /// Drops expansion state for rows that no longer exist.
    pub fn prune(&mut self, snapshot: &Snapshot) {
        let live: std::collections::HashSet<Vec<String>> = self
            .visible_rows(snapshot)
            .into_iter()
            .map(|r| r.path)
            .collect();
        self.expanded.retain(|path| live.contains(path));

        let count = self.visible_rows(snapshot).len();
        self.selected = self.selected.min(count.saturating_sub(1));
    }
}

/// Keys the view understands, named independently of the terminal library so
/// navigation can be tested without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Up,
    Down,
    Left,
    Right,
    Enter,
    Esc,
    Backspace,
    Home,
    End,
    PageUp,
    PageDown,
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::time::Duration;

    use egresscost_abi::ProcKey;
    use egresscost_core::{Aggregator, FlowDelta, FlowId, ProcessMeta, SnapshotContext};
    use egresscost_netmap::{NetMap, NetMapBuilder, Prefix, Provider};
    use egresscost_pricing::{AzMap, Classifier, CostModel, HostIdentity, PriceTable};

    use super::*;

    const PRICES: &str = r#"
[meta]
retrieved = "2026-08-27"
currency = "USD"

[providers.aws]
billing_unit = "gibibyte"
source = "https://example.invalid/prices"

[providers.aws.default]
internet = "0.09"
inter_cloud = "0.09"
cross_region = "0.02"
cross_az = "0.01"
intra_region = "0.00"
nat_processing = "0.045"
"#;

    const GIB: u64 = 1 << 30;

    struct World {
        aggregator: Aggregator,
        netmap: NetMap,
        model: CostModel,
    }

    impl World {
        fn new() -> Self {
            let mut b = NetMapBuilder::new();
            b.insert(
                "52.216.0.0/15".parse::<Prefix>().unwrap(),
                Provider::Aws,
                "us-east-1",
                Some("S3"),
            );
            Self {
                aggregator: Aggregator::new(),
                netmap: b.build(),
                model: CostModel::new(
                    PriceTable::from_toml(PRICES).unwrap(),
                    Classifier::new(
                        HostIdentity {
                            provider: Some(Provider::Aws),
                            region: Some("us-east-1".into()),
                            availability_zone: Some("us-east-1a".into()),
                        },
                        AzMap::new(),
                    ),
                    false,
                ),
            }
        }

        fn process(&mut self, tgid: u32, comm: &str) -> &mut Self {
            self.aggregator.record_process(
                ProcKey {
                    tgid,
                    start_time_ns: u64::from(tgid),
                },
                ProcessMeta {
                    comm: Some(comm.into()),
                    ..Default::default()
                },
            );
            self
        }

        fn traffic(&mut self, tgid: u32, dest: &str, bytes: u64) -> &mut Self {
            let dest: IpAddr = dest.parse().unwrap();
            self.aggregator.ingest(FlowDelta {
                id: FlowId {
                    proc: ProcKey {
                        tgid,
                        start_time_ns: u64::from(tgid),
                    },
                    cgroup_id: 0,
                    dest,
                },
                bytes,
                packets: 1,
            });
            self
        }

        fn snapshot(&self, ui: &UiState) -> Snapshot {
            self.aggregator.snapshot(SnapshotContext {
                netmap: &self.netmap,
                model: &self.model,
                pivot: &ui.pivot(),
                elapsed: Duration::from_secs(10),
            })
        }
    }

    /// Two processes, each talking to two destinations.
    fn world() -> World {
        let mut w = World::new();
        w.process(100, "nginx")
            .process(200, "backup")
            .traffic(100, "203.0.113.9", 10 * GIB)
            .traffic(100, "203.0.113.10", 4 * GIB)
            .traffic(200, "52.217.1.1", 2 * GIB)
            .traffic(200, "203.0.113.11", GIB);
        w
    }

    fn press(ui: &mut UiState, w: &World, keys: &[Key]) -> Action {
        let mut last = Action::None;
        for key in keys {
            let snapshot = w.snapshot(ui);
            last = ui.on_key(*key, &snapshot);
        }
        last
    }

    fn labels(ui: &UiState, w: &World) -> Vec<String> {
        ui.visible_rows(&w.snapshot(ui))
            .into_iter()
            .map(|r| format!("{}{}", "  ".repeat(r.depth), r.label))
            .collect()
    }

    #[test]
    fn only_top_level_rows_show_until_something_is_expanded() {
        let w = world();
        let ui = UiState::new();
        assert_eq!(labels(&ui, &w), vec!["nginx", "backup"]);
    }

    #[test]
    fn the_most_expensive_row_is_first_and_selected() {
        let w = world();
        let ui = UiState::new();
        assert_eq!(ui.selected(), 0);
        assert_eq!(labels(&ui, &w)[0], "nginx");
    }

    #[test]
    fn expanding_a_row_reveals_its_children() {
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::Right]);
        let rows = labels(&ui, &w);
        assert_eq!(rows[0], "nginx");
        assert!(rows.len() > 2, "children should appear: {rows:?}");
        assert!(rows[1].starts_with("  "), "{rows:?}");
    }

    #[test]
    fn collapsing_an_expanded_row_hides_its_children_again() {
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::Right, Key::Left]);
        assert_eq!(labels(&ui, &w), vec!["nginx", "backup"]);
    }

    #[test]
    fn left_on_a_collapsed_child_moves_to_its_parent() {
        // The movement ncdu makes: left is "out of here", not only "close".
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::Right, Key::Down, Key::Left]);
        assert_eq!(ui.selected(), 0, "selection should land on the parent");
    }

    #[test]
    fn left_at_the_top_level_does_nothing_rather_than_wrapping() {
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::Left, Key::Left]);
        assert_eq!(ui.selected(), 0);
        assert_eq!(labels(&ui, &w).len(), 2);
    }

    #[test]
    fn navigation_stops_at_the_ends_of_the_list() {
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::Up, Key::Up]);
        assert_eq!(ui.selected(), 0, "up at the top stays put");
        press(&mut ui, &w, &[Key::Down, Key::Down, Key::Down, Key::Down]);
        assert_eq!(ui.selected(), 1, "down past the end stays on the last row");
    }

    #[test]
    fn home_and_end_jump_to_the_ends() {
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::End]);
        assert_eq!(ui.selected(), 1);
        press(&mut ui, &w, &[Key::Home]);
        assert_eq!(ui.selected(), 0);
    }

    #[test]
    fn paging_does_not_run_off_the_end_of_a_short_list() {
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::PageDown]);
        assert_eq!(ui.selected(), 1);
        press(&mut ui, &w, &[Key::PageUp]);
        assert_eq!(ui.selected(), 0);
    }

    #[test]
    fn vim_keys_navigate_too() {
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::Char('j')]);
        assert_eq!(ui.selected(), 1);
        press(&mut ui, &w, &[Key::Char('k')]);
        assert_eq!(ui.selected(), 0);
        press(&mut ui, &w, &[Key::Char('l')]);
        assert!(labels(&ui, &w).len() > 2, "l expands");
    }

    #[test]
    fn q_quits() {
        let w = world();
        let mut ui = UiState::new();
        assert_eq!(press(&mut ui, &w, &[Key::Char('q')]), Action::Quit);
    }

    #[test]
    fn r_asks_for_a_reset_and_e_for_an_export() {
        let w = world();
        let mut ui = UiState::new();
        assert_eq!(press(&mut ui, &w, &[Key::Char('r')]), Action::Reset);
        assert_eq!(press(&mut ui, &w, &[Key::Char('e')]), Action::Export);
    }

    #[test]
    fn the_pivot_cycles_and_returns_to_where_it_started() {
        let w = world();
        let mut ui = UiState::new();
        let first = ui.pivot_name();
        let mut seen = vec![first];
        for _ in 0..3 {
            press(&mut ui, &w, &[Key::Char('p')]);
            seen.push(ui.pivot_name());
        }
        press(&mut ui, &w, &[Key::Char('p')]);
        assert_eq!(ui.pivot_name(), first, "cycling returns to the start");
        assert_eq!(seen.len(), 4, "every pivot is reachable");
        assert!(seen.contains(&"destination"));
        assert!(seen.contains(&"container"));
    }

    #[test]
    fn changing_the_pivot_forgets_expansion_because_the_paths_mean_nothing() {
        // Index paths into one tree are meaningless in a differently shaped
        // one, so keeping them would show the wrong row as open.
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::Right]);
        assert!(labels(&ui, &w).len() > 2);
        press(&mut ui, &w, &[Key::Char('p')]);
        let rows = ui.visible_rows(&w.snapshot(&ui));
        assert!(rows.iter().all(|r| !r.expanded), "nothing stays expanded");
        assert_eq!(ui.selected(), 0);
    }

    #[test]
    fn pivoting_by_destination_groups_by_region() {
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::Char('p')]);
        assert_eq!(ui.pivot_name(), "destination");
        let rows = labels(&ui, &w);
        assert!(rows.iter().any(|r| r == "internet"), "{rows:?}");
        assert!(rows.iter().any(|r| r == "aws/us-east-1"), "{rows:?}");
    }

    #[test]
    fn freeze_toggles() {
        let w = world();
        let mut ui = UiState::new();
        assert!(!ui.is_frozen());
        press(&mut ui, &w, &[Key::Char('f')]);
        assert!(ui.is_frozen());
        press(&mut ui, &w, &[Key::Char('f')]);
        assert!(!ui.is_frozen());
    }

    #[test]
    fn help_opens_and_esc_closes_it_without_quitting() {
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::Char('?')]);
        assert!(ui.show_help());
        assert_eq!(
            press(&mut ui, &w, &[Key::Esc]),
            Action::None,
            "must not quit"
        );
        assert!(!ui.show_help());
    }

    #[test]
    fn esc_with_no_help_open_quits() {
        let w = world();
        let mut ui = UiState::new();
        assert_eq!(press(&mut ui, &w, &[Key::Esc]), Action::Quit);
    }

    #[test]
    fn the_filter_narrows_the_top_level_rows() {
        let w = world();
        let mut ui = UiState::new();
        press(
            &mut ui,
            &w,
            &[Key::Char('/'), Key::Char('n'), Key::Char('g'), Key::Enter],
        );
        assert_eq!(labels(&ui, &w), vec!["nginx"]);
        assert!(!ui.editing_filter());
    }

    #[test]
    fn the_filter_ignores_case() {
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::Char('/'), Key::Char('N'), Key::Enter]);
        assert_eq!(labels(&ui, &w), vec!["nginx"]);
    }

    #[test]
    fn a_filter_that_matches_nothing_shows_nothing_rather_than_everything() {
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::Char('/'), Key::Char('z'), Key::Enter]);
        assert!(labels(&ui, &w).is_empty());
    }

    #[test]
    fn a_filtered_row_keeps_all_its_children() {
        // Filtering deeper levels would hide the children of the row that
        // matched, which is the opposite of what the typist wants.
        let w = world();
        let mut ui = UiState::new();
        press(
            &mut ui,
            &w,
            &[Key::Char('/'), Key::Char('n'), Key::Enter, Key::Right],
        );
        let rows = labels(&ui, &w);
        assert!(rows.len() > 1, "children of the match must show: {rows:?}");
    }

    #[test]
    fn escape_clears_a_filter_being_typed() {
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::Char('/'), Key::Char('n'), Key::Esc]);
        assert_eq!(ui.filter(), "");
        assert!(!ui.editing_filter());
        assert_eq!(labels(&ui, &w).len(), 2);
    }

    #[test]
    fn backspace_edits_a_filter_being_typed() {
        let w = world();
        let mut ui = UiState::new();
        press(
            &mut ui,
            &w,
            &[
                Key::Char('/'),
                Key::Char('n'),
                Key::Char('z'),
                Key::Backspace,
            ],
        );
        assert_eq!(ui.filter(), "n");
    }

    #[test]
    fn navigation_keys_are_text_while_the_filter_is_being_typed() {
        // Typing "job" into the filter must not be read as down, expand, ...
        let w = world();
        let mut ui = UiState::new();
        press(
            &mut ui,
            &w,
            &[
                Key::Char('/'),
                Key::Char('j'),
                Key::Char('q'),
                Key::Char('p'),
            ],
        );
        assert_eq!(ui.filter(), "jqp");
        assert!(ui.editing_filter());
        assert_eq!(ui.selected(), 0);
    }

    #[test]
    fn pruning_drops_expansion_for_rows_that_no_longer_exist() {
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::End, Key::Right]);
        let before = ui.visible_rows(&w.snapshot(&ui)).len();
        assert!(before > 2);

        // A capture where only one process remains.
        let mut smaller = World::new();
        smaller
            .process(100, "nginx")
            .traffic(100, "203.0.113.9", GIB);
        let snapshot = smaller.snapshot(&ui);
        ui.prune(&snapshot);

        assert!(ui.selected() < ui.visible_rows(&snapshot).len().max(1));
        assert!(
            ui.visible_rows(&snapshot).iter().all(|r| !r.expanded),
            "a path from the old tree must not stay expanded"
        );
    }

    #[test]
    fn pruning_pulls_the_selection_back_into_range() {
        let w = world();
        let mut ui = UiState::new();
        press(&mut ui, &w, &[Key::End]);
        assert_eq!(ui.selected(), 1);

        let empty = World::new();
        let snapshot = empty.snapshot(&ui);
        ui.prune(&snapshot);
        assert_eq!(ui.selected(), 0);
    }

    #[test]
    fn an_empty_capture_navigates_without_panicking() {
        let w = World::new();
        let mut ui = UiState::new();
        press(
            &mut ui,
            &w,
            &[
                Key::Down,
                Key::Up,
                Key::Right,
                Key::Left,
                Key::End,
                Key::Home,
            ],
        );
        assert!(ui.visible_rows(&w.snapshot(&ui)).is_empty());
    }

    #[test]
    fn a_row_reports_whether_it_can_be_opened() {
        let w = world();
        let ui = UiState::new();
        let rows = ui.visible_rows(&w.snapshot(&ui));
        assert!(
            rows[0].has_children,
            "a process has destinations beneath it"
        );
        assert!(!rows[0].expanded);
    }

    #[test]
    fn expansion_follows_a_process_when_rows_reorder() {
        let mut w = world();
        let mut ui = UiState::new();
        // Select and expand `backup`, which starts second behind `nginx`.
        press(&mut ui, &w, &[Key::Down, Key::Right]);
        // Now `backup` overtakes `nginx` in cost.
        w.traffic(200, "203.0.113.11", 50 * GIB);

        let snap = w.snapshot(&ui);
        ui.prune(&snap);
        let rows = ui.visible_rows(&snap);
        assert_eq!(rows[0].label, "backup");
        assert!(rows[0].expanded, "backup should stay expanded");
        let nginx = rows.iter().find(|r| r.label == "nginx").unwrap();
        assert!(!nginx.expanded, "nginx must not inherit backup's expansion");
    }
}
