//! Accumulating flow deltas into a priced tree.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use egresscost_abi::ProcKey;
use egresscost_netmap::{Destination, Provider};
use egresscost_pricing::{Confidence, CostModel, FlowCost, Money, PathClass};

use crate::flow::{FlowDelta, FlowId, KernelStats, ProcessMeta};
use crate::snapshot::{Dimension, Node, Snapshot, SnapshotContext, Totals, Warning};

/// Accumulates flow deltas and prices them on demand.
///
/// Byte totals are kept as integers and priced only when a snapshot is taken.
/// Costing each delta as it arrives would round every time; costing the total
/// rounds once.
#[derive(Debug)]
pub struct Aggregator {
    flows: HashMap<FlowId, FlowTotals>,
    processes: HashMap<ProcKey, ProcessMeta>,
    flow_limit: usize,
    process_limit: usize,
    /// What new flows carried once `flow_limit` was reached.
    over_limit: FlowTotals,
    stats: KernelStats,
    /// Kernel counters are cumulative since the programs loaded, so a reset
    /// records where they stood and everything after is measured from there.
    stats_baseline: KernelStats,
}

/// Cached per-flow totals.
#[derive(Debug, Clone, Copy, Default)]
struct FlowTotals {
    bytes: u64,
    packets: u64,
}

/// A flow with its destination resolved and its cost computed.
struct Priced<'a> {
    id: &'a FlowId,
    totals: FlowTotals,
    cost: FlowCost,
    dest: Option<Destination<'a>>,
}

/// Flows kept in memory, some tens of megabytes of them. A process that sends
/// to a new address on every packet would otherwise grow the tool without end.
pub const MAX_FLOWS: usize = 250_000;
/// Processes kept in memory, for the same reason.
pub const MAX_PROCESSES: usize = 65_536;

impl Default for Aggregator {
    fn default() -> Self {
        Self::with_flow_limit(MAX_FLOWS)
    }
}

impl Aggregator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_flow_limit(flow_limit: usize) -> Self {
        Self::with_limits(flow_limit, MAX_PROCESSES)
    }

    fn with_limits(flow_limit: usize, process_limit: usize) -> Self {
        Self {
            flows: HashMap::new(),
            processes: HashMap::new(),
            flow_limit,
            process_limit,
            over_limit: FlowTotals::default(),
            stats: KernelStats::default(),
            stats_baseline: KernelStats::default(),
        }
    }

    /// Adds bytes observed for one flow. Past the limit a new flow is not
    /// kept: its bytes are counted apart and reported as a warning.
    pub fn ingest(&mut self, delta: FlowDelta) {
        let full = self.flows.len() >= self.flow_limit;
        let entry = match self.flows.entry(delta.id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(_) if full => &mut self.over_limit,
            Entry::Vacant(entry) => entry.insert(FlowTotals::default()),
        };
        entry.bytes = entry.bytes.saturating_add(delta.bytes);
        entry.packets = entry.packets.saturating_add(delta.packets);
    }

    /// Attaches a name and container to a process. Control characters in
    /// them become `?`: a process names itself, and a newline or an escape
    /// sequence would forge rows in a report or act on the terminal.
    ///
    /// What is already known stays when the new reading lacks it: the last one
    /// of a process that has exited holds its name at most, and would move all
    /// of its traffic out of its container's row.
    pub fn record_process(&mut self, key: ProcKey, meta: ProcessMeta) {
        if self.processes.len() >= self.process_limit && !self.processes.contains_key(&key) {
            // Reclaim metadata for processes with no active flow so a long run
            // or a reset does not leave the map permanently full.
            let active: HashSet<ProcKey> = self.flows.keys().map(|id| id.proc).collect();
            self.processes.retain(|proc, _| active.contains(proc));
            if self.processes.len() >= self.process_limit {
                return;
            }
        }
        let known = self.processes.entry(key).or_default();
        for (known, new) in [
            (&mut known.comm, meta.comm),
            (&mut known.cmdline, meta.cmdline),
            (&mut known.container_id, meta.container_id),
        ] {
            if let Some(new) = new {
                *known = Some(printable(new));
            }
        }
    }

    /// Replaces the kernel counters. They are absolute, not deltas.
    pub fn record_stats(&mut self, stats: KernelStats) {
        self.stats = stats;
    }

    /// Kernel counters measured from the last reset.
    ///
    /// Saturating, because the programs can be reloaded underneath us and the
    /// counters restart from zero; a wrapped subtraction there would report an
    /// astronomical gap.
    fn stats_since_reset(&self) -> KernelStats {
        KernelStats {
            flow_map_full: self
                .stats
                .flow_map_full
                .saturating_sub(self.stats_baseline.flow_map_full),
            flow_map_full_bytes: self
                .stats
                .flow_map_full_bytes
                .saturating_sub(self.stats_baseline.flow_map_full_bytes),
        }
    }

    /// Forgets everything. Bound to the `r` key so an operator can watch the
    /// effect of a change without restarting.
    pub fn reset(&mut self) {
        self.flows.clear();
        self.over_limit = FlowTotals::default();
        self.stats_baseline = self.stats;
    }

    #[must_use]
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    #[must_use]
    pub fn process_count(&self) -> usize {
        self.processes.len()
    }

    #[must_use]
    pub fn snapshot(&self, ctx: SnapshotContext<'_>) -> Snapshot {
        let priced: Vec<Priced<'_>> = self
            .flows
            .iter()
            .map(|(id, totals)| {
                let dest = ctx.netmap.lookup(id.dest);
                Priced {
                    id,
                    totals: *totals,
                    cost: ctx.model.cost(id.dest, dest, totals.bytes),
                    dest,
                }
            })
            .collect();

        let totals = Self::totals(&priced);
        let refs: Vec<&Priced<'_>> = priced.iter().collect();
        let roots = self.build(&refs, ctx.pivot.dimensions());

        Snapshot {
            elapsed: ctx.elapsed,
            totals,
            roots,
            warnings: self.warnings(&priced, &totals, ctx.model),
        }
    }

    fn totals(priced: &[Priced<'_>]) -> Totals {
        let mut t = Totals::default();
        for p in priced {
            t.bytes = t.bytes.saturating_add(p.totals.bytes);
            t.packets = t.packets.saturating_add(p.totals.packets);
            t.cost += p.cost.egress;
            t.nat_cost += p.cost.nat;
            if p.id.proc.tgid == 0 {
                t.unattributed_bytes = t.unattributed_bytes.saturating_add(p.totals.bytes);
            }
        }
        t
    }

    fn warnings(&self, priced: &[Priced<'_>], totals: &Totals, model: &CostModel) -> Vec<Warning> {
        let mut warnings = Vec::new();

        let host = model.classifier().host();
        if host.provider.is_none() || host.region.is_none() {
            warnings.push(Warning::NoHostIdentity);
        }

        // The tgid-0 rows are part of the totals, so their share is exact.
        let unattributed = totals.unattributed_bytes;
        if unattributed > 0 {
            let share = u128::from(unattributed) * 100 / u128::from(totals.bytes.max(unattributed));
            warnings.push(Warning::UnattributedBytes {
                bytes: unattributed,
                share_percent: u8::try_from(share).unwrap_or(100),
            });
        }

        let stats = self.stats_since_reset();
        if stats.flow_map_full > 0 || stats.flow_map_full_bytes > 0 {
            warnings.push(Warning::FlowMapFull {
                packets: stats.flow_map_full,
                bytes: stats.flow_map_full_bytes,
            });
        }

        if self.over_limit.packets > 0 || self.over_limit.bytes > 0 {
            warnings.push(Warning::FlowLimit {
                flows: self.flow_limit,
                packets: self.over_limit.packets,
                bytes: self.over_limit.bytes,
            });
        }

        let sum_where = |want: Confidence| -> u64 {
            priced
                .iter()
                .filter(|p| p.cost.confidence == want)
                .map(|p| p.totals.bytes)
                .fold(0u64, u64::saturating_add)
        };

        let unpriced = sum_where(Confidence::NotPriceable);
        if unpriced > 0 {
            warnings.push(Warning::UnpricedBytes { bytes: unpriced });
        }
        let no_rate = sum_where(Confidence::NoRate);
        if no_rate > 0 {
            warnings.push(Warning::MissingRate { bytes: no_rate });
        }

        warnings
    }

    /// Groups flows by each dimension in turn. Recursion ends when the pivot
    /// runs out of levels, which is what makes the drill-down depth a
    /// configuration rather than a hard-coded shape.
    fn build<'a>(&'a self, items: &[&Priced<'a>], dims: &[Dimension]) -> Vec<Node> {
        let Some((dim, rest)) = dims.split_first() else {
            return Vec::new();
        };

        // Grouped by identity, not by display name. Two processes can share a
        // name, and a recycled PID a number, without being the same thing, and
        // merging them would silently pool their cost.
        let mut order: Vec<GroupKey<'a>> = Vec::new();
        let mut groups: HashMap<GroupKey<'a>, Vec<&Priced<'a>>> = HashMap::new();
        for &item in items {
            let key = self.key_for(*dim, item);
            match groups.entry(key) {
                Entry::Occupied(mut entry) => entry.get_mut().push(item),
                Entry::Vacant(entry) => {
                    order.push(key);
                    entry.insert(vec![item]);
                }
            }
        }

        // Format labels once per distinct group rather than once per flow.
        let described: Vec<(GroupKey<'a>, String, Option<String>)> = order
            .into_iter()
            .map(|key| {
                let (label, tag) = self.describe_key(key);
                (key, label, tag)
            })
            .collect();

        // A name shared by two distinct identities gets its tag appended, so
        // the operator can tell two `nginx` rows apart.
        let mut seen: HashMap<&str, usize> = HashMap::new();
        for (_, label, _) in &described {
            *seen.entry(label.as_str()).or_default() += 1;
        }
        let ambiguous: HashSet<String> = seen
            .into_iter()
            .filter(|(_, n)| *n > 1)
            .map(|(label, _)| label.to_owned())
            .collect();

        let mut nodes: Vec<Node> = described
            .into_iter()
            .map(|(key, label, tag)| {
                let members = groups.remove(&key).expect("key came from order");
                let label = match tag {
                    Some(tag) if ambiguous.contains(&label) => format!("{label} ({tag})"),
                    _ => label,
                };
                let mut node = Self::fold(&label, &members);
                node.detail = self.detail_for(*dim, &members);
                node.children = self.build(&members, rest);
                node
            })
            .collect();

        // Most expensive first, then most bytes, then by name so equal rows do
        // not shuffle between frames.
        nodes.sort_by(|a, b| {
            b.total_cost()
                .cmp(&a.total_cost())
                .then(b.bytes.cmp(&a.bytes))
                .then(a.label.cmp(&b.label))
        });
        nodes
    }

    fn fold(label: &str, members: &[&Priced<'_>]) -> Node {
        let mut node = Node {
            label: label.to_owned(),
            detail: None,
            bytes: 0,
            packets: 0,
            cost: Money::ZERO,
            nat_cost: Money::ZERO,
            confidence: Confidence::Priced,
            class: None,
            children: Vec::new(),
        };

        let mut classes = members.iter().map(|m| m.cost.class);
        let first = classes.next();
        node.class = match first {
            Some(c) if classes.all(|other| other == c) => Some(c),
            _ => None,
        };

        for m in members {
            node.bytes = node.bytes.saturating_add(m.totals.bytes);
            node.packets = node.packets.saturating_add(m.totals.packets);
            node.cost += m.cost.egress;
            node.nat_cost += m.cost.nat;
            node.confidence = least_certain(node.confidence, m.cost.confidence);
        }
        node
    }

    fn key_for<'a>(&'a self, dim: Dimension, item: &Priced<'a>) -> GroupKey<'a> {
        match dim {
            Dimension::Process if item.id.proc.tgid == 0 => GroupKey::Unattributed,
            Dimension::Process => GroupKey::Process(item.id.proc),
            Dimension::Container => GroupKey::Container(
                self.processes
                    .get(&item.id.proc)
                    .and_then(|m| m.container_id.as_deref()),
            ),
            Dimension::PathClass => GroupKey::PathClass(item.cost.class),
            Dimension::Region => match item.dest {
                Some(d) => GroupKey::Region(Some((d.provider, d.region)), PathClass::Internet),
                None => GroupKey::Region(None, item.cost.class),
            },
            Dimension::Service => match item.dest {
                Some(d) => {
                    GroupKey::Service(Some(d.service.unwrap_or("(untagged)")), PathClass::Internet)
                }
                None => GroupKey::Service(None, item.cost.class),
            },
            Dimension::Destination => GroupKey::Destination(item.id.dest),
        }
    }

    fn describe_key(&self, key: GroupKey<'_>) -> (String, Option<String>) {
        match key {
            GroupKey::Unattributed => (UNATTRIBUTED.to_owned(), None),
            GroupKey::Process(proc) => {
                let comm = self.processes.get(&proc).and_then(|m| m.comm.as_deref());
                match comm {
                    Some(comm) => (comm.to_owned(), Some(format!("pid {}", proc.tgid))),
                    None => (format!("pid {}", proc.tgid), None),
                }
            }
            GroupKey::Container(None) => ("(host)".to_owned(), None),
            // Shown as the 12 characters `docker ps` and `crictl ps` print,
            // keyed by the whole id.
            GroupKey::Container(Some(id)) => (id.get(..12).unwrap_or(id).to_owned(), None),
            GroupKey::PathClass(class)
            | GroupKey::Region(None, class)
            | GroupKey::Service(None, class) => (class.label().to_owned(), None),
            GroupKey::Region(Some((provider, region)), _) => {
                (format!("{}/{region}", provider.as_str()), None)
            }
            GroupKey::Service(Some(service), _) => (service.to_owned(), None),
            GroupKey::Destination(dest) => (dest.to_string(), None),
        }
    }

    /// Secondary text for a row, when there is something worth adding.
    fn detail_for(&self, dim: Dimension, members: &[&Priced<'_>]) -> Option<String> {
        match dim {
            Dimension::Process => members
                .first()
                .and_then(|m| self.processes.get(&m.id.proc))
                .and_then(|m| m.cmdline.clone()),
            Dimension::Destination => {
                let d = members.first()?.dest?;
                Some(match d.service {
                    Some(svc) => format!("{} {} {}", d.provider.as_str(), d.region, svc),
                    None => format!("{} {}", d.provider.as_str(), d.region),
                })
            }
            _ => None,
        }
    }
}

/// Typed identity for one row of a level, avoiding per-flow string allocations
/// while grouping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum GroupKey<'a> {
    Unattributed,
    Process(ProcKey),
    Container(Option<&'a str>),
    PathClass(PathClass),
    Region(Option<(Provider, &'a str)>, PathClass),
    Service(Option<&'a str>, PathClass),
    Destination(IpAddr),
}

/// Label for bytes the kernel counted but could not attach to a process.
pub const UNATTRIBUTED: &str = "(unattributed)";
/// Label for destinations in no known cloud range.
pub const INTERNET: &str = "internet";

/// Confidence is a floor, not an average: one unpriceable flow makes the whole
/// branch unpriceable, because the alternative is a total that reads as exact
/// while quietly missing something.
const fn confidence_rank(c: Confidence) -> u8 {
    match c {
        Confidence::Priced => 0,
        Confidence::NoRate => 1,
        Confidence::NotPriceable => 2,
    }
}

/// Replaces control characters with `?`.
fn printable(text: String) -> String {
    if text.contains(char::is_control) {
        text.chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect()
    } else {
        text
    }
}

const fn least_certain(a: Confidence, b: Confidence) -> Confidence {
    if confidence_rank(a) >= confidence_rank(b) {
        a
    } else {
        b
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::time::Duration;

    use egresscost_netmap::{NetMap, NetMapBuilder, Prefix, Provider};
    use egresscost_pricing::{
        AzMap, Classifier, Confidence, CostModel, HostIdentity, Money, PathClass, PriceTable,
    };

    use super::*;
    use crate::snapshot::{Dimension, Pivot, Warning};

    const PRICES: &str = r#"
[meta]
retrieved = "2026-08-27"
currency = "USD"

[providers.aws]
billing_unit = "gibibyte"
source = "https://aws.amazon.com/ec2/pricing/on-demand/"

[providers.aws.default]
internet = "0.09"
inter_cloud = "0.09"
cross_region = "0.02"
cross_az = "0.01"
intra_region = "0.00"
nat_processing = "0.045"
"#;

    const GIB: u64 = 1 << 30;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn usd(s: &str) -> Money {
        Money::from_usd_str(s).unwrap()
    }

    fn netmap() -> NetMap {
        let mut b = NetMapBuilder::new();
        b.insert(
            "52.216.0.0/15".parse::<Prefix>().unwrap(),
            Provider::Aws,
            "us-east-1",
            Some("S3"),
        );
        b.insert(
            "3.5.0.0/16".parse::<Prefix>().unwrap(),
            Provider::Aws,
            "eu-west-1",
            Some("S3"),
        );
        b.build()
    }

    fn model(via_nat: bool) -> CostModel {
        CostModel::new(
            PriceTable::from_toml(PRICES).unwrap(),
            Classifier::new(
                HostIdentity {
                    provider: Some(Provider::Aws),
                    region: Some("us-east-1".into()),
                    availability_zone: Some("us-east-1a".into()),
                },
                AzMap::new(),
            ),
            via_nat,
        )
    }

    fn proc(tgid: u32) -> ProcKey {
        ProcKey {
            tgid,
            start_time_ns: u64::from(tgid) * 1_000,
        }
    }

    fn flow(tgid: u32, dest: &str) -> FlowId {
        FlowId {
            proc: proc(tgid),
            cgroup_id: 0,
            dest: ip(dest),
        }
    }

    fn delta(id: FlowId, bytes: u64) -> FlowDelta {
        FlowDelta {
            id,
            bytes,
            packets: bytes / 1500 + 1,
        }
    }

    struct Fixture {
        netmap: NetMap,
        model: CostModel,
    }

    impl Fixture {
        fn new(via_nat: bool) -> Self {
            Self {
                netmap: netmap(),
                model: model(via_nat),
            }
        }

        fn snapshot(&self, agg: &Aggregator, pivot: &Pivot) -> Snapshot {
            agg.snapshot(SnapshotContext {
                netmap: &self.netmap,
                model: &self.model,
                pivot,
                elapsed: Duration::from_secs(10),
            })
        }
    }

    #[test]
    fn an_empty_aggregator_produces_an_empty_snapshot() {
        let f = Fixture::new(false);
        let snap = f.snapshot(&Aggregator::new(), &Pivot::by_process());
        assert_eq!(snap.totals.bytes, 0);
        assert_eq!(snap.total_cost(), Money::ZERO);
        assert!(snap.roots.is_empty());
    }

    #[test]
    fn repeated_deltas_for_one_flow_accumulate() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(100, "203.0.113.9"), GIB / 2));
        agg.ingest(delta(flow(100, "203.0.113.9"), GIB / 2));

        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert_eq!(snap.totals.bytes, GIB);
        assert_eq!(agg.flow_count(), 1);
    }

    #[test]
    fn distinct_destinations_stay_distinct() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(100, "203.0.113.9"), GIB));
        agg.ingest(delta(flow(100, "203.0.113.10"), GIB));
        assert_eq!(agg.flow_count(), 2);
    }

    #[test]
    fn a_recycled_pid_does_not_inherit_the_previous_process_cost() {
        let mut agg = Aggregator::new();
        let old = FlowId {
            proc: ProcKey {
                tgid: 100,
                start_time_ns: 1,
            },
            ..flow(100, "203.0.113.9")
        };
        let new = FlowId {
            proc: ProcKey {
                tgid: 100,
                start_time_ns: 999,
            },
            ..flow(100, "203.0.113.9")
        };
        agg.ingest(delta(old, GIB));
        agg.ingest(delta(new, GIB));

        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert_eq!(agg.flow_count(), 2);
        assert_eq!(snap.roots.len(), 2, "two distinct processes");
    }

    #[test]
    fn totals_equal_the_sum_of_everything_ingested() {
        let mut agg = Aggregator::new();
        for i in 0..10u32 {
            agg.ingest(delta(flow(i, "203.0.113.9"), u64::from(i) * 1_000));
        }
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert_eq!(
            snap.totals.bytes,
            (0..10u64).map(|i| i * 1_000).sum::<u64>()
        );
    }

    #[test]
    fn a_node_carries_the_sum_of_its_children() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(100, "203.0.113.9"), GIB));
        agg.ingest(delta(flow(100, "203.0.113.10"), GIB));

        let f = Fixture::new(false);
        let pivot = Pivot::new(vec![Dimension::Process, Dimension::Destination]);
        let snap = f.snapshot(&agg, &pivot);

        assert_eq!(snap.roots.len(), 1);
        let root = &snap.roots[0];
        assert_eq!(root.bytes, 2 * GIB);
        assert_eq!(root.children.len(), 2);
        assert_eq!(
            root.children.iter().map(|c| c.bytes).sum::<u64>(),
            root.bytes
        );
        assert_eq!(root.cost, root.children.iter().map(|c| c.cost).sum());
    }

    #[test]
    fn two_processes_sharing_a_name_are_told_apart_by_pid() {
        let mut agg = Aggregator::new();
        for tgid in [100u32, 200] {
            agg.record_process(
                proc(tgid),
                ProcessMeta {
                    comm: Some("nginx".into()),
                    ..Default::default()
                },
            );
            agg.ingest(delta(flow(tgid, "203.0.113.9"), GIB));
        }

        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        let mut labels: Vec<_> = snap.roots.iter().map(|r| r.label.as_str()).collect();
        labels.sort_unstable();
        assert_eq!(labels, vec!["nginx (pid 100)", "nginx (pid 200)"]);
    }

    #[test]
    fn a_lone_process_keeps_an_unadorned_name() {
        let mut agg = Aggregator::new();
        agg.record_process(
            proc(100),
            ProcessMeta {
                comm: Some("nginx".into()),
                ..Default::default()
            },
        );
        agg.ingest(delta(flow(100, "203.0.113.9"), GIB));
        let f = Fixture::new(false);
        assert_eq!(
            f.snapshot(&agg, &Pivot::by_process()).roots[0].label,
            "nginx"
        );
    }

    #[test]
    fn a_process_is_named_when_we_know_its_name() {
        let mut agg = Aggregator::new();
        agg.record_process(
            proc(100),
            ProcessMeta {
                comm: Some("nginx".into()),
                ..Default::default()
            },
        );
        agg.ingest(delta(flow(100, "203.0.113.9"), GIB));

        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert_eq!(snap.roots[0].label, "nginx");
    }

    #[test]
    fn an_unnamed_process_falls_back_to_its_pid() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(4242, "203.0.113.9"), GIB));
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert_eq!(snap.roots[0].label, "pid 4242");
    }

    #[test]
    fn bytes_the_kernel_could_not_attribute_are_shown_not_dropped() {
        // The invariant that keeps totals trustworthy: a lookup miss still
        // counts the bytes, into a row that says so.
        let mut agg = Aggregator::new();
        let orphan = FlowId {
            proc: ProcKey::default(),
            ..flow(0, "203.0.113.9")
        };
        agg.ingest(delta(orphan, GIB));
        agg.ingest(delta(flow(100, "203.0.113.9"), GIB));

        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert_eq!(snap.totals.bytes, 2 * GIB);
        assert_eq!(snap.totals.unattributed_bytes, GIB);
        assert!(snap.roots.iter().any(|r| r.label == "(unattributed)"));
    }

    #[test]
    fn roots_are_ordered_by_cost_so_the_expensive_thing_is_first() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB)); // internet, $0.09
        agg.ingest(delta(flow(2, "203.0.113.9"), 10 * GIB)); // internet, $0.90
        agg.ingest(delta(flow(3, "203.0.113.9"), 5 * GIB)); // internet, $0.45

        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        let costs: Vec<_> = snap.roots.iter().map(Node::total_cost).collect();
        assert_eq!(costs, vec![usd("0.90"), usd("0.45"), usd("0.09")]);
    }

    #[test]
    fn children_are_ordered_by_cost_too() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB));
        agg.ingest(delta(flow(1, "203.0.113.10"), 5 * GIB));

        let f = Fixture::new(false);
        let pivot = Pivot::new(vec![Dimension::Process, Dimension::Destination]);
        let snap = f.snapshot(&agg, &pivot);
        let kids = &snap.roots[0].children;
        assert!(kids[0].total_cost() >= kids[1].total_cost());
    }

    #[test]
    fn pivoting_by_region_groups_destinations_that_share_one() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "52.217.1.1"), GIB)); // us-east-1
        agg.ingest(delta(flow(2, "52.217.1.2"), GIB)); // us-east-1
        agg.ingest(delta(flow(3, "3.5.1.1"), GIB)); // eu-west-1

        let f = Fixture::new(false);
        let pivot = Pivot::new(vec![Dimension::Region]);
        let snap = f.snapshot(&agg, &pivot);

        let by_label: HashMap<_, _> = snap
            .roots
            .iter()
            .map(|r| (r.label.as_str(), r.bytes))
            .collect();
        assert_eq!(by_label.get("aws/us-east-1"), Some(&(2 * GIB)));
        assert_eq!(by_label.get("aws/eu-west-1"), Some(&GIB));
    }

    #[test]
    fn an_unresolved_destination_is_labelled_internet_not_left_blank() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB));
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::new(vec![Dimension::Region]));
        assert_eq!(snap.roots[0].label, "internet");
    }

    #[test]
    fn pivoting_by_path_class_separates_free_traffic_from_charged() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "52.217.1.1"), GIB)); // intra-region, free
        agg.ingest(delta(flow(2, "203.0.113.9"), GIB)); // internet, charged

        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::new(vec![Dimension::PathClass]));
        let labels: Vec<_> = snap.roots.iter().map(|r| r.label.as_str()).collect();
        assert!(labels.contains(&"internet"));
        assert!(labels.contains(&"intra-region"));
    }

    #[test]
    fn a_node_reports_its_path_class_when_every_flow_beneath_shares_one() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB));
        agg.ingest(delta(flow(1, "203.0.113.10"), GIB));
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert_eq!(snap.roots[0].class, Some(PathClass::Internet));
    }

    #[test]
    fn a_node_mixing_path_classes_claims_none_of_them() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB)); // internet
        agg.ingest(delta(flow(1, "52.217.1.1"), GIB)); // intra-region
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert_eq!(snap.roots[0].class, None);
    }

    #[test]
    fn a_node_takes_the_least_certain_confidence_beneath_it() {
        // One unpriceable flow must not be hidden by a priced sibling.
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB)); // priced
        agg.ingest(delta(flow(1, "10.0.9.9"), GIB)); // not priceable
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert_eq!(snap.roots[0].confidence, Confidence::NotPriceable);
    }

    #[test]
    fn nat_processing_is_reported_separately_from_egress() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "52.217.1.1"), GIB)); // free in-region S3
        let f = Fixture::new(true);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert_eq!(snap.totals.cost, Money::ZERO);
        assert_eq!(snap.totals.nat_cost, usd("0.045"));
        assert_eq!(snap.total_cost(), usd("0.045"));
    }

    #[test]
    fn reset_clears_flows_but_keeps_the_aggregator_usable() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB));
        agg.reset();
        assert_eq!(agg.flow_count(), 0);
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB));
        assert_eq!(agg.flow_count(), 1);
    }

    #[test]
    fn a_container_is_labelled_by_its_short_id_when_pivoting_by_container() {
        let mut agg = Aggregator::new();
        agg.record_process(
            proc(100),
            ProcessMeta {
                comm: Some("nginx".into()),
                container_id: Some(
                    "3f2a1b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708".into(),
                ),
                ..Default::default()
            },
        );
        agg.ingest(delta(flow(100, "203.0.113.9"), GIB));
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::new(vec![Dimension::Container]));
        assert_eq!(snap.roots[0].label, "3f2a1b4c5d6e");
    }

    #[test]
    fn a_process_that_exits_keeps_its_container() {
        // The last poll finds nothing in /proc, only the name the kernel kept.
        let mut agg = Aggregator::new();
        agg.record_process(
            proc(100),
            ProcessMeta {
                comm: Some("nginx".into()),
                cmdline: Some("nginx -g".into()),
                container_id: Some("a".repeat(64)),
            },
        );
        agg.ingest(delta(flow(100, "203.0.113.9"), GIB));
        agg.record_process(
            proc(100),
            ProcessMeta {
                comm: Some("nginx".into()),
                ..Default::default()
            },
        );
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::new(vec![Dimension::Container]));
        assert_eq!(snap.roots[0].label, "a".repeat(12));
    }

    #[test]
    fn a_process_outside_any_container_says_so_when_pivoting_by_container() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(100, "203.0.113.9"), GIB));
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::new(vec![Dimension::Container]));
        assert_eq!(snap.roots[0].label, "(host)");
    }

    #[test]
    fn unattributed_bytes_raise_a_warning_with_their_share() {
        let mut agg = Aggregator::new();
        let orphan = FlowId {
            proc: ProcKey::default(),
            ..flow(0, "203.0.113.9")
        };
        agg.ingest(delta(orphan, GIB));
        agg.ingest(delta(flow(1, "203.0.113.9"), 3 * GIB));

        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert!(
            snap.warnings.iter().any(|w| matches!(
                w,
                Warning::UnattributedBytes {
                    share_percent: 25,
                    ..
                }
            )),
            "warnings were {:?}",
            snap.warnings
        );
    }

    #[test]
    fn resetting_forgets_the_kernel_counters_too() {
        // Kernel counters are cumulative since the programs loaded. After a
        // reset, reporting them unchanged would show a gap that predates the
        // measurement on screen.
        let mut agg = Aggregator::new();
        let before = KernelStats {
            flow_map_full: 5,
            flow_map_full_bytes: 8 * GIB,
        };
        agg.record_stats(before);
        agg.reset();
        agg.record_stats(before);
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB));

        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert!(
            snap.warnings.is_empty(),
            "counters from before the reset must not be reported: {:?}",
            snap.warnings
        );
    }

    #[test]
    fn a_kernel_counter_that_goes_backwards_does_not_underflow() {
        // The programs can be reloaded underneath us, restarting the counters.
        let mut agg = Aggregator::new();
        agg.record_stats(KernelStats {
            flow_map_full: 9,
            flow_map_full_bytes: 8 * GIB,
        });
        agg.reset();
        agg.record_stats(KernelStats {
            flow_map_full: 1,
            flow_map_full_bytes: GIB,
        });
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB));

        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        // Whatever it decides, it must not panic or report a nonsense figure.
        for warning in &snap.warnings {
            if let Warning::FlowMapFull { bytes, .. } = warning {
                assert!(*bytes <= GIB, "reported {bytes} bytes");
            }
        }
    }

    #[test]
    fn a_full_flow_map_says_how_much_the_totals_are_missing() {
        let mut agg = Aggregator::new();
        agg.record_stats(KernelStats {
            flow_map_full: 7,
            flow_map_full_bytes: 7 * 1500,
        });
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB));
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert!(snap.warnings.iter().any(|w| matches!(
            w,
            Warning::FlowMapFull {
                packets: 7,
                bytes: 10_500
            }
        )));
    }

    #[test]
    fn unpriceable_private_traffic_raises_a_warning_pointing_at_the_az_map() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "10.0.9.9"), GIB));
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert!(snap
            .warnings
            .iter()
            .any(|w| matches!(w, Warning::UnpricedBytes { bytes } if *bytes == GIB)));
    }

    #[test]
    fn a_clean_capture_raises_no_warnings() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB));
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert!(snap.warnings.is_empty(), "got {:?}", snap.warnings);
    }

    #[test]
    fn rates_are_bytes_over_the_capture_duration() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "203.0.113.9"), 1_000));
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert!((snap.bytes_per_sec() - 100.0).abs() < f64::EPSILON);
    }

    #[test]
    fn a_zero_length_capture_reports_a_zero_rate_rather_than_infinity() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB));
        let snap = agg.snapshot(SnapshotContext {
            netmap: &netmap(),
            model: &model(false),
            pivot: &Pivot::by_process(),
            elapsed: Duration::ZERO,
        });
        assert!(snap.bytes_per_sec().abs() < f64::EPSILON);
        assert_eq!(
            snap.roots[0].projected_monthly_cost(Duration::ZERO),
            Money::ZERO
        );
    }

    #[test]
    fn a_monthly_projection_scales_the_capture_to_thirty_days() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB)); // $0.09 in 10 seconds
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        let monthly = snap.roots[0].projected_monthly_cost(Duration::from_secs(10));
        // 0.09 * (30*24*3600 / 10) = 23328
        assert_eq!(monthly, usd("23328"));
    }

    #[test]
    fn control_characters_in_a_process_name_become_question_marks() {
        let mut agg = Aggregator::new();
        agg.record_process(
            proc(100),
            ProcessMeta {
                comm: Some("evil\n! fake\x1b[2J".into()),
                cmdline: Some("run\r\x07".into()),
                ..Default::default()
            },
        );
        agg.ingest(delta(flow(100, "203.0.113.9"), GIB));
        let f = Fixture::new(false);
        let root = &f.snapshot(&agg, &Pivot::by_process()).roots[0];
        assert_eq!(root.label, "evil?! fake?[2J");
        assert_eq!(root.detail.as_deref(), Some("run??"));
    }

    #[test]
    fn flows_past_the_limit_are_counted_in_a_warning_not_kept() {
        let mut agg = Aggregator::with_flow_limit(2);
        agg.ingest(delta(flow(1, "203.0.113.1"), GIB));
        agg.ingest(delta(flow(1, "203.0.113.2"), GIB));
        agg.ingest(delta(flow(1, "203.0.113.3"), 3000));
        // A flow already held keeps counting.
        agg.ingest(delta(flow(1, "203.0.113.1"), GIB));
        assert_eq!(agg.flow_count(), 2);

        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert_eq!(snap.totals.bytes, 3 * GIB);
        assert!(
            snap.warnings.contains(&Warning::FlowLimit {
                flows: 2,
                packets: 3,
                bytes: 3000,
            }),
            "got {:?}",
            snap.warnings
        );

        agg.reset();
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert!(
            !snap
                .warnings
                .iter()
                .any(|w| matches!(w, Warning::FlowLimit { .. })),
            "a reset forgets the dropped flows"
        );
    }

    #[test]
    fn pivoting_by_destination_keeps_local_and_private_traffic_out_of_internet() {
        let mut agg = Aggregator::new();
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB));
        agg.ingest(delta(flow(2, "10.0.9.9"), GIB));
        agg.ingest(delta(flow(3, "127.0.0.1"), GIB));

        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_destination());
        let internet = snap
            .roots
            .iter()
            .find(|r| r.label == "internet")
            .expect("internet row");
        assert_eq!(internet.bytes, GIB);
        assert_eq!(internet.confidence, Confidence::Priced);
        assert!(snap.roots.iter().any(|r| r.label == "private (unpriced)"));
        assert!(snap.roots.iter().any(|r| r.label == "local"));
    }

    #[test]
    fn process_metadata_reclaims_inactive_entries_once_full() {
        let mut agg = Aggregator::with_limits(MAX_FLOWS, 2);
        agg.record_process(
            proc(1),
            ProcessMeta {
                comm: Some("old-a".into()),
                ..Default::default()
            },
        );
        agg.record_process(
            proc(2),
            ProcessMeta {
                comm: Some("old-b".into()),
                ..Default::default()
            },
        );
        assert_eq!(agg.process_count(), 2);

        // Neither process has an active flow, so a new process can be named
        // once the limit is reached.
        agg.record_process(
            proc(3),
            ProcessMeta {
                comm: Some("fresh".into()),
                ..Default::default()
            },
        );
        agg.ingest(delta(flow(3, "203.0.113.9"), GIB));
        let f = Fixture::new(false);
        assert_eq!(
            f.snapshot(&agg, &Pivot::by_process()).roots[0].label,
            "fresh"
        );
    }
}
