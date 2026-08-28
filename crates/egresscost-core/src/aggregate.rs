//! Accumulating flow deltas into a priced tree.

use std::collections::HashMap;

use egresscost_abi::ProcKey;

use egresscost_netmap::Destination;
use egresscost_pricing::{Confidence, CostModel, FlowCost, Money};

use crate::flow::{FlowDelta, FlowId, KernelStats, ProcessMeta};
use crate::snapshot::{Dimension, Node, Snapshot, SnapshotContext, Totals, Warning};

/// Accumulates flow deltas and prices them on demand.
///
/// Byte totals are kept as integers and priced only when a snapshot is taken.
/// Costing each delta as it arrives would round every time; costing the total
/// rounds once.
#[derive(Debug, Default)]
pub struct Aggregator {
    flows: HashMap<FlowId, FlowTotals>,
    processes: HashMap<ProcKey, ProcessMeta>,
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

impl Aggregator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds bytes observed for one flow.
    pub fn ingest(&mut self, delta: FlowDelta) {
        let entry = self.flows.entry(delta.id).or_default();
        entry.bytes = entry.bytes.saturating_add(delta.bytes);
        entry.packets = entry.packets.saturating_add(delta.packets);
    }

    /// Attaches a name and container to a process.
    pub fn record_process(&mut self, key: ProcKey, meta: ProcessMeta) {
        self.processes.insert(key, meta);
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
            unattributed_packets: self
                .stats
                .unattributed_packets
                .saturating_sub(self.stats_baseline.unattributed_packets),
            unattributed_bytes: self
                .stats
                .unattributed_bytes
                .saturating_sub(self.stats_baseline.unattributed_bytes),
            flow_map_full: self
                .stats
                .flow_map_full
                .saturating_sub(self.stats_baseline.flow_map_full),
            unsupported_proto: self
                .stats
                .unsupported_proto
                .saturating_sub(self.stats_baseline.unsupported_proto),
        }
    }

    /// Forgets everything. Bound to the `r` key so an operator can watch the
    /// effect of a change without restarting.
    pub fn reset(&mut self) {
        self.flows.clear();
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

    /// Drops metadata for processes that no longer appear in any flow, so a
    /// long capture on a busy host does not grow without bound.
    pub fn forget_unseen_processes(&mut self) {
        let live: std::collections::HashSet<ProcKey> =
            self.flows.keys().map(|id| id.proc).collect();
        self.processes.retain(|key, _| live.contains(key));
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

        let stats = self.stats_since_reset();

        // Two sources for the same quantity. The tgid-0 rows are what survived
        // into the tree; the kernel counter is what actually happened, and an
        // LRU eviction is exactly the case where the two differ.
        //
        // Whatever the kernel counted beyond those rows never became a row at
        // all, so it is missing from the totals as well: it has to be added to
        // both sides of the share, not just the numerator.
        let evicted = stats
            .unattributed_bytes
            .saturating_sub(totals.unattributed_bytes);
        let unattributed = totals.unattributed_bytes.saturating_add(evicted);
        if unattributed > 0 {
            let seen = totals.bytes.saturating_add(evicted);
            let share = if seen == 0 {
                0
            } else {
                u8::try_from(u128::from(unattributed) * 100 / u128::from(seen)).unwrap_or(100)
            };
            warnings.push(Warning::UnattributedBytes {
                bytes: unattributed,
                share_percent: share,
            });
        }

        if stats.flow_map_full > 0 {
            warnings.push(Warning::FlowMapFull {
                events: stats.flow_map_full,
            });
        }

        let sum_where = |want: Confidence| -> u64 {
            priced
                .iter()
                .filter(|p| p.cost.confidence == want)
                .map(|p| p.totals.bytes)
                .sum()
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
    fn build(&self, items: &[&Priced<'_>], dims: &[Dimension]) -> Vec<Node> {
        let Some((dim, rest)) = dims.split_first() else {
            return Vec::new();
        };

        // Grouped by identity, not by display name. Two processes can share a
        // name -- and a recycled PID can share a number -- without being the
        // same thing, and merging them would silently pool their cost.
        let mut order: Vec<Group> = Vec::new();
        let mut groups: HashMap<String, Vec<&Priced<'_>>> = HashMap::new();
        for item in items {
            let group = self.group_for(*dim, item);
            groups.entry(group.key.clone()).or_insert_with(|| {
                order.push(group.clone());
                Vec::new()
            });
            groups
                .get_mut(&group.key)
                .expect("just inserted")
                .push(item);
        }

        // A name shared by two distinct identities gets its tag appended, so
        // the operator can tell two `nginx` rows apart.
        let mut seen: HashMap<&str, usize> = HashMap::new();
        for g in &order {
            *seen.entry(g.label.as_str()).or_default() += 1;
        }
        let ambiguous: std::collections::HashSet<String> = seen
            .into_iter()
            .filter(|(_, n)| *n > 1)
            .map(|(label, _)| label.to_owned())
            .collect();

        let mut nodes: Vec<Node> = order
            .into_iter()
            .map(|group| {
                let members = groups.remove(&group.key).expect("key came from order");
                let label = match &group.tag {
                    Some(tag) if ambiguous.contains(&group.label) => {
                        format!("{} ({tag})", group.label)
                    }
                    _ => group.label.clone(),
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

    fn group_for(&self, dim: Dimension, item: &Priced<'_>) -> Group {
        let plain = |s: String| Group {
            key: s.clone(),
            label: s,
            tag: None,
        };
        match dim {
            Dimension::Process => {
                let proc = item.id.proc;
                if proc.tgid == 0 {
                    return plain(UNATTRIBUTED.to_owned());
                }
                Group {
                    key: format!("{}:{}", proc.tgid, proc.start_time_ns),
                    label: self
                        .processes
                        .get(&proc)
                        .and_then(|m| m.comm.clone())
                        .unwrap_or_else(|| format!("pid {}", proc.tgid)),
                    tag: Some(format!("pid {}", proc.tgid)),
                }
            }
            Dimension::Container => plain(
                self.processes
                    .get(&item.id.proc)
                    .and_then(|m| m.container.as_ref())
                    .map_or_else(
                        || "(host)".to_owned(),
                        |c| c.name.clone().unwrap_or_else(|| c.id.clone()),
                    ),
            ),
            Dimension::Pod => plain(
                self.processes
                    .get(&item.id.proc)
                    .and_then(|m| m.container.as_ref())
                    .and_then(|c| c.pod.as_ref())
                    .map_or_else(
                        || "(not in a pod)".to_owned(),
                        |p| format!("{}/{}", p.namespace, p.name),
                    ),
            ),
            Dimension::PathClass => plain(item.cost.class.label().to_owned()),
            Dimension::Region => plain(item.dest.map_or_else(
                || INTERNET.to_owned(),
                |d| format!("{}/{}", d.provider.as_str(), d.region),
            )),
            Dimension::Service => plain(match item.dest {
                None => INTERNET.to_owned(),
                Some(d) => d.service.unwrap_or("(untagged)").to_owned(),
            }),
            Dimension::Destination => plain(item.id.dest.to_string()),
            Dimension::Port => plain(format!("{}/{}", item.id.proto.as_str(), item.id.dport)),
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

/// How one row of a level is identified, named, and disambiguated.
#[derive(Debug, Clone)]
struct Group {
    /// Identity. Two items with the same key are the same row.
    key: String,
    /// What the operator reads.
    label: String,
    /// Appended to the label only when another row shares it.
    tag: Option<String>,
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

    use egresscost_abi::Proto;
    use egresscost_netmap::{NetMap, NetMapBuilder, Prefix, Provider};
    use egresscost_pricing::{
        AzMap, Classifier, Confidence, CostModel, HostIdentity, Money, PathClass, PriceTable,
    };

    use super::*;
    use crate::flow::ContainerRef;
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
            dport: 443,
            proto: Proto::Tcp,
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
    fn a_container_is_used_as_the_label_when_pivoting_by_container() {
        let mut agg = Aggregator::new();
        agg.record_process(
            proc(100),
            ProcessMeta {
                comm: Some("nginx".into()),
                container: Some(ContainerRef {
                    id: "abc123".into(),
                    name: Some("web".into()),
                    pod: None,
                }),
                ..Default::default()
            },
        );
        agg.ingest(delta(flow(100, "203.0.113.9"), GIB));
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::new(vec![Dimension::Container]));
        assert_eq!(snap.roots[0].label, "web");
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
        agg.record_stats(KernelStats {
            unattributed_bytes: GIB,
            unattributed_packets: 1000,
            ..Default::default()
        });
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
    fn the_kernel_counter_raises_the_warning_when_it_exceeds_what_survived() {
        // The kernel counts every unattributable packet. The tgid-0 rows that
        // carry them can be evicted from an LRU map, so trusting only the rows
        // would let the gap go quiet exactly when it is largest.
        let mut agg = Aggregator::new();
        agg.record_stats(KernelStats {
            unattributed_bytes: 4 * GIB,
            unattributed_packets: 4_000,
            ..Default::default()
        });
        agg.ingest(delta(flow(1, "203.0.113.9"), 4 * GIB));

        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        let warning = snap
            .warnings
            .iter()
            .find_map(|w| match w {
                Warning::UnattributedBytes {
                    bytes,
                    share_percent,
                } => Some((*bytes, *share_percent)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("expected an unattributed warning, got {:?}", snap.warnings));
        assert_eq!(warning.0, 4 * GIB);
        assert_eq!(warning.1, 50, "4 GiB unattributed out of 8 GiB seen");
    }

    #[test]
    fn resetting_forgets_the_kernel_counters_too() {
        // Kernel counters are cumulative since the programs loaded. After a
        // reset, reporting them unchanged would show a gap that predates the
        // measurement on screen.
        let mut agg = Aggregator::new();
        agg.record_stats(KernelStats {
            unattributed_bytes: 8 * GIB,
            flow_map_full: 5,
            ..Default::default()
        });
        agg.reset();
        agg.record_stats(KernelStats {
            unattributed_bytes: 8 * GIB,
            flow_map_full: 5,
            ..Default::default()
        });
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
            unattributed_bytes: 8 * GIB,
            flow_map_full: 9,
            ..Default::default()
        });
        agg.reset();
        agg.record_stats(KernelStats {
            unattributed_bytes: GIB,
            flow_map_full: 1,
            ..Default::default()
        });
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB));

        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        // Whatever it decides, it must not panic or report a nonsense figure.
        for warning in &snap.warnings {
            if let Warning::UnattributedBytes { share_percent, .. } = warning {
                assert!(*share_percent <= 100, "share was {share_percent}%");
            }
        }
    }

    #[test]
    fn a_full_flow_map_raises_a_warning_because_numbers_may_be_low() {
        let mut agg = Aggregator::new();
        agg.record_stats(KernelStats {
            flow_map_full: 7,
            ..Default::default()
        });
        agg.ingest(delta(flow(1, "203.0.113.9"), GIB));
        let f = Fixture::new(false);
        let snap = f.snapshot(&agg, &Pivot::by_process());
        assert!(snap
            .warnings
            .iter()
            .any(|w| matches!(w, Warning::FlowMapFull { events: 7 })));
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
}
