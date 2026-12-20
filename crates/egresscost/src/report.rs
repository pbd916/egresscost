//! Non-interactive output: a table, JSON, or CSV.
//!
//! The report is what runs in CI, over SSH, and in a cron job, so it carries
//! the same warnings the interactive view does. A pipeline that silently loses
//! "12% of these bytes could not be attributed" is worse than no pipeline.

use std::io::Write;

use egresscost_core::{Node, Snapshot, Warning};
use egresscost_pricing::{Confidence, CostModel, PathClass};

use crate::cli::ReportFormat;
use crate::format;

/// Days after which a rate table is flagged as stale in the interface.
pub const STALE_RATE_DAYS: i64 = 90;

/// Returns the age in days when a rate table is older than [`STALE_RATE_DAYS`].
#[must_use]
pub fn stale_rate_days(retrieved: &str) -> Option<i64> {
    egresscost_pricing::age_in_days(retrieved).filter(|&days| days > STALE_RATE_DAYS)
}

/// What the header says that the cost model does not already know.
///
/// Deliberately does not repeat the host identity, the rate-table date, or
/// whether NAT applies: all three live in the [`CostModel`], and a second copy
/// is a second thing that can disagree with the figures underneath it.
#[derive(Debug, Clone)]
pub struct Context {
    /// Backend name, such as `ebpf` or `replay`.
    pub collector: String,
    /// False when byte counts are approximate for any reason.
    pub exact_bytes: bool,
    /// Why NAT was or was not applied.
    pub nat_reason: String,
    /// How many cloud prefixes were loaded, so an empty range table is visible.
    pub range_prefixes: usize,
}

pub fn write<W: Write>(
    out: &mut W,
    snapshot: &Snapshot,
    model: &CostModel,
    context: &Context,
    format: ReportFormat,
) -> std::io::Result<()> {
    // JSON escapes control characters itself; the table and CSV print
    // process names, captures and metadata answers as they came.
    match format {
        ReportFormat::Table => write_table(&mut Printable(out), snapshot, model, context),
        ReportFormat::Json => write_json(out, snapshot, model, context),
        ReportFormat::Csv => write_csv(&mut Printable(out), snapshot),
    }
}

/// Replaces control characters, but line ends and tabs, with `?`. A process
/// can name itself with escape sequences, which a terminal would act on: hide
/// rows, rewrite them, or change the window title.
struct Printable<W>(W);

impl<W: Write> Write for Printable<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write_all(&printable(buf))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

fn printable(buf: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let unsafe_char = |c: char| c.is_control() && c != '\n' && c != '\t';
    match std::str::from_utf8(buf) {
        Ok(s) if !s.contains(unsafe_char) => std::borrow::Cow::Borrowed(buf),
        Ok(s) => std::borrow::Cow::Owned(
            s.chars()
                .map(|c| if unsafe_char(c) { '?' } else { c })
                .collect::<String>()
                .into_bytes(),
        ),
        // Never split by `write!`, but stay safe: C0 bytes and DEL never occur
        // inside a UTF-8 sequence.
        Err(_) => std::borrow::Cow::Owned(
            buf.iter()
                .map(|&b| {
                    if (b < 0x20 && b != b'\n' && b != b'\t') || b == 0x7f {
                        b'?'
                    } else {
                        b
                    }
                })
                .collect(),
        ),
    }
}

fn confidence_mark(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::Priced => "",
        Confidence::NoRate => " (no rate)",
        Confidence::NotPriceable => " (unpriced)",
    }
}

fn write_table<W: Write>(
    out: &mut W,
    snapshot: &Snapshot,
    model: &CostModel,
    context: &Context,
) -> std::io::Result<()> {
    writeln!(out, "egresscost  {}", describe_location(model))?;
    writeln!(
        out,
        "  collector {}{}, sampled {}",
        context.collector,
        if context.exact_bytes {
            ""
        } else {
            " (approximate byte counts)"
        },
        format::duration(snapshot.elapsed)
    )?;
    let stale = match stale_rate_days(&model.table().meta().retrieved) {
        Some(days) => format!(" (stale: {days} days old)"),
        None => String::new(),
    };
    writeln!(
        out,
        "  rates retrieved {}{stale}, {} cloud prefixes loaded, NAT {} ({})",
        model.table().meta().retrieved,
        context.range_prefixes,
        if model.egress_via_nat() { "on" } else { "off" },
        context.nat_reason
    )?;
    writeln!(out)?;

    writeln!(
        out,
        "  total {} at {}, {} egress + {} NAT = {} so far, {} projected per month",
        format::bytes(snapshot.totals.bytes),
        format::rate(snapshot.bytes_per_sec()),
        snapshot.totals.cost,
        snapshot.totals.nat_cost,
        snapshot.total_cost(),
        snapshot.projected_monthly_cost()
    )?;
    writeln!(out)?;

    writeln!(
        out,
        "{:<34} {:>10} {:>12} {:>12} {:>14}",
        "WHAT", "BYTES", "RATE", "COST", "PER MONTH"
    )?;

    for node in &snapshot.roots {
        write_row(out, node, 0, snapshot)?;
    }

    if !snapshot.warnings.is_empty() {
        writeln!(out)?;
        for warning in &snapshot.warnings {
            writeln!(out, "! {}", describe_warning(warning))?;
        }
    }
    Ok(())
}

fn write_row<W: Write>(
    out: &mut W,
    node: &Node,
    depth: usize,
    snapshot: &Snapshot,
) -> std::io::Result<()> {
    let indent = "  ".repeat(depth);
    let width = 34usize.saturating_sub(indent.len());

    // The confidence marker gets its own trailing column. Appending it to the
    // cost pushed every following column out of line on exactly the rows a
    // reader most needs to compare.
    writeln!(
        out,
        "{indent}{:<width$} {:>10} {:>12} {:>12} {:>14}{}",
        format::truncate(&node.label, width),
        format::bytes(node.bytes),
        format::rate(node.bytes_per_sec(snapshot.elapsed)),
        node.total_cost().to_string(),
        node.projected_monthly_cost(snapshot.elapsed).to_string(),
        confidence_mark(node.confidence),
    )?;
    for child in &node.children {
        write_row(out, child, depth + 1, snapshot)?;
    }
    Ok(())
}

fn write_json<W: Write>(
    out: &mut W,
    snapshot: &Snapshot,
    model: &CostModel,
    context: &Context,
) -> std::io::Result<()> {
    let host = model.classifier().host();
    let document = serde_json::json!({
        "host": {
            "provider": host.provider.map(egresscost_netmap::Provider::as_str),
            "region": host.region,
            "availability_zone": host.availability_zone,
        },
        "collector": {
            "kind": context.collector,
            "exact_bytes": context.exact_bytes,
        },
        "pricing": {
            "retrieved": model.table().meta().retrieved,
            "age_days": egresscost_pricing::age_in_days(&model.table().meta().retrieved),
            "range_prefixes": context.range_prefixes,
            "egress_via_nat": model.egress_via_nat(),
            "nat_reason": context.nat_reason,
            // Stated in the output, not just the docs: a consumer of this JSON
            // needs to know the figures are first-tier.
            "volume_tier": "first paid tier; a per-host agent cannot see fleet-wide totals",
        },
        "elapsed_seconds": snapshot.elapsed.as_secs_f64(),
        "totals": {
            "bytes": snapshot.totals.bytes,
            "packets": snapshot.totals.packets,
            "unattributed_bytes": snapshot.totals.unattributed_bytes,
            "bytes_per_second": snapshot.bytes_per_sec(),
            "egress_cost_nano_usd": snapshot.totals.cost.as_nano_usd(),
            "nat_cost_nano_usd": snapshot.totals.nat_cost.as_nano_usd(),
            "total_cost_nano_usd": snapshot.total_cost().as_nano_usd(),
        },
        "rows": snapshot.roots.iter().map(|node| json_node(node, snapshot)).collect::<Vec<_>>(),
        "warnings": snapshot.warnings.iter().map(describe_warning).collect::<Vec<_>>(),
    });
    serde_json::to_writer_pretty(&mut *out, &document)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    writeln!(out)
}

fn json_node(node: &Node, snapshot: &Snapshot) -> serde_json::Value {
    serde_json::json!({
        "label": node.label,
        "detail": node.detail,
        "bytes": node.bytes,
        "packets": node.packets,
        "bytes_per_second": node.bytes_per_sec(snapshot.elapsed),
        // Nano-USD integers, not floats: this is the same exact quantity the
        // tool computed, so a consumer can sum it without drift.
        "egress_cost_nano_usd": node.cost.as_nano_usd(),
        "nat_cost_nano_usd": node.nat_cost.as_nano_usd(),
        "projected_monthly_nano_usd": node.projected_monthly_cost(snapshot.elapsed).as_nano_usd(),
        "path_class": node.class.map(PathClass::label),
        "confidence": match node.confidence {
            Confidence::Priced => "priced",
            Confidence::NoRate => "no_rate",
            Confidence::NotPriceable => "not_priceable",
        },
        "children": node.children.iter().map(|c| json_node(c, snapshot)).collect::<Vec<_>>(),
    })
}

fn write_csv<W: Write>(out: &mut W, snapshot: &Snapshot) -> std::io::Result<()> {
    writeln!(
        out,
        "depth,label,path_class,confidence,bytes,packets,bytes_per_second,\
         egress_cost_nano_usd,nat_cost_nano_usd,projected_monthly_nano_usd"
    )?;
    for node in &snapshot.roots {
        write_csv_row(out, node, 0, snapshot)?;
    }
    Ok(())
}

fn write_csv_row<W: Write>(
    out: &mut W,
    node: &Node,
    depth: usize,
    snapshot: &Snapshot,
) -> std::io::Result<()> {
    writeln!(
        out,
        "{depth},{},{},{},{},{},{:.2},{},{},{}",
        csv_field(&node.label),
        node.class.map_or("", |c| c.label()),
        match node.confidence {
            Confidence::Priced => "priced",
            Confidence::NoRate => "no_rate",
            Confidence::NotPriceable => "not_priceable",
        },
        node.bytes,
        node.packets,
        node.bytes_per_sec(snapshot.elapsed),
        node.cost.as_nano_usd(),
        node.nat_cost.as_nano_usd(),
        node.projected_monthly_cost(snapshot.elapsed).as_nano_usd(),
    )?;
    for child in &node.children {
        write_csv_row(out, child, depth + 1, snapshot)?;
    }
    Ok(())
}

/// Quotes a field that would otherwise break the row.
///
/// Process names and command lines contain commas and quotes routinely, and a
/// CSV that breaks on `nginx: worker process` is not a CSV. A process can also
/// name itself `=HYPERLINK(...)`, which a spreadsheet would run as a formula,
/// so a field that starts like one gets a leading quote.
fn csv_field(value: &str) -> String {
    let value = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value
    }
}

/// Where the host is, or why nothing can be priced.
#[must_use]
pub fn describe_location(model: &CostModel) -> String {
    let host = model.classifier().host();
    match (host.provider, host.region.as_deref()) {
        (Some(provider), Some(region)) => match host.availability_zone.as_deref() {
            Some(az) => format!("{} {region} ({az})", provider.as_str()),
            None => format!("{} {region}", provider.as_str()),
        },
        _ => {
            "host location unknown - nothing can be priced, pass --provider and --region".to_owned()
        }
    }
}

pub fn describe_warning(warning: &Warning) -> String {
    match warning {
        Warning::UnattributedBytes {
            bytes,
            share_percent,
        } => format!(
            "{} ({share_percent}%) could not be attached to a process; the totals include them",
            format::bytes(*bytes)
        ),
        Warning::FlowMapFull { packets, bytes } => format!(
            "{} in {packets} packets found the kernel flow map full and were not counted; \
             the totals are low by that much",
            format::bytes(*bytes)
        ),
        Warning::FlowLimit {
            flows,
            packets,
            bytes,
        } => format!(
            "{} in {packets} packets went to new destinations after {flows} flows \
             were held, and were not counted; the totals are low by that much",
            format::bytes(*bytes)
        ),
        Warning::NoHostIdentity => {
            "this host's cloud and region are unknown, so nothing is priced; \
             pass --provider and --region"
                .to_owned()
        }
        Warning::UnpricedBytes { bytes } => format!(
            "{} went to private addresses that cannot be placed in a zone; \
             supply --az-map to price them",
            format::bytes(*bytes)
        ),
        Warning::MissingRate { bytes } => format!(
            "{} took a billable path with no rate in the table; it is shown as $0.00",
            format::bytes(*bytes)
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::time::Duration;

    use egresscost_abi::ProcKey;
    use egresscost_core::{
        Aggregator, Dimension, FlowDelta, FlowId, KernelStats, Pivot, ProcessMeta, SnapshotContext,
    };
    use egresscost_netmap::{NetMap, NetMapBuilder, Prefix, Provider};
    use egresscost_pricing::{AzMap, Classifier, CostModel, HostIdentity, PriceTable};

    use super::*;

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

    fn netmap() -> NetMap {
        let mut b = NetMapBuilder::new();
        b.insert(
            "52.216.0.0/15".parse::<Prefix>().unwrap(),
            Provider::Aws,
            "us-east-1",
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

    fn context() -> Context {
        Context {
            collector: "replay".into(),
            exact_bytes: true,
            nat_reason: "egress source address 52.1.2.3 is public".into(),
            range_prefixes: 1,
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn flow(tgid: u32, dest: &str) -> FlowId {
        FlowId {
            proc: ProcKey {
                tgid,
                start_time_ns: u64::from(tgid),
            },
            cgroup_id: 0,
            dest: ip(dest),
        }
    }

    struct Fixture {
        aggregator: Aggregator,
        netmap: NetMap,
        model: CostModel,
    }

    impl Fixture {
        fn new(via_nat: bool) -> Self {
            Self {
                aggregator: Aggregator::new(),
                netmap: netmap(),
                model: model(via_nat),
            }
        }

        fn ingest(&mut self, id: FlowId, bytes: u64) -> &mut Self {
            self.aggregator.ingest(FlowDelta {
                id,
                bytes,
                packets: bytes / 1500 + 1,
            });
            self
        }

        fn name(&mut self, tgid: u32, comm: &str) -> &mut Self {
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

        fn snapshot(&self, pivot: &Pivot) -> Snapshot {
            self.aggregator.snapshot(SnapshotContext {
                netmap: &self.netmap,
                model: &self.model,
                pivot,
                elapsed: Duration::from_secs(10),
            })
        }

        fn render(&self, format: ReportFormat) -> String {
            let snapshot = self.snapshot(&Pivot::new(vec![
                Dimension::Process,
                Dimension::Destination,
            ]));
            let mut out = Vec::new();
            write(&mut out, &snapshot, &self.model, &context(), format).unwrap();
            String::from_utf8(out).unwrap()
        }
    }

    fn busy(via_nat: bool) -> Fixture {
        let mut f = Fixture::new(via_nat);
        f.name(100, "nginx")
            .name(200, "backup")
            .ingest(flow(100, "203.0.113.9"), 10 * GIB)
            .ingest(flow(200, "52.217.1.1"), 5 * GIB);
        f
    }

    #[test]
    fn the_table_shows_where_the_host_is() {
        let out = busy(false).render(ReportFormat::Table);
        assert!(out.contains("aws us-east-1 (us-east-1a)"), "{out}");
    }

    #[test]
    fn the_table_shows_every_process_with_its_cost() {
        let out = busy(false).render(ReportFormat::Table);
        assert!(out.contains("nginx"), "{out}");
        assert!(out.contains("backup"), "{out}");
        // 10 GiB of internet egress at $0.09/GiB.
        assert!(out.contains("$0.90"), "{out}");
    }

    #[test]
    fn the_table_names_the_rate_table_vintage() {
        // A figure on screen must be traceable to a dated table.
        let out = busy(false).render(ReportFormat::Table);
        assert!(out.contains("rates retrieved 2026-08-27"), "{out}");
    }

    #[test]
    fn the_table_says_whether_nat_applies_and_why() {
        let out = busy(false).render(ReportFormat::Table);
        assert!(out.contains("NAT off"), "{out}");
        assert!(out.contains("is public"), "{out}");
    }

    #[test]
    fn nat_processing_appears_separately_from_egress() {
        let out = busy(true).render(ReportFormat::Table);
        assert!(out.contains("NAT on"), "{out}");
        // 15 GiB through the gateway at $0.045/GiB.
        assert!(out.contains("$0.68") || out.contains("$0.67"), "{out}");
    }

    #[test]
    fn every_column_lines_up_even_when_a_row_carries_a_marker() {
        // A marker appended inside the cost column knocks every following
        // column out of line, on exactly the rows a reader wants to compare.
        let mut f = Fixture::new(false);
        f.name(100, "nginx")
            .name(200, "consul")
            .ingest(flow(100, "203.0.113.9"), 10 * GIB)
            .ingest(flow(200, "10.0.9.9"), GIB);
        let out = f.render(ReportFormat::Table);

        let header = out
            .lines()
            .find(|l| l.starts_with("WHAT"))
            .expect("a header row");
        let per_month = header.find("PER MONTH").expect("a PER MONTH column");
        let header_end = header.trim_end().len();

        let data: Vec<&str> = out
            .lines()
            .skip_while(|l| !l.starts_with("WHAT"))
            .skip(1)
            .take_while(|l| !l.is_empty() && !l.starts_with('!'))
            .collect();
        assert!(data.len() >= 4, "expected several rows: {out}");

        for row in data {
            // Every row's monthly figure must end where the header's does,
            // whatever follows it.
            let priced = &row[..header_end.min(row.len())];
            assert!(
                priced.len() > per_month,
                "row is shorter than the PER MONTH column: {row:?}"
            );
            assert!(
                priced.trim_end().len() <= header_end,
                "row overflows the last column: {row:?}"
            );
        }
    }

    #[test]
    fn the_table_marks_a_row_that_could_not_be_priced() {
        let mut f = Fixture::new(false);
        f.name(100, "consul").ingest(flow(100, "10.0.9.9"), GIB);
        let out = f.render(ReportFormat::Table);
        assert!(out.contains("(unpriced)"), "{out}");
    }

    #[test]
    fn the_table_carries_warnings_so_a_pipeline_cannot_lose_them() {
        let mut f = Fixture::new(false);
        f.aggregator.record_stats(KernelStats {
            flow_map_full: 3,
            flow_map_full_bytes: 4500,
        });
        f.ingest(flow(100, "203.0.113.9"), GIB);
        let out = f.render(ReportFormat::Table);
        assert!(
            out.contains("in 3 packets found the kernel flow map full"),
            "{out}"
        );
    }

    #[test]
    fn a_clean_capture_renders_no_warning_section() {
        let out = busy(false).render(ReportFormat::Table);
        assert!(!out.contains("\n!"), "{out}");
    }

    #[test]
    fn an_approximate_collector_says_so_in_the_header() {
        let f = busy(false);
        let snapshot = f.snapshot(&Pivot::by_process());
        let mut ctx = context();
        ctx.exact_bytes = false;
        let mut out = Vec::new();
        write(&mut out, &snapshot, &f.model, &ctx, ReportFormat::Table).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("approximate byte counts"), "{out}");
    }

    #[test]
    fn an_unknown_location_says_nothing_can_be_priced() {
        let unknown = CostModel::new(
            PriceTable::from_toml(PRICES).unwrap(),
            Classifier::new(HostIdentity::default(), AzMap::new()),
            false,
        );
        assert!(describe_location(&unknown).contains("--provider"));
    }

    #[test]
    fn the_header_cannot_disagree_with_the_figures_about_nat() {
        // The header reads NAT state from the same model that priced the rows,
        // so the two cannot drift apart.
        let with_nat = busy(true).render(ReportFormat::Table);
        assert!(with_nat.contains("NAT on"), "{with_nat}");
        let without = busy(false).render(ReportFormat::Table);
        assert!(without.contains("NAT off"), "{without}");
    }

    #[test]
    fn the_json_is_valid_and_keeps_money_as_exact_integers() {
        let out = busy(false).render(ReportFormat::Json);
        let doc: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");

        assert_eq!(doc["host"]["region"], "us-east-1");
        assert_eq!(doc["totals"]["bytes"], 15 * GIB);
        // $0.90 exactly, as an integer count of nano-USD.
        assert_eq!(doc["totals"]["egress_cost_nano_usd"], 900_000_000i64);
        assert!(
            doc["totals"]["egress_cost_nano_usd"].is_i64(),
            "money must not be a float"
        );
    }

    #[test]
    fn the_json_states_which_volume_tier_it_priced_at() {
        // A consumer of this document cannot know from the numbers alone.
        let out = busy(false).render(ReportFormat::Json);
        let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(doc["pricing"]["volume_tier"]
            .as_str()
            .unwrap()
            .contains("first paid tier"));
    }

    #[test]
    fn the_json_nests_children_under_their_parent() {
        let out = busy(false).render(ReportFormat::Json);
        let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
        let rows = doc["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(!rows[0]["children"].as_array().unwrap().is_empty());
    }

    #[test]
    fn the_json_carries_warnings() {
        let mut f = Fixture::new(false);
        f.ingest(flow(100, "10.0.9.9"), GIB);
        let out = f.render(ReportFormat::Json);
        let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(!doc["warnings"].as_array().unwrap().is_empty());
    }

    #[test]
    fn the_csv_has_a_header_and_one_row_per_node() {
        let out = busy(false).render(ReportFormat::Csv);
        let lines: Vec<_> = out.lines().collect();
        assert!(lines[0].starts_with("depth,label,"), "{}", lines[0]);
        // Two processes, each with one destination child.
        assert_eq!(lines.len(), 5, "{out}");
    }

    #[test]
    fn the_csv_records_depth_so_the_tree_can_be_reconstructed() {
        let out = busy(false).render(ReportFormat::Csv);
        let depths: Vec<&str> = out
            .lines()
            .skip(1)
            .map(|l| l.split(',').next().unwrap())
            .collect();
        assert_eq!(depths, vec!["0", "1", "0", "1"]);
    }

    #[test]
    fn a_csv_field_containing_a_comma_is_quoted() {
        // Command lines contain commas routinely. A CSV that breaks on them is
        // not a CSV.
        assert_eq!(csv_field("nginx"), "nginx");
        assert_eq!(csv_field("java -Dx=a,b"), "\"java -Dx=a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("two\nlines"), "\"two\nlines\"");
    }

    #[test]
    fn a_csv_field_that_starts_like_a_formula_gets_a_leading_quote() {
        assert_eq!(csv_field("=HYPERLINK(1)"), "'=HYPERLINK(1)");
        assert_eq!(csv_field("+1"), "'+1");
        assert_eq!(csv_field("-1"), "'-1");
        assert_eq!(csv_field("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_field("=A1,B1"), "\"'=A1,B1\"");
        assert_eq!(csv_field("a=b"), "a=b");
    }

    #[test]
    fn a_process_name_with_a_comma_survives_the_csv() {
        let mut f = Fixture::new(false);
        f.name(100, "weird,name")
            .ingest(flow(100, "203.0.113.9"), GIB);
        let out = f.render(ReportFormat::Csv);
        let rows: Vec<&str> = out.lines().skip(1).collect();
        assert!(
            rows[0].starts_with("0,\"weird,name\","),
            "the comma must be inside a quoted field: {}",
            rows[0]
        );
        // Every row has the same field count once quoting is respected.
        let fields = |row: &str| -> usize { split_csv(row).len() };
        let expected = fields(out.lines().next().unwrap());
        for row in &rows {
            assert_eq!(fields(row), expected, "wrong field count: {row}");
        }
    }

    /// Splits a CSV row, respecting double quotes. Test-only: the tool writes
    /// CSV but never reads it.
    fn split_csv(row: &str) -> Vec<String> {
        let mut fields = Vec::new();
        let mut current = String::new();
        let mut quoted = false;
        let mut chars = row.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '"' if quoted && chars.peek() == Some(&'"') => {
                    current.push('"');
                    chars.next();
                }
                '"' => quoted = !quoted,
                ',' if !quoted => fields.push(std::mem::take(&mut current)),
                other => current.push(other),
            }
        }
        fields.push(current);
        fields
    }

    #[test]
    fn an_empty_capture_renders_without_panicking_in_every_format() {
        let f = Fixture::new(false);
        for format in [ReportFormat::Table, ReportFormat::Json, ReportFormat::Csv] {
            let out = f.render(format);
            assert!(!out.is_empty(), "{format:?} rendered nothing");
        }
    }

    #[test]
    fn control_characters_reach_the_terminal_as_question_marks() {
        let mut out = Vec::new();
        writeln!(Printable(&mut out), "evil\x1b[2J\u{9b}31m\tok").unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "evil?[2J?31m\tok\n");
    }
}
