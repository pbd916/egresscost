//! Drawing the interactive view.
//!
//! Everything here is a pure function of a snapshot plus [`UiState`], so it can
//! be rendered into a test backend and asserted on without a terminal.

use egresscost_core::Snapshot;
use egresscost_pricing::{Confidence, CostModel, Money};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table};
use ratatui::Frame;

use crate::format;
use crate::report::{self, Context};
use crate::tui::state::{UiState, VisibleRow};

/// Rows the cost column colours as hot. Kept modest: colouring everything
/// colours nothing.
const HOT_SHARE: f64 = 0.25;
const WARM_SHARE: f64 = 0.05;

pub fn render(
    frame: &mut Frame<'_>,
    snapshot: &Snapshot,
    model: &CostModel,
    context: &Context,
    ui: &UiState,
) {
    let warning_height = u16::try_from(snapshot.warnings.len().min(4)).unwrap_or(0);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Min(3),
            Constraint::Length(warning_height),
            Constraint::Length(1),
        ])
        .split(frame.area());

    render_header(frame, chunks[0], snapshot, model, context, ui);
    render_rows(frame, chunks[1], snapshot, ui);
    if warning_height > 0 {
        render_warnings(frame, chunks[2], snapshot);
    }
    render_footer(frame, chunks[3], ui);

    if ui.show_help() {
        render_help(frame);
    }
}

fn render_header(
    frame: &mut Frame<'_>,
    area: Rect,
    snapshot: &Snapshot,
    model: &CostModel,
    context: &Context,
    ui: &UiState,
) {
    let monthly = snapshot.projected_monthly_cost();

    let mut lines = vec![
        Line::from(vec![
            Span::styled("egresscost ", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(report::describe_location(model)),
        ]),
        Line::from(vec![
            Span::raw(format!(
                "{} for {} - ",
                context.collector,
                format::duration(snapshot.elapsed)
            )),
            Span::styled(
                format!("{} ", format::bytes(snapshot.totals.bytes)),
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!("at {}", format::rate(snapshot.bytes_per_sec()))),
        ]),
        Line::from(vec![
            Span::raw(format!(
                "{} egress + {} NAT = ",
                snapshot.totals.cost, snapshot.totals.nat_cost
            )),
            Span::styled(
                snapshot.total_cost().to_string(),
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::raw("  projected "),
            Span::styled(
                format!("{monthly}/month"),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
    ];

    // Anything that qualifies the numbers goes in the header, not a footnote.
    let mut caveats = vec![format!(
        "rates {} - first tier",
        model.table().meta().retrieved
    )];
    if context.range_prefixes == 0 {
        caveats.push("NO IP RANGES LOADED".to_owned());
    } else {
        caveats.push(format!("{} prefixes", context.range_prefixes));
    }
    caveats.push(format!(
        "NAT {}",
        if model.egress_via_nat() { "on" } else { "off" }
    ));
    if !context.exact_bytes {
        caveats.push("APPROXIMATE BYTES".to_owned());
    }
    if ui.is_frozen() {
        caveats.push("FROZEN".to_owned());
    }
    if report::stale_rate_days(&model.table().meta().retrieved).is_some() {
        caveats.push("STALE RATES".to_owned());
    }
    lines.push(Line::from(Span::styled(
        caveats.join("  |  "),
        Style::default().fg(Color::DarkGray),
    )));

    frame.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::BOTTOM)),
        area,
    );
}

fn render_rows(frame: &mut Frame<'_>, area: Rect, snapshot: &Snapshot, ui: &UiState) {
    let rows = ui.visible_rows(snapshot);

    if rows.is_empty() {
        let message = if ui.filter().is_empty() {
            "No egress observed yet."
        } else {
            "Nothing matches the filter."
        };
        frame.render_widget(
            Paragraph::new(message).style(Style::default().fg(Color::DarkGray)),
            area,
        );
        return;
    }

    let total_bytes = snapshot.totals.bytes.max(1);
    let total_cost = snapshot.total_cost().as_nano_usd();
    let flex_width = usize::from(area.width).saturating_sub(40);
    let name_col = (flex_width * 2 / 3).max(12);

    // Only what fits is built, so a busy host with tens of thousands of rows
    // costs the same to draw as a quiet one.
    let height = usize::from(area.height).saturating_sub(1).max(1);
    let first = ui
        .selected()
        .saturating_sub(height / 2)
        .min(rows.len().saturating_sub(height));

    let table_rows: Vec<Row<'_>> = rows
        .iter()
        .enumerate()
        .skip(first)
        .take(height)
        .map(|(index, row)| {
            build_table_row(
                row,
                index == ui.selected(),
                name_col,
                total_bytes,
                total_cost,
            )
        })
        .collect();

    let table = Table::new(
        table_rows,
        [
            Constraint::Fill(2),
            Constraint::Length(10),
            Constraint::Length(7),
            Constraint::Length(19),
            Constraint::Fill(1),
        ],
    )
    .header(
        Row::new(vec!["WHAT", "BYTES", "SHARE", "COST", ""]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    );

    frame.render_widget(table, area);
}

fn build_table_row(
    row: &VisibleRow,
    selected: bool,
    name_col: usize,
    total_bytes: u64,
    total_cost: i128,
) -> Row<'static> {
    let marker = if row.has_children {
        if row.expanded {
            "-"
        } else {
            "+"
        }
    } else {
        " "
    };
    let prefix_len = row.depth * 2 + 2;
    let name_width = name_col.saturating_sub(prefix_len).max(4);
    let name = format!(
        "{}{marker} {}",
        "  ".repeat(row.depth),
        format::truncate(&row.label, name_width)
    );
    let byte_share = row.bytes as f64 / total_bytes as f64;
    let cost = Money::from_nano_usd(row.cost_nano_usd);
    let cost_text = match row.confidence {
        Confidence::Priced => cost.to_string(),
        Confidence::NoRate => format!("{cost} (no rate)"),
        Confidence::NotPriceable => format!("{cost} (unpriced)"),
    };

    let cost_share = if total_cost > 0 {
        row.cost_nano_usd as f64 / total_cost as f64
    } else {
        0.0
    };
    let cost_style = if row.confidence != Confidence::Priced {
        Style::default().fg(Color::DarkGray)
    } else if cost_share >= HOT_SHARE {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else if cost_share >= WARM_SHARE {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default()
    };

    let mut style = Style::default();
    if selected {
        style = style.bg(Color::Blue).add_modifier(Modifier::BOLD);
    }

    Row::new(vec![
        Cell::from(name),
        Cell::from(format::bytes(row.bytes)),
        Cell::from(format!("{:.1}%", byte_share * 100.0)),
        Cell::from(cost_text).style(cost_style),
        Cell::from(row.detail.clone().unwrap_or_default())
            .style(Style::default().fg(Color::DarkGray)),
    ])
    .style(style)
}

fn render_warnings(frame: &mut Frame<'_>, area: Rect, snapshot: &Snapshot) {
    let lines: Vec<Line<'_>> = snapshot
        .warnings
        .iter()
        .take(4)
        .map(|w| {
            Line::from(Span::styled(
                format!("! {}", report::describe_warning(w)),
                Style::default().fg(Color::Yellow),
            ))
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, ui: &UiState) {
    let text = if ui.editing_filter() {
        format!("/{}", ui.filter())
    } else if let Some(status) = &ui.status {
        status.clone()
    } else {
        format!(
            "q quit  ?help  arrows move  p pivot [{}]  / filter{}  f freeze  r reset  e export",
            ui.pivot_name(),
            if ui.filter().is_empty() {
                String::new()
            } else {
                format!(" [{}]", ui.filter())
            }
        )
    };
    frame.render_widget(
        Paragraph::new(text).style(Style::default().fg(Color::DarkGray)),
        area,
    );
}

fn render_help(frame: &mut Frame<'_>) {
    let text = vec![
        Line::from("Keys"),
        Line::from(""),
        Line::from("  up/down, j/k     move"),
        Line::from("  right/enter, l   open a row"),
        Line::from("  left, h          close a row, or go to its parent"),
        Line::from("  home/end         first / last row"),
        Line::from("  p                change what the tree groups by"),
        Line::from("  /                filter top-level rows, enter to apply"),
        Line::from("  f                freeze the numbers while collection continues"),
        Line::from("  r                forget everything counted so far"),
        Line::from("  e                write a JSON snapshot to the working directory"),
        Line::from("  ? / esc          close this"),
        Line::from("  q                quit"),
        Line::from(""),
        Line::from("Columns"),
        Line::from(""),
        Line::from("  COST is egress plus NAT processing for the capture so far,"),
        Line::from("  not a monthly figure. The header projects the monthly rate."),
        Line::from("  (unpriced) means a path we cannot price without an --az-map."),
        Line::from("  (no rate) means a billable path missing from the rate table."),
    ];

    let area = centred(
        frame.area(),
        66,
        u16::try_from(text.len() + 2).unwrap_or(24),
    );
    frame.render_widget(Clear, area);
    frame.render_widget(
        Paragraph::new(text).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" egresscost help "),
        ),
        area,
    );
}

/// Centres a box, shrinking it rather than overflowing a small terminal.
fn centred(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use egresscost_abi::ProcKey;
    use egresscost_core::{
        Aggregator, FlowDelta, FlowId, KernelStats, ProcessMeta, SnapshotContext,
    };
    use egresscost_netmap::{NetMap, NetMapBuilder, Prefix, Provider};
    use egresscost_pricing::{AzMap, Classifier, HostIdentity, PriceTable};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    use super::*;
    use crate::tui::state::Key;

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

    fn model(known_location: bool, via_nat: bool) -> CostModel {
        let host = if known_location {
            HostIdentity {
                provider: Some(Provider::Aws),
                region: Some("us-east-1".into()),
                availability_zone: Some("us-east-1a".into()),
            }
        } else {
            HostIdentity::default()
        };
        CostModel::new(
            PriceTable::from_toml(PRICES).unwrap(),
            Classifier::new(host, AzMap::new()),
            via_nat,
        )
    }

    fn context() -> Context {
        Context {
            collector: "replay".into(),
            exact_bytes: true,
            nat_reason: "source address is public".into(),
            range_prefixes: 1,
        }
    }

    fn aggregator() -> Aggregator {
        let mut agg = Aggregator::new();
        for (tgid, comm, dest, bytes) in [
            (100u32, "nginx", "203.0.113.9", 10 * GIB),
            (100, "nginx", "203.0.113.10", 4 * GIB),
            (200, "backup", "52.217.1.1", 2 * GIB),
        ] {
            let proc = ProcKey {
                tgid,
                start_time_ns: u64::from(tgid),
            };
            agg.record_process(
                proc,
                ProcessMeta {
                    comm: Some(comm.into()),
                    ..Default::default()
                },
            );
            agg.ingest(FlowDelta {
                id: FlowId {
                    proc,
                    cgroup_id: 0,
                    dest: dest.parse().unwrap(),
                },
                bytes,
                packets: 1,
            });
        }
        agg
    }

    /// Renders and returns the buffer as lines of text.
    fn draw(
        agg: &Aggregator,
        ui: &UiState,
        model: &CostModel,
        context: &Context,
        width: u16,
        height: u16,
    ) -> Vec<String> {
        let map = netmap();
        let snapshot = agg.snapshot(SnapshotContext {
            netmap: &map,
            model,
            pivot: &ui.pivot(),
            elapsed: Duration::from_secs(10),
        });
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal
            .draw(|frame| render(frame, &snapshot, model, context, ui))
            .unwrap();

        let buffer = terminal.backend().buffer().clone();
        (0..buffer.area.height)
            .map(|y| {
                (0..buffer.area.width)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
                    .trim_end()
                    .to_owned()
            })
            .collect()
    }

    fn standard(ui: &UiState) -> Vec<String> {
        draw(&aggregator(), ui, &model(true, false), &context(), 100, 24)
    }

    #[test]
    fn the_header_names_the_tool_and_the_host() {
        let text = standard(&UiState::new()).join("\n");
        assert!(text.contains("egresscost"), "{text}");
        assert!(text.contains("aws us-east-1 (us-east-1a)"), "{text}");
    }

    #[test]
    fn the_header_shows_the_total_and_the_monthly_projection() {
        let text = standard(&UiState::new()).join("\n");
        assert!(text.contains("16.0 GiB"), "{text}");
        // 14 GiB internet at $0.09 = $1.26; in-region S3 is free.
        assert!(text.contains("$1.26"), "{text}");
        assert!(text.contains("/month"), "{text}");
    }

    #[test]
    fn the_header_states_the_rate_vintage_and_the_tier() {
        let text = standard(&UiState::new()).join("\n");
        assert!(text.contains("rates 2026-08-27"), "{text}");
        assert!(text.contains("first tier"), "{text}");
    }

    #[test]
    fn an_empty_range_table_is_shouted_about_not_hidden() {
        // Without ranges every cloud address resolves as plain internet, which
        // silently misprices everything.
        let mut ctx = context();
        ctx.range_prefixes = 0;
        let text = draw(
            &aggregator(),
            &UiState::new(),
            &model(true, false),
            &ctx,
            100,
            24,
        )
        .join("\n");
        assert!(text.contains("NO IP RANGES LOADED"), "{text}");
    }

    #[test]
    fn approximate_byte_counts_are_shouted_about() {
        let mut ctx = context();
        ctx.exact_bytes = false;
        let text = draw(
            &aggregator(),
            &UiState::new(),
            &model(true, false),
            &ctx,
            100,
            24,
        )
        .join("\n");
        assert!(text.contains("APPROXIMATE BYTES"), "{text}");
    }

    #[test]
    fn an_unknown_host_location_is_stated_in_the_header() {
        let text = draw(
            &aggregator(),
            &UiState::new(),
            &model(false, false),
            &context(),
            100,
            24,
        )
        .join("\n");
        assert!(text.contains("host location unknown"), "{text}");
    }

    #[test]
    fn nat_state_appears_in_the_header() {
        let off = standard(&UiState::new()).join("\n");
        assert!(off.contains("NAT off"), "{off}");
        let on = draw(
            &aggregator(),
            &UiState::new(),
            &model(true, true),
            &context(),
            100,
            24,
        )
        .join("\n");
        assert!(on.contains("NAT on"), "{on}");
    }

    #[test]
    fn the_table_has_a_header_row_and_the_processes() {
        let text = standard(&UiState::new()).join("\n");
        assert!(text.contains("WHAT"), "{text}");
        assert!(text.contains("BYTES"), "{text}");
        assert!(text.contains("nginx"), "{text}");
        assert!(text.contains("backup"), "{text}");
    }

    #[test]
    fn a_row_with_children_is_marked_as_openable() {
        let text = standard(&UiState::new()).join("\n");
        assert!(text.contains("+ nginx"), "{text}");
    }

    #[test]
    fn an_opened_row_changes_its_marker_and_shows_children() {
        let agg = aggregator();
        let mut ui = UiState::new();
        let map = netmap();
        let m = model(true, false);
        let snapshot = agg.snapshot(SnapshotContext {
            netmap: &map,
            model: &m,
            pivot: &ui.pivot(),
            elapsed: Duration::from_secs(10),
        });
        // The default pivot is process -> path class -> destination, so
        // reaching an address takes two levels.
        ui.on_key(Key::Right, &snapshot);
        let after_one = draw(&agg, &ui, &m, &context(), 100, 24).join("\n");
        assert!(after_one.contains("- nginx"), "{after_one}");
        assert!(after_one.contains("internet"), "{after_one}");
        assert!(
            !after_one.contains("203.0.113.9"),
            "the address is one level deeper: {after_one}"
        );

        ui.on_key(Key::Down, &snapshot);
        ui.on_key(Key::Right, &snapshot);
        let after_two = draw(&agg, &ui, &m, &context(), 100, 24).join("\n");
        assert!(after_two.contains("203.0.113.9"), "{after_two}");
    }

    #[test]
    fn frozen_is_stated_so_a_still_screen_is_not_mistaken_for_no_traffic() {
        let agg = aggregator();
        let mut ui = UiState::new();
        let m = model(true, false);
        let map = netmap();
        let snapshot = agg.snapshot(SnapshotContext {
            netmap: &map,
            model: &m,
            pivot: &ui.pivot(),
            elapsed: Duration::from_secs(10),
        });
        ui.on_key(Key::Char('f'), &snapshot);
        let text = draw(&agg, &ui, &m, &context(), 100, 24).join("\n");
        assert!(text.contains("FROZEN"), "{text}");
    }

    #[test]
    fn warnings_are_drawn_where_they_cannot_be_missed() {
        let mut agg = aggregator();
        agg.record_stats(KernelStats {
            flow_map_full: 5,
            flow_map_full_bytes: 7500,
        });
        let text = draw(
            &agg,
            &UiState::new(),
            &model(true, false),
            &context(),
            100,
            24,
        )
        .join("\n");
        assert!(text.contains("found the kernel flow map full"), "{text}");
    }

    #[test]
    fn an_empty_capture_says_so_rather_than_showing_a_blank_table() {
        let text = draw(
            &Aggregator::new(),
            &UiState::new(),
            &model(true, false),
            &context(),
            100,
            24,
        )
        .join("\n");
        assert!(text.contains("No egress observed yet"), "{text}");
    }

    #[test]
    fn a_filter_matching_nothing_says_so_distinctly() {
        let agg = aggregator();
        let mut ui = UiState::new();
        let m = model(true, false);
        let map = netmap();
        let snapshot = agg.snapshot(SnapshotContext {
            netmap: &map,
            model: &m,
            pivot: &ui.pivot(),
            elapsed: Duration::from_secs(10),
        });
        for key in [Key::Char('/'), Key::Char('z'), Key::Enter] {
            ui.on_key(key, &snapshot);
        }
        let text = draw(&agg, &ui, &m, &context(), 100, 24).join("\n");
        assert!(text.contains("Nothing matches the filter"), "{text}");
    }

    #[test]
    fn the_footer_lists_the_keys_and_the_current_pivot() {
        let text = standard(&UiState::new()).join("\n");
        assert!(text.contains("q quit"), "{text}");
        assert!(text.contains("[process]"), "{text}");
    }

    #[test]
    fn the_footer_shows_the_filter_while_it_is_being_typed() {
        let agg = aggregator();
        let mut ui = UiState::new();
        let m = model(true, false);
        let map = netmap();
        let snapshot = agg.snapshot(SnapshotContext {
            netmap: &map,
            model: &m,
            pivot: &ui.pivot(),
            elapsed: Duration::from_secs(10),
        });
        for key in [Key::Char('/'), Key::Char('n'), Key::Char('g')] {
            ui.on_key(key, &snapshot);
        }
        let text = draw(&agg, &ui, &m, &context(), 100, 24).join("\n");
        assert!(text.contains("/ng"), "{text}");
    }

    #[test]
    fn the_help_overlay_explains_the_keys_and_the_qualifiers() {
        let agg = aggregator();
        let mut ui = UiState::new();
        let m = model(true, false);
        let map = netmap();
        let snapshot = agg.snapshot(SnapshotContext {
            netmap: &map,
            model: &m,
            pivot: &ui.pivot(),
            elapsed: Duration::from_secs(10),
        });
        ui.on_key(Key::Char('?'), &snapshot);
        let text = draw(&agg, &ui, &m, &context(), 100, 30).join("\n");
        assert!(text.contains("egresscost help"), "{text}");
        assert!(text.contains("unpriced"), "{text}");
        assert!(text.contains("change what the tree groups by"), "{text}");
    }

    #[test]
    fn a_narrow_terminal_renders_without_panicking() {
        // A pane in a tiling window manager can be this small, and a panic
        // there takes the whole capture with it.
        for (width, height) in [(20u16, 6u16), (40, 10), (1, 1), (200, 60)] {
            let lines = draw(
                &aggregator(),
                &UiState::new(),
                &model(true, false),
                &context(),
                width,
                height,
            );
            assert_eq!(lines.len(), usize::from(height));
        }
    }

    #[test]
    fn a_tiny_terminal_still_renders_the_help_overlay_without_panicking() {
        let agg = aggregator();
        let mut ui = UiState::new();
        let m = model(true, false);
        let map = netmap();
        let snapshot = agg.snapshot(SnapshotContext {
            netmap: &map,
            model: &m,
            pivot: &ui.pivot(),
            elapsed: Duration::from_secs(10),
        });
        ui.on_key(Key::Char('?'), &snapshot);
        for (width, height) in [(10u16, 4u16), (1, 1)] {
            let lines = draw(&agg, &ui, &m, &context(), width, height);
            assert_eq!(lines.len(), usize::from(height));
        }
    }

    #[test]
    fn only_as_many_rows_as_fit_are_built() {
        // A host with tens of thousands of flows must cost the same to draw as
        // a quiet one.
        let mut agg = Aggregator::new();
        for i in 0..5_000u32 {
            let proc = ProcKey {
                tgid: i + 1,
                start_time_ns: u64::from(i),
            };
            agg.ingest(FlowDelta {
                id: FlowId {
                    proc,
                    cgroup_id: 0,
                    dest: std::net::IpAddr::from([203, 0, 113, (i % 250) as u8 + 1]),
                },
                bytes: u64::from(i) * 1024,
                packets: 1,
            });
        }
        let lines = draw(
            &agg,
            &UiState::new(),
            &model(true, false),
            &context(),
            100,
            24,
        );
        assert_eq!(lines.len(), 24, "the view is bounded by the terminal");
    }

    #[test]
    fn the_selected_row_stays_on_screen_when_it_moves_down_a_long_list() {
        let mut agg = Aggregator::new();
        for i in 0..100u32 {
            let proc = ProcKey {
                tgid: i + 1,
                start_time_ns: u64::from(i),
            };
            agg.record_process(
                proc,
                ProcessMeta {
                    comm: Some(format!("proc{i:03}")),
                    ..Default::default()
                },
            );
            agg.ingest(FlowDelta {
                id: FlowId {
                    proc,
                    cgroup_id: 0,
                    dest: "203.0.113.9".parse().unwrap(),
                    // Later processes send less, so proc000 sorts first.
                },
                bytes: u64::from(100 - i) * GIB,
                packets: 1,
            });
        }

        let m = model(true, false);
        let map = netmap();
        let mut ui = UiState::new();
        let snapshot = agg.snapshot(SnapshotContext {
            netmap: &map,
            model: &m,
            pivot: &ui.pivot(),
            elapsed: Duration::from_secs(10),
        });
        for _ in 0..60 {
            ui.on_key(Key::Down, &snapshot);
        }
        let selected_label = ui.visible_rows(&snapshot)[ui.selected()].label.clone();
        let text = draw(&agg, &ui, &m, &context(), 100, 24).join("\n");
        assert!(
            text.contains(&selected_label),
            "the selected row {selected_label} scrolled off screen"
        );
    }

    #[test]
    fn an_unpriced_row_is_marked_rather_than_rendered_as_zero_dollars() {
        let mut agg = Aggregator::new();
        let proc = ProcKey {
            tgid: 42,
            start_time_ns: 42,
        };
        agg.record_process(
            proc,
            ProcessMeta {
                comm: Some("consul".into()),
                ..Default::default()
            },
        );
        agg.ingest(FlowDelta {
            id: FlowId {
                proc,
                cgroup_id: 0,
                dest: "10.0.9.9".parse().unwrap(),
            },
            bytes: GIB,
            packets: 1,
        });

        let text = draw(
            &agg,
            &UiState::new(),
            &model(true, false),
            &context(),
            100,
            24,
        )
        .join("\n");
        assert!(text.contains("(unpriced)"), "{text}");
    }

    #[test]
    fn stale_rates_are_flagged_in_the_header() {
        // The fixture table is dated 2026-08-27, more than 90 days old.
        let text = standard(&UiState::new()).join("\n");
        assert!(text.contains("STALE RATES"), "{text}");
    }

    #[test]
    fn the_detail_column_shows_the_full_cloud_service_on_a_wide_terminal() {
        let agg = aggregator();
        let mut ui = UiState::new();
        let m = model(true, false);
        let map = netmap();
        let snapshot = agg.snapshot(SnapshotContext {
            netmap: &map,
            model: &m,
            pivot: &ui.pivot(),
            elapsed: Duration::from_secs(10),
        });
        // Expand `backup` -> `intra-region` -> `52.217.1.1`.
        ui.on_key(Key::Down, &snapshot);
        ui.on_key(Key::Right, &snapshot);
        let snapshot = agg.snapshot(SnapshotContext {
            netmap: &map,
            model: &m,
            pivot: &ui.pivot(),
            elapsed: Duration::from_secs(10),
        });
        ui.on_key(Key::Down, &snapshot);
        ui.on_key(Key::Right, &snapshot);

        let text = draw(&agg, &ui, &m, &context(), 120, 24).join("\n");
        assert!(text.contains("aws us-east-1 S3"), "{text}");
    }
}
