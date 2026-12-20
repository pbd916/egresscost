//! Command line.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};

/// ncdu for your cloud bill: per-process egress cost attribution with eBPF.
#[derive(Debug, Parser)]
#[command(name = "egresscost", version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub common: Common,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Watch live egress cost in an interactive view. The default.
    Watch,
    /// Sample for a fixed time, then print a report.
    Report {
        /// How long to sample.
        #[arg(long, default_value = "30s", value_parser = parse_duration)]
        duration: Duration,
        #[arg(long, value_enum, default_value_t = ReportFormat::Table)]
        format: ReportFormat,
    },
    /// Record a capture that can be replayed anywhere.
    Record {
        #[arg(short, long)]
        output: PathBuf,
        /// Stop after this long. Runs until interrupted if omitted.
        #[arg(long, value_parser = parse_duration)]
        duration: Option<Duration>,
    },
    /// Replay a recorded capture.
    Replay {
        capture: PathBuf,
        /// Print a report instead of opening the interactive view.
        #[arg(long)]
        report: bool,
        #[arg(long, value_enum, default_value_t = ReportFormat::Table)]
        format: ReportFormat,
    },
    /// Run the startup checks and print what they found.
    Preflight,
    /// Show the loaded rate table and where it came from.
    Prices,
}

#[derive(Debug, Clone, Args)]
pub struct Common {
    /// Rate table. Defaults to the table compiled into the binary.
    #[arg(long, global = true, value_name = "FILE")]
    pub prices: Option<PathBuf>,

    /// Compiled IP-range table. Defaults to the one compiled into the binary.
    #[arg(long, global = true, value_name = "FILE")]
    pub ranges: Option<PathBuf>,

    /// Compiled eBPF object, for a build that does not embed one. Refused when
    /// the binary runs with capabilities: it would lend them to any program.
    #[arg(long, global = true, value_name = "FILE")]
    pub bpf_object: Option<PathBuf>,

    /// Subnet-to-zone map, as `10.0.1.0/24=us-east-1a` lines. Without it,
    /// private traffic cannot be told apart from cross-zone traffic and is
    /// left unpriced.
    #[arg(long, global = true, value_name = "FILE")]
    pub az_map: Option<PathBuf>,

    /// Override the detected cloud provider.
    #[arg(long, global = true)]
    pub provider: Option<ProviderArg>,

    /// Override the detected region. Egress price depends on the source
    /// region, so this changes every figure.
    #[arg(long, global = true)]
    pub region: Option<String>,

    /// Override the detected availability zone.
    #[arg(long, global = true, value_name = "ZONE")]
    pub availability_zone: Option<String>,

    /// Whether public egress traverses a NAT Gateway.
    #[arg(long, global = true, value_enum, default_value_t = NatArg::Auto)]
    pub nat: NatArg,

    /// cgroup v2 mount point to attach at.
    #[arg(
        long,
        global = true,
        default_value = "/sys/fs/cgroup",
        value_name = "DIR"
    )]
    pub cgroup: PathBuf,

    /// How often to read the kernel counters.
    #[arg(long, global = true, default_value = "500ms", value_parser = parse_duration)]
    pub interval: Duration,

    /// Log level. Logs go to stderr, so they do not disturb the view.
    #[arg(long, global = true, default_value = "warn", value_name = "LEVEL")]
    pub log: String,
}

use clap::Args;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ProviderArg {
    Aws,
    Gcp,
    Azure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NatArg {
    /// Infer from the source address the kernel would use.
    Auto,
    On,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    /// Aligned columns for a terminal.
    Table,
    /// One JSON document, for scripting.
    Json,
    /// Comma-separated rows.
    Csv,
}

/// Accepts `500ms`, `30s`, `5m`, `2h`, or a bare number of seconds.
///
/// A bare number is seconds rather than milliseconds: `--duration 30` meaning
/// thirty milliseconds would be a surprising way to get an empty report.
pub fn parse_duration(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("expected a duration such as 500ms, 30s or 5m".into());
    }

    let (digits, unit) = s.split_at(
        s.find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(s.len()),
    );
    if digits.is_empty() {
        return Err(format!("{raw:?} has no number in it"));
    }
    let value: f64 = digits
        .parse()
        .map_err(|_| format!("{digits:?} is not a number"))?;
    if !value.is_finite() || value < 0.0 {
        return Err(format!("{raw:?} is not a usable duration"));
    }

    let seconds = match unit.trim() {
        "" | "s" | "sec" | "secs" => value,
        "ms" => value / 1_000.0,
        "m" | "min" | "mins" => value * 60.0,
        "h" | "hr" | "hrs" => value * 3_600.0,
        other => return Err(format!("unknown time unit {other:?}; use ms, s, m or h")),
    };

    if seconds <= 0.0 {
        return Err(format!("{raw:?} is not long enough to measure anything"));
    }
    Duration::try_from_secs_f64(seconds)
        .map_err(|_| format!("{raw:?} is too large to be a usable duration"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_durations_with_units() {
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7_200));
    }

    #[test]
    fn a_bare_number_is_seconds_not_milliseconds() {
        // `--duration 30` meaning 30ms would silently produce an empty report.
        assert_eq!(parse_duration("30").unwrap(), Duration::from_secs(30));
    }

    #[test]
    fn reads_a_fractional_duration() {
        assert_eq!(
            parse_duration("1.5s").unwrap(),
            Duration::from_millis(1_500)
        );
    }

    #[test]
    fn tolerates_surrounding_whitespace() {
        assert_eq!(
            parse_duration("  250ms ").unwrap(),
            Duration::from_millis(250)
        );
    }

    #[test]
    fn refuses_a_duration_that_would_measure_nothing() {
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("0").is_err());
    }

    #[test]
    fn refuses_input_that_is_not_a_duration() {
        for bad in [
            "",
            "  ",
            "soon",
            "ms",
            "-5s",
            "5 fortnights",
            "5d",
            "1e308h",
            "99999999999999999999s",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad:?} should be refused");
        }
    }

    #[test]
    fn the_default_command_is_the_interactive_view() {
        let cli = Cli::parse_from(["egresscost"]);
        assert!(cli.command.is_none(), "no subcommand means watch");
    }

    #[test]
    fn global_options_work_before_or_after_a_subcommand() {
        let before = Cli::parse_from(["egresscost", "--region", "eu-west-1", "report"]);
        let after = Cli::parse_from(["egresscost", "report", "--region", "eu-west-1"]);
        assert_eq!(before.common.region.as_deref(), Some("eu-west-1"));
        assert_eq!(after.common.region.as_deref(), Some("eu-west-1"));
    }

    #[test]
    fn report_defaults_to_a_thirty_second_sample() {
        let cli = Cli::parse_from(["egresscost", "report"]);
        match cli.command {
            Some(Command::Report { duration, format }) => {
                assert_eq!(duration, Duration::from_secs(30));
                assert_eq!(format, ReportFormat::Table);
            }
            other => panic!("expected a report command, got {other:?}"),
        }
    }

    #[test]
    fn record_requires_somewhere_to_write() {
        assert!(Cli::try_parse_from(["egresscost", "record"]).is_err());
        assert!(Cli::try_parse_from(["egresscost", "record", "-o", "cap.jsonl"]).is_ok());
    }

    #[test]
    fn replay_requires_a_capture_to_replay() {
        assert!(Cli::try_parse_from(["egresscost", "replay"]).is_err());
        assert!(Cli::try_parse_from(["egresscost", "replay", "cap.jsonl"]).is_ok());
    }

    #[test]
    fn nat_detection_defaults_to_automatic() {
        assert_eq!(Cli::parse_from(["egresscost"]).common.nat, NatArg::Auto);
        assert_eq!(
            Cli::parse_from(["egresscost", "--nat", "off"]).common.nat,
            NatArg::Off
        );
    }

    #[test]
    fn an_unknown_option_is_refused_rather_than_ignored() {
        assert!(Cli::try_parse_from(["egresscost", "--regoin", "eu-west-1"]).is_err());
    }

    #[test]
    fn the_command_line_definition_is_internally_consistent() {
        // Catches duplicate flags, bad defaults and conflicting short options
        // at test time instead of at a user's first run.
        use clap::CommandFactory as _;
        Cli::command().debug_assert();
    }
}
