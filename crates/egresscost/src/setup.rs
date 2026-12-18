//! Turning command-line options into the objects the rest of the tool uses.

use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result};
use egresscost_collect::identity::{self, Detection};
use egresscost_collect::route::{self, NatDecision, NatMode};
use egresscost_netmap::{NetMap, Prefix, Provider};
use egresscost_pricing::{AzMap, Classifier, CostModel, HostIdentity, PriceTable};

use crate::cli::{Common, NatArg, ProviderArg};

/// The rate table compiled into this binary.
const EMBEDDED_PRICES: &str = include_str!("../../../data/pricing/prices.toml");

/// The IP-range table compiled into this binary.
///
/// Produced by `cargo xtask fetch-data`. When it is absent the build still
/// succeeds with an empty table and the interface says loudly that no ranges
/// are loaded, because a build failure here would block every contributor who
/// has not run the fetch.
const EMBEDDED_RANGES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ranges.bin"));

/// Everything derived from the options, ready to run with.
pub struct Setup {
    pub model: CostModel,
    pub netmap: NetMap,
    pub detection: Detection,
    pub nat: NatDecision,
}

/// What a recorded capture already knows about where it was taken.
///
/// A capture carries the host identity and the NAT decision in effect when it
/// was written. Ignoring them would make every shared recording a puzzle, and
/// would silently price it as "unknown" whenever the reader forgot to re-supply
/// what the file already says.
#[derive(Debug, Clone, Default)]
pub struct RecordedDefaults {
    pub provider: Option<Provider>,
    pub region: Option<String>,
    pub availability_zone: Option<String>,
    pub egress_via_nat: bool,
    /// Where these came from, for the header.
    pub source: String,
}

pub fn build(common: &Common) -> Result<Setup> {
    build_with(common, None)
}

pub fn build_with(common: &Common, recorded: Option<&RecordedDefaults>) -> Result<Setup> {
    let table = load_prices(common.prices.as_deref())?;
    let netmap = load_ranges(common.ranges.as_deref())?;
    let detection = detect_identity(common, recorded);
    let az_map = load_az_map(common.az_map.as_deref())?;
    let nat = resolve_nat(common, recorded, detection.public_ip);

    Ok(Setup {
        model: CostModel::new(
            table,
            Classifier::new(detection.identity.clone(), az_map),
            nat.via_nat,
        ),
        netmap,
        detection,
        nat,
    })
}

fn load_prices(path: Option<&Path>) -> Result<PriceTable> {
    match path {
        None => PriceTable::from_toml(EMBEDDED_PRICES)
            .context("the rate table compiled into this binary is invalid"),
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading the rate table {}", path.display()))?;
            PriceTable::from_toml(&text)
                .with_context(|| format!("parsing the rate table {}", path.display()))
        }
    }
}

fn load_ranges(path: Option<&Path>) -> Result<NetMap> {
    match path {
        None => egresscost_netmap::decode(EMBEDDED_RANGES)
            .context("the IP-range table compiled into this binary is invalid"),
        Some(path) => {
            let bytes = std::fs::read(path)
                .with_context(|| format!("reading the range table {}", path.display()))?;
            egresscost_netmap::decode(&bytes)
                .with_context(|| format!("reading the range table {}", path.display()))
        }
    }
}

/// Detects where this host is, then applies any override.
///
/// Overriding one field alone is allowed and useful: on a host whose IMDS is
/// blocked, `--region` alone still lets everything be priced.
fn detect_identity(common: &Common, recorded: Option<&RecordedDefaults>) -> Detection {
    let asked =
        common.provider.is_some() || common.region.is_some() || common.availability_zone.is_some();

    // Detection costs a round trip to a link-local address that fails slowly on
    // a host with no metadata service, so it is skipped when fully overridden.
    let fully_overridden = common.provider.is_some() && common.region.is_some();
    let mut detection = if fully_overridden {
        Detection {
            identity: HostIdentity::default(),
            public_ip: None,
            source: "command line".into(),
        }
    } else if let Some(recorded) = recorded {
        // Asking *this* host where it is would be the wrong question: the bytes
        // were counted somewhere else.
        Detection {
            identity: HostIdentity {
                provider: recorded.provider,
                region: recorded.region.clone(),
                availability_zone: recorded.availability_zone.clone(),
            },
            public_ip: None,
            source: recorded.source.clone(),
        }
    } else {
        identity::detect(identity::DEFAULT_TIMEOUT)
    };

    if let Some(provider) = common.provider {
        detection.identity.provider = Some(match provider {
            ProviderArg::Aws => Provider::Aws,
            ProviderArg::Gcp => Provider::Gcp,
            ProviderArg::Azure => Provider::Azure,
        });
    }
    if let Some(region) = &common.region {
        detection.identity.region = Some(region.clone());
    }
    if let Some(az) = &common.availability_zone {
        detection.identity.availability_zone = Some(az.clone());
    }
    if asked {
        detection.source = if fully_overridden {
            "command line".into()
        } else {
            format!(
                "{}, partly overridden on the command line",
                detection.source
            )
        };
    }
    detection
}

/// Resolves the NAT decision.
///
/// `--nat` is explicit when it is not `auto`, and then it wins. Otherwise a
/// recorded capture's decision is used, because probing this host's routes says
/// nothing about the host the bytes actually left from.
fn resolve_nat(
    common: &Common,
    recorded: Option<&RecordedDefaults>,
    public_ip: Option<IpAddr>,
) -> NatDecision {
    match (common.nat, recorded) {
        (NatArg::Auto, Some(recorded)) => NatDecision {
            via_nat: recorded.egress_via_nat,
            reason: format!("recorded in {}", recorded.source),
        },
        _ => route::detect_egress_via_nat(nat_mode(common.nat), public_ip),
    }
}

/// Reads a subnet-to-zone map: `10.0.1.0/24 = us-east-1a` per line.
fn load_az_map(path: Option<&Path>) -> Result<AzMap> {
    let Some(path) = path else {
        return Ok(AzMap::new());
    };
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading the zone map {}", path.display()))?;
    parse_az_map(&text).with_context(|| format!("in the zone map {}", path.display()))
}

/// Parses a zone map.
///
/// A malformed line is an error rather than a skip: a typo that silently left a
/// subnet unmapped would show cross-zone traffic as unpriced, which looks like
/// the tool working correctly.
pub fn parse_az_map(text: &str) -> Result<AzMap> {
    let mut map = AzMap::new();
    for (number, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (subnet, zone) = line.split_once('=').with_context(|| {
            format!(
                "line {}: expected `subnet = zone`, found {raw:?}",
                number + 1
            )
        })?;
        let prefix: Prefix = subnet.trim().parse().with_context(|| {
            format!(
                "line {}: {:?} is not a CIDR prefix",
                number + 1,
                subnet.trim()
            )
        })?;
        let zone = zone.trim();
        if zone.is_empty() {
            anyhow::bail!("line {}: no zone given for {subnet}", number + 1);
        }
        map.insert(prefix, zone);
    }
    Ok(map)
}

const fn nat_mode(arg: NatArg) -> NatMode {
    match arg {
        NatArg::Auto => NatMode::Auto,
        NatArg::On => NatMode::On,
        NatArg::Off => NatMode::Off,
    }
}

/// Sets up logging on stderr, so it never lands in the interactive view.
pub fn init_logging(level: &str) {
    use tracing_subscriber::EnvFilter;

    let filter = EnvFilter::try_from_env("EGRESSCOST_LOG")
        .or_else(|_| EnvFilter::try_new(level))
        .unwrap_or_else(|_| EnvFilter::new("warn"));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

/// How long to wait between polls, never zero.
#[must_use]
pub fn poll_interval(requested: Duration) -> Duration {
    requested.max(Duration::from_millis(50))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_embedded_rate_table_is_valid() {
        // If this fails, no build of the tool can price anything.
        let table = load_prices(None).unwrap();
        for provider in Provider::ALL {
            assert!(table.source_for(provider).is_some(), "{provider:?}");
        }
    }

    #[test]
    fn the_embedded_range_table_is_readable() {
        // It is legitimately empty until `cargo xtask fetch-data` has run, but
        // it must always decode.
        load_ranges(None).expect("the embedded range table decodes");
    }

    #[test]
    fn reads_a_zone_map() {
        let map = parse_az_map("10.0.1.0/24 = us-east-1a\n10.0.2.0/24 = us-east-1b\n").unwrap();
        assert_eq!(map.lookup(ip("10.0.1.5")), Some("us-east-1a"));
        assert_eq!(map.lookup(ip("10.0.2.5")), Some("us-east-1b"));
        assert_eq!(map.lookup(ip("10.0.3.5")), None);
    }

    #[test]
    fn a_zone_map_may_have_comments_and_blank_lines() {
        let map = parse_az_map("# our vpc\n\n10.0.1.0/24 = us-east-1a   # the a zone\n\n").unwrap();
        assert_eq!(map.lookup(ip("10.0.1.5")), Some("us-east-1a"));
    }

    #[test]
    fn an_empty_zone_map_is_allowed() {
        assert!(parse_az_map("").unwrap().is_empty());
        assert!(parse_az_map("# nothing here\n").unwrap().is_empty());
    }

    #[test]
    fn a_malformed_zone_map_line_is_an_error_naming_the_line() {
        // Skipping it would leave a subnet unmapped, which renders as
        // "unpriced" and looks exactly like the tool working correctly.
        let err = parse_az_map("10.0.1.0/24 = us-east-1a\nnonsense\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("line 2"), "{err}");

        let err = parse_az_map("not-a-prefix = us-east-1a\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("line 1"), "{err}");
        assert!(err.contains("CIDR"), "{err}");

        let err = parse_az_map("10.0.1.0/24 =\n").unwrap_err().to_string();
        assert!(err.contains("no zone given"), "{err}");
    }

    #[test]
    fn a_zone_map_accepts_ipv6_subnets() {
        let map = parse_az_map("fd00:1::/64 = eu-west-1b\n").unwrap();
        assert_eq!(map.lookup(ip("fd00:1::5")), Some("eu-west-1b"));
    }

    #[test]
    fn the_poll_interval_is_never_zero() {
        // A zero interval would spin a core reading kernel maps.
        assert_eq!(poll_interval(Duration::ZERO), Duration::from_millis(50));
        assert_eq!(
            poll_interval(Duration::from_millis(500)),
            Duration::from_millis(500)
        );
    }

    #[test]
    fn overriding_provider_and_region_skips_detection_entirely() {
        // On a laptop this is the difference between instant and a timeout per
        // provider.
        let common = common_with(Some(ProviderArg::Aws), Some("eu-west-1"), None);
        let detection = detect_identity(&common, None);
        assert_eq!(detection.source, "command line");
        assert_eq!(detection.identity.provider, Some(Provider::Aws));
        assert_eq!(detection.identity.region.as_deref(), Some("eu-west-1"));
    }

    #[test]
    fn an_override_wins_over_whatever_was_detected() {
        let common = common_with(
            Some(ProviderArg::Gcp),
            Some("us-central1"),
            Some("us-central1-a"),
        );
        let detection = detect_identity(&common, None);
        assert_eq!(detection.identity.provider, Some(Provider::Gcp));
        assert_eq!(
            detection.identity.availability_zone.as_deref(),
            Some("us-central1-a")
        );
    }

    fn common_with(
        provider: Option<ProviderArg>,
        region: Option<&str>,
        az: Option<&str>,
    ) -> Common {
        Common {
            prices: None,
            ranges: None,
            bpf_object: None,
            az_map: None,
            provider,
            region: region.map(str::to_owned),
            availability_zone: az.map(str::to_owned),
            nat: NatArg::Off,
            cgroup: "/sys/fs/cgroup".into(),
            interval: Duration::from_millis(500),
            log: "warn".into(),
        }
    }
}
