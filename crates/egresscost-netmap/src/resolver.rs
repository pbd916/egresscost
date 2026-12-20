//! Longest-prefix-match resolution of addresses to cloud destinations.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::prefix::Prefix;

/// Cloud provider owning an address range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Provider {
    Aws,
    Gcp,
    Azure,
}

impl Provider {
    /// Stable key used in price tables and JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aws => "aws",
            Self::Gcp => "gcp",
            Self::Azure => "azure",
        }
    }

    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        match key {
            "aws" => Some(Self::Aws),
            "gcp" => Some(Self::Gcp),
            "azure" => Some(Self::Azure),
            _ => None,
        }
    }

    /// Every provider, so callers can validate a table covers them all.
    pub const ALL: [Self; 3] = [Self::Aws, Self::Gcp, Self::Azure];
}

/// What a destination address resolved to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Destination<'a> {
    pub provider: Provider,
    pub region: &'a str,
    /// Service tag, when the provider publishes one for this prefix.
    pub service: Option<&'a str>,
    /// The prefix that matched, kept so the UI can show why.
    pub prefix: Prefix,
}

/// Service tags that mean "somewhere in this cloud" rather than naming a
/// service. Providers publish these on supernets that also appear, identically,
/// under the specific service that owns them.
const GENERIC_SERVICE_TAGS: &[&str] = &["AMAZON", "CLOUD", "GLOBAL", "AzureCloud"];

fn specificity(service: Option<&str>) -> u8 {
    match service {
        None => 0,
        Some(s) if GENERIC_SERVICE_TAGS.contains(&s) => 1,
        // Instance addresses, which AWS bills apart from the rest of its space,
        // and also the pool that narrower services are carved from.
        Some("EC2") => 2,
        Some(_) => 3,
    }
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    provider: Provider,
    region: u32,
    service: Option<u32>,
    prefix: Prefix,
}

/// Accumulates prefixes before they are frozen into a [`NetMap`].
#[derive(Debug, Default)]
pub struct NetMapBuilder {
    strings: Vec<String>,
    string_ids: HashMap<String, u32>,
    entries: HashMap<Prefix, Entry>,
}

/// An immutable prefix table supporting longest-prefix lookup.
///
/// Prefixes are bucketed by length and probed longest-first. Only lengths that
/// actually hold prefixes are probed, so a miss does not touch 33 (or 129)
/// empty buckets.
#[derive(Debug)]
pub struct NetMap {
    strings: Vec<String>,
    v4: Vec<HashMap<u32, Entry>>,
    v6: Vec<HashMap<u128, Entry>>,
    /// Populated prefix lengths, longest first.
    v4_lengths: Vec<u8>,
    v6_lengths: Vec<u8>,
    count: usize,
}

impl NetMapBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts a builder with an already-interned string table, avoiding
    /// re-hashing every string when loading a compiled table.
    pub(crate) fn from_strings(strings: Vec<String>) -> Self {
        Self {
            strings,
            string_ids: HashMap::new(),
            entries: HashMap::new(),
        }
    }

    fn intern(&mut self, s: &str) -> u32 {
        if let Some(&id) = self.string_ids.get(s) {
            return id;
        }
        let id = u32::try_from(self.strings.len()).expect("fewer than 4B distinct names");
        self.strings.push(s.to_owned());
        self.string_ids.insert(s.to_owned(), id);
        id
    }

    /// Adds a prefix. When the same prefix arrives twice, the entry carrying
    /// the more specific service tag wins regardless of insertion order.
    pub fn insert(
        &mut self,
        prefix: Prefix,
        provider: Provider,
        region: &str,
        service: Option<&str>,
    ) {
        let incoming = specificity(service);
        if let Some(existing) = self.entries.get(&prefix) {
            let current = specificity(
                existing
                    .service
                    .map(|id| self.strings[id as usize].as_str()),
            );
            if incoming <= current {
                return;
            }
        }
        let region = self.intern(region);
        let service = service.map(|s| self.intern(s));
        self.entries.insert(
            prefix,
            Entry {
                provider,
                region,
                service,
                prefix,
            },
        );
    }

    /// Adds a prefix whose region and service ids already index `self.strings`.
    pub(crate) fn insert_ids(
        &mut self,
        prefix: Prefix,
        provider: Provider,
        region: u32,
        service: Option<u32>,
    ) {
        let incoming = specificity(service.map(|id| self.strings[id as usize].as_str()));
        if let Some(existing) = self.entries.get(&prefix) {
            let current = specificity(
                existing
                    .service
                    .map(|id| self.strings[id as usize].as_str()),
            );
            if incoming <= current {
                return;
            }
        }
        self.entries.insert(
            prefix,
            Entry {
                provider,
                region,
                service,
                prefix,
            },
        );
    }

    #[must_use]
    pub fn build(self) -> NetMap {
        let mut v4: Vec<HashMap<u32, Entry>> = vec![HashMap::new(); 33];
        let mut v6: Vec<HashMap<u128, Entry>> = vec![HashMap::new(); 129];
        let count = self.entries.len();

        for (prefix, entry) in self.entries {
            let len = prefix.prefix_len() as usize;
            if prefix.is_ipv6() {
                v6[len].insert(prefix.network_bits(), entry);
            } else {
                v4[len].insert(prefix.network_bits() as u32, entry);
            }
        }

        let v4_lengths: Vec<u8> = v4
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, b)| !b.is_empty())
            .map(|(len, _)| len as u8)
            .collect();
        let v6_lengths: Vec<u8> = v6
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, b)| !b.is_empty())
            .map(|(len, _)| len as u8)
            .collect();

        NetMap {
            strings: self.strings,
            v4,
            v6,
            v4_lengths,
            v6_lengths,
            count,
        }
    }
}

impl NetMap {
    /// Longest-prefix lookup. `None` means the address belongs to no known
    /// cloud range, which the caller should read as "the public internet",
    /// never as "no cost".
    #[must_use]
    pub fn lookup(&self, addr: IpAddr) -> Option<Destination<'_>> {
        let entry = match addr {
            IpAddr::V4(a) => {
                let bits = u32::from(a);
                self.v4_lengths
                    .iter()
                    .find_map(|&len| self.v4[len as usize].get(&(bits & mask_v4(len))).copied())
            }
            IpAddr::V6(a) => {
                let bits = u128::from(a);
                self.v6_lengths
                    .iter()
                    .find_map(|&len| self.v6[len as usize].get(&(bits & mask_v6(len))).copied())
            }
        }?;

        Some(Destination {
            provider: entry.provider,
            region: &self.strings[entry.region as usize],
            service: entry.service.map(|id| self.strings[id as usize].as_str()),
            prefix: entry.prefix,
        })
    }

    /// Number of prefixes held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.count
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of distinct region and service names held. Exposed so tests and
    /// `--stats` can show that interning is doing its job on a real table.
    #[must_use]
    pub fn interned_strings(&self) -> usize {
        self.strings.len()
    }
}

const fn mask_v4(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - len)
    }
}

const fn mask_v6(len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("valid address")
    }

    fn pfx(s: &str) -> Prefix {
        s.parse().expect("valid prefix")
    }

    #[test]
    fn provider_keys_round_trip() {
        for p in Provider::ALL {
            assert_eq!(Provider::from_key(p.as_str()), Some(p));
        }
        assert_eq!(Provider::from_key("oracle"), None);
    }

    #[test]
    fn resolves_an_address_inside_an_inserted_prefix() {
        let mut b = NetMapBuilder::new();
        b.insert(pfx("52.216.0.0/15"), Provider::Aws, "us-east-1", Some("S3"));
        let map = b.build();

        let got = map.lookup(ip("52.217.1.1")).expect("resolved");
        assert_eq!(got.provider, Provider::Aws);
        assert_eq!(got.region, "us-east-1");
        assert_eq!(got.service, Some("S3"));
    }

    #[test]
    fn prefers_the_longest_matching_prefix() {
        let mut b = NetMapBuilder::new();
        b.insert(pfx("52.0.0.0/8"), Provider::Aws, "us-east-1", Some("EC2"));
        b.insert(pfx("52.216.0.0/15"), Provider::Aws, "us-east-1", Some("S3"));
        let map = b.build();

        assert_eq!(map.lookup(ip("52.217.1.1")).unwrap().service, Some("S3"));
        assert_eq!(map.lookup(ip("52.1.1.1")).unwrap().service, Some("EC2"));
    }

    #[test]
    fn returns_none_for_an_address_in_no_prefix() {
        let mut b = NetMapBuilder::new();
        b.insert(pfx("52.216.0.0/15"), Provider::Aws, "us-east-1", Some("S3"));
        assert!(b.build().lookup(ip("203.0.113.9")).is_none());
    }

    #[test]
    fn resolves_ipv6_independently_of_ipv4() {
        let mut b = NetMapBuilder::new();
        b.insert(pfx("0.0.0.0/0"), Provider::Aws, "us-east-1", None);
        b.insert(
            pfx("2600:1f18::/32"),
            Provider::Aws,
            "eu-west-1",
            Some("S3"),
        );
        let map = b.build();

        assert_eq!(map.lookup(ip("2600:1f18::1")).unwrap().region, "eu-west-1");
        assert_eq!(map.lookup(ip("52.1.1.1")).unwrap().region, "us-east-1");
    }

    #[test]
    fn a_named_service_beats_the_generic_tag_on_an_identical_prefix() {
        // AWS publishes the same prefix twice: once as the catch-all AMAZON tag
        // and once as the service that actually owns it. The specific one is
        // the useful answer, and insertion order must not decide it.
        let mut b = NetMapBuilder::new();
        b.insert(
            pfx("52.216.0.0/15"),
            Provider::Aws,
            "us-east-1",
            Some("AMAZON"),
        );
        b.insert(pfx("52.216.0.0/15"), Provider::Aws, "us-east-1", Some("S3"));

        let mut reversed = NetMapBuilder::new();
        reversed.insert(pfx("52.216.0.0/15"), Provider::Aws, "us-east-1", Some("S3"));
        reversed.insert(
            pfx("52.216.0.0/15"),
            Provider::Aws,
            "us-east-1",
            Some("AMAZON"),
        );

        assert_eq!(
            b.build().lookup(ip("52.217.1.1")).unwrap().service,
            Some("S3")
        );
        assert_eq!(
            reversed.build().lookup(ip("52.217.1.1")).unwrap().service,
            Some("S3")
        );
    }

    #[test]
    fn ec2_beats_amazon_and_yields_to_a_service_carved_from_it() {
        // Only the EC2 tag says an address is billed as a public IP, so the
        // order of the provider's file must not drop it.
        let tag = |order: &[&str]| {
            let mut b = NetMapBuilder::new();
            for &service in order {
                b.insert(
                    pfx("3.80.0.0/12"),
                    Provider::Aws,
                    "us-east-1",
                    Some(service),
                );
            }
            let map = b.build();
            map.lookup(ip("3.80.0.1"))
                .and_then(|d| d.service.map(str::to_owned))
        };
        assert_eq!(tag(&["AMAZON", "EC2"]).as_deref(), Some("EC2"));
        assert_eq!(tag(&["EC2", "AMAZON"]).as_deref(), Some("EC2"));
        assert_eq!(tag(&["EC2", "CODEBUILD"]).as_deref(), Some("CODEBUILD"));
        assert_eq!(tag(&["CODEBUILD", "EC2"]).as_deref(), Some("CODEBUILD"));
    }

    #[test]
    fn reports_the_prefix_that_matched() {
        let mut b = NetMapBuilder::new();
        b.insert(pfx("52.0.0.0/8"), Provider::Aws, "us-east-1", Some("EC2"));
        b.insert(pfx("52.216.0.0/15"), Provider::Aws, "us-east-1", Some("S3"));
        assert_eq!(
            b.build().lookup(ip("52.217.1.1")).unwrap().prefix,
            pfx("52.216.0.0/15")
        );
    }

    #[test]
    fn an_empty_map_resolves_nothing() {
        let map = NetMapBuilder::new().build();
        assert!(map.is_empty());
        assert!(map.lookup(ip("52.217.1.1")).is_none());
    }

    #[test]
    fn interns_repeated_region_names_once() {
        let mut b = NetMapBuilder::new();
        for i in 0..100u8 {
            b.insert(
                Prefix::new(IpAddr::from([10, i, 0, 0]), 16).unwrap(),
                Provider::Aws,
                "us-east-1",
                Some("EC2"),
            );
        }
        let map = b.build();
        assert_eq!(map.len(), 100);
        assert_eq!(map.interned_strings(), 2, "us-east-1 and EC2");
    }

    #[test]
    fn resolves_a_v6_host_route() {
        // Regression: probing lengths 0..=128 overflowed a u128 length bitmask
        // at /128, so the longest possible v6 prefix panicked on lookup.
        let mut b = NetMapBuilder::new();
        b.insert(
            pfx("2600:1f18::1/128"),
            Provider::Aws,
            "eu-west-1",
            Some("S3"),
        );
        assert_eq!(
            b.build().lookup(ip("2600:1f18::1")).unwrap().service,
            Some("S3")
        );
    }

    proptest::proptest! {
        #[test]
        fn every_address_inside_a_prefix_resolves_to_it(host in 0u16..=u16::MAX) {
            let mut b = NetMapBuilder::new();
            b.insert(pfx("52.216.0.0/16"), Provider::Aws, "us-east-1", Some("S3"));
            let map = b.build();
            let octets = host.to_be_bytes();
            let addr = IpAddr::from([52, 216, octets[0], octets[1]]);
            proptest::prop_assert_eq!(map.lookup(addr).map(|d| d.service), Some(Some("S3")));
        }
    }
}
