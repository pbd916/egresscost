//! Classifying where bytes are going, which is what decides the rate.

use std::net::IpAddr;

use egresscost_netmap::{Destination, Prefix, Provider};

/// How a flow leaves the host. This, plus the source region, selects the rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PathClass {
    /// Loopback, link-local or unspecified. Never billable, never counted.
    /// Link-local matters specifically: 169.254.169.254 is the metadata
    /// service, and every cloud host talks to it constantly.
    Local,
    /// Same availability zone. Free on every provider we price.
    IntraAz,
    /// Different AZ, same region. Charged, and the line people forget.
    CrossAz,
    /// A public endpoint of our own provider in our own region, such as S3.
    /// `CloudFront` counts as one: AWS bills an origin nothing for what it
    /// sends there.
    IntraRegion,
    /// The public address of an instance or a load balancer of our provider,
    /// in our own region. AWS bills it in each direction.
    PublicIp,
    /// Our provider, a different region.
    CrossRegion,
    /// The public internet.
    Internet,
    /// A different cloud provider. Billed as internet egress, shown apart
    /// because it usually means a data path someone should know about.
    InterCloud,
    /// A private address we cannot place without an AZ map. Deliberately
    /// unpriced rather than guessed.
    PrivateUnknown,
}

/// Where this host is. Egress price depends on the *source* region, so getting
/// this wrong scales every number on screen.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostIdentity {
    pub provider: Option<Provider>,
    pub region: Option<String>,
    pub availability_zone: Option<String>,
}

impl PathClass {
    /// True only for paths no provider can bill for. Everything else, including
    /// paths that happen to cost zero today, is left to the rate table.
    #[must_use]
    pub const fn is_free(self) -> bool {
        matches!(self, Self::Local | Self::IntraAz)
    }

    /// True when we lack the evidence to attach a price. The UI shows these
    /// apart from zero-cost paths, because "free" and "unknown" are different
    /// answers and conflating them is how a tool starts lying.
    #[must_use]
    pub const fn is_unpriced(self) -> bool {
        matches!(self, Self::PrivateUnknown)
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::IntraAz => "intra-az",
            Self::CrossAz => "cross-az",
            Self::IntraRegion => "intra-region",
            Self::PublicIp => "public-ip",
            Self::CrossRegion => "cross-region",
            Self::Internet => "internet",
            Self::InterCloud => "inter-cloud",
            Self::PrivateUnknown => "private (unpriced)",
        }
    }
}

/// Maps private subnets to availability zones, supplied by the operator.
///
/// This exists because no provider publishes AZ in its IP-range file. Without
/// it, private traffic cannot be told apart from cross-AZ traffic, and the tool
/// says so rather than guessing.
#[derive(Debug, Clone, Default)]
pub struct AzMap {
    subnets: Vec<(Prefix, String)>,
}

/// Turns a destination address into a [`PathClass`].
#[derive(Debug, Clone)]
pub struct Classifier {
    host: HostIdentity,
    az_map: AzMap,
}

fn is_private(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_private()
                // RFC 6598 carrier-grade NAT, used by several managed
                // Kubernetes offerings for pod networks.
                || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        // RFC 4193 unique local addresses.
        IpAddr::V6(a) => a.octets()[0] & 0xfe == 0xfc,
    }
}

fn is_local(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => {
            a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_broadcast()
        }
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                // fe80::/10 link-local.
                || (a.octets()[0] == 0xfe && a.octets()[1] & 0xc0 == 0x80)
        }
    }
}

impl AzMap {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, subnet: Prefix, az: &str) {
        self.subnets.push((subnet, az.to_owned()));
    }

    /// Longest-prefix match, so a specific subnet overrides a VPC-wide entry.
    #[must_use]
    pub fn lookup(&self, addr: IpAddr) -> Option<&str> {
        self.subnets
            .iter()
            .filter(|(p, _)| p.contains(addr))
            .max_by_key(|(p, _)| p.prefix_len())
            .map(|(_, az)| az.as_str())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.subnets.is_empty()
    }
}

impl Classifier {
    #[must_use]
    pub fn new(host: HostIdentity, az_map: AzMap) -> Self {
        Self { host, az_map }
    }

    #[must_use]
    pub fn host(&self) -> &HostIdentity {
        &self.host
    }

    #[must_use]
    pub fn classify(&self, addr: IpAddr, resolved: Option<Destination<'_>>) -> PathClass {
        if is_local(addr) {
            return PathClass::Local;
        }

        if is_private(addr) {
            return match (
                self.az_map.lookup(addr),
                self.host.availability_zone.as_deref(),
            ) {
                (Some(dst), Some(src)) if dst == src => PathClass::IntraAz,
                (Some(_), Some(_)) => PathClass::CrossAz,
                _ => PathClass::PrivateUnknown,
            };
        }

        // Without knowing where we are, "same region" is unanswerable. The
        // internet rate is the conservative reading and the header says the
        // identity is unknown.
        let (Some(our_provider), Some(our_region)) =
            (self.host.provider, self.host.region.as_deref())
        else {
            return PathClass::Internet;
        };

        match resolved {
            None => PathClass::Internet,
            Some(d) if d.provider != our_provider => PathClass::InterCloud,
            // CloudFront prefixes sit in no region, so this comes first.
            Some(d) if d.service.is_some_and(|s| s.starts_with("CLOUDFRONT")) => {
                PathClass::IntraRegion
            }
            Some(d) if d.region == our_region && d.service == Some("EC2") => PathClass::PublicIp,
            Some(d) if d.region == our_region => PathClass::IntraRegion,
            Some(_) => PathClass::CrossRegion,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egresscost_netmap::{NetMapBuilder, Prefix};

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("valid address")
    }

    fn pfx(s: &str) -> Prefix {
        s.parse().expect("valid prefix")
    }

    fn aws_host() -> HostIdentity {
        HostIdentity {
            provider: Some(Provider::Aws),
            region: Some("us-east-1".into()),
            availability_zone: Some("us-east-1a".into()),
        }
    }

    fn classifier() -> Classifier {
        Classifier::new(aws_host(), AzMap::new())
    }

    /// A resolved destination, built through the real resolver rather than by
    /// hand, so the test exercises the type the collector actually produces.
    fn resolved(
        addr: &str,
        prefix: &str,
        provider: Provider,
        region: &str,
        service: Option<&str>,
    ) -> (IpAddr, egresscost_netmap::NetMap) {
        let mut b = NetMapBuilder::new();
        b.insert(pfx(prefix), provider, region, service);
        (ip(addr), b.build())
    }

    #[test]
    fn loopback_is_never_charged() {
        assert_eq!(
            classifier().classify(ip("127.0.0.1"), None),
            PathClass::Local
        );
        assert_eq!(classifier().classify(ip("::1"), None), PathClass::Local);
    }

    #[test]
    fn link_local_is_never_charged() {
        // 169.254.169.254 is the metadata service; counting it as internet
        // egress would put a permanent fake cost on every cloud host.
        assert_eq!(
            classifier().classify(ip("169.254.169.254"), None),
            PathClass::Local
        );
    }

    #[test]
    fn limited_broadcast_is_never_charged() {
        assert_eq!(
            classifier().classify(ip("255.255.255.255"), None),
            PathClass::Local
        );
    }

    #[test]
    fn an_unresolved_public_address_is_internet_egress() {
        assert_eq!(
            classifier().classify(ip("203.0.113.9"), None),
            PathClass::Internet
        );
    }

    #[test]
    fn our_own_provider_and_region_is_intra_region() {
        let (addr, map) = resolved(
            "52.217.1.1",
            "52.216.0.0/15",
            Provider::Aws,
            "us-east-1",
            Some("S3"),
        );
        assert_eq!(
            classifier().classify(addr, map.lookup(addr)),
            PathClass::IntraRegion
        );
    }

    #[test]
    fn our_own_provider_in_another_region_is_cross_region() {
        let (addr, map) = resolved(
            "52.217.1.1",
            "52.216.0.0/15",
            Provider::Aws,
            "eu-west-1",
            Some("S3"),
        );
        assert_eq!(
            classifier().classify(addr, map.lookup(addr)),
            PathClass::CrossRegion
        );
    }

    #[test]
    fn an_instance_in_our_region_is_reached_through_a_public_ip() {
        let (addr, map) = resolved(
            "3.80.0.1",
            "3.80.0.0/12",
            Provider::Aws,
            "us-east-1",
            Some("EC2"),
        );
        assert_eq!(
            classifier().classify(addr, map.lookup(addr)),
            PathClass::PublicIp
        );
    }

    #[test]
    fn an_instance_in_another_region_is_cross_region() {
        let (addr, map) = resolved(
            "3.80.0.1",
            "3.80.0.0/12",
            Provider::Aws,
            "eu-west-1",
            Some("EC2"),
        );
        assert_eq!(
            classifier().classify(addr, map.lookup(addr)),
            PathClass::CrossRegion
        );
    }

    #[test]
    fn cloudfront_is_priced_as_intra_region_though_it_has_no_region() {
        for service in ["CLOUDFRONT", "CLOUDFRONT_ORIGIN_FACING"] {
            let (addr, map) = resolved(
                "13.32.0.1",
                "13.32.0.0/15",
                Provider::Aws,
                "global",
                Some(service),
            );
            assert_eq!(
                classifier().classify(addr, map.lookup(addr)),
                PathClass::IntraRegion,
                "{service}"
            );
        }
    }

    #[test]
    fn another_cloud_is_inter_cloud() {
        let (addr, map) = resolved("34.1.1.1", "34.0.0.0/8", Provider::Gcp, "us-central1", None);
        assert_eq!(
            classifier().classify(addr, map.lookup(addr)),
            PathClass::InterCloud
        );
    }

    #[test]
    fn a_private_address_without_an_az_map_is_left_unpriced() {
        // The honest answer. No published IP-range file carries AZ, so
        // inferring cross-AZ here would be inventing charges.
        assert_eq!(
            classifier().classify(ip("10.0.1.5"), None),
            PathClass::PrivateUnknown
        );
        assert_eq!(
            classifier().classify(ip("192.168.1.5"), None),
            PathClass::PrivateUnknown
        );
        assert_eq!(
            classifier().classify(ip("172.16.1.5"), None),
            PathClass::PrivateUnknown
        );
        assert_eq!(
            classifier().classify(ip("fd00::1"), None),
            PathClass::PrivateUnknown
        );
    }

    #[test]
    fn an_az_map_promotes_a_private_address_in_our_own_zone_to_intra_az() {
        let mut az_map = AzMap::new();
        az_map.insert(pfx("10.0.1.0/24"), "us-east-1a");
        let c = Classifier::new(aws_host(), az_map);
        assert_eq!(c.classify(ip("10.0.1.5"), None), PathClass::IntraAz);
    }

    #[test]
    fn an_az_map_promotes_a_private_address_in_another_zone_to_cross_az() {
        let mut az_map = AzMap::new();
        az_map.insert(pfx("10.0.2.0/24"), "us-east-1b");
        let c = Classifier::new(aws_host(), az_map);
        assert_eq!(c.classify(ip("10.0.2.5"), None), PathClass::CrossAz);
    }

    #[test]
    fn an_az_map_that_does_not_cover_the_address_leaves_it_unpriced() {
        let mut az_map = AzMap::new();
        az_map.insert(pfx("10.0.1.0/24"), "us-east-1a");
        let c = Classifier::new(aws_host(), az_map);
        assert_eq!(c.classify(ip("10.9.9.9"), None), PathClass::PrivateUnknown);
    }

    #[test]
    fn az_map_uses_longest_prefix_match() {
        let mut az_map = AzMap::new();
        az_map.insert(pfx("10.0.0.0/8"), "us-east-1b");
        az_map.insert(pfx("10.0.1.0/24"), "us-east-1a");
        let c = Classifier::new(aws_host(), az_map);
        assert_eq!(c.classify(ip("10.0.1.5"), None), PathClass::IntraAz);
        assert_eq!(c.classify(ip("10.5.0.5"), None), PathClass::CrossAz);
    }

    #[test]
    fn carrier_grade_nat_space_is_treated_as_private() {
        assert_eq!(
            classifier().classify(ip("100.64.0.1"), None),
            PathClass::PrivateUnknown
        );
    }

    #[test]
    fn an_unknown_host_region_falls_back_to_internet_rather_than_guessing() {
        // With no idea where we are, "same region" is unknowable. Charging the
        // internet rate is the conservative reading, and the UI says so.
        let c = Classifier::new(HostIdentity::default(), AzMap::new());
        let (addr, map) = resolved(
            "52.217.1.1",
            "52.216.0.0/15",
            Provider::Aws,
            "us-east-1",
            Some("S3"),
        );
        assert_eq!(c.classify(addr, map.lookup(addr)), PathClass::Internet);
    }

    #[test]
    fn structurally_free_paths_say_so() {
        // Only these two are free by construction. IntraRegion is *not* here:
        // AWS gives away EC2 to in-region S3 but charges EC2 to EC2 across
        // zones, and both can resolve to the same in-region prefix. That call
        // belongs to the rate table, which can be corrected without a release.
        assert!(PathClass::Local.is_free());
        assert!(PathClass::IntraAz.is_free());
        assert!(!PathClass::IntraRegion.is_free());
        assert!(!PathClass::CrossAz.is_free());
        assert!(!PathClass::Internet.is_free());
    }

    #[test]
    fn an_unpriceable_path_is_not_the_same_as_a_free_one() {
        assert!(!PathClass::PrivateUnknown.is_free());
        assert!(PathClass::PrivateUnknown.is_unpriced());
        assert!(!PathClass::Internet.is_unpriced());
    }
}
