//! Turning bytes into money.

use std::net::IpAddr;

use egresscost_netmap::Destination;

use crate::money::Money;
use crate::path::{Classifier, PathClass};
use crate::table::PriceTable;

/// How much to trust a figure. Kept alongside the figure itself so the UI can
/// never present a guess and a measurement in the same typeface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    /// A rate was found, or the path is free by construction.
    Priced,
    /// The path is billable but the table has no rate for it.
    NoRate,
    /// The path cannot be priced without evidence we do not have.
    NotPriceable,
}

/// The cost of a quantity of bytes on one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowCost {
    pub class: PathClass,
    /// Data-transfer charge.
    pub egress: Money,
    /// NAT Gateway processing charge, kept separate so the UI can show why a
    /// nominally free path still costs money.
    pub nat: Money,
    pub confidence: Confidence,
}

/// Prices flows for one host.
#[derive(Debug, Clone)]
pub struct CostModel {
    table: PriceTable,
    classifier: Classifier,
    egress_via_nat: bool,
}

impl FlowCost {
    #[must_use]
    pub fn total(&self) -> Money {
        self.egress + self.nat
    }

    const fn free(class: PathClass) -> Self {
        Self {
            class,
            egress: Money::ZERO,
            nat: Money::ZERO,
            confidence: Confidence::Priced,
        }
    }

    const fn unpriceable(class: PathClass) -> Self {
        Self {
            class,
            egress: Money::ZERO,
            nat: Money::ZERO,
            confidence: Confidence::NotPriceable,
        }
    }
}

/// Whether traffic on this path leaves through a NAT Gateway. Only traffic to
/// public addresses does; private traffic stays inside the VPC.
const fn traverses_nat(class: PathClass) -> bool {
    matches!(
        class,
        PathClass::Internet
            | PathClass::InterCloud
            | PathClass::CrossRegion
            | PathClass::IntraRegion
            | PathClass::PublicIp
    )
}

impl CostModel {
    /// `egress_via_nat` says whether traffic to public addresses leaves through
    /// a NAT Gateway. Detecting that means reading the host's routes, which is
    /// the caller's job; this crate stays free of the operating system.
    #[must_use]
    pub const fn new(table: PriceTable, classifier: Classifier, egress_via_nat: bool) -> Self {
        Self {
            table,
            classifier,
            egress_via_nat,
        }
    }

    #[must_use]
    pub fn cost(&self, addr: IpAddr, resolved: Option<Destination<'_>>, bytes: u64) -> FlowCost {
        let class = self.classifier.classify(addr, resolved);

        if class.is_free() {
            return FlowCost::free(class);
        }
        if class.is_unpriced() {
            return FlowCost::unpriceable(class);
        }

        // Egress price depends on where the bytes start, not where they land.
        let host = self.classifier.host();
        let (Some(provider), Some(region)) = (host.provider, host.region.as_deref()) else {
            return FlowCost {
                class,
                egress: Money::ZERO,
                nat: Money::ZERO,
                confidence: Confidence::NoRate,
            };
        };

        let egress = self.table.rate(provider, region, class);
        let nat = if self.egress_via_nat && traverses_nat(class) {
            self.table.nat_rate(provider, region)
        } else {
            None
        };

        // A missing egress rate is reported; a missing NAT rate only matters
        // when NAT was meant to apply.
        let confidence =
            if egress.is_none() || (self.egress_via_nat && traverses_nat(class) && nat.is_none()) {
                Confidence::NoRate
            } else {
                Confidence::Priced
            };

        FlowCost {
            class,
            egress: egress.map_or(Money::ZERO, |r| r.cost_for_bytes(bytes)),
            nat: nat.map_or(Money::ZERO, |r| r.cost_for_bytes(bytes)),
            confidence,
        }
    }

    #[must_use]
    pub const fn classifier(&self) -> &Classifier {
        &self.classifier
    }

    #[must_use]
    pub const fn table(&self) -> &PriceTable {
        &self.table
    }

    #[must_use]
    pub const fn egress_via_nat(&self) -> bool {
        self.egress_via_nat
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::{AzMap, HostIdentity};
    use egresscost_netmap::{NetMap, NetMapBuilder, Prefix, Provider};

    const SAMPLE: &str = r#"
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
public_ip = "0.01"
nat_processing = "0.045"
"#;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn usd(s: &str) -> Money {
        Money::from_usd_str(s).unwrap()
    }

    fn aws_host() -> HostIdentity {
        HostIdentity {
            provider: Some(Provider::Aws),
            region: Some("us-east-1".into()),
            availability_zone: Some("us-east-1a".into()),
        }
    }

    fn model(via_nat: bool) -> CostModel {
        CostModel::new(
            PriceTable::from_toml(SAMPLE).unwrap(),
            Classifier::new(aws_host(), AzMap::new()),
            via_nat,
        )
    }

    fn s3_in(region: &str) -> NetMap {
        let mut b = NetMapBuilder::new();
        b.insert(
            "52.216.0.0/15".parse::<Prefix>().unwrap(),
            Provider::Aws,
            region,
            Some("S3"),
        );
        b.build()
    }

    const GIB: u64 = 1 << 30;

    #[test]
    fn internet_egress_is_charged_at_the_internet_rate() {
        let c = model(false).cost(ip("203.0.113.9"), None, GIB);
        assert_eq!(c.class, PathClass::Internet);
        assert_eq!(c.egress, usd("0.09"));
        assert_eq!(c.nat, Money::ZERO);
        assert_eq!(c.confidence, Confidence::Priced);
    }

    #[test]
    fn total_is_egress_plus_nat() {
        let c = model(true).cost(ip("203.0.113.9"), None, GIB);
        assert_eq!(c.egress, usd("0.09"));
        assert_eq!(c.nat, usd("0.045"));
        assert_eq!(c.total(), usd("0.135"));
    }

    #[test]
    fn traffic_that_never_leaves_the_host_costs_nothing_and_is_certain() {
        let c = model(true).cost(ip("127.0.0.1"), None, GIB);
        assert_eq!(c.total(), Money::ZERO);
        assert_eq!(c.confidence, Confidence::Priced);
    }

    #[test]
    fn free_in_region_transfer_still_costs_nat_processing() {
        // The finding this tool exists to surface: pulling from in-region S3
        // is advertised as free, but every byte through a NAT Gateway is
        // charged for processing anyway.
        let map = s3_in("us-east-1");
        let addr = ip("52.217.1.1");
        let c = model(true).cost(addr, map.lookup(addr), GIB);
        assert_eq!(c.class, PathClass::IntraRegion);
        assert_eq!(c.egress, Money::ZERO);
        assert_eq!(c.nat, usd("0.045"));
        assert_eq!(c.confidence, Confidence::Priced);
    }

    #[test]
    fn a_public_ip_in_our_region_is_charged_and_goes_through_nat() {
        let mut b = NetMapBuilder::new();
        b.insert(
            "3.80.0.0/12".parse::<Prefix>().unwrap(),
            Provider::Aws,
            "us-east-1",
            Some("EC2"),
        );
        let map = b.build();
        let addr = ip("3.80.0.1");
        let c = model(true).cost(addr, map.lookup(addr), GIB);
        assert_eq!(c.class, PathClass::PublicIp);
        assert_eq!(c.egress, usd("0.01"));
        assert_eq!(c.nat, usd("0.045"));
    }

    #[test]
    fn cross_region_transfer_is_charged_at_the_cross_region_rate() {
        let map = s3_in("eu-west-1");
        let addr = ip("52.217.1.1");
        let c = model(false).cost(addr, map.lookup(addr), GIB);
        assert_eq!(c.class, PathClass::CrossRegion);
        assert_eq!(c.egress, usd("0.02"));
    }

    #[test]
    fn private_traffic_does_not_traverse_a_nat_gateway() {
        let mut az = AzMap::new();
        az.insert("10.0.2.0/24".parse().unwrap(), "us-east-1b");
        let m = CostModel::new(
            PriceTable::from_toml(SAMPLE).unwrap(),
            Classifier::new(aws_host(), az),
            true,
        );
        let c = m.cost(ip("10.0.2.5"), None, GIB);
        assert_eq!(c.class, PathClass::CrossAz);
        assert_eq!(c.egress, usd("0.01"));
        assert_eq!(c.nat, Money::ZERO);
    }

    #[test]
    fn an_unpriceable_path_reports_zero_but_does_not_claim_to_be_priced() {
        let c = model(true).cost(ip("10.0.9.9"), None, GIB);
        assert_eq!(c.class, PathClass::PrivateUnknown);
        assert_eq!(c.total(), Money::ZERO);
        assert_eq!(c.confidence, Confidence::NotPriceable);
    }

    #[test]
    fn a_billable_path_with_no_rate_in_the_table_is_flagged_not_silently_free() {
        let toml = SAMPLE.replace(r#"internet = "0.09""#, "");
        let m = CostModel::new(
            PriceTable::from_toml(&toml).unwrap(),
            Classifier::new(aws_host(), AzMap::new()),
            false,
        );
        let c = m.cost(ip("203.0.113.9"), None, GIB);
        assert_eq!(c.total(), Money::ZERO);
        assert_eq!(c.confidence, Confidence::NoRate);
    }

    #[test]
    fn a_host_of_unknown_identity_cannot_price_anything() {
        let m = CostModel::new(
            PriceTable::from_toml(SAMPLE).unwrap(),
            Classifier::new(HostIdentity::default(), AzMap::new()),
            false,
        );
        let c = m.cost(ip("203.0.113.9"), None, GIB);
        assert_eq!(c.class, PathClass::Internet);
        assert_eq!(c.confidence, Confidence::NoRate);
    }

    #[test]
    fn cost_scales_with_bytes() {
        let m = model(false);
        assert_eq!(m.cost(ip("203.0.113.9"), None, GIB * 10).egress, usd("0.9"));
        assert_eq!(m.cost(ip("203.0.113.9"), None, 0).egress, Money::ZERO);
    }
}
