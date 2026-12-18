//! The rate table: what each provider charges, per region, per path class.
//!
//! Rates live in TOML rather than in code so a price change is a reviewable
//! diff with a source URL and a retrieval date attached, not a release.

use std::collections::HashMap;

use egresscost_netmap::Provider;

use crate::money::{BillingUnit, Money, Rate};
use crate::path::PathClass;

/// Provenance for the whole table. Shown by `egresscost --prices` so a figure
/// on screen can always be traced back to a published page and a date.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableMeta {
    pub retrieved: String,
    pub currency: String,
}

/// Reason a price table could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum PriceTableError {
    #[error("price table is not valid TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("price table declares unknown provider {0:?}")]
    UnknownProvider(String),
}

/// Rates for one path class, as written in the table. Every field is optional
/// so a region section can override one line without repeating the rest.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RateSet {
    internet: Option<Money>,
    inter_cloud: Option<Money>,
    cross_region: Option<Money>,
    cross_az: Option<Money>,
    intra_region: Option<Money>,
    public_ip: Option<Money>,
    nat_processing: Option<Money>,
}

impl RateSet {
    fn get(&self, class: PathClass) -> Option<Money> {
        match class {
            PathClass::Internet => self.internet,
            PathClass::InterCloud => self.inter_cloud,
            PathClass::CrossRegion => self.cross_region,
            PathClass::CrossAz => self.cross_az,
            PathClass::IntraRegion => self.intra_region,
            PathClass::PublicIp => self.public_ip,
            // Free by construction, or unpriceable. Neither has a table entry,
            // and inventing one would blur the difference.
            PathClass::Local | PathClass::IntraAz | PathClass::PrivateUnknown => None,
        }
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderPrices {
    billing_unit: BillingUnit,
    source: String,
    default: RateSet,
    #[serde(default)]
    regions: HashMap<String, RateSet>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTable {
    meta: RawMeta,
    providers: HashMap<String, ProviderPrices>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMeta {
    retrieved: String,
    currency: String,
}

/// Egress rates for every provider the table covers.
#[derive(Debug, Clone)]
pub struct PriceTable {
    meta: TableMeta,
    providers: HashMap<Provider, ProviderPrices>,
}

impl PriceTable {
    pub fn from_toml(s: &str) -> Result<Self, PriceTableError> {
        let raw: RawTable = toml::from_str(s)?;
        let mut providers = HashMap::new();
        for (key, prices) in raw.providers {
            let provider = Provider::from_key(&key).ok_or(PriceTableError::UnknownProvider(key))?;
            providers.insert(provider, prices);
        }
        Ok(Self {
            meta: TableMeta {
                retrieved: raw.meta.retrieved,
                currency: raw.meta.currency,
            },
            providers,
        })
    }

    /// Rate for a path, falling back from the region override to the provider
    /// default. `None` means the table has no opinion, which the caller must
    /// surface as "unpriced" rather than as zero.
    #[must_use]
    pub fn rate(&self, provider: Provider, region: &str, class: PathClass) -> Option<Rate> {
        let p = self.providers.get(&provider)?;
        let amount = p
            .regions
            .get(region)
            .and_then(|r| r.get(class))
            .or_else(|| p.default.get(class))?;
        Some(Rate::new(amount, p.billing_unit))
    }

    /// NAT Gateway per-GB processing rate.
    #[must_use]
    pub fn nat_rate(&self, provider: Provider, region: &str) -> Option<Rate> {
        let p = self.providers.get(&provider)?;
        let amount = p
            .regions
            .get(region)
            .and_then(|r| r.nat_processing)
            .or(p.default.nat_processing)?;
        Some(Rate::new(amount, p.billing_unit))
    }

    #[must_use]
    pub fn meta(&self) -> &TableMeta {
        &self.meta
    }

    /// Published page the provider's rates were read from.
    #[must_use]
    pub fn source_for(&self, provider: Provider) -> Option<&str> {
        self.providers.get(&provider).map(|p| p.source.as_str())
    }

    /// Providers the table covers, so startup can warn about a missing one.
    pub fn providers(&self) -> impl Iterator<Item = Provider> + '_ {
        self.providers.keys().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
nat_processing = "0.045"

[providers.aws.regions.ap-south-1]
internet = "0.1093"

[providers.gcp]
billing_unit = "gibibyte"
source = "https://cloud.google.com/vpc/network-pricing"

[providers.gcp.default]
internet = "0.12"
inter_cloud = "0.12"
cross_region = "0.01"
cross_az = "0.01"
intra_region = "0.00"
nat_processing = "0.045"
"#;

    fn table() -> PriceTable {
        PriceTable::from_toml(SAMPLE).expect("sample table parses")
    }

    #[test]
    fn reads_the_provider_default_rate() {
        let rate = table()
            .rate(Provider::Aws, "us-east-1", PathClass::Internet)
            .unwrap();
        assert_eq!(
            rate.cost_for_bytes(1 << 30),
            Money::from_usd_str("0.09").unwrap()
        );
    }

    #[test]
    fn a_region_override_replaces_the_default() {
        let rate = table()
            .rate(Provider::Aws, "ap-south-1", PathClass::Internet)
            .unwrap();
        assert_eq!(
            rate.cost_for_bytes(1 << 30),
            Money::from_usd_str("0.1093").unwrap()
        );
    }

    #[test]
    fn a_region_override_only_replaces_the_keys_it_sets() {
        // ap-south-1 overrides internet only; cross-az must still come from the
        // provider default rather than vanishing.
        let rate = table()
            .rate(Provider::Aws, "ap-south-1", PathClass::CrossAz)
            .unwrap();
        assert_eq!(
            rate.cost_for_bytes(1 << 30),
            Money::from_usd_str("0.01").unwrap()
        );
    }

    #[test]
    fn an_unknown_region_uses_the_provider_default() {
        let rate = table()
            .rate(Provider::Aws, "mars-north-1", PathClass::Internet)
            .unwrap();
        assert_eq!(
            rate.cost_for_bytes(1 << 30),
            Money::from_usd_str("0.09").unwrap()
        );
    }

    #[test]
    fn a_provider_absent_from_the_table_has_no_rate() {
        assert!(table()
            .rate(Provider::Azure, "westeurope", PathClass::Internet)
            .is_none());
    }

    #[test]
    fn structurally_free_classes_have_no_rate_entry() {
        assert!(table()
            .rate(Provider::Aws, "us-east-1", PathClass::Local)
            .is_none());
        assert!(table()
            .rate(Provider::Aws, "us-east-1", PathClass::IntraAz)
            .is_none());
    }

    #[test]
    fn an_unpriceable_class_has_no_rate_entry() {
        assert!(table()
            .rate(Provider::Aws, "us-east-1", PathClass::PrivateUnknown)
            .is_none());
    }

    #[test]
    fn reads_the_nat_processing_rate() {
        let rate = table().nat_rate(Provider::Aws, "us-east-1").unwrap();
        assert_eq!(
            rate.cost_for_bytes(1 << 30),
            Money::from_usd_str("0.045").unwrap()
        );
    }

    #[test]
    fn the_billing_unit_comes_from_the_table() {
        let toml = SAMPLE.replace(
            r#"billing_unit = "gibibyte""#,
            r#"billing_unit = "gigabyte""#,
        );
        let t = PriceTable::from_toml(&toml).unwrap();
        let rate = t
            .rate(Provider::Aws, "us-east-1", PathClass::Internet)
            .unwrap();
        assert_eq!(
            rate.cost_for_bytes(1_000_000_000),
            Money::from_usd_str("0.09").unwrap()
        );
    }

    #[test]
    fn exposes_provenance_so_a_number_can_be_traced() {
        let t = table();
        assert_eq!(t.meta().retrieved, "2026-08-27");
        assert_eq!(t.meta().currency, "USD");
        assert!(t.source_for(Provider::Aws).unwrap().starts_with("https://"));
        assert!(t.source_for(Provider::Azure).is_none());
    }

    #[test]
    fn rejects_a_price_that_is_not_a_decimal_number() {
        let toml = SAMPLE.replace(r#"internet = "0.09""#, r#"internet = "free""#);
        let err = PriceTable::from_toml(&toml).unwrap_err().to_string();
        assert!(
            err.contains("free"),
            "error should name the bad value: {err}"
        );
    }

    #[test]
    fn rejects_a_negative_price_which_would_take_money_off_the_bill() {
        let toml = SAMPLE.replace(r#"internet = "0.09""#, r#"internet = "-0.09""#);
        let err = PriceTable::from_toml(&toml).unwrap_err().to_string();
        assert!(
            err.contains("-0.09"),
            "error should name the bad value: {err}"
        );
    }

    #[test]
    fn rejects_a_provider_key_it_does_not_know() {
        let toml = SAMPLE.replace("providers.gcp", "providers.oracle");
        assert!(matches!(
            PriceTable::from_toml(&toml),
            Err(PriceTableError::UnknownProvider(k)) if k == "oracle"
        ));
    }

    #[test]
    fn rejects_a_float_price_because_floats_lose_cents() {
        let toml = SAMPLE.replace(r#"internet = "0.09""#, "internet = 0.09");
        assert!(PriceTable::from_toml(&toml).is_err());
    }
}
