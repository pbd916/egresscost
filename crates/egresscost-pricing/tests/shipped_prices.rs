//! Checks the rate table that actually ships.
//!
//! Unit tests use small fixtures, which cannot catch a typo in the real file.
//! These read `data/pricing/prices.toml` itself.

use egresscost_netmap::Provider;
use egresscost_pricing::{Money, PathClass, PriceTable};

fn shipped() -> PriceTable {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../data/pricing/prices.toml"
    );
    let text = std::fs::read_to_string(path).expect("the shipped price table exists");
    PriceTable::from_toml(&text).expect("the shipped price table parses")
}

/// Path classes that must have a rate for every provider. Omitting one would
/// make real traffic report as unpriced.
const REQUIRED: &[PathClass] = &[
    PathClass::Internet,
    PathClass::InterCloud,
    PathClass::CrossRegion,
    PathClass::CrossAz,
    PathClass::IntraRegion,
];

#[test]
fn the_shipped_table_covers_every_provider() {
    let table = shipped();
    let mut covered: Vec<_> = table.providers().collect();
    covered.sort_unstable();
    let mut expected = Provider::ALL.to_vec();
    expected.sort_unstable();
    assert_eq!(covered, expected);
}

#[test]
fn every_provider_prices_every_billable_path() {
    let table = shipped();
    for provider in Provider::ALL {
        for class in REQUIRED {
            assert!(
                table.rate(provider, "any-region", *class).is_some(),
                "{provider:?} has no rate for {class:?}"
            );
        }
        assert!(
            table.nat_rate(provider, "any-region").is_some(),
            "{provider:?} has no NAT processing rate"
        );
    }
}

#[test]
fn aws_charges_for_a_public_ip_in_its_own_region() {
    // Only AWS tags its instance addresses, so only AWS needs this rate.
    let rate = shipped()
        .rate(Provider::Aws, "any-region", PathClass::PublicIp)
        .expect("AWS has a public-ip rate");
    assert!(rate.cost_for_bytes(1 << 30) > Money::ZERO);
}

#[test]
fn every_provider_cites_a_source() {
    let table = shipped();
    for provider in Provider::ALL {
        let source = table
            .source_for(provider)
            .unwrap_or_else(|| panic!("{provider:?} cites no source"));
        assert!(source.starts_with("https://"), "{provider:?}: {source}");
    }
}

#[test]
fn no_rate_is_negative_or_absurd() {
    // A sign error or a misplaced decimal point would show up as a wildly
    // wrong bill rather than as a parse failure.
    let table = shipped();
    let gib = 1u64 << 30;
    for provider in Provider::ALL {
        for class in REQUIRED {
            let rate = table.rate(provider, "any-region", *class).unwrap();
            let per_gib = rate.cost_for_bytes(gib);
            assert!(per_gib >= Money::ZERO, "{provider:?} {class:?} is negative");
            assert!(
                per_gib <= Money::from_usd_str("1.00").unwrap(),
                "{provider:?} {class:?} is ${per_gib} per GiB, which is not a real egress rate"
            );
        }
    }
}

#[test]
fn internet_egress_is_never_free() {
    // If this ever parses as zero, every internet byte silently reports $0.00.
    let table = shipped();
    for provider in Provider::ALL {
        let rate = table
            .rate(provider, "any-region", PathClass::Internet)
            .unwrap();
        assert!(
            rate.cost_for_bytes(1 << 30) > Money::ZERO,
            "{provider:?} prices internet egress at zero"
        );
    }
}

#[test]
fn a_region_override_is_never_cheaper_than_a_typo_would_make_it() {
    // Every override exists because the region is dearer than the default.
    // One that came out cheaper is a transposed digit.
    let table = shipped();
    for (provider, regions) in [
        (
            Provider::Aws,
            ["ap-south-1", "sa-east-1", "af-south-1"].as_slice(),
        ),
        (
            Provider::Gcp,
            ["asia-south1", "southamerica-east1"].as_slice(),
        ),
        (Provider::Azure, ["southeastasia", "brazilsouth"].as_slice()),
    ] {
        let default = table
            .rate(provider, "no-such-region", PathClass::Internet)
            .unwrap()
            .cost_for_bytes(1 << 30);
        for region in regions {
            let overridden = table
                .rate(provider, region, PathClass::Internet)
                .unwrap()
                .cost_for_bytes(1 << 30);
            assert!(
                overridden > default,
                "{provider:?}/{region} at {overridden} is not dearer than the default {default}"
            );
        }
    }
}

#[test]
fn the_table_is_not_stale() {
    // The same check CI runs. Compared against today rather than a hardcoded
    // date, so this starts failing on its own when the table ages out.
    const MAX_AGE_DAYS: i64 = 90;

    let table = shipped();
    let retrieved = &table.meta().retrieved;
    let age = egresscost_pricing::age_in_days(retrieved)
        .unwrap_or_else(|| panic!("`retrieved` is {retrieved:?}, which is not YYYY-MM-DD"));
    assert!(
        age <= MAX_AGE_DAYS,
        "the price table was retrieved {retrieved}, {age} days ago; refresh it"
    );
}
