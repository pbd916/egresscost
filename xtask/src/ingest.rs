//! Parsing the three providers' published range files.
//!
//! Each provider publishes a different shape and each has a quirk that
//! misreads silently if ignored, so these are parsed explicitly and tested
//! against real samples rather than pattern-matched loosely.

use egresscost_netmap::{Prefix, Provider, Row};
use serde::Deserialize;

/// AWS `ip-ranges.json`.
///
/// v4 and v6 live in separate arrays under different key names, and `region`
/// is the string `GLOBAL` for services that are not regional.
#[derive(Debug, Deserialize)]
pub struct AwsRanges {
    #[serde(default)]
    pub prefixes: Vec<AwsV4>,
    #[serde(default)]
    pub ipv6_prefixes: Vec<AwsV6>,
    /// Upstream publication date, carried through so the build log records
    /// which vintage of the range file the table was compiled from. AWS spells
    /// it in camel case while the rest of the document is snake case.
    #[serde(default, rename = "createDate")]
    pub create_date: String,
}

#[derive(Debug, Deserialize)]
pub struct AwsV4 {
    pub ip_prefix: String,
    pub region: String,
    pub service: String,
}

#[derive(Debug, Deserialize)]
pub struct AwsV6 {
    pub ipv6_prefix: String,
    pub region: String,
    pub service: String,
}

/// GCP `cloud.json`. One array; each entry carries either an `ipv4Prefix` or an
/// `ipv6Prefix`, never both, and the region is called `scope`.
#[derive(Debug, Deserialize)]
pub struct GcpRanges {
    #[serde(default)]
    pub prefixes: Vec<GcpPrefix>,
    #[serde(default, rename = "creationTime")]
    pub creation_time: String,
}

#[derive(Debug, Deserialize)]
pub struct GcpPrefix {
    #[serde(default, rename = "ipv4Prefix")]
    pub ipv4_prefix: Option<String>,
    #[serde(default, rename = "ipv6Prefix")]
    pub ipv6_prefix: Option<String>,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub service: String,
}

/// Azure `ServiceTags_Public`. Prefixes are grouped under a service tag, and
/// v4 and v6 are mixed together in one list.
#[derive(Debug, Deserialize)]
pub struct AzureRanges {
    #[serde(default)]
    pub values: Vec<AzureTag>,
    #[serde(default, rename = "changeNumber")]
    pub change_number: i64,
}

#[derive(Debug, Deserialize)]
pub struct AzureTag {
    #[serde(default)]
    pub name: String,
    pub properties: AzureProperties,
}

#[derive(Debug, Deserialize)]
pub struct AzureProperties {
    #[serde(default)]
    pub region: String,
    #[serde(default, rename = "systemService")]
    pub system_service: String,
    #[serde(default, rename = "addressPrefixes")]
    pub address_prefixes: Vec<String>,
}

/// A prefix that could not be read, kept so the build can report how many were
/// skipped rather than dropping them silently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub provider: Provider,
    pub prefix: String,
    pub reason: String,
}

/// Rows plus whatever was skipped.
#[derive(Debug, Default)]
pub struct Ingested {
    pub rows: Vec<Row>,
    pub skipped: Vec<Skipped>,
    /// How the provider dated this file, for the build log. Empty when the
    /// provider does not say.
    pub upstream_version: String,
}

impl Ingested {
    fn push(&mut self, provider: Provider, raw: &str, region: &str, service: Option<&str>) {
        match raw.parse::<Prefix>() {
            Ok(prefix) => self.rows.push(Row {
                prefix,
                provider,
                region: region.to_owned(),
                service: service.map(str::to_owned),
            }),
            Err(e) => self.skipped.push(Skipped {
                provider,
                prefix: raw.to_owned(),
                reason: e.to_string(),
            }),
        }
    }
}

/// Normalises a region name that means "not regional".
///
/// AWS uses `GLOBAL` for services like `CloudFront`. Keeping that verbatim would
/// make the UI show a region called GLOBAL; lowercasing it marks it as the
/// non-region it is.
fn normalise_region(region: &str) -> String {
    if region.eq_ignore_ascii_case("global") || region.is_empty() {
        "global".to_owned()
    } else {
        region.to_owned()
    }
}

/// A service tag that carries no information.
fn normalise_service(service: &str) -> Option<&str> {
    let trimmed = service.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

pub fn ingest_aws(json: &str) -> Result<Ingested, serde_json::Error> {
    let parsed: AwsRanges = serde_json::from_str(json)?;
    let mut out = Ingested {
        upstream_version: parsed.create_date.clone(),
        ..Ingested::default()
    };
    for p in &parsed.prefixes {
        out.push(
            Provider::Aws,
            &p.ip_prefix,
            &normalise_region(&p.region),
            normalise_service(&p.service),
        );
    }
    for p in &parsed.ipv6_prefixes {
        out.push(
            Provider::Aws,
            &p.ipv6_prefix,
            &normalise_region(&p.region),
            normalise_service(&p.service),
        );
    }
    Ok(out)
}

pub fn ingest_gcp(json: &str) -> Result<Ingested, serde_json::Error> {
    let parsed: GcpRanges = serde_json::from_str(json)?;
    let mut out = Ingested {
        upstream_version: parsed.creation_time.clone(),
        ..Ingested::default()
    };
    for p in &parsed.prefixes {
        let region = normalise_region(&p.scope);
        let service = normalise_service(&p.service);
        // Exactly one of the two is present per entry.
        for raw in [p.ipv4_prefix.as_deref(), p.ipv6_prefix.as_deref()]
            .into_iter()
            .flatten()
        {
            out.push(Provider::Gcp, raw, &region, service);
        }
    }
    Ok(out)
}

pub fn ingest_azure(json: &str) -> Result<Ingested, serde_json::Error> {
    let parsed: AzureRanges = serde_json::from_str(json)?;
    let mut out = Ingested {
        upstream_version: parsed.change_number.to_string(),
        ..Ingested::default()
    };
    for tag in &parsed.values {
        let region = normalise_region(&tag.properties.region);
        // `systemService` is empty for the catch-all AzureCloud tags; the tag
        // name is the useful label there.
        let service = normalise_service(&tag.properties.system_service)
            .or_else(|| normalise_service(&tag.name));
        for raw in &tag.properties.address_prefixes {
            out.push(Provider::Azure, raw, &region, service);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_aws_v4_and_v6_from_their_separate_arrays() {
        let json = r#"{
          "createDate": "2026-08-01-00-00-00",
          "prefixes": [
            {"ip_prefix":"52.216.0.0/15","region":"us-east-1","service":"S3","network_border_group":"us-east-1"}
          ],
          "ipv6_prefixes": [
            {"ipv6_prefix":"2600:1f18::/32","region":"eu-west-1","service":"S3"}
          ]
        }"#;
        let got = ingest_aws(json).unwrap();
        assert_eq!(got.rows.len(), 2);
        assert!(got.skipped.is_empty());
        assert_eq!(got.rows[0].region, "us-east-1");
        assert_eq!(got.rows[0].service.as_deref(), Some("S3"));
        assert!(got.rows[1].prefix.is_ipv6());
        assert_eq!(got.upstream_version, "2026-08-01-00-00-00");
    }

    #[test]
    fn aws_global_services_are_not_given_a_region_called_global() {
        let json =
            r#"{"prefixes":[{"ip_prefix":"1.2.3.0/24","region":"GLOBAL","service":"CLOUDFRONT"}]}"#;
        assert_eq!(ingest_aws(json).unwrap().rows[0].region, "global");
    }

    #[test]
    fn reads_gcp_entries_that_carry_either_family() {
        let json = r#"{
          "creationTime": "2026-08-01T00:00:00",
          "prefixes": [
            {"ipv4Prefix":"34.80.0.0/15","service":"Google Cloud","scope":"asia-east1"},
            {"ipv6Prefix":"2600:1900::/28","service":"Google Cloud","scope":"us-central1"}
          ]
        }"#;
        let got = ingest_gcp(json).unwrap();
        assert_eq!(got.rows.len(), 2);
        assert_eq!(got.rows[0].region, "asia-east1");
        assert!(got.rows[1].prefix.is_ipv6());
        assert_eq!(got.upstream_version, "2026-08-01T00:00:00");
    }

    #[test]
    fn a_gcp_entry_with_no_prefix_at_all_yields_no_row() {
        let json = r#"{"prefixes":[{"service":"Google Cloud","scope":"us-central1"}]}"#;
        let got = ingest_gcp(json).unwrap();
        assert!(got.rows.is_empty());
        assert!(
            got.skipped.is_empty(),
            "a missing prefix is not a bad prefix"
        );
    }

    #[test]
    fn reads_azure_prefixes_grouped_under_a_tag() {
        let json = r#"{
          "changeNumber": 42,
          "values": [{
            "name": "Storage.westeurope",
            "properties": {
              "region": "westeurope",
              "systemService": "AzureStorage",
              "addressPrefixes": ["13.69.0.0/17", "2603:1020:206::/48"]
            }
          }]
        }"#;
        let got = ingest_azure(json).unwrap();
        assert_eq!(got.rows.len(), 2);
        assert_eq!(got.rows[0].region, "westeurope");
        assert_eq!(got.rows[0].service.as_deref(), Some("AzureStorage"));
        assert!(got.rows[1].prefix.is_ipv6(), "v4 and v6 share one list");
        assert_eq!(got.upstream_version, "42");
    }

    #[test]
    fn an_azure_tag_with_no_system_service_falls_back_to_its_name() {
        let json = r#"{"values":[{
          "name": "AzureCloud.westeurope",
          "properties": {"region":"westeurope","systemService":"","addressPrefixes":["20.0.0.0/8"]}
        }]}"#;
        assert_eq!(
            ingest_azure(json).unwrap().rows[0].service.as_deref(),
            Some("AzureCloud.westeurope")
        );
    }

    #[test]
    fn an_azure_tag_with_no_region_is_marked_global_not_left_blank() {
        let json = r#"{"values":[{
          "name": "AzureActiveDirectory",
          "properties": {"region":"","systemService":"AzureAD","addressPrefixes":["20.20.0.0/16"]}
        }]}"#;
        assert_eq!(ingest_azure(json).unwrap().rows[0].region, "global");
    }

    #[test]
    fn an_unparseable_prefix_is_reported_rather_than_dropped() {
        // A silently dropped prefix means real cloud traffic resolves as
        // internet and gets priced at the wrong rate.
        let json = r#"{"prefixes":[
          {"ip_prefix":"52.216.0.0/15","region":"us-east-1","service":"S3"},
          {"ip_prefix":"not-a-prefix","region":"us-east-1","service":"S3"}
        ]}"#;
        let got = ingest_aws(json).unwrap();
        assert_eq!(got.rows.len(), 1);
        assert_eq!(got.skipped.len(), 1);
        assert_eq!(got.skipped[0].prefix, "not-a-prefix");
    }

    #[test]
    fn a_file_that_is_not_the_expected_shape_is_an_error() {
        assert!(ingest_aws("not json").is_err());
        assert!(
            ingest_azure(r#"{"values":[{"name":"x"}]}"#).is_err(),
            "properties is required"
        );
    }

    #[test]
    fn an_empty_file_yields_no_rows_without_failing() {
        // A provider legitimately publishing an empty list is different from a
        // malformed file, and only the second should stop a build.
        assert!(ingest_aws("{}").unwrap().rows.is_empty());
        assert!(ingest_gcp("{}").unwrap().rows.is_empty());
        assert!(ingest_azure("{}").unwrap().rows.is_empty());
    }
}
