//! The compiled prefix table.
//!
//! Upstream range files are tens of megabytes of JSON with sixty thousand
//! prefixes between them. Parsing that at every start would cost hundreds of
//! milliseconds for data that changes weekly, so it is compiled once into a
//! flat binary blob and read with a single pass.
//!
//! The format is explicit and versioned rather than derived from a
//! serialization library: it is embedded in shipped binaries, so a silent
//! layout change would be a silent behaviour change.

use std::net::IpAddr;

use crate::prefix::Prefix;
use crate::resolver::{NetMap, NetMapBuilder, Provider};

/// File magic. Present so a wrong file is refused rather than misread.
pub const MAGIC: [u8; 4] = *b"EGRC";
/// Bumped on any layout change.
pub const FORMAT_VERSION: u16 = 1;

/// Bytes per prefix record.
const RECORD_LEN: usize = 28;
/// Marks "this prefix has no service tag".
const NO_SERVICE: u32 = u32::MAX;

/// Reason a compiled table could not be read.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TableError {
    #[error("not an egresscost range table (bad magic)")]
    BadMagic,
    #[error(
        "range table format version {found} cannot be read by this build, which reads {expected}"
    )]
    Version { found: u16, expected: u16 },
    #[error("range table is truncated: expected at least {expected} bytes, found {found}")]
    Truncated { expected: usize, found: usize },
    #[error("range table refers to string {0}, which it does not contain")]
    BadStringRef(u32),
    #[error("range table contains an invalid prefix: {0}")]
    BadPrefix(String),
    #[error("range table names unknown provider code {0}")]
    BadProvider(u8),
}

/// One row, as it goes into the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub prefix: Prefix,
    pub provider: Provider,
    pub region: String,
    pub service: Option<String>,
}

/// Serializes rows into the compiled format.
#[must_use]
pub fn encode(rows: &[Row]) -> Vec<u8> {
    let mut strings: Vec<String> = Vec::new();
    let mut ids: std::collections::HashMap<String, u32> = std::collections::HashMap::new();

    let mut records = Vec::with_capacity(rows.len() * RECORD_LEN);
    for row in rows {
        let region = intern(&mut strings, &mut ids, &row.region);
        let service = row
            .service
            .as_deref()
            .map_or(NO_SERVICE, |s| intern(&mut strings, &mut ids, s));

        records.push(provider_code(row.provider));
        records.push(row.prefix.prefix_len());
        records.push(u8::from(row.prefix.is_ipv6()));
        records.push(0); // reserved
        records.extend_from_slice(&region.to_le_bytes());
        records.extend_from_slice(&service.to_le_bytes());
        records.extend_from_slice(&row.prefix.network_bits().to_be_bytes());
    }

    let mut out = Vec::with_capacity(records.len() + 64);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    for s in &strings {
        let len = u16::try_from(s.len()).expect("region or service name fits in 65535 bytes");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    out.extend_from_slice(&(rows.len() as u32).to_le_bytes());
    out.extend_from_slice(&records);
    out
}

/// Reads a compiled table straight into a queryable [`NetMap`].
pub fn decode(bytes: &[u8]) -> Result<NetMap, TableError> {
    let mut r = Reader::new(bytes);

    if r.take(4)? != MAGIC {
        return Err(TableError::BadMagic);
    }
    let version = r.u16()?;
    if version != FORMAT_VERSION {
        return Err(TableError::Version {
            found: version,
            expected: FORMAT_VERSION,
        });
    }
    let _reserved = r.u16()?;

    let string_count = r.u32()? as usize;
    // Each string takes at least its two-byte length prefix. Check before
    // allocating so a crafted header cannot trigger an OOM abort.
    let min_string_bytes = string_count.checked_mul(2);
    if min_string_bytes.is_none_or(|n| n > r.remaining()) {
        return Err(TableError::Truncated {
            expected: min_string_bytes
                .and_then(|n| r.at.checked_add(n))
                .unwrap_or(usize::MAX),
            found: bytes.len(),
        });
    }
    let mut strings = Vec::with_capacity(string_count);
    for _ in 0..string_count {
        let len = r.u16()? as usize;
        let raw = r.take(len)?;
        strings.push(String::from_utf8_lossy(raw).into_owned());
    }

    let prefix_count = r.u32()? as usize;
    let min_record_bytes = prefix_count.checked_mul(RECORD_LEN);
    if min_record_bytes.is_none_or(|n| n > r.remaining()) {
        return Err(TableError::Truncated {
            expected: min_record_bytes
                .and_then(|n| r.at.checked_add(n))
                .unwrap_or(usize::MAX),
            found: bytes.len(),
        });
    }
    let string_len = strings.len();
    let mut builder = NetMapBuilder::from_strings(strings);
    for _ in 0..prefix_count {
        let record = r.take(RECORD_LEN)?;
        let provider = provider_from_code(record[0]).ok_or(TableError::BadProvider(record[0]))?;
        let prefix_len = record[1];
        let is_v6 = record[2] != 0;
        let region_id = u32::from_le_bytes([record[4], record[5], record[6], record[7]]);
        let service_id = u32::from_le_bytes([record[8], record[9], record[10], record[11]]);
        let mut network = [0u8; 16];
        network.copy_from_slice(&record[12..28]);

        let addr = if is_v6 {
            IpAddr::V6(std::net::Ipv6Addr::from(network))
        } else {
            let bits = u128::from_be_bytes(network);
            IpAddr::V4(std::net::Ipv4Addr::from(bits as u32))
        };
        let prefix = Prefix::new(addr, prefix_len)
            .ok_or_else(|| TableError::BadPrefix(format!("{addr}/{prefix_len}")))?;

        if region_id as usize >= string_len {
            return Err(TableError::BadStringRef(region_id));
        }
        let service = if service_id == NO_SERVICE {
            None
        } else if service_id as usize >= string_len {
            return Err(TableError::BadStringRef(service_id));
        } else {
            Some(service_id)
        };

        builder.insert_ids(prefix, provider, region_id, service);
    }

    Ok(builder.build())
}

fn intern(
    strings: &mut Vec<String>,
    ids: &mut std::collections::HashMap<String, u32>,
    s: &str,
) -> u32 {
    if let Some(&id) = ids.get(s) {
        return id;
    }
    let id = u32::try_from(strings.len()).expect("fewer than 4B distinct names");
    strings.push(s.to_owned());
    ids.insert(s.to_owned(), id);
    id
}

const fn provider_code(p: Provider) -> u8 {
    match p {
        Provider::Aws => 1,
        Provider::Gcp => 2,
        Provider::Azure => 3,
    }
}

const fn provider_from_code(code: u8) -> Option<Provider> {
    match code {
        1 => Some(Provider::Aws),
        2 => Some(Provider::Gcp),
        3 => Some(Provider::Azure),
        _ => None,
    }
}

/// A cursor that refuses to read past the end.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len() - self.at
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], TableError> {
        let end = self.at.checked_add(n).ok_or(TableError::Truncated {
            expected: usize::MAX,
            found: self.bytes.len(),
        })?;
        if end > self.bytes.len() {
            return Err(TableError::Truncated {
                expected: end,
                found: self.bytes.len(),
            });
        }
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16, TableError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, TableError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(prefix: &str, provider: Provider, region: &str, service: Option<&str>) -> Row {
        Row {
            prefix: prefix.parse().unwrap(),
            provider,
            region: region.into(),
            service: service.map(str::to_owned),
        }
    }

    fn sample() -> Vec<Row> {
        vec![
            row("52.216.0.0/15", Provider::Aws, "us-east-1", Some("S3")),
            row("52.0.0.0/8", Provider::Aws, "us-east-1", Some("AMAZON")),
            row("2600:1f18::/32", Provider::Aws, "eu-west-1", Some("S3")),
            row("34.0.0.0/8", Provider::Gcp, "us-central1", None),
            row(
                "20.0.0.0/8",
                Provider::Azure,
                "westeurope",
                Some("AzureCloud"),
            ),
        ]
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_table_survives_a_round_trip() {
        let map = decode(&encode(&sample())).unwrap();
        assert_eq!(map.len(), 5);

        let d = map.lookup(ip("52.217.1.1")).unwrap();
        assert_eq!(d.provider, Provider::Aws);
        assert_eq!(d.region, "us-east-1");
        assert_eq!(d.service, Some("S3"));
    }

    #[test]
    fn longest_prefix_match_survives_a_round_trip() {
        let map = decode(&encode(&sample())).unwrap();
        assert_eq!(map.lookup(ip("52.217.1.1")).unwrap().service, Some("S3"));
        assert_eq!(map.lookup(ip("52.1.1.1")).unwrap().service, Some("AMAZON"));
    }

    #[test]
    fn an_ipv6_prefix_survives_a_round_trip() {
        let map = decode(&encode(&sample())).unwrap();
        let d = map.lookup(ip("2600:1f18:dead::1")).unwrap();
        assert_eq!(d.region, "eu-west-1");
    }

    #[test]
    fn a_prefix_with_no_service_tag_survives_a_round_trip() {
        let map = decode(&encode(&sample())).unwrap();
        assert_eq!(map.lookup(ip("34.1.1.1")).unwrap().service, None);
    }

    #[test]
    fn every_provider_survives_a_round_trip() {
        let map = decode(&encode(&sample())).unwrap();
        assert_eq!(map.lookup(ip("34.1.1.1")).unwrap().provider, Provider::Gcp);
        assert_eq!(
            map.lookup(ip("20.1.1.1")).unwrap().provider,
            Provider::Azure
        );
    }

    #[test]
    fn strings_are_interned_so_the_table_stays_small() {
        // Many prefixes sharing a region must not store the region many times.
        let rows: Vec<Row> = (0..200u8)
            .map(|i| {
                row(
                    &format!("10.{i}.0.0/16"),
                    Provider::Aws,
                    "us-east-1",
                    Some("EC2"),
                )
            })
            .collect();
        let encoded = encode(&rows);
        // Header, two strings, then one fixed record each.
        assert!(
            encoded.len() < 200 * RECORD_LEN + 100,
            "{} bytes is too many",
            encoded.len()
        );
        assert_eq!(decode(&encoded).unwrap().interned_strings(), 2);
    }

    #[test]
    fn an_empty_table_decodes_to_an_empty_map() {
        let map = decode(&encode(&[])).unwrap();
        assert!(map.is_empty());
        assert!(map.lookup(ip("52.217.1.1")).is_none());
    }

    #[test]
    fn a_file_that_is_not_a_range_table_is_refused() {
        assert_eq!(
            decode(b"not a table at all").unwrap_err(),
            TableError::BadMagic
        );
    }

    #[test]
    fn a_table_from_a_future_format_is_refused_by_version() {
        let mut bytes = encode(&sample());
        bytes[4..6].copy_from_slice(&(FORMAT_VERSION + 1).to_le_bytes());
        assert_eq!(
            decode(&bytes).unwrap_err(),
            TableError::Version {
                found: FORMAT_VERSION + 1,
                expected: FORMAT_VERSION
            }
        );
    }

    #[test]
    fn a_truncated_table_is_refused_rather_than_read_as_short() {
        // Reading a truncated table as a short one would silently resolve real
        // cloud addresses as "internet" and price them at the wrong rate.
        let full = encode(&sample());
        for cut in [0, 4, 8, 20, full.len() - 1, full.len() - RECORD_LEN / 2] {
            assert!(
                matches!(
                    decode(&full[..cut]),
                    Err(TableError::Truncated { .. } | TableError::BadMagic)
                ),
                "a table cut to {cut} bytes was accepted"
            );
        }
    }

    #[test]
    fn a_table_referring_to_a_missing_string_is_refused() {
        let mut bytes = encode(&sample());
        // Point the first record's region id past the end of the string table.
        let records_start = bytes.len() - sample().len() * RECORD_LEN;
        bytes[records_start + 4..records_start + 8].copy_from_slice(&9999u32.to_le_bytes());
        assert_eq!(decode(&bytes).unwrap_err(), TableError::BadStringRef(9999));
    }

    #[test]
    fn a_table_naming_an_unknown_provider_is_refused() {
        let mut bytes = encode(&sample());
        let records_start = bytes.len() - sample().len() * RECORD_LEN;
        bytes[records_start] = 99;
        assert_eq!(decode(&bytes).unwrap_err(), TableError::BadProvider(99));
    }

    #[test]
    fn a_table_with_an_impossible_prefix_length_is_refused() {
        let mut bytes = encode(&sample());
        let records_start = bytes.len() - sample().len() * RECORD_LEN;
        bytes[records_start + 1] = 33; // /33 on an IPv4 prefix
        assert!(matches!(decode(&bytes), Err(TableError::BadPrefix(_))));
    }

    #[test]
    fn a_table_claiming_billions_of_strings_is_refused_before_allocating() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MAGIC);
        bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(decode(&bytes), Err(TableError::Truncated { .. })));
    }
}
