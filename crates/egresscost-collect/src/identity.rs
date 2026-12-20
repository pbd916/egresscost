//! Working out which cloud, region and zone this host is in.
//!
//! Egress price depends on the *source* region, so a wrong answer here scales
//! every figure on screen. When detection fails the tool says the identity is
//! unknown rather than defaulting to a popular region and quietly pricing
//! everything at that rate.
//!
//! The metadata services are plain HTTP on a link-local address, so this speaks
//! HTTP directly rather than pulling in a client library: fewer dependencies to
//! audit, and no TLS stack for a request that never leaves the host.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

use egresscost_netmap::Provider;
use egresscost_pricing::HostIdentity;

/// How long any single metadata request may take. Short on purpose: on a host
/// that is not in a cloud, every one of these fails, and the user is waiting.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(200);

/// The link-local metadata address, shared by all three providers.
const METADATA_ADDR: &str = "169.254.169.254:80";

/// Detection result, with enough detail to explain itself in the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub identity: HostIdentity,
    /// The address the provider maps onto this instance, when it has one.
    /// Its traffic to the internet then needs no NAT Gateway.
    pub public_ip: Option<IpAddr>,
    /// How it was found, or why it was not.
    pub source: String,
}

impl Detection {
    #[must_use]
    pub fn unknown(reason: impl Into<String>) -> Self {
        Self {
            identity: HostIdentity::default(),
            public_ip: None,
            source: reason.into(),
        }
    }

    #[must_use]
    pub fn is_known(&self) -> bool {
        self.identity.provider.is_some() && self.identity.region.is_some()
    }
}

/// Whether a region or zone name from the metadata service looks like one:
/// lowercase letters, digits and hyphens. Whoever answers that address off a
/// cloud could otherwise put escape sequences into what the tool prints.
fn is_place_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Strips the zone suffix from an AWS availability zone.
///
/// `us-east-1a` is in region `us-east-1`. Local and wavelength zones carry
/// longer suffixes, so this trims trailing lowercase letters only after the
/// last digit, leaving `us-east-1` from `us-east-1a` without mangling
/// `us-east-1-bos-1a`.
#[must_use]
pub fn aws_region_from_az(az: &str) -> Option<String> {
    if !is_place_name(az) {
        return None;
    }
    let last_digit = az.rfind(|c: char| c.is_ascii_digit())?;
    let tail = &az[last_digit + 1..];
    if tail.is_empty() || !tail.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    Some(az[..=last_digit].to_owned())
}

/// GCP reports `projects/123456/zones/us-central1-a`. The region is the zone
/// with its final `-<letter>` suffix removed.
#[must_use]
pub fn gcp_zone_and_region(response: &str) -> Option<(String, String)> {
    let zone = response.trim().rsplit('/').next()?.trim();
    if !is_place_name(zone) {
        return None;
    }
    let region = zone.rsplit_once('-').map(|(head, _)| head.to_owned())?;
    Some((zone.to_owned(), region))
}

/// Pulls `location` and `zone` out of an Azure instance-metadata document
/// without a JSON dependency beyond the one already present.
#[must_use]
pub fn azure_location_and_zone(body: &str) -> Option<(String, Option<String>)> {
    let doc: serde_json::Value = serde_json::from_str(body).ok()?;
    let compute = doc.get("compute")?;
    let location = compute.get("location")?.as_str()?.to_owned();
    if !is_place_name(&location) {
        return None;
    }
    let zone = compute
        .get("zone")
        .and_then(serde_json::Value::as_str)
        .filter(|z| is_place_name(z))
        .map(|z| format!("{location}-{z}"));

    Some((location, zone))
}

/// A minimal `HTTP/1.0` request. Returns the body of a `200` response.
pub fn http_get(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    timeout: Duration,
) -> Result<String, std::io::Error> {
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut request = format!("{method} {path} HTTP/1.0\r\nHost: {addr}\r\n");
    for (name, value) in headers {
        use std::fmt::Write as _;
        let _ = write!(request, "{name}: {value}\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes())?;
    stream.flush()?;

    // Bounded in size and in time: a metadata document is kilobytes, and a
    // hostile or broken server could otherwise exhaust memory, or send a byte
    // just inside each read timeout and hold startup for hours.
    let deadline = std::time::Instant::now() + timeout;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    while raw.len() < 64 * 1024 {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the metadata service answered too slowly",
            ));
        }
        stream.set_read_timeout(Some(left))?;
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    raw.truncate(64 * 1024);
    let text = String::from_utf8_lossy(&raw).into_owned();

    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "no header break"))?;

    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("");
    if status != "200" {
        return Err(std::io::Error::other(format!(
            "metadata service answered {status}"
        )));
    }
    Ok(body.to_owned())
}

/// Outcome of probing one cloud provider's metadata endpoint.
#[derive(Debug, PartialEq, Eq)]
enum Probe {
    Found(Detection),
    NotThisCloud,
    /// The shared metadata address could not be reached at all, so trying the
    /// remaining providers on the same IP would only burn more timeouts.
    Unreachable,
}

fn is_unreachable(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
    )
}

/// Tries each provider's metadata service in turn.
#[must_use]
pub fn detect(timeout: Duration) -> Detection {
    let Ok(addr) = METADATA_ADDR.parse::<SocketAddr>() else {
        return Detection::unknown("metadata address is not parseable");
    };

    for probe in [detect_aws, detect_gcp, detect_azure] {
        match probe(addr, timeout) {
            Probe::Found(d) => return d,
            Probe::Unreachable => break,
            Probe::NotThisCloud => {}
        }
    }
    Detection::unknown(
        "no cloud metadata service answered; pass --provider and --region to price egress",
    )
}

/// AWS, using `IMDSv2`. A token is required first; `IMDSv1` is not attempted,
/// because hosts configured to require v2 would otherwise answer 401 and be
/// misread as "not AWS".
fn detect_aws(addr: SocketAddr, timeout: Duration) -> Probe {
    let token = match http_get(
        addr,
        "PUT",
        "/latest/api/token",
        &[("X-aws-ec2-metadata-token-ttl-seconds", "60")],
        timeout,
    ) {
        Ok(token) => token,
        Err(err) if is_unreachable(&err) => return Probe::Unreachable,
        Err(_) => return Probe::NotThisCloud,
    };
    let token = token.trim();
    if token.is_empty() || token.bytes().any(|b| b == b'\r' || b == b'\n') {
        return Probe::NotThisCloud;
    }

    let Ok(az) = http_get(
        addr,
        "GET",
        "/latest/meta-data/placement/availability-zone",
        &[("X-aws-ec2-metadata-token", token)],
        timeout,
    ) else {
        return Probe::NotThisCloud;
    };
    let az = az.trim();
    if !is_place_name(az) {
        return Probe::NotThisCloud;
    }

    // Prefer the explicit region endpoint so AWS Local Zones report their
    // parent region, falling back to stripping the zone suffix.
    let region = http_get(
        addr,
        "GET",
        "/latest/meta-data/placement/region",
        &[("X-aws-ec2-metadata-token", token)],
        timeout,
    )
    .ok()
    .map(|r| r.trim().to_owned())
    .filter(|r| is_place_name(r))
    .or_else(|| aws_region_from_az(az));
    let Some(region) = region else {
        return Probe::NotThisCloud;
    };

    // Not found on an instance without one.
    let public_ip = http_get(
        addr,
        "GET",
        "/latest/meta-data/public-ipv4",
        &[("X-aws-ec2-metadata-token", token)],
        timeout,
    )
    .ok()
    .and_then(|ip| ip.trim().parse().ok());

    Probe::Found(Detection {
        identity: HostIdentity {
            provider: Some(Provider::Aws),
            region: Some(region),
            availability_zone: Some(az.to_owned()),
        },
        public_ip,
        source: "AWS IMDSv2".into(),
    })
}

fn detect_gcp(addr: SocketAddr, timeout: Duration) -> Probe {
    let body = match http_get(
        addr,
        "GET",
        "/computeMetadata/v1/instance/zone",
        &[("Metadata-Flavor", "Google")],
        timeout,
    ) {
        Ok(body) => body,
        Err(err) if is_unreachable(&err) => return Probe::Unreachable,
        Err(_) => return Probe::NotThisCloud,
    };
    let Some((zone, region)) = gcp_zone_and_region(&body) else {
        return Probe::NotThisCloud;
    };
    let public_ip = http_get(
        addr,
        "GET",
        "/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip",
        &[("Metadata-Flavor", "Google")],
        timeout,
    )
    .ok()
    .and_then(|ip| ip.trim().parse().ok());

    Probe::Found(Detection {
        identity: HostIdentity {
            provider: Some(Provider::Gcp),
            region: Some(region),
            availability_zone: Some(zone),
        },
        public_ip,
        source: "GCP metadata server".into(),
    })
}

fn detect_azure(addr: SocketAddr, timeout: Duration) -> Probe {
    let body = match http_get(
        addr,
        "GET",
        "/metadata/instance?api-version=2021-02-01",
        &[("Metadata", "true")],
        timeout,
    ) {
        Ok(body) => body,
        Err(err) if is_unreachable(&err) => return Probe::Unreachable,
        Err(_) => return Probe::NotThisCloud,
    };
    let Some((location, zone)) = azure_location_and_zone(&body) else {
        return Probe::NotThisCloud;
    };

    Probe::Found(Detection {
        identity: HostIdentity {
            provider: Some(Provider::Azure),
            region: Some(location),
            availability_zone: zone,
        },
        // Not read: a NAT Gateway on the subnet takes the outbound traffic of
        // a VM even when the VM has a public address of its own.
        public_ip: None,
        source: "Azure IMDS".into(),
    })
}

#[cfg(test)]
mod tests {
    use std::io::BufRead;
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn an_aws_zone_yields_its_region() {
        assert_eq!(
            aws_region_from_az("us-east-1a").as_deref(),
            Some("us-east-1")
        );
        assert_eq!(
            aws_region_from_az("ap-southeast-2c").as_deref(),
            Some("ap-southeast-2")
        );
    }

    #[test]
    fn an_aws_local_zone_keeps_its_full_region() {
        assert_eq!(
            aws_region_from_az("us-east-1-bos-1a").as_deref(),
            Some("us-east-1-bos-1")
        );
    }

    #[test]
    fn something_that_is_not_a_zone_yields_no_region() {
        assert_eq!(
            aws_region_from_az("us-east-1"),
            None,
            "a region is not a zone"
        );
        assert_eq!(aws_region_from_az(""), None);
        assert_eq!(aws_region_from_az("garbage"), None);
    }

    #[test]
    fn a_gcp_zone_path_yields_zone_and_region() {
        assert_eq!(
            gcp_zone_and_region("projects/123456/zones/us-central1-a"),
            Some(("us-central1-a".into(), "us-central1".into()))
        );
    }

    #[test]
    fn a_gcp_response_with_trailing_whitespace_still_parses() {
        assert_eq!(
            gcp_zone_and_region("projects/1/zones/europe-west4-b\n"),
            Some(("europe-west4-b".into(), "europe-west4".into()))
        );
    }

    #[test]
    fn an_azure_document_yields_location_and_zone() {
        let body = r#"{"compute":{"location":"westeurope","zone":"2","vmSize":"D2s"}}"#;
        assert_eq!(
            azure_location_and_zone(body),
            Some(("westeurope".into(), Some("westeurope-2".into())))
        );
    }

    #[test]
    fn an_azure_document_without_a_zone_still_yields_a_location() {
        let body = r#"{"compute":{"location":"westeurope","zone":""}}"#;
        assert_eq!(
            azure_location_and_zone(body),
            Some(("westeurope".into(), None))
        );
    }

    #[test]
    fn a_document_that_is_not_azure_metadata_yields_nothing() {
        assert_eq!(azure_location_and_zone("{}"), None);
        assert_eq!(azure_location_and_zone("not json"), None);
        assert_eq!(azure_location_and_zone(r#"{"compute":{}}"#), None);
    }

    #[test]
    fn a_metadata_answer_with_control_characters_is_not_a_place() {
        assert_eq!(aws_region_from_az("us-east-1\x1b[2Ja"), None);
        assert_eq!(
            gcp_zone_and_region("projects/1/zones/eu\x1b]0;x\x07-b"),
            None
        );
        let body = r#"{"compute":{"location":"west\u001beurope","zone":"1"}}"#;
        assert_eq!(azure_location_and_zone(body), None);
        let body = r#"{"compute":{"location":"westeurope","zone":"\u009b2J"}}"#;
        assert_eq!(
            azure_location_and_zone(body),
            Some(("westeurope".into(), None))
        );
    }

    #[test]
    fn a_server_that_drips_its_answer_is_cut_off_at_the_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // A byte well inside each read timeout, for five times the deadline.
            for _ in 0..20 {
                if stream.write_all(b"H").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let started = std::time::Instant::now();
        assert!(http_get(addr, "GET", "/az", &[], Duration::from_millis(200)).is_err());
        assert!(
            started.elapsed() < Duration::from_millis(700),
            "{:?}",
            started.elapsed()
        );
        server.join().unwrap();
    }

    /// Serves one canned response and reports the request it received.
    fn serve_once(response: &'static str) -> (SocketAddr, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                request.push_str(&line);
            }
            stream.write_all(response.as_bytes()).unwrap();
            request
        });
        (addr, handle)
    }

    #[test]
    fn a_successful_response_yields_its_body() {
        let (addr, server) =
            serve_once("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nus-east-1a");
        let body = http_get(addr, "GET", "/az", &[], Duration::from_secs(2)).unwrap();
        assert_eq!(body, "us-east-1a");
        server.join().unwrap();
    }

    #[test]
    fn headers_reach_the_server() {
        let (addr, server) = serve_once("HTTP/1.0 200 OK\r\n\r\nok");
        http_get(
            addr,
            "PUT",
            "/latest/api/token",
            &[("X-aws-ec2-metadata-token-ttl-seconds", "60")],
            Duration::from_secs(2),
        )
        .unwrap();
        let request = server.join().unwrap();
        assert!(
            request.starts_with("PUT /latest/api/token HTTP/1.0"),
            "{request}"
        );
        assert!(
            request.contains("X-aws-ec2-metadata-token-ttl-seconds: 60"),
            "{request}"
        );
    }

    #[test]
    fn a_non_200_response_is_an_error_not_an_empty_body() {
        // A 401 from a host that requires IMDSv2 must not be read as "no
        // metadata here", which would price everything as unknown-region.
        let (addr, server) = serve_once("HTTP/1.0 401 Unauthorized\r\n\r\n");
        let err = http_get(addr, "GET", "/az", &[], Duration::from_secs(2)).unwrap_err();
        assert!(err.to_string().contains("401"), "{err}");
        server.join().unwrap();
    }

    #[test]
    fn a_response_with_no_header_break_is_an_error() {
        let (addr, server) = serve_once("garbage");
        assert!(http_get(addr, "GET", "/az", &[], Duration::from_secs(2)).is_err());
        server.join().unwrap();
    }

    #[test]
    fn an_unreachable_metadata_service_yields_an_explained_unknown() {
        // The common case when running on a laptop. It must not hang, and it
        // must say what to do about it.
        let detection = detect(Duration::from_millis(50));
        if !detection.is_known() {
            assert!(
                detection.source.contains("--provider"),
                "{}",
                detection.source
            );
        }
    }

    #[test]
    fn an_unreachable_endpoint_stops_probing_the_remaining_clouds() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        assert_eq!(
            detect_aws(addr, Duration::from_millis(200)),
            Probe::Unreachable
        );
    }
}
