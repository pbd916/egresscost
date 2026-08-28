//! CIDR prefixes.

use std::net::IpAddr;

/// An IPv4 or IPv6 CIDR prefix, stored with its host bits cleared so that two
/// spellings of the same network compare equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Prefix {
    network: u128,
    len: u8,
    is_v6: bool,
}

/// Reason a string could not be read as a CIDR prefix.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ParsePrefixError {
    #[error("missing '/' in CIDR prefix {0:?}")]
    MissingSlash(String),
    #[error("invalid IP address in CIDR prefix {0:?}")]
    BadAddress(String),
    #[error("invalid prefix length in CIDR prefix {0:?}")]
    BadLength(String),
    #[error("prefix length {len} is too long for an {family} address")]
    LengthTooLong { len: u8, family: &'static str },
}

const fn width(is_v6: bool) -> u8 {
    if is_v6 {
        128
    } else {
        32
    }
}

fn bits_of(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(a) => u128::from(u32::from(a)),
        IpAddr::V6(a) => u128::from(a),
    }
}

const fn mask_for(len: u8, is_v6: bool) -> u128 {
    let w = width(is_v6);
    if len == 0 {
        0
    } else {
        u128::MAX << (w - len)
    }
}

impl Prefix {
    /// Builds a prefix, clearing any host bits. Returns `None` if `len` exceeds
    /// the width of the address family.
    #[must_use]
    pub fn new(addr: IpAddr, len: u8) -> Option<Self> {
        let is_v6 = addr.is_ipv6();
        if len > width(is_v6) {
            return None;
        }
        Some(Self {
            network: bits_of(addr) & mask_for(len, is_v6),
            len,
            is_v6,
        })
    }

    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.len
    }

    #[must_use]
    pub const fn is_ipv6(&self) -> bool {
        self.is_v6
    }

    /// Network address with host bits cleared, widened to 128 bits.
    #[must_use]
    pub const fn network_bits(&self) -> u128 {
        self.network
    }

    #[must_use]
    pub fn contains(&self, addr: IpAddr) -> bool {
        addr.is_ipv6() == self.is_v6
            && bits_of(addr) & mask_for(self.len, self.is_v6) == self.network
    }
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_v6 {
            write!(f, "{}/{}", std::net::Ipv6Addr::from(self.network), self.len)
        } else {
            write!(
                f,
                "{}/{}",
                std::net::Ipv4Addr::from(self.network as u32),
                self.len
            )
        }
    }
}

impl std::str::FromStr for Prefix {
    type Err = ParsePrefixError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, len) = s
            .split_once('/')
            .ok_or_else(|| ParsePrefixError::MissingSlash(s.to_owned()))?;
        let addr: IpAddr = addr
            .parse()
            .map_err(|_| ParsePrefixError::BadAddress(s.to_owned()))?;
        let len: u8 = len
            .parse()
            .map_err(|_| ParsePrefixError::BadLength(s.to_owned()))?;
        Self::new(addr, len).ok_or(ParsePrefixError::LengthTooLong {
            len,
            family: if addr.is_ipv6() { "IPv6" } else { "IPv4" },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().expect("valid prefix")
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("valid address")
    }

    #[test]
    fn parses_an_ipv4_cidr() {
        let prefix = p("52.216.0.0/15");
        assert_eq!(prefix.prefix_len(), 15);
    }

    #[test]
    fn contains_addresses_inside_the_prefix() {
        assert!(p("52.216.0.0/15").contains(ip("52.217.1.1")));
    }

    #[test]
    fn excludes_addresses_outside_the_prefix() {
        assert!(!p("52.216.0.0/15").contains(ip("52.218.1.1")));
    }

    #[test]
    fn a_default_route_contains_every_address_of_its_family() {
        assert!(p("0.0.0.0/0").contains(ip("203.0.113.9")));
        assert!(!p("0.0.0.0/0").contains(ip("2600::1")));
    }

    #[test]
    fn a_host_route_contains_only_itself() {
        assert!(p("203.0.113.9/32").contains(ip("203.0.113.9")));
        assert!(!p("203.0.113.9/32").contains(ip("203.0.113.10")));
    }

    #[test]
    fn parses_an_ipv6_cidr() {
        assert!(p("2600:1f18::/32").contains(ip("2600:1f18:dead:beef::1")));
    }

    #[test]
    fn v4_and_v6_prefixes_never_match_the_other_family() {
        assert!(!p("2600:1f18::/32").contains(ip("52.217.1.1")));
    }

    #[test]
    fn normalises_a_prefix_whose_host_bits_are_set() {
        // 52.216.1.1/15 describes the same network as 52.216.0.0/15.
        assert_eq!(p("52.216.1.1/15"), p("52.216.0.0/15"));
    }

    #[test]
    fn rejects_a_prefix_length_beyond_the_address_family() {
        assert_eq!(
            "10.0.0.0/33".parse::<Prefix>(),
            Err(ParsePrefixError::LengthTooLong {
                len: 33,
                family: "IPv4"
            })
        );
    }

    #[test]
    fn rejects_malformed_input() {
        assert!("10.0.0.0".parse::<Prefix>().is_err());
        assert!("not-an-ip/24".parse::<Prefix>().is_err());
        assert!("10.0.0.0/xx".parse::<Prefix>().is_err());
    }
}
