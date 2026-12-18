//! Deciding whether egress leaves through a NAT Gateway.
//!
//! An instance whose metadata service gives it a public address of its own
//! needs no NAT Gateway. Otherwise the kernel is asked which source address it
//! would use for traffic to the internet, and a private one means something
//! else translates it. This needs no routing-table parsing and no privileged
//! calls: connecting a UDP socket performs the route lookup without sending a
//! packet.

use std::net::{IpAddr, SocketAddr, UdpSocket};

/// How to decide whether NAT processing applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NatMode {
    /// Infer it from the source address the kernel would use.
    #[default]
    Auto,
    /// Always charge NAT processing on public egress.
    On,
    /// Never charge it.
    Off,
}

/// True when this address implies something is translating our traffic.
#[must_use]
pub fn implies_nat(local: IpAddr) -> bool {
    match local {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_private()
                || a.is_link_local()
                || a.is_loopback()
                // RFC 6598, used for pod networks by several managed
                // Kubernetes offerings.
                || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        // A global unicast v6 address is routed directly; anything else is not
        // a public path.
        IpAddr::V6(a) => a.segments()[0] & 0xe000 != 0x2000,
    }
}

/// The source address the kernel would use to reach `probe`.
///
/// Connecting a UDP socket only performs a route lookup; no packet is sent, so
/// this is safe to call on a host with no outbound connectivity.
#[must_use]
pub fn source_address_for(probe: SocketAddr) -> Option<IpAddr> {
    let bind: SocketAddr = if probe.is_ipv4() {
        "0.0.0.0:0".parse().ok()?
    } else {
        "[::]:0".parse().ok()?
    };
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect(probe).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// Resolves [`NatMode`] into the flag the cost model wants. `public_ip` is the
/// address the metadata service says the provider maps onto this instance.
#[must_use]
pub fn detect_egress_via_nat(mode: NatMode, public_ip: Option<IpAddr>) -> NatDecision {
    match (mode, public_ip) {
        (NatMode::On, _) => NatDecision {
            via_nat: true,
            reason: "forced on by --nat on".into(),
        },
        (NatMode::Off, _) => NatDecision {
            via_nat: false,
            reason: "forced off by --nat off".into(),
        },
        // The interface holds a private address even when the provider maps a
        // public one onto it, so the source address alone would charge NAT on
        // every instance.
        (NatMode::Auto, Some(ip)) => NatDecision {
            via_nat: false,
            reason: format!(
                "the instance has its own public address {ip}, so no NAT Gateway is assumed"
            ),
        },
        (NatMode::Auto, None) => {
            // Documentation address. Nothing is sent to it; it exists only to
            // make the kernel choose a route.
            let probe: SocketAddr = "203.0.113.1:80".parse().expect("literal address");
            match source_address_for(probe) {
                None => NatDecision {
                    via_nat: false,
                    reason: "no route to the internet, so no NAT charge assumed".into(),
                },
                Some(local) if implies_nat(local) => NatDecision {
                    via_nat: true,
                    reason: format!("egress source address {local} is private"),
                },
                Some(local) => NatDecision {
                    via_nat: false,
                    reason: format!("egress source address {local} is public"),
                },
            }
        }
    }
}

/// The decision and why it was made, so the UI can explain a charge nobody
/// asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatDecision {
    pub via_nat: bool,
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_private_source_address_implies_nat() {
        for addr in ["10.0.1.5", "172.16.0.1", "192.168.1.1", "100.64.0.1"] {
            assert!(implies_nat(ip(addr)), "{addr}");
        }
    }

    #[test]
    fn a_public_source_address_does_not_imply_nat() {
        for addr in ["203.0.113.9", "8.8.8.8", "52.217.1.1"] {
            assert!(!implies_nat(ip(addr)), "{addr}");
        }
    }

    #[test]
    fn a_global_unicast_v6_address_does_not_imply_nat() {
        assert!(!implies_nat(ip("2600:1f18::1")));
    }

    #[test]
    fn a_unique_local_v6_address_implies_nat() {
        assert!(implies_nat(ip("fd00::1")));
        assert!(implies_nat(ip("fe80::1")));
    }

    #[test]
    fn forcing_the_mode_skips_detection_and_says_so() {
        let on = detect_egress_via_nat(NatMode::On, None);
        assert!(on.via_nat);
        assert!(on.reason.contains("--nat on"));

        let off = detect_egress_via_nat(NatMode::Off, None);
        assert!(!off.via_nat);
        assert!(off.reason.contains("--nat off"));
    }

    #[test]
    fn an_instance_with_its_own_public_address_is_charged_no_nat() {
        // Its interface still holds a private address, which alone reads as
        // NAT. Forcing NAT on still wins.
        let decision = detect_egress_via_nat(NatMode::Auto, Some(ip("54.1.2.3")));
        assert!(!decision.via_nat);
        assert!(decision.reason.contains("54.1.2.3"), "{}", decision.reason);
        assert!(detect_egress_via_nat(NatMode::On, Some(ip("54.1.2.3"))).via_nat);
    }

    #[test]
    fn automatic_detection_explains_itself() {
        // Whatever this host looks like, the reason must name the address the
        // decision was made from -- an unexplained NAT charge is a bug report.
        let decision = detect_egress_via_nat(NatMode::Auto, None);
        assert!(
            decision.reason.contains("address") || decision.reason.contains("no route"),
            "{}",
            decision.reason
        );
    }

    #[test]
    fn a_route_lookup_sends_nothing_and_yields_a_local_address() {
        let probe: SocketAddr = "203.0.113.1:80".parse().unwrap();
        if let Some(addr) = source_address_for(probe) {
            assert!(!addr.is_unspecified(), "got {addr}");
        }
    }
}
