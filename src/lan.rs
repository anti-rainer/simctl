//! Local-network only access guard.
//!
//! This console controls SMS, IMS, AT commands and the cellular modem, so it is
//! intentionally restricted to loopback, RFC1918, link-local and ULA addresses.
//! A public client must never reach these APIs even if a port were forwarded.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_lan_v4(v4),
        IpAddr::V6(v6) => is_lan_v6(v6),
    }
}

fn is_lan_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || (octets[0] == 100 && (64..128).contains(&octets[1]))
}

fn is_lan_v6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    let segments = ip.segments();
    // fc00::/7 unique local, fe80::/10 link-local, ff00::/8 multicast.
    (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] & 0xff00) == 0xff00
        || ip.to_ipv4_mapped().map(is_lan_v4).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_lan_and_loopback_are_accepted() {
        for ok in [
            "127.0.0.1",
            "192.168.0.2",
            "10.1.2.3",
            "172.16.0.1",
            "169.254.1.1",
            "100.64.1.2",
            "::1",
            "fe80::1",
            "fd12::1",
            "::ffff:192.168.0.5",
        ] {
            assert!(is_lan_ip(ok.parse().unwrap()), "{ok} should be LAN");
        }
        for no in [
            "1.1.1.1",
            "8.8.8.8",
            "104.194.70.123",
            "2606:4700:4700::1111",
        ] {
            assert!(!is_lan_ip(no.parse().unwrap()), "{no} must be rejected");
        }
    }
}
