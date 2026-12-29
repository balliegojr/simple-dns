use std::net::Ipv4Addr;

use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn amtrelay_bind9_compatible() {
    let cases = [
        ("0 0 0 .", 0, false, Gateway::None),
        (
            "10 0 1 203.0.113.15",
            10,
            false,
            Gateway::IPv4(Ipv4Addr::new(203, 0, 113, 15)),
        ),
        (
            "10 1 2 2001:db8::15",
            10,
            true,
            Gateway::IPv6("2001:db8::15".parse().unwrap()),
        ),
        (
            "128 1 3 amtrelays.example.com.",
            128,
            true,
            Gateway::Domain(Name::new_unchecked("amtrelays.example.com")),
        ),
    ];

    for (text, precedence, discovery_optional, relay) in cases {
        let rdata = AMTRELAY {
            precedence,
            discovery_optional,
            relay,
        };
        check_bind9!(AMTRELAY, rdata, text);
    }
}
