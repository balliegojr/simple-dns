use simple_dns::rdata::*;
use std::net::Ipv6Addr;

#[test]
fn aaaa_bind9_compatible() {
    let text = "fd92:7065:b8e:ffff::5";
    let rdata = AAAA {
        address: text.parse::<Ipv6Addr>().unwrap().into(),
    };

    check_bind9!(AAAA, rdata, text);
}

#[test]
fn aaaa_unspecified_address_bind9_compatible() {
    let text = "::";
    let rdata = AAAA {
        address: "::".parse::<Ipv6Addr>().unwrap().into(),
    };
    check_bind9!(AAAA, rdata, text);
}

#[test]
fn aaaa_ipv4_mapped_address_bind9_compatible() {
    let text = "::ffff:192.0.2.1";
    let rdata = AAAA {
        address: "::ffff:192.0.2.1".parse::<Ipv6Addr>().unwrap().into(),
    };
    check_bind9!(AAAA, rdata, text);
}

#[test]
fn aaaa_all_ones_address_bind9_compatible() {
    let text = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    let rdata = AAAA {
        address: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
            .parse::<Ipv6Addr>()
            .unwrap()
            .into(),
    };
    check_bind9!(AAAA, rdata, text);
}
