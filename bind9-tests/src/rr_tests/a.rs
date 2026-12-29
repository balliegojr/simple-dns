use simple_dns::rdata::*;
use std::net::Ipv4Addr;

#[test]
fn a_bind9_compatible() {
    let text = "127.0.0.1";
    let rdata = A {
        address: std::net::Ipv4Addr::new(127, 0, 0, 1).into(),
    };

    check_bind9!(A, rdata, &text);
}

#[test]
fn a_unspecified_address_bind9_compatible() {
    let text = "0.0.0.0";
    let rdata = A {
        address: Ipv4Addr::new(0, 0, 0, 0).into(),
    };
    check_bind9!(A, rdata, text);
}

#[test]
fn a_broadcast_address_bind9_compatible() {
    let text = "255.255.255.255";
    let rdata = A {
        address: Ipv4Addr::new(255, 255, 255, 255).into(),
    };
    check_bind9!(A, rdata, text);
}
