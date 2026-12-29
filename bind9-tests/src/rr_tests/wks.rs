use simple_dns::rdata::*;
use std::net::Ipv4Addr;

#[test]
fn wks_bind9_compatible() {
    let text = "10.0.0.1 tcp telnet ftp 0 1 2";
    let rdata = WKS {
        address: Ipv4Addr::new(10, 0, 0, 1).into(),
        protocol: 6,
        bit_map: (&[224, 0, 5]).into(),
    };

    check_bind9!(WKS, rdata, text, "10.0.0.1 6 0 1 2 21 23");
}

#[test]
fn wks_without_ports_bind9_compatible() {
    let text = "10.0.0.1 17";
    let rdata = WKS {
        address: Ipv4Addr::new(10, 0, 0, 1).into(),
        protocol: 17,
        bit_map: (&[]).into(),
    };
    check_bind9!(WKS, rdata, text);
}
