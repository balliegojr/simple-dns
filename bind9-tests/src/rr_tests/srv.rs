use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn srv_bind9_compatible() {
    let text = "65535 65535 65535 old-slow-box.";
    let rdata = SRV {
        priority: 65535,
        weight: 65535,
        port: 65535,
        target: Name::new_unchecked("old-slow-box"),
    };

    check_bind9!(SRV, rdata, text);
}

#[test]
fn srv_service_not_available_bind9_compatible() {
    let text = "0 0 0 .";
    let rdata = SRV {
        priority: 0,
        weight: 0,
        port: 0,
        target: Name::new_unchecked(""),
    };
    check_bind9!(SRV, rdata, text);
}
