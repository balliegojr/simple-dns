use simple_dns::rdata::*;

#[test]
fn eui48_bind9_compatible() {
    let text = "01-23-45-67-89-ab";
    let rdata = EUI48 {
        address: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab],
    };
    check_bind9!(EUI48, rdata, &text);
}

#[test]
fn eui48_leading_zeros_bind9_compatible() {
    let text = "00-00-00-00-00-0f";
    let rdata = EUI48 {
        address: [0, 0, 0, 0, 0, 0x0f],
    };
    check_bind9!(EUI48, rdata, text);
}
