use simple_dns::rdata::*;

#[test]
fn eui64_bind9_compatible() {
    let text = "01-23-45-67-89-ab-cd-ef";
    let rdata = EUI64 {
        address: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
    };
    check_bind9!(EUI64, rdata, &text);
}

#[test]
fn eui64_max_value_bind9_compatible() {
    let text = "ff-ff-ff-ff-ff-ff-ff-ff";
    let rdata = EUI64 { address: [0xff; 8] };
    check_bind9!(EUI64, rdata, text);
}
