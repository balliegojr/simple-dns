use simple_dns::rdata::*;

#[test]
fn l32_bind9_compatible() {
    let text = "10 10.1.2.0";
    let rdata = L32 {
        preference: 10,
        locator: 0x0a01_0200,
    };

    check_bind9!(L32, rdata, text);
}

#[test]
fn l32_max_values_bind9_compatible() {
    let text = "65535 255.255.255.255";
    let rdata = L32 {
        preference: 65535,
        locator: u32::MAX,
    };
    check_bind9!(L32, rdata, text);
}
