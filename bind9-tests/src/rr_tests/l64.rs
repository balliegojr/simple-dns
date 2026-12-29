use simple_dns::rdata::*;

#[test]
fn l64_bind9_compatible() {
    let text = "10 2001:db8:1140:1000";
    let rdata = L64 {
        preference: 10,
        locator: 0x2001_0db8_1140_1000,
    };

    check_bind9!(L64, rdata, text);
}

#[test]
fn l64_max_values_bind9_compatible() {
    let text = "65535 ffff:ffff:ffff:ffff";
    let rdata = L64 {
        preference: 65535,
        locator: u64::MAX,
    };
    check_bind9!(L64, rdata, text);
}

#[test]
fn l64_zero_bind9_compatible() {
    let text = "0 0:0:0:0";
    let rdata = L64 {
        preference: 0,
        locator: 0,
    };
    check_bind9!(L64, rdata, text);
}
