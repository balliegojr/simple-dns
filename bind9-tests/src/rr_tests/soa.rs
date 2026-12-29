use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn soa_bind9_compatible() {
    let text = "a.test. hostmaster.null. 1613723740 900 300 604800 900";
    let rdata = SOA {
        mname: Name::new_unchecked("a.test"),
        rname: Name::new_unchecked("hostmaster.null"),
        serial: 1613723740,
        refresh: 900,
        retry: 300,
        expire: 604800,
        minimum: 900,
    };

    check_bind9!(SOA, rdata, text);
}

#[test]
fn soa_max_values_bind9_compatible() {
    let text = ". . 4294967295 4294967295 4294967295 4294967295 4294967295";
    let rdata = SOA {
        mname: Name::new_unchecked(""),
        rname: Name::new_unchecked(""),
        serial: u32::MAX,
        refresh: -1,
        retry: -1,
        expire: -1,
        minimum: u32::MAX,
    };
    check_bind9!(SOA, rdata, text);
}
