use simple_dns::rdata::*;

#[test]
fn kx_bind9_compatible() {
    let text = "10 kdc.";
    let rdata = KX {
        preference: 10,
        exchanger: "kdc".try_into().unwrap(),
    };
    check_bind9!(KX, rdata, &text);
}
