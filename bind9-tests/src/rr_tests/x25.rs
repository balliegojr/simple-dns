use simple_dns::rdata::*;

#[test]
fn x25_bind9_compatible() {
    let text = r#""311061700956""#;
    let rdata = X25("311061700956".try_into().unwrap());
    check_bind9!(X25, rdata, text);
}

#[test]
fn x25_shortest_address_bind9_compatible() {
    let text = r#""0000""#;
    let rdata = X25("0000".try_into().unwrap());
    check_bind9!(X25, rdata, text);
}
