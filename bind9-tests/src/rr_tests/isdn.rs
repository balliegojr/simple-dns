use simple_dns::rdata::*;

#[test]
fn isdn_bind9_compatible() {
    let text = r#""isdn-address" "subaddress""#;
    let rdata = ISDN {
        address: "isdn-address".try_into().unwrap(),
        sa: Some("subaddress".try_into().unwrap()),
    };
    check_bind9!(ISDN, rdata, &text);
}

#[test]
fn isdn_without_subaddress_bind9_compatible() {
    let text = r#""150862028003217""#;
    let rdata = ISDN {
        address: "150862028003217".try_into().unwrap(),
        sa: None,
    };
    check_bind9!(ISDN, rdata, text);
}
