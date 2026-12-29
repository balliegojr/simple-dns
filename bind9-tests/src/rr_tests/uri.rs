use simple_dns::rdata::*;

#[test]
fn uri_bind9_compatible() {
    let text = r#"10 1 "https://www.isc.org/""#;
    let rdata = URI {
        priority: 10,
        weight: 1,
        target: (&b"https://www.isc.org/"[..]).into(),
    };

    check_bind9!(URI, rdata, text);
}

#[test]
fn uri_max_values_bind9_compatible() {
    let text = r#"65535 65535 "a b\"c""#;
    let rdata = URI {
        priority: 65535,
        weight: 65535,
        target: (&b"a b\"c"[..]).into(),
    };
    check_bind9!(URI, rdata, text);
}
