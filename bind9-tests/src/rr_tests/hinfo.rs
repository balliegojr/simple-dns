use simple_dns::rdata::*;

#[test]
fn hinfo_bind9_compatible() {
    let text = r#""Generic PC clone" "NetBSD-1.4""#;
    let rdata = HINFO {
        cpu: "Generic PC clone".try_into().unwrap(),
        os: "NetBSD-1.4".try_into().unwrap(),
    };

    check_bind9!(HINFO, rdata, &text);
}

#[test]
fn hinfo_empty_strings_bind9_compatible() {
    let text = r#""" """#;
    let rdata = HINFO {
        cpu: "".try_into().unwrap(),
        os: "".try_into().unwrap(),
    };
    check_bind9!(HINFO, rdata, text);
}
