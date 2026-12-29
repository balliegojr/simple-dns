use simple_dns::rdata::*;

#[test]
fn resinfo_bind9_compatible() {
    let text = r#""qnamemin" "exterr=15,16,17" "infourl=https://resolver.example.com/guide""#;
    let rdata: RESINFO = TXT::new()
        .with_string("qnamemin")
        .unwrap()
        .with_string("exterr=15,16,17")
        .unwrap()
        .with_string("infourl=https://resolver.example.com/guide")
        .unwrap()
        .into();

    check_bind9!(RESINFO, rdata, text);
}
