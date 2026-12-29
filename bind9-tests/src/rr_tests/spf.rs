use simple_dns::rdata::*;

#[test]
fn spf_bind9_compatible() {
    let text = r#""v=spf1 -all""#;
    let rdata: SPF = TXT::new().with_string("v=spf1 -all").unwrap().into();

    check_bind9!(SPF, rdata, text);
}
