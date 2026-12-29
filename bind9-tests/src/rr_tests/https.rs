use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn https_bind9_compatible() {
    let text = r#"1 svc.example.net. alpn="h3""#;
    let rdata: HTTPS = SVCB::new(1, Name::new_unchecked("svc.example.net"))
        .with_param(SVCParam::Alpn(vec!["h3".try_into().unwrap()]))
        .into();

    check_bind9!(HTTPS, rdata, text);
}
