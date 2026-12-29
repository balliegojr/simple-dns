use simple_dns::rdata::*;
use simple_dns::Name;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

#[test]
fn svcb_bind9_compatible() {
    let text = r#"3 svc4.example.net. alpn="bar" port=8004 ech=AAPTTTQ= key667="hello\210qoo""#;

    let rdata = SVCB::new(3, Name::new_unchecked("svc4.example.net"))
        .with_param(SVCParam::Alpn(vec!["bar".try_into().unwrap()]))
        .with_param(SVCParam::Port(8004))
        .with_param(SVCParam::Unknown(
            667,
            (&[0x68, 0x65, 0x6c, 0x6c, 0x6f, 0xd2, 0x71, 0x6f, 0x6f]).into(),
        ))
        .with_param(SVCParam::EchConfigList((&[0, 3, 211, 77, 52]).into()));

    check_bind9!(SVCB, rdata, text);
}

#[test]
fn svcb_mandatory_and_alpn_bind9_compatible() {
    let text = r#"1 . mandatory=alpn,port alpn="h2" no-default-alpn port=443"#;

    let rdata = SVCB::new(1, Name::new_unchecked(""))
        .with_param(SVCParam::Mandatory([1, 3].into()))
        .with_param(SVCParam::Alpn(vec!["h2".try_into().unwrap()]))
        .with_param(SVCParam::NoDefaultAlpn)
        .with_param(SVCParam::Port(443));

    check_bind9!(SVCB, rdata, text);
}

#[test]
fn svcb_address_hints_bind9_compatible() {
    let text = "1 . ipv4hint=192.0.2.1,192.0.2.2 ipv6hint=2001:db8::1";

    let rdata = SVCB::new(1, Name::new_unchecked(""))
        .with_param(SVCParam::Ipv4Hint(vec![
            Ipv4Addr::new(192, 0, 2, 1).into(),
            Ipv4Addr::new(192, 0, 2, 2).into(),
        ]))
        .with_param(SVCParam::Ipv6Hint(vec!["2001:db8::1"
            .parse::<Ipv6Addr>()
            .unwrap()
            .into()]));

    check_bind9!(SVCB, rdata, text);
}

#[test]
fn svcb_alias_mode_bind9_compatible() {
    let text = "0 svc.example.net.";
    let rdata = SVCB::new(0, Name::new_unchecked("svc.example.net"));

    check_bind9!(SVCB, rdata, text);
}

#[test]
fn svcb_escaped_alpn_bind9_compatible() {
    let text = r#"16 foo.example.org. alpn="f\\\\oo\\,bar,h2""#;
    let rdata =
        SVCB::new(16, Name::new_unchecked("foo.example.org")).with_param(SVCParam::Alpn(vec![
            r"f\oo,bar".try_into().unwrap(),
            "h2".try_into().unwrap(),
        ]));
    check_bind9!(SVCB, rdata, text);
}

#[test]
fn svcb_key_without_value_bind9_compatible() {
    let text = r#"65535 . port=0 key65280"#;
    let rdata = SVCB::new(65535, Name::new_unchecked(""))
        .with_param(SVCParam::Port(0))
        .with_param(SVCParam::Unknown(65280, (&[]).into()));
    check_bind9!(SVCB, rdata, text);
}
