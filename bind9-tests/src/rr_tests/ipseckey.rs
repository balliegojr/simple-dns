use super::base64;
use base64::prelude::*;
use simple_dns::rdata::*;
use simple_dns::Name;
use std::borrow::Cow;
use std::net::Ipv4Addr;

#[test]
fn ipseckey_bind9_compatible() {
    let text = "10 3 2 mygateway.example.com. AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==";
    let rdata = IPSECKEY {
        precedence: 10,
        algorithm: 2,
        gateway: Gateway::Domain(Name::new_unchecked("mygateway.example.com")),
        public_key: Cow::Owned(
            BASE64_STANDARD
                .decode("AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==")
                .unwrap(),
        ),
    };

    check_bind9!(IPSECKEY, rdata, &text);
}

#[test]
fn ipseckey_without_gateway_bind9_compatible() {
    let text = "10 0 2 . AQNRU3mG7TVT";
    let rdata = IPSECKEY {
        precedence: 10,
        algorithm: 2,
        gateway: Gateway::None,
        public_key: base64("AQNRU3mG7TVT"),
    };
    check_bind9!(IPSECKEY, rdata, text);
}

#[test]
fn ipseckey_ipv4_gateway_bind9_compatible() {
    let text = "10 1 2 192.0.2.38 AQNRU3mG7TVT";
    let rdata = IPSECKEY {
        precedence: 10,
        algorithm: 2,
        gateway: Gateway::IPv4(Ipv4Addr::new(192, 0, 2, 38)),
        public_key: base64("AQNRU3mG7TVT"),
    };
    check_bind9!(IPSECKEY, rdata, text);
}

#[test]
fn ipseckey_ipv6_gateway_bind9_compatible() {
    let text = "10 2 2 2001:db8::8002 AQNRU3mG7TVT";
    let rdata = IPSECKEY {
        precedence: 10,
        algorithm: 2,
        gateway: Gateway::IPv6("2001:db8::8002".parse().unwrap()),
        public_key: base64("AQNRU3mG7TVT"),
    };
    check_bind9!(IPSECKEY, rdata, text);
}
