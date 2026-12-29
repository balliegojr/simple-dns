use simple_dns::rdata::*;
use std::net::Ipv6Addr;

#[test]
fn apl_bind9_compatible() {
    let text = "1:192.168.32.0/21 !1:192.168.38.0/28 2:8000::/1";
    let rdata = APL {
        items: vec![
            APLItem {
                address_family: 1,
                prefix: 21,
                negation: false,
                address: (&[192, 168, 32]).into(),
            },
            APLItem {
                address_family: 1,
                prefix: 28,
                negation: true,
                address: (&[192, 168, 38]).into(),
            },
            APLItem {
                address_family: 2,
                prefix: 1,
                negation: false,
                address: (&[0x80]).into(),
            },
        ],
    };

    check_bind9!(APL, rdata, text);
}

#[test]
fn apl_empty_list_bind9_compatible() {
    let text = "";
    let rdata = APL { items: vec![] };
    check_bind9!(APL, rdata, text);
}

#[test]
fn apl_prefix_limits_bind9_compatible() {
    let text = "1:0.0.0.0/0 2:::/0 1:255.255.255.255/32 2:2001:db8::1/128";
    let rdata = APL {
        items: vec![
            APLItem {
                address_family: 1,
                prefix: 0,
                negation: false,
                address: (&[]).into(),
            },
            APLItem {
                address_family: 2,
                prefix: 0,
                negation: false,
                address: (&[]).into(),
            },
            APLItem {
                address_family: 1,
                prefix: 32,
                negation: false,
                address: (&[255; 4]).into(),
            },
            APLItem {
                address_family: 2,
                prefix: 128,
                negation: false,
                address: "2001:db8::1"
                    .parse::<Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .to_vec()
                    .into(),
            },
        ],
    };
    check_bind9!(APL, rdata, text);
}
