use std::borrow::Cow;

use base64::prelude::*;
use simple_dns::rdata::*;

macro_rules! check_bind9 {
    ( $ty:ident, $rdata:expr, $text:expr) => {
        check_bind9!($ty, $rdata, $text, $text);
    };
    ($ty:ident, $rdata:expr, $text:expr, $text_comp:expr) => {
        check_bind9!(
            $ty,
            $rdata,
            $text,
            $text_comp,
            u16::from(simple_dns::CLASS::IN)
        );
    };
    ($ty:ident, $rdata:expr, $text:expr, $text_comp:expr, $class:expr) => {
        let type_code = simple_dns::testing::type_code::<$ty>();
        let bytes = crate::text_to_wire($text, $class, type_code);
        let parsed = simple_dns::testing::parse::<$ty>(&bytes);
        assert_eq!($rdata, parsed, "parsed data differ");

        let parsed_bytes = simple_dns::testing::get_bytes(&parsed);

        let text_rpr = crate::wire_to_text(&parsed_bytes, $class, type_code);
        assert_eq!(*$text_comp, text_rpr, "text representation differ");
    };
}

mod a;
mod aaaa;
mod afsdb;
mod amtrelay;
mod apl;
mod caa;
mod cdnskey;
mod cds;
mod cert;
mod cname;
mod csync;
mod dhcid;
mod dlv;
mod dname;
mod dnskey;
mod ds;
mod eui48;
mod eui64;
mod hinfo;
mod hip;
mod https;
mod ipseckey;
mod isdn;
mod key;
mod kx;
mod l32;
mod l64;
mod loc;
mod lp;
mod mb;
mod md;
mod mf;
mod mg;
mod minfo;
mod mr;
mod mx;
mod naptr;
mod nid;
mod ns;
mod nsap;
mod nsap_ptr;
mod nsec;
mod nsec3;
mod nsec3param;
mod nxt;
mod openpgpkey;
mod ptr;
mod px;
mod resinfo;
mod route_through;
mod rp;
mod rrsig;
mod sig;
mod smimea;
mod soa;
mod spf;
mod srv;
mod sshfp;
mod svcb;
mod tkey;
mod tlsa;
mod tsig;
mod txt;
mod uri;
mod wks;
mod x25;
mod zonemd;

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn base64(text: &str) -> Cow<'static, [u8]> {
    BASE64_STANDARD.decode(text).unwrap().into()
}

fn type_bit_maps(bitmap: &'static [u8]) -> Vec<NsecTypeBitMap<'static>> {
    vec![NsecTypeBitMap {
        window_block: 0,
        bitmap: bitmap.into(),
    }]
}

const ASSOCIATION: &str = "5B30F9602297D558EB719162C225088184FAA32CA45E1ED15DE58A21D9FCE383";

fn tlsa() -> TLSA<'static> {
    TLSA {
        cert_usage: 3,
        selector: 0,
        matching_type: 1,
        data: hex(ASSOCIATION).into(),
    }
}

const DIGEST: &str = "4FDCE83016EDD29077621FE568F8DADDB5809B6A";

fn ds() -> DS<'static> {
    DS {
        key_tag: 12892,
        algorithm: 5,
        digest_type: 1,
        digest: hex(DIGEST).into(),
    }
}
