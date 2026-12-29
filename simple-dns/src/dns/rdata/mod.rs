#![allow(non_camel_case_types)]
//! Contains RData implementations

use crate::{
    bytes_buffer::BytesBuffer, CharacterString, Name, ParsingOptions, Wire, WireParse, WireWrite,
    WireWriter, WritingOptions, CLASS,
};

use core::fmt::Debug;

mod macros;

mod a;
pub use a::A;

mod aaaa;
pub use aaaa::AAAA;

mod afsdb;
pub use afsdb::AFSDB;

mod caa;
pub use caa::CAA;

mod hinfo;
pub use hinfo::HINFO;

mod isdn;
pub use isdn::ISDN;

mod loc;
pub use loc::LOC;

mod minfo;
pub use minfo::MINFO;

mod mx;
pub use mx::MX;

mod naptr;
pub use naptr::NAPTR;

mod nsap;
pub use nsap::{GosipNsap, NSAP};

mod null;
pub use null::NULL;

mod opt;
pub use opt::{OPTCode, OPT};

mod edns;
pub use edns::{ClientSubnet, Cookie, EDNSOption, ExtendedError, InfoCode, ReportChannel};

mod route_through;
pub use route_through::RouteThrough;

mod rp;
pub use rp::RP;

mod soa;
pub use soa::SOA;

mod srv;
pub use srv::SRV;

mod txt;
pub use txt::TXT;

mod wks;
pub use wks::WKS;

mod svcb;
pub use svcb::{SVCParam, SVCB};

mod eui;
pub use eui::EUI48;
pub use eui::EUI64;

mod cert;
pub use cert::CERT;

mod zonemd;
pub use zonemd::ZONEMD;

mod kx;
pub use kx::KX;

mod ipseckey;
pub use ipseckey::{Gateway, IPSECKEY};

mod dnskey;
pub use dnskey::DNSKEY;

mod rrsig;
pub use rrsig::RRSIG;

mod ds;
pub use ds::DS;

mod nsec;
pub use nsec::{NsecTypeBitMap, NSEC};

mod dhcid;
pub use dhcid::DHCID;

mod dname;
pub use dname::DNAME;

mod px;
pub use px::PX;

mod amtrelay;
pub use amtrelay::AMTRELAY;

mod apl;
pub use apl::{APLItem, APL};

mod type_bitmap;

mod csync;
pub use csync::CSYNC;

mod hip;
pub use hip::HIP;

mod l32;
pub use l32::L32;

mod l64;
pub use l64::L64;

mod lp;
pub use lp::LP;

mod nid;
pub use nid::NID;

mod nsec3;
pub use nsec3::NSEC3;

mod nsec3param;
pub use nsec3param::NSEC3PARAM;

mod nxt;
pub use nxt::NXT;

mod openpgpkey;
pub use openpgpkey::OPENPGPKEY;

mod sshfp;
pub use sshfp::SSHFP;

mod tkey;
pub use tkey::TKEY;

mod tlsa;
pub use tlsa::TLSA;

mod tsig;
pub use tsig::TSIG;

mod uri;
pub use uri::URI;

/// Returns true for record data in a version or format that is not implemented, which is kept as
/// it is
fn has_unknown_format(data: &BytesBuffer, rdatatype: TYPE) -> bool {
    let Ok(start) = data.peek_u16_in(0) else {
        return false;
    };
    let [first, second] = start.to_be_bytes();

    match rdatatype {
        // The second octet is the gateway type
        TYPE::IPSECKEY => second > 3,
        // The low bits of the second octet are the relay type
        TYPE::AMTRELAY => second & 0x7f > 3,
        // The first octet is the version
        TYPE::LOC => first != 0,
        _ => false,
    }
}

/// Returns true if record data of zero length is a value of the type, instead of the absence of
/// data which updates use, see [RFC 2136](https://www.rfc-editor.org/rfc/rfc2136#section-2.5)
///
/// `data` must be at the class of the record
fn is_empty_value(data: &BytesBuffer, rdatatype: TYPE, options: &ParsingOptions) -> bool {
    // An APL list can have no items. The type is only defined for the class IN, the classes ANY
    // and NONE mean that there is no data
    let Ok(mut class) = data.peek_u16_in(0) else {
        return false;
    };
    // The top bit is the cache-flush bit of mDNS
    if options.mdns {
        class &= 0x7fff;
    }

    rdatatype == TYPE::APL && CLASS::from(class) == CLASS::IN
}

pub(crate) trait RR {
    const TYPE_CODE: u16;
}

macros::rr_wrapper! {
    #[doc = "Authoritative name server, [RFC 1035](https://tools.ietf.org/html/rfc1035)"]
    NS:Name = 2
}

macros::rr_wrapper! {
    #[doc = "Mail destination (Obsolete - use MX), [RFC 1035](https://tools.ietf.org/html/rfc1035)"]
    MD:Name = 3
}

macros::rr_wrapper! {
    #[doc = "Mail forwarder (Obsolete - use MX), [RFC 1035](https://tools.ietf.org/html/rfc1035)"]
    MF:Name = 4
}

macros::rr_wrapper! {
    #[doc = "Canonical name for an alias, [RFC 1035](https://tools.ietf.org/html/rfc1035)"]
    CNAME:Name = 5
}

macros::rr_wrapper! {
    #[doc = "Mailbox domain name (EXPERIMENTAL), [RFC 1035](https://tools.ietf.org/html/rfc1035)"]
    MB:Name = 7
}

macros::rr_wrapper! {
    #[doc = "Mail group member (EXPERIMENTAL), [RFC 1035](https://tools.ietf.org/html/rfc1035)"]
    MG: Name = 8
}

macros::rr_wrapper! {
    #[doc = "Mail rename domain name (EXPERIMENTAL), [RFC 1035](https://tools.ietf.org/html/rfc1035)"]
    MR: Name = 9
}

macros::rr_wrapper! {
    #[doc="Domain name pointer, [RFC 1035](https://tools.ietf.org/html/rfc1035)"]
    PTR:Name = 12
}

macros::rr_wrapper! {
    #[doc = "X.25 address, [RFC 1183](https://datatracker.ietf.org/doc/html/rfc1183#section-3.1)"]
    X25:CharacterString = 19
}

mod nsap_ptr;
pub use nsap_ptr::NSAP_PTR;

macros::rr_wrapper! {
    #[doc = "HTTPS RR type is a [SVCB]-compatible RR type, specific to the \"https\" and \"http\" schemes. \
        [RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460#name-using-service-bindings-with)."]
    HTTPS: SVCB = 65
}

macros::rr_wrapper! {
    #[doc = "Signature (Obsolete - use RRSIG), [RFC 2535](https://www.rfc-editor.org/rfc/rfc2535#section-4)"]
    SIG: RRSIG = 24
}

macros::rr_wrapper! {
    #[doc = "Public key, [RFC 2535](https://www.rfc-editor.org/rfc/rfc2535#section-3)"]
    KEY: DNSKEY = 25
}

macros::rr_wrapper! {
    #[doc = "S/MIME certificate association, [RFC 8162](https://www.rfc-editor.org/rfc/rfc8162)"]
    SMIMEA: TLSA = 53
}

macros::rr_wrapper! {
    #[doc = "Child copy of the DS record, [RFC 7344](https://www.rfc-editor.org/rfc/rfc7344)"]
    CDS: DS = 59
}

macros::rr_wrapper! {
    #[doc = "Child copy of the DNSKEY record, [RFC 7344](https://www.rfc-editor.org/rfc/rfc7344)"]
    CDNSKEY: DNSKEY = 60
}

macros::rr_wrapper! {
    #[doc = "Sender policy framework (Obsolete - use TXT), [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208#section-3.1)"]
    SPF: TXT = 99
}

macros::rr_wrapper! {
    #[doc = "Resolver information, [RFC 9606](https://www.rfc-editor.org/rfc/rfc9606)"]
    RESINFO: TXT = 261
}

macros::rr_wrapper! {
    #[doc = "DNSSEC lookaside validation (Historic), [RFC 4431](https://www.rfc-editor.org/rfc/rfc4431)"]
    DLV: DS = 32769
}

macros::rdata_enum! {
    A,
    AAAA,
    NS<'a>,
    MD<'a>,
    CNAME<'a>,
    MB<'a>,
    MG<'a>,
    MR<'a>,
    PTR<'a>,
    MF<'a>,
    HINFO<'a>,
    MINFO<'a>,
    MX<'a>,
    TXT<'a>,
    SOA<'a>,
    WKS<'a>,
    SRV<'a>,
    RP<'a>,
    AFSDB<'a>,
    ISDN<'a>,
    RouteThrough<'a>,
    NAPTR<'a>,
    NSAP<'a>,
    NSAP_PTR<'a>,
    LOC,
    OPT<'a>,
    CAA<'a>,
    SVCB<'a>,
    HTTPS<'a>,
    EUI48,
    EUI64,
    CERT<'a>,
    ZONEMD<'a>,
    KX<'a>,
    IPSECKEY<'a>,
    DNSKEY<'a>,
    RRSIG<'a>,
    DS<'a>,
    NSEC<'a>,
    DHCID<'a>,
    X25<'a>,
    DNAME<'a>,
    PX<'a>,
    SIG<'a>,
    KEY<'a>,
    NXT<'a>,
    APL<'a>,
    SSHFP<'a>,
    HIP<'a>,
    NSEC3<'a>,
    NSEC3PARAM<'a>,
    TLSA<'a>,
    SMIMEA<'a>,
    CDS<'a>,
    CDNSKEY<'a>,
    OPENPGPKEY<'a>,
    CSYNC<'a>,
    SPF<'a>,
    NID,
    L32,
    L64,
    LP<'a>,
    TKEY<'a>,
    TSIG<'a>,
    URI<'a>,
    AMTRELAY<'a>,
    RESINFO<'a>,
    DLV<'a>,
}

#[cfg(test)]
mod tests {
    #[test]
    fn x25_is_parsed() {
        use super::RData;
        use crate::{
            dns::test_utils::{answer, assert_round_trip},
            Packet,
        };

        let bytes = answer(19, b"\x0c311061700956");
        let packet = Packet::parse(&bytes).unwrap();
        assert!(matches!(packet.answers[0].rdata, RData::X25(..)));
        assert_round_trip(&bytes);
    }

    #[test]
    fn leftover_rdata_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        assert_rejected(&answer(1, &[127, 0, 0, 1, 0, 0]));
        assert_rejected(&answer(2, &[1, b'a', 0, 0]));
    }
}
