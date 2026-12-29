use std::borrow::Cow;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

use base64::prelude::*;
use simple_dns::rdata::*;
use simple_dns::CharacterString;
use simple_dns::Name;
use simple_dns::CLASS;

macro_rules! check_bind9 {
    ( $ty:ident, $rdata:expr, $text:expr) => {
        check_bind9!($ty, $rdata, $text, $text);
    };
    ($ty:ident, $rdata:expr, $text:expr, $text_comp:expr) => {
        check_bind9!($ty, $rdata, $text, $text_comp, u16::from(CLASS::IN));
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

#[test]
fn a_bind9_compatible() {
    let text = "127.0.0.1";
    let rdata = A {
        address: std::net::Ipv4Addr::new(127, 0, 0, 1).into(),
    };

    check_bind9!(A, rdata, &text);
}

#[test]
fn aaaa_bind9_compatible() {
    let text = "fd92:7065:b8e:ffff::5";
    let rdata = AAAA {
        address: text.parse::<Ipv6Addr>().unwrap().into(),
    };

    check_bind9!(AAAA, rdata, text);
}

#[test]
fn afsdb_bind9_compatible() {
    let text = "1 afsdb.hostname.com.";
    let rdata = AFSDB {
        subtype: 1,
        hostname: Name::new("afsdb.hostname.com").unwrap(),
    };

    check_bind9!(AFSDB, rdata, &text);
}

#[test]
fn caa_bind9_compatible() {
    let text = r#"0 issue "ca1.example.net""#;
    let rdata = CAA {
        flag: 0,
        tag: CharacterString::new(b"issue").unwrap(),
        value: b"ca1.example.net".into(),
    };

    check_bind9!(CAA, rdata, text);
}

#[test]
fn cert_bind9_compatible() {
    let text = "65534 65535 PRIVATEOID MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDDq5a0oiMxJ iOdwaSmkU2NPPJXOWPZVWpIGxB0kczGcCS6Xq0VinNqLe5YI9M1YwXeh ZANiAASeQ9fMKeGOSzWhj7ePMA9Ws1t/wGKbIyFwsSvnc/nqOAFmS1JD Mc8QaRW/awjzaQc/mbu4cNA7iSId8iVCWj5VkcP8tL7HLYZRFMSr/nxU NGfHXtuGhMxm61SvnX3czhg=";
    let rdata = CERT {
            type_code: 65534,
            key_tag: 65535,
            algorithm: 254,
            certificate: Cow::Owned(BASE64_STANDARD.decode("MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDDq5a0oiMxJiOdwaSmkU2NPPJXOWPZVWpIGxB0kczGcCS6Xq0VinNqLe5YI9M1YwXehZANiAASeQ9fMKeGOSzWhj7ePMA9Ws1t/wGKbIyFwsSvnc/nqOAFmS1JDMc8QaRW/awjzaQc/mbu4cNA7iSId8iVCWj5VkcP8tL7HLYZRFMSr/nxUNGfHXtuGhMxm61SvnX3czhg=").unwrap()),
        };

    check_bind9!(CERT, rdata, text);
}

#[test]
fn dhcid_bind9_compatible() {
    let text = r"AAABxLmlskllE0MVjd57zHcWmEH3pCQ6VytcKD//7es/deY=";
    let rdata = DHCID {
        identifier: 0,
        digest_type: 1,
        digest: Cow::Borrowed(&[
            196, 185, 165, 178, 73, 101, 19, 67, 21, 141, 222, 123, 204, 119, 22, 152, 65, 247,
            164, 36, 58, 87, 43, 92, 40, 63, 255, 237, 235, 63, 117, 230,
        ]),
    };

    check_bind9!(DHCID, rdata, text);
}

#[test]
fn dnskey_bind9_compatible() {
    let text = "512 255 1 AQMFD5raczCJHViKtLYhWGz8hMY9UGRuniJDBzC7w0aRyzWZriO6i2od GWWQVucZqKVsENW91IOW4vqudngPZsY3GvQ/xVA8/7pyFj6b7Esga60z yGW6LFe9r8n6paHrlG5ojqf0BaqHT+8=";
    let rdata = DNSKEY {
        flags: 512,
        protocol: 255,
        algorithm: 1,
        public_key: Cow::Owned(BASE64_STANDARD.decode("AQMFD5raczCJHViKtLYhWGz8hMY9UGRuniJDBzC7w0aRyzWZriO6i2odGWWQVucZqKVsENW91IOW4vqudngPZsY3GvQ/xVA8/7pyFj6b7Esga60zyGW6LFe9r8n6paHrlG5ojqf0BaqHT+8=").unwrap()),
    };
    check_bind9!(DNSKEY, rdata, text);
}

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
fn ds_bind9_compatible() {
    let text = "12892 5 1 7AA4A3F416C2F2391FB7AB0D434F762CD62D1390";
    let rdata = DS {
        key_tag: 12892,
        algorithm: 5,
        digest_type: 1,
        digest: Cow::Borrowed(&[
            0x7A, 0xA4, 0xA3, 0xF4, 0x16, 0xC2, 0xF2, 0x39, 0x1F, 0xB7, 0xAB, 0x0D, 0x43, 0x4F,
            0x76, 0x2C, 0xD6, 0x2D, 0x13, 0x90,
        ]),
    };
    check_bind9!(DS, rdata, &text);
}

#[test]
fn eui48_bind9_compatible() {
    let text = "01-23-45-67-89-ab";
    let rdata = EUI48 {
        address: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab],
    };
    check_bind9!(EUI48, rdata, &text);
}

#[test]
fn eui64_bind9_compatible() {
    let text = "01-23-45-67-89-ab-cd-ef";
    let rdata = EUI64 {
        address: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
    };
    check_bind9!(EUI64, rdata, &text);
}

#[test]
fn _ipseckey_bind9_compatible() {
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
fn isdn_bind9_compatible() {
    let text = r#""isdn-address" "subaddress""#;
    let rdata = ISDN {
        address: "isdn-address".try_into().unwrap(),
        sa: Some("subaddress".try_into().unwrap()),
    };
    check_bind9!(ISDN, rdata, &text);
}

#[test]
fn kx_bind9_compatible() {
    let text = "10 kdc.";
    let rdata = KX {
        preference: 10,
        exchanger: "kdc".try_into().unwrap(),
    };
    check_bind9!(KX, rdata, &text);
}

#[test]
fn loc_bind9_compatible() {
    let text = "60 9 0.000 N 24 39 0.000 E 10.05m 20m 2000m 20m";
    let rdata = LOC {
        version: 0,
        size: 35,
        vertical_precision: 35,
        horizontal_precision: 37,
        altitude: 10001005,
        longitude: -2058743648,
        latitude: -1930943648,
    };
    check_bind9!(LOC, rdata, &text);
}

#[test]
fn minfo_bind9_compatible() {
    let text = "rmailbx. emailbx.";
    let rdata = MINFO {
        rmailbox: Name::new_unchecked("rmailbx"),
        emailbox: Name::new_unchecked("emailbx"),
    };
    check_bind9!(MINFO, rdata, &text);
}

#[test]
fn dname_bind9_compatible() {
    let text = "example.com.";
    let rdata = DNAME(Name::new_unchecked("example.com"));

    check_bind9!(DNAME, rdata, text);
}

#[test]
fn px_bind9_compatible() {
    let text = "10 map822.example. mapx400.example.";
    let rdata = PX {
        preference: 10,
        map822: Name::new_unchecked("map822.example"),
        mapx400: Name::new_unchecked("mapx400.example"),
    };

    check_bind9!(PX, rdata, text);
}

#[test]
fn mx_bind9_compatible() {
    let text = "10 exchange.";
    let rdata = MX {
        preference: 10,
        exchange: Name::new_unchecked("exchange"),
    };
    check_bind9!(MX, rdata, &text);
}

#[test]
fn naptr_bind9_compatible() {
    let text = r#"65535 65535 "blurgh" "blorf" "blllbb" foo."#;
    let rdata = NAPTR {
        order: 65535,
        preference: 65535,
        flags: CharacterString::new(b"blurgh").unwrap(),
        services: CharacterString::new(b"blorf").unwrap(),
        regexp: CharacterString::new(b"blllbb").unwrap(),
        replacement: Name::new_unchecked("foo"),
    };

    check_bind9!(NAPTR, rdata, &text);
}

#[test]
fn nsap_bind9_compatible() {
    let text = "0x47.0005.80.005a00.0010.1000.e133.ffffff000164.10";
    let nsap = NSAP {
        address: (&[
            0x47, 0x00, 0x05, 0x80, 0x00, 0x5a, 0x00, 0x00, 0x10, 0x10, 0x00, 0xe1, 0x33, 0xff,
            0xff, 0xff, 0x00, 0x01, 0x64, 0x10,
        ])
            .into(),
    };

    check_bind9!(NSAP, nsap, &text, text.replace(".", ""));
}

#[test]
fn nsec_bind9_compatible() {
    let text = "host.example.com. A MX RRSIG NSEC TYPE1234";
    let rdata = NSEC {
        next_name: Name::new_unchecked("host.example.com"),
        type_bit_maps: vec![
            NsecTypeBitMap {
                window_block: 0,
                bitmap: (&[0x40, 0x01, 0x00, 0x00, 0x00, 0x03]).into(),
            },
            NsecTypeBitMap {
                window_block: 4,
                bitmap: (&[
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x20,
                ])
                    .into(),
            },
        ],
    };
    check_bind9!(NSEC, rdata, &text);
}

#[test]
fn route_through_bind9_compatible() {
    let text = "10 intermediate-host.sample.";
    let rdata = RouteThrough {
        preference: 10,
        intermediate_host: Name::new_unchecked("intermediate-host.sample"),
    };
    check_bind9!(RouteThrough, rdata, &text);
}

#[test]
fn rp_bind9_compatible() {
    let text = "mbox-dname.sample. txt-dname.sample.";
    let rdata = RP {
        mbox: "mbox-dname.sample".try_into().unwrap(),
        txt: "txt-dname.sample".try_into().unwrap(),
    };

    check_bind9!(RP, rdata, text);
}

#[test]
fn rrsig_bind9_compatible() {
    let text = "NSEC 1 3 3600 20000102030405 19961211100908 2143 foo.nil. MxFcby9k/yvedMfQgKzhH5er0Mu/vILz45IkskceFGgiWCn/GxHhai6V AuHAoNUz4YoU1tVfSCSqQYn6//11U6Nld80jEeC8aTrO+KKmCaY=";

    let rdata = RRSIG {
        type_covered: 47,
        algorithm: 1,
        labels: 3,
        original_ttl: 3600,
        signature_expiration: 946782245,
        signature_inception: 850298948,
        key_tag: 2143,
        signer_name: Name::new_unchecked("foo.nil"),
        signature: BASE64_STANDARD.decode("MxFcby9k/yvedMfQgKzhH5er0Mu/vILz45IkskceFGgiWCn/GxHhai6VAuHAoNUz4YoU1tVfSCSqQYn6//11U6Nld80jEeC8aTrO+KKmCaY=").unwrap().into(),
                
    };

    check_bind9!(RRSIG, rdata, text);
}

#[test]
fn soa_bind9_compatible() {
    let text = "a.test. hostmaster.null. 1613723740 900 300 604800 900";
    let rdata = SOA {
        mname: Name::new_unchecked("a.test"),
        rname: Name::new_unchecked("hostmaster.null"),
        serial: 1613723740,
        refresh: 900,
        retry: 300,
        expire: 604800,
        minimum: 900,
    };

    check_bind9!(SOA, rdata, text);
}

#[test]
fn srv_bind9_compatible() {
    let text = "65535 65535 65535 old-slow-box.";
    let rdata = SRV {
        priority: 65535,
        weight: 65535,
        port: 65535,
        target: Name::new_unchecked("old-slow-box"),
    };

    check_bind9!(SRV, rdata, text);
}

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
fn txt_bind9_compatible() {
    let text = r#""\"foo\010bar\"""#;
    let rdata: TXT = "\"foo\nbar\"".try_into().unwrap();

    check_bind9!(TXT, rdata, text);
}

#[test]
fn wks_bind9_compatible() {
    let text = "10.0.0.1 tcp telnet ftp 0 1 2";
    let rdata = WKS {
        address: Ipv4Addr::new(10, 0, 0, 1).into(),
        protocol: 6,
        bit_map: (&[224, 0, 5]).into(),
    };

    check_bind9!(WKS, rdata, text, "10.0.0.1 6 0 1 2 21 23");
}

#[test]
fn zonemd_bind9_compatible() {
    let text = "2019020700 1 0 C220B8A6ED5728A971902F7E3D4FD93ADEEA88B0453C2E8E8C863D46 5AB06CF34EB95B266398C98B59124FA239CB7EEB";
    let rdata = ZONEMD {
        serial: 2019020700,
        scheme: 1,
        algorithm: 0,
        digest: b"\xC2\x20\xB8\xA6\xED\x57\x28\xA9\x71\x90\x2F\x7E\x3D\x4F\xD9\x3A\xDE\xEA\x88\xB0\x45\x3C\x2E\x8E\x8C\x86\x3D\x46\x5A\xB0\x6C\xF3\x4E\xB9\x5B\x26\x63\x98\xC9\x8B\x59\x12\x4F\xA2\x39\xCB\x7E\xEB".into()
    };

    check_bind9!(ZONEMD, rdata, text);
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
fn https_bind9_compatible() {
    let text = r#"1 svc.example.net. alpn="h3""#;
    let rdata: HTTPS = SVCB::new(1, Name::new_unchecked("svc.example.net"))
        .with_param(SVCParam::Alpn(vec!["h3".try_into().unwrap()]))
        .into();

    check_bind9!(HTTPS, rdata, text);
}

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

#[test]
fn sig_bind9_compatible() {
    let text = "NSEC 1 3 3600 20000102030405 19961211100908 2143 foo.nil. MxFcby9k/yvedMfQ";
    let rdata: SIG = RRSIG {
        type_covered: 47,
        algorithm: 1,
        labels: 3,
        original_ttl: 3600,
        signature_expiration: 946782245,
        signature_inception: 850298948,
        key_tag: 2143,
        signer_name: Name::new_unchecked("foo.nil"),
        signature: base64("MxFcby9k/yvedMfQ"),
    }
    .into();

    check_bind9!(SIG, rdata, text);
}

#[test]
fn key_bind9_compatible() {
    let text = "0 0 253 B2V4YW1wbGUA";
    let rdata: KEY = DNSKEY {
        flags: 0,
        protocol: 0,
        algorithm: 253,
        public_key: base64("B2V4YW1wbGUA"),
    }
    .into();

    check_bind9!(KEY, rdata, text);
}

#[test]
fn nxt_bind9_compatible() {
    let text = "a.secure. A SIG NXT";
    let rdata = NXT {
        next_name: Name::new_unchecked("a.secure"),
        type_bit_map: (&[0x40, 0, 0, 0x82]).into(),
    };

    check_bind9!(NXT, rdata, text);
}

#[test]
fn tkey_bind9_compatible() {
    let text = "gss-tsig. 1 2 3 0 3 a2V5 0";
    let rdata = TKEY {
        algorithm: Name::new_unchecked("gss-tsig"),
        inception: 1,
        expiration: 2,
        mode: 3,
        error: 0,
        key: (&b"key"[..]).into(),
        other: (&b""[..]).into(),
    };

    check_bind9!(TKEY, rdata, text, "gss-tsig. 1 2 3 NOERROR 3 a2V5 0");
}

#[test]
fn tsig_bind9_compatible() {
    let text = "hmac-sha256. 1737000000 300 4 bWFjIQ== 1234 NOERROR 0";
    let rdata = TSIG {
        algorithm: Name::new_unchecked("hmac-sha256"),
        time_signed: 1737000000,
        fudge: 300,
        mac: (&b"mac!"[..]).into(),
        original_id: 1234,
        error: 0,
        other: (&b""[..]).into(),
    };

    // The ANY class
    // bind9 ends the line with a space when there is no other data
    check_bind9!(TSIG, rdata, text, format!("{text} "), 255);
}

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
fn sshfp_bind9_compatible() {
    let fingerprint = "A87F1B687AC0E57D2A081A2F282672334D90ED316D2B818CA9580EA384D92401";
    let text = format!("4 2 {fingerprint}");
    let printed = format!("4 2 {} {}", &fingerprint[..56], &fingerprint[56..]);
    let rdata = SSHFP {
        algorithm: 4,
        fingerprint_type: 2,
        fingerprint: hex(fingerprint).into(),
    };

    check_bind9!(SSHFP, rdata, &text, printed);
}

#[test]
fn hip_bind9_compatible() {
    let text =
        "2 200100107B1A74DF365639CC39F1D578 AwEAAbdxyhNuSutc rvs1.example.com. rvs2.example.com.";
    let rdata = HIP {
        algorithm: 2,
        hit: hex("200100107B1A74DF365639CC39F1D578").into(),
        public_key: base64("AwEAAbdxyhNuSutc"),
        rendezvous_servers: vec![
            Name::new_unchecked("rvs1.example.com"),
            Name::new_unchecked("rvs2.example.com"),
        ],
    };

    check_bind9!(HIP, rdata, text);
}

#[test]
fn nsec3_bind9_compatible() {
    let text = "1 1 10 76931F AJHVGTICN6K0VDA53GCHFMT219SRRQLM A RRSIG";
    let rdata = NSEC3 {
        hash_algorithm: 1,
        flags: 1,
        iterations: 10,
        salt: (&[0x76, 0x93, 0x1f]).into(),
        next_hashed_owner: hex("54E3F8764CB9A80FB5451C1917DBA20A79BDEAB6").into(),
        type_bit_maps: type_bit_maps(&[0x40, 0, 0, 0, 0, 0x02]),
    };

    check_bind9!(NSEC3, rdata, text);
}

#[test]
fn nsec3param_bind9_compatible() {
    let text = "1 0 12 AABBCCDD";
    let rdata = NSEC3PARAM {
        hash_algorithm: 1,
        flags: 0,
        iterations: 12,
        salt: (&[0xaa, 0xbb, 0xcc, 0xdd]).into(),
    };

    check_bind9!(NSEC3PARAM, rdata, text);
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

#[test]
fn tlsa_bind9_compatible() {
    let text = format!("3 0 1 {ASSOCIATION}");
    let printed = format!("3 0 1 {} {}", &ASSOCIATION[..56], &ASSOCIATION[56..]);

    check_bind9!(TLSA, tlsa(), &text, printed);
}

#[test]
fn smimea_bind9_compatible() {
    let text = format!("3 0 1 {ASSOCIATION}");
    let printed = format!("3 0 1 {} {}", &ASSOCIATION[..56], &ASSOCIATION[56..]);
    let rdata: SMIMEA = tlsa().into();

    check_bind9!(SMIMEA, rdata, &text, printed);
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

#[test]
fn cds_bind9_compatible() {
    let text = format!("12892 5 1 {DIGEST}");
    let rdata: CDS = ds().into();

    check_bind9!(CDS, rdata, &text);
}

#[test]
fn cds_delete_bind9_compatible() {
    let text = "0 0 0 00";
    let rdata: CDS = DS {
        key_tag: 0,
        algorithm: 0,
        digest_type: 0,
        digest: (&[0]).into(),
    }
    .into();

    check_bind9!(CDS, rdata, text);
}

#[test]
fn dlv_bind9_compatible() {
    let text = format!("12892 5 1 {DIGEST}");
    let rdata: DLV = ds().into();

    check_bind9!(DLV, rdata, &text);
}

#[test]
fn cdnskey_bind9_compatible() {
    let text = "512 255 1 AQMFD5raczCJHViKtLYhWGz8hMY9UGRu";
    let rdata: CDNSKEY = DNSKEY {
        flags: 512,
        protocol: 255,
        algorithm: 1,
        public_key: base64("AQMFD5raczCJHViKtLYhWGz8hMY9UGRu"),
    }
    .into();

    check_bind9!(CDNSKEY, rdata, text);
}

#[test]
fn openpgpkey_bind9_compatible() {
    let text = "AQMFD5raczCJHViKtLYhWGz8hMY9UGRu";
    let rdata = OPENPGPKEY {
        public_key: base64(text),
    };

    check_bind9!(OPENPGPKEY, rdata, text);
}

#[test]
fn csync_bind9_compatible() {
    let text = "66 3 A NS AAAA";
    let rdata = CSYNC {
        soa_serial: 66,
        flags: 3,
        type_bit_maps: type_bit_maps(&[0x60, 0, 0, 0x08]),
    };

    check_bind9!(CSYNC, rdata, text);
}

#[test]
fn spf_bind9_compatible() {
    let text = r#""v=spf1 -all""#;
    let rdata: SPF = TXT::new().with_string("v=spf1 -all").unwrap().into();

    check_bind9!(SPF, rdata, text);
}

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

#[test]
fn nid_bind9_compatible() {
    let text = "10 14:4fff:ff20:ee64";
    let rdata = NID {
        preference: 10,
        node_id: 0x0014_4fff_ff20_ee64,
    };

    check_bind9!(NID, rdata, text);
}

#[test]
fn l32_bind9_compatible() {
    let text = "10 10.1.2.0";
    let rdata = L32 {
        preference: 10,
        locator: 0x0a01_0200,
    };

    check_bind9!(L32, rdata, text);
}

#[test]
fn l64_bind9_compatible() {
    let text = "10 2001:db8:1140:1000";
    let rdata = L64 {
        preference: 10,
        locator: 0x2001_0db8_1140_1000,
    };

    check_bind9!(L64, rdata, text);
}

#[test]
fn lp_bind9_compatible() {
    let text = "10 l64-subnet1.example.com.";
    let rdata = LP {
        preference: 10,
        fqdn: Name::new_unchecked("l64-subnet1.example.com"),
    };

    check_bind9!(LP, rdata, text);
}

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
fn amtrelay_bind9_compatible() {
    let cases = [
        ("0 0 0 .", 0, false, Gateway::None),
        (
            "10 0 1 203.0.113.15",
            10,
            false,
            Gateway::IPv4(Ipv4Addr::new(203, 0, 113, 15)),
        ),
        (
            "10 1 2 2001:db8::15",
            10,
            true,
            Gateway::IPv6("2001:db8::15".parse().unwrap()),
        ),
        (
            "128 1 3 amtrelays.example.com.",
            128,
            true,
            Gateway::Domain(Name::new_unchecked("amtrelays.example.com")),
        ),
    ];

    for (text, precedence, discovery_optional, relay) in cases {
        let rdata = AMTRELAY {
            precedence,
            discovery_optional,
            relay,
        };
        check_bind9!(AMTRELAY, rdata, text);
    }
}
