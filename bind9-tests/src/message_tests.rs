use simple_dns::rdata::*;
use simple_dns::{
    Name, Packet, Question, ResourceRecord, WritingOptions, CLASS, OPCODE, RCODE, TYPE,
};

use crate::message::{accepts_message, parse_edns, render_edns, Edns};

/// Messages covering each part of the OPT TTL, alone and combined
fn cases() -> Vec<(RCODE, Edns)> {
    let edns = |rcode: RCODE, version, flags, options: &[u8]| {
        (
            rcode,
            Edns {
                rcode: u16::from(rcode),
                version,
                flags,
                udp_size: 1232,
                options: options.to_vec(),
            },
        )
    };

    vec![
        edns(RCODE::NoError, 0, 0, b""),
        // DO bit
        edns(RCODE::NoError, 0, 0x8000, b""),
        // Extended RCODE
        edns(RCODE::BADVERS, 0, 0, b""),
        // EDNS version
        edns(RCODE::Refused, 1, 0, b""),
        // Everything, with an option from the local use range
        edns(RCODE::BADVERS, 2, 0x8001, b"\xfd\xe9\x00\x03abc"),
    ]
}

fn assert_simple_dns_reads(packet: &Packet, rcode: RCODE, expected: &Edns) {
    let opt = packet.opt().expect("missing OPT record");

    assert_eq!(rcode, packet.rcode());
    assert_eq!(expected.version, opt.version);
    assert_eq!(expected.flags, opt.flags);
    assert_eq!(expected.flags & 0x8000 != 0, opt.dnssec_ok());
    assert_eq!(expected.udp_size, opt.udp_packet_size);

    let mut options = Vec::new();
    for option in &opt.opt_codes {
        options.extend_from_slice(&option.code.to_be_bytes());
        options.extend_from_slice(&(option.data.len() as u16).to_be_bytes());
        options.extend_from_slice(&option.data);
    }
    assert_eq!(expected.options, options);
}

#[test]
fn opt_written_by_simple_dns_is_bind9_compatible() {
    for (rcode, expected) in cases() {
        let mut opt_codes = Vec::new();
        if !expected.options.is_empty() {
            opt_codes.push(OPTCode {
                code: 0xfde9,
                data: b"abc".to_vec().into(),
            });
        }

        let mut packet = Packet::new_reply(1);
        assert_eq!(OPCODE::StandardQuery, packet.opcode());
        *packet.rcode_mut() = rcode;
        *packet.opt_mut() = Some(OPT {
            opt_codes,
            udp_packet_size: expected.udp_size,
            version: expected.version,
            flags: expected.flags,
        });

        let plain = packet.build_bytes_vec().unwrap();
        let compressed = packet
            .build_bytes_vec_with(WritingOptions::default().with_compression())
            .unwrap();

        assert_eq!(expected, parse_edns(&plain));
        assert_eq!(expected, parse_edns(&compressed));
    }
}

#[test]
fn opt_written_by_bind9_is_simple_dns_compatible() {
    for (rcode, expected) in cases() {
        let bytes = render_edns(&expected);
        let packet = Packet::parse(&bytes).expect("failed to parse bind9 message");
        assert_simple_dns_reads(&packet, rcode, &expected);

        // Nothing is lost when the message is written again
        assert_eq!(expected, parse_edns(&packet.build_bytes_vec().unwrap()));
    }
}

const HOST: &str = "host.example.com";

/// Asserts that a compressed message written by simple-dns holds the name of `rdata` in full, the
/// same way bind9 writes the record given as `text`
fn assert_name_written_in_full(rdata: RData<'static>, text: &str) {
    let record_type = rdata.type_code();
    let expected = crate::text_to_wire(text, u16::from(CLASS::IN), record_type.into());

    // The question and the owner are the name in the RDATA, so there is something to point at
    let mut packet = Packet::new_reply(1);
    packet.questions.push(Question::new(
        Name::new_unchecked(HOST),
        record_type.into(),
        CLASS::IN.into(),
        false,
    ));
    packet.answers.push(ResourceRecord::new(
        Name::new_unchecked(HOST),
        CLASS::IN,
        60,
        rdata,
    ));
    let bytes = packet
        .build_bytes_vec_with(WritingOptions::default().with_compression())
        .unwrap();

    // The owner is a pointer to the question
    let owner = 12
        + Name::new_unchecked(HOST)
            .as_bytes()
            .map(|l| l.len() + 1)
            .sum::<usize>()
        + 5;
    assert_eq!([0xc0, 0x0c], bytes[owner..owner + 2], "{record_type:?}");

    // The record ends the message, RDLENGTH and RDATA are the same as bind9 writes them.
    // bind9 also reads a compressed SRV or NAPTR, so parsing alone would not catch those
    let rdlength = (expected.len() as u16).to_be_bytes();
    assert!(
        bytes.ends_with(&[&rdlength[..], &expected[..]].concat()),
        "{record_type:?} differs from bind9: {bytes:02x?}"
    );
    assert!(
        accepts_message(&bytes),
        "bind9 rejected the {record_type:?} message"
    );
}

#[test]
fn srv_in_compressed_message_is_bind9_compatible() {
    let rdata = RData::SRV(SRV {
        priority: 1,
        weight: 2,
        port: 3,
        target: Name::new_unchecked(HOST),
    });

    assert_name_written_in_full(rdata, "1 2 3 host.example.com.");
}

#[test]
fn svcb_in_compressed_message_is_bind9_compatible() {
    let rdata = RData::SVCB(SVCB::new(1, Name::new_unchecked(HOST)));

    assert_name_written_in_full(rdata, "1 host.example.com.");
}

#[test]
fn https_in_compressed_message_is_bind9_compatible() {
    let rdata = RData::HTTPS(SVCB::new(1, Name::new_unchecked(HOST)).into());

    assert_name_written_in_full(rdata, "1 host.example.com.");
}

#[test]
fn rrsig_in_compressed_message_is_bind9_compatible() {
    let rdata = RData::RRSIG(RRSIG {
        type_covered: 1,
        algorithm: 8,
        labels: 3,
        original_ttl: 3600,
        signature_expiration: 946782245,
        signature_inception: 850298948,
        key_tag: 2143,
        signer_name: Name::new_unchecked(HOST),
        signature: b"abc".to_vec().into(),
    });

    assert_name_written_in_full(
        rdata,
        "A 8 3 3600 20000102030405 19961211100908 2143 host.example.com. YWJj",
    );
}

#[test]
fn nsec_in_compressed_message_is_bind9_compatible() {
    let rdata = RData::NSEC(NSEC::from_types(
        Name::new_unchecked(HOST),
        &[TYPE::A, TYPE::MX],
    ));

    assert_name_written_in_full(rdata, "host.example.com. A MX");
}

#[test]
fn naptr_in_compressed_message_is_bind9_compatible() {
    let rdata = RData::NAPTR(NAPTR {
        order: 1,
        preference: 2,
        flags: "s".try_into().unwrap(),
        services: "sip".try_into().unwrap(),
        regexp: "".try_into().unwrap(),
        replacement: Name::new_unchecked(HOST),
    });

    assert_name_written_in_full(rdata, r#"1 2 "s" "sip" "" host.example.com."#);
}

#[test]
fn kx_in_compressed_message_is_bind9_compatible() {
    let rdata = RData::KX(KX {
        preference: 1,
        exchanger: Name::new_unchecked(HOST),
    });

    assert_name_written_in_full(rdata, "1 host.example.com.");
}

#[test]
fn ipseckey_in_compressed_message_is_bind9_compatible() {
    let rdata = RData::IPSECKEY(IPSECKEY {
        precedence: 10,
        algorithm: 2,
        gateway: Gateway::Domain(Name::new_unchecked(HOST)),
        public_key: b"abc".to_vec().into(),
    });

    assert_name_written_in_full(rdata, "10 3 2 host.example.com. YWJj");
}

/// A response holding one SVCB record, with the parameters written byte by byte
fn svcb_message(priority: u16, target: &[u8], params: &[(u16, &[u8])]) -> Vec<u8> {
    let mut rdata = priority.to_be_bytes().to_vec();
    rdata.extend(target);
    for (key, value) in params {
        rdata.extend(key.to_be_bytes());
        rdata.extend((value.len() as u16).to_be_bytes());
        rdata.extend(*value);
    }

    // One question and one answer, for `host.`
    let mut bytes = vec![0, 0, 0x80, 0, 0, 1, 0, 1, 0, 0, 0, 0];
    bytes.extend(b"\x04host\x00\x00\x40\x00\x01");
    bytes.extend(b"\xc0\x0c\x00\x40\x00\x01\x00\x00\x00\x3c");
    bytes.extend((rdata.len() as u16).to_be_bytes());
    bytes.extend(rdata);
    bytes
}

const ROOT: &[u8] = &[0];

/// Asserts whether bind9 and simple-dns accept the message
fn assert_accepted(bytes: &[u8], bind9: bool, simple: bool, case: &str) {
    assert_eq!(bind9, accepts_message(bytes), "bind9: {case}");
    assert_eq!(simple, Packet::parse(bytes).is_ok(), "simple-dns: {case}");
}

#[test]
fn malformed_svcb_is_rejected_like_bind9() {
    let cases: &[(&str, &[(u16, &[u8])])] = &[
        ("empty mandatory", &[(0, &[])]),
        (
            "unordered mandatory",
            &[(0, &[0, 3, 0, 1]), (1, b"\x02h2"), (3, &[0, 80])],
        ),
        ("duplicated mandatory", &[(0, &[0, 3, 0, 3]), (3, &[0, 80])]),
        ("mandatory lists itself", &[(0, &[0, 0])]),
        ("mandatory key is missing", &[(0, &[0, 3])]),
        ("odd mandatory length", &[(0, &[0, 3, 0]), (3, &[0, 80])]),
        ("unordered keys", &[(3, &[0, 80]), (1, b"\x02h2")]),
        ("long port", &[(3, &[0, 80, 0])]),
        ("short port", &[(3, &[0])]),
        ("no-default-alpn with a value", &[(1, b"\x02h2"), (2, &[0])]),
        ("empty alpn", &[(1, &[])]),
        ("empty alpn id", &[(1, &[0])]),
        ("alpn id past the value", &[(1, b"\x03h2")]),
        ("partial ipv4hint", &[(4, &[1, 2, 3])]),
        ("partial ipv6hint", &[(6, &[1, 2, 3])]),
    ];

    for (case, params) in cases {
        assert_accepted(&svcb_message(1, ROOT, params), false, false, case);
    }
}

#[test]
fn svcb_in_alias_mode_with_parameters_is_accepted_like_bind9() {
    let bytes = svcb_message(0, ROOT, &[(3, &[0, 80])]);
    assert_accepted(&bytes, true, true, "alias with parameters");
}

/// Cases where simple-dns intentionally differs from bind9
#[test]
fn svcb_differences_from_bind9() {
    // RFC 9460 section 2.4.2, the parameters of a record in AliasMode are ignored
    let bytes = svcb_message(0, ROOT, &[(3, &[0])]);
    assert_accepted(&bytes, false, true, "alias with a malformed parameter");

    // bind9 does not look inside `ech`
    for (case, value) in [("empty ech", &[][..]), ("ech length", &[0, 5, 1])] {
        let bytes = svcb_message(1, ROOT, &[(5, value)]);
        assert_accepted(&bytes, true, false, case);
    }

    // RFC 9460 section 14.3.2, the invalid key
    let bytes = svcb_message(1, ROOT, &[(65535, &[])]);
    assert_accepted(&bytes, true, false, "key 65535");
}

#[test]
fn svcb_with_empty_hints_is_rejected() {
    for key in [4, 6] {
        let bytes = svcb_message(1, ROOT, &[(key, &[])]);
        assert_accepted(&bytes, false, false, "empty hint");
    }
}

#[test]
fn svcb_with_compressed_target_is_rejected() {
    // A pointer to the name in the question
    let bytes = svcb_message(1, &[0xc0, 0x0c], &[]);
    assert_accepted(&bytes, false, false, "compressed target");
}

#[test]
fn svcb_with_no_default_alpn_and_no_alpn_is_rejected() {
    let bytes = svcb_message(1, ROOT, &[(2, &[])]);
    assert_accepted(&bytes, false, false, "no-default-alpn without alpn");
}

fn typed_options() -> Vec<EDNSOption<'static>> {
    let subnet = |address: &str, source| {
        EDNSOption::ClientSubnet(ClientSubnet::new(address.parse().unwrap(), source, 0).unwrap())
    };
    let cookie = |server: Option<Vec<u8>>| {
        EDNSOption::Cookie(Cookie::new(*b"abcdefgh", server.map(Into::into)).unwrap())
    };

    vec![
        EDNSOption::Nsid(b"ns1".to_vec().into()),
        subnet("192.0.2.0", 23),
        subnet("2001:db8::", 32),
        subnet("0.0.0.0", 0),
        EDNSOption::ClientSubnet(ClientSubnet::unspecified()),
        cookie(None),
        cookie(Some(vec![1; 8])),
        cookie(Some(vec![1; 32])),
        EDNSOption::TcpKeepalive(None),
        EDNSOption::TcpKeepalive(Some(300)),
        EDNSOption::padding(16),
        EDNSOption::ExtendedError(
            ExtendedError::new(InfoCode::DnssecBogus, "bogus".into()).unwrap(),
        ),
        EDNSOption::ReportChannel(
            ReportChannel::new(Name::new_unchecked("agent.example.com")).unwrap(),
        ),
    ]
}

fn edns_with(option: &OPTCode) -> Edns {
    let mut options = option.code.to_be_bytes().to_vec();
    options.extend_from_slice(&(option.data.len() as u16).to_be_bytes());
    options.extend_from_slice(&option.data);

    Edns {
        rcode: 0,
        version: 0,
        flags: 0,
        udp_size: 1232,
        options,
    }
}

#[test]
fn typed_options_are_bind9_compatible() {
    for option in typed_options() {
        let expected = edns_with(&option.clone().into());

        // Written by simple-dns, read by bind9
        let mut packet = Packet::new_reply(1);
        *packet.opt_mut() = Some(OPT {
            opt_codes: vec![option.clone().into()],
            udp_packet_size: 1232,
            version: 0,
            flags: 0,
        });
        assert_eq!(expected, parse_edns(&packet.build_bytes_vec().unwrap()));

        // Written by bind9, read by simple-dns
        let bytes = render_edns(&expected);
        let packet = Packet::parse(&bytes).expect("failed to parse bind9 message");
        let options: Vec<_> = packet.opt().unwrap().options().collect();
        assert_eq!(vec![Ok(option)], options);
    }
}

#[test]
fn invalid_options_are_rejected_by_bind9_too() {
    let cases: &[(u16, &[u8])] = &[
        (8, b"\x00\x01\x00"),
        (8, b"\x00\x01\x21\x00\xc0\x00\x02\x01\x00"),
        (8, b"\x00\x01\x00\x21"),
        (8, b"\x00\x01\x18\x00\xc0\x00"),
        (8, b"\x00\x01\x17\x00\xc0\x00\x03"),
        (8, b"\x00\x00\x08\x00\x01"),
        (8, b"\x00\x00\x00\x08"),
        (10, b"1234567"),
        (10, b"123456789"),
        (15, b"\x00"),
        (15, b"\x00\x00\xff"),
        (15, b"\x00\x00\xef\xbb\xbf"),
        (18, b""),
        (18, b"\x01a"),
        (18, b"\x01a\x00\x00"),
        (18, b"\xc0\x00"),
    ];

    for &(code, data) in cases {
        let option = OPTCode {
            code,
            data: data.to_vec().into(),
        };

        let mut packet = Packet::new_reply(1);
        *packet.opt_mut() = Some(OPT {
            opt_codes: vec![option.clone()],
            udp_packet_size: 1232,
            version: 0,
            flags: 0,
        });
        let bytes = packet.build_bytes_vec().unwrap();

        assert!(
            EDNSOption::try_from(option).is_err(),
            "simple-dns accepted code {code}, data {data:?}"
        );
        assert!(
            !accepts_message(&bytes),
            "bind9 accepted code {code}, data {data:?}"
        );
    }
}
