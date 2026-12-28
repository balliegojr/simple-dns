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
    let expected = crate::text_to_wire(text, CLASS::IN as u16, record_type.into());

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
