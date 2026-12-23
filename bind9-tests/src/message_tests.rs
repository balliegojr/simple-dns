use simple_dns::rdata::{OPTCode, OPT};
use simple_dns::{Packet, OPCODE, RCODE};

use crate::message::{parse_edns, render_edns, Edns};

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
        let compressed = packet.build_bytes_vec_compressed().unwrap();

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
