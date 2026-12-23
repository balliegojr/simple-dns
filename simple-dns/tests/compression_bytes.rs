//! Pins the exact wire bytes of names, compressed or not, per record type

use simple_dns::{rdata::*, WritingOptions, *};

const COMPRESSED: &str = concat!(
    "000180000001000c0000000004686f7374076578616d706c6503636f6d0000010001c00c00050001",
    "0000003c0002c00cc00c000f00010000003c00040001c00cc00c000600010000003c0018c00cc00c",
    "0000000100000002000000030000000400000005c00c002100010000003c00180001000200030468",
    "6f7374076578616d706c6503636f6d00c00c004000010000003c0014000104686f7374076578616d",
    "706c6503636f6d00c00c004100010000003c0014000104686f7374076578616d706c6503636f6d00",
    "c00c002e00010000003c002500010203000000040000000500000006000704686f7374076578616d",
    "706c6503636f6d0008c00c002f00010000003c001504686f7374076578616d706c6503636f6d0000",
    "0140c00c002300010000003c001d000100020173037369700004686f7374076578616d706c650363",
    "6f6d00c00c002400010000003c0014000104686f7374076578616d706c6503636f6d00c00c002d00",
    "010000003c001601030204686f7374076578616d706c6503636f6d0003c00c000c00010000003c00",
    "02c00c",
);

const PLAIN: &str = concat!(
    "000180000001000c0000000004686f7374076578616d706c6503636f6d000001000104686f737407",
    "6578616d706c6503636f6d00000500010000003c001204686f7374076578616d706c6503636f6d00",
    "04686f7374076578616d706c6503636f6d00000f00010000003c0014000104686f7374076578616d",
    "706c6503636f6d0004686f7374076578616d706c6503636f6d00000600010000003c003804686f73",
    "74076578616d706c6503636f6d0004686f7374076578616d706c6503636f6d000000000100000002",
    "00000003000000040000000504686f7374076578616d706c6503636f6d00002100010000003c0018",
    "00010002000304686f7374076578616d706c6503636f6d0004686f7374076578616d706c6503636f",
    "6d00004000010000003c0014000104686f7374076578616d706c6503636f6d0004686f7374076578",
    "616d706c6503636f6d00004100010000003c0014000104686f7374076578616d706c6503636f6d00",
    "04686f7374076578616d706c6503636f6d00002e00010000003c0025000102030000000400000005",
    "00000006000704686f7374076578616d706c6503636f6d000804686f7374076578616d706c650363",
    "6f6d00002f00010000003c001504686f7374076578616d706c6503636f6d0000014004686f737407",
    "6578616d706c6503636f6d00002300010000003c001d000100020173037369700004686f73740765",
    "78616d706c6503636f6d0004686f7374076578616d706c6503636f6d00002400010000003c001400",
    "0104686f7374076578616d706c6503636f6d0004686f7374076578616d706c6503636f6d00002d00",
    "010000003c001601030204686f7374076578616d706c6503636f6d000304686f7374076578616d70",
    "6c6503636f6d00000c00010000003c001204686f7374076578616d706c6503636f6d00",
);

fn name() -> Name<'static> {
    Name::new_unchecked("host.example.com")
}

fn text(value: &'static str) -> CharacterString<'static> {
    value.try_into().unwrap()
}

fn packet() -> Packet<'static> {
    let mut packet = Packet::new_reply(1);
    packet.questions.push(Question::new(
        name(),
        TYPE::A.into(),
        CLASS::IN.into(),
        false,
    ));

    let records = [
        // names that are compressed
        RData::CNAME(name().into()),
        RData::MX(MX {
            preference: 1,
            exchange: name(),
        }),
        RData::SOA(SOA {
            mname: name(),
            rname: name(),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 5,
        }),
        // names that must be written in full
        RData::SRV(SRV {
            priority: 1,
            weight: 2,
            port: 3,
            target: name(),
        }),
        RData::SVCB(SVCB::new(1, name())),
        RData::HTTPS(SVCB::new(1, name()).into()),
        RData::RRSIG(RRSIG {
            type_covered: 1,
            algorithm: 2,
            labels: 3,
            original_ttl: 4,
            signature_expiration: 5,
            signature_inception: 6,
            key_tag: 7,
            signer_name: name(),
            signature: vec![8].into(),
        }),
        RData::NSEC(NSEC {
            next_name: name(),
            type_bit_maps: vec![NsecTypeBitMap {
                window_block: 0,
                bitmap: vec![64].into(),
            }],
        }),
        RData::NAPTR(NAPTR {
            order: 1,
            preference: 2,
            flags: text("s"),
            services: text("sip"),
            regexp: text(""),
            replacement: name(),
        }),
        RData::KX(KX {
            preference: 1,
            exchanger: name(),
        }),
        RData::IPSECKEY(IPSECKEY {
            precedence: 1,
            algorithm: 2,
            gateway: Gateway::Domain(name()),
            public_key: vec![3].into(),
        }),
        // a name that is compressed, after all of the above
        RData::PTR(name().into()),
    ];

    for rdata in records {
        packet
            .answers
            .push(ResourceRecord::new(name(), CLASS::IN, 60, rdata));
    }

    packet
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn compressed_bytes_are_stable() {
    let bytes = packet()
        .build_bytes_vec_with(WritingOptions::default().with_compression())
        .unwrap();
    assert_eq!(COMPRESSED, hex(&bytes));
}

#[test]
fn plain_bytes_are_stable() {
    let bytes = packet().build_bytes_vec().unwrap();
    assert_eq!(PLAIN, hex(&bytes));
}
