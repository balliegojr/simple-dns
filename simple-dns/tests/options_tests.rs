use simple_dns::{
    rdata::{RData, A, AFSDB, DNAME, KX, MX, NS, NSEC, PTR, PX, RP, SOA, SRV},
    Name, Packet, PacketFlag, ParsingOptions, Question, ResourceRecord, SimpleDnsError,
    WritingOptions, CLASS, OPCODE, QCLASS, TYPE,
};

fn mdns() -> ParsingOptions {
    ParsingOptions::default().mdns()
}

fn question(name: &'static str, unicast_response: bool) -> Question<'static> {
    Question::new(
        Name::new_unchecked(name),
        TYPE::A.into(),
        CLASS::IN.into(),
        unicast_response,
    )
}

/// A query for a name of `len` octets, not counting the terminating zero
fn query_with_name_len(len: usize) -> Vec<u8> {
    let mut bytes = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let mut left = len;
    while left > 0 {
        let label = (left - 1).min(63);
        bytes.push(label as u8);
        bytes.extend(std::iter::repeat_n(b'a', label));
        left -= label + 1;
    }
    bytes.extend([0, 0, 1, 0, 1]);
    bytes
}

#[test]
fn default_options_are_plain_dns() {
    let parsing = ParsingOptions::default();
    assert!(!parsing.mdns);
    assert_eq!(u32::MAX as usize, parsing.ptr_budget);

    let writing = WritingOptions::default();
    assert!(!writing.mdns);
    assert!(!writing.compression);
}

#[test]
fn cache_flush_bit_is_only_used_by_mdns() {
    let mut packet = Packet::new_reply(0);
    packet.answers.push(
        ResourceRecord::new(
            Name::new_unchecked("host.local"),
            CLASS::IN,
            10,
            RData::A(A { address: 1 }),
        )
        .with_cache_flush(true),
    );

    let bytes = packet
        .build_bytes_vec_with(WritingOptions::default().mdns())
        .unwrap();
    let parsed = Packet::parse_with(&bytes, mdns()).unwrap();
    assert!(parsed.answers[0].cache_flush);
    let parsed = Packet::parse(&bytes).unwrap();
    assert_eq!(CLASS::Unknown(0x8001), parsed.answers[0].class);

    let bytes = packet.build_bytes_vec().unwrap();
    assert!(!Packet::parse(&bytes).unwrap().answers[0].cache_flush);
}

#[test]
fn unicast_response_bit_is_only_used_by_mdns() {
    let mut packet = Packet::new_query(0);
    packet.questions.push(question("host.local", true));

    let bytes = packet
        .build_bytes_vec_with(WritingOptions::default().mdns())
        .unwrap();
    let parsed = Packet::parse_with(&bytes, mdns()).unwrap();
    assert!(parsed.questions[0].unicast_response);
    let parsed = Packet::parse(&bytes).unwrap();
    assert_eq!(
        QCLASS::CLASS(CLASS::Unknown(0x8001)),
        parsed.questions[0].qclass
    );

    let bytes = packet.build_bytes_vec().unwrap();
    assert!(!Packet::parse(&bytes).unwrap().questions[0].unicast_response);
}

#[test]
fn mdns_names_can_be_one_octet_longer() {
    assert!(Packet::parse(&query_with_name_len(254)).is_ok());
    assert!(Packet::parse(&query_with_name_len(255)).is_err());
    assert!(Packet::parse_with(&query_with_name_len(255), mdns()).is_ok());
    assert!(Packet::parse_with(&query_with_name_len(256), mdns()).is_err());

    let text = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62),
    ]
    .join(".");
    assert!(Name::new(&text).is_err());
    assert!(Name::new_mdns(&text).is_ok());
    assert!(Name::new_mdns(&format!("{text}d")).is_err());
}

#[test]
fn z_bit_is_only_ignored_by_mdns() {
    let bytes = [0, 0, 0, 0x40, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        Packet::parse(&bytes).unwrap_err(),
        SimpleDnsError::InvalidHeaderData
    );

    let packet = Packet::parse_with(&bytes, mdns()).unwrap();
    assert_eq!(0, packet.build_bytes_vec().unwrap()[3]);
}

#[test]
fn only_mdns_queries_can_have_several_questions() {
    let mut packet = Packet::new_query(0);
    packet.questions.push(question("a.local", false));
    assert!(Packet::parse(&packet.build_bytes_vec().unwrap()).is_ok());

    packet.questions.push(question("b.local", false));
    let bytes = packet.build_bytes_vec().unwrap();
    assert_eq!(
        Packet::parse(&bytes).unwrap_err(),
        SimpleDnsError::TooManyQuestions
    );
    assert!(Packet::parse_with(&bytes, mdns()).is_ok());

    // The rule is only about OPCODE 0
    *packet.opcode_mut() = OPCODE::Notify;
    packet.set_flags(PacketFlag::RESPONSE);
    assert!(Packet::parse(&packet.build_bytes_vec().unwrap()).is_ok());
}

/// One record of each type whose names are compressed in mDNS but not necessarily in DNS
fn records(target: &'static str) -> Vec<RData<'static>> {
    let name = || Name::new_unchecked(target);
    vec![
        RData::DNAME(DNAME(name())),
        RData::PX(PX {
            preference: 1,
            map822: name(),
            mapx400: name(),
        }),
        RData::KX(KX {
            preference: 1,
            exchanger: name(),
        }),
        RData::SRV(SRV {
            priority: 1,
            weight: 1,
            port: 80,
            target: name(),
        }),
        RData::NSEC(NSEC::from_types(name(), &[TYPE::A])),
        RData::AFSDB(AFSDB {
            subtype: 1,
            hostname: name(),
        }),
        RData::RP(RP {
            mbox: name(),
            txt: name(),
        }),
    ]
}

fn packet_with(rdata: RData<'static>) -> Packet<'static> {
    let mut packet = Packet::new_reply(0);
    packet.questions.push(question("host.example.local", false));
    packet.answers.push(ResourceRecord::new(
        Name::new_unchecked("host.example.local"),
        CLASS::IN,
        10,
        rdata,
    ));
    packet
}

#[test]
fn names_are_compressed_according_to_the_options() {
    let compressing = WritingOptions::default().with_compression();

    for rdata in records("host.example.local") {
        let packet = packet_with(rdata);
        let plain = packet.build_bytes_vec().unwrap();
        let dns = packet.build_bytes_vec_with(compressing).unwrap();
        let mdns_bytes = packet.build_bytes_vec_with(compressing.mdns()).unwrap();
        let uncompressed_mdns = packet
            .build_bytes_vec_with(WritingOptions::default().mdns())
            .unwrap();

        assert!(mdns_bytes.len() < dns.len(), "{:?}", packet.answers[0]);
        assert_eq!(plain, uncompressed_mdns);

        for bytes in [plain.clone(), dns, mdns_bytes] {
            let parsed = Packet::parse_with(&bytes, mdns()).unwrap();
            assert_eq!(plain, parsed.build_bytes_vec().unwrap());
        }
    }
}

#[test]
fn rfc_1035_names_are_compressed_in_both_modes() {
    let name = || Name::new_unchecked("host.example.local");
    let soa = SOA {
        mname: name(),
        rname: name(),
        serial: 1,
        refresh: 1,
        retry: 1,
        expire: 1,
        minimum: 1,
    };
    let all = [
        RData::NS(NS(name())),
        RData::PTR(PTR(name())),
        RData::MX(MX {
            preference: 1,
            exchange: name(),
        }),
        RData::SOA(soa),
    ];

    for rdata in all {
        let packet = packet_with(rdata);
        let compressing = WritingOptions::default().with_compression();
        let dns = packet.build_bytes_vec_with(compressing).unwrap();

        assert!(dns.len() < packet.build_bytes_vec().unwrap().len());
        assert_eq!(
            dns,
            packet.build_bytes_vec_with(compressing.mdns()).unwrap()
        );
    }
}

#[test]
fn truncated_dname_and_px_are_rejected() {
    for rdata in records("example.local").into_iter().take(2) {
        let mut bytes = packet_with(rdata).build_bytes_vec().unwrap();
        bytes.pop();
        assert!(Packet::parse(&bytes).is_err());
    }
}

#[test]
fn mdns_names_must_be_utf8() {
    // A question for the single byte label 0xff
    let bytes = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, 1, 0, 1];

    assert!(Packet::parse(&bytes).is_ok());
    assert!(matches!(
        Packet::parse_with(&bytes, mdns()),
        Err(SimpleDnsError::InvalidUtf8String(_))
    ));

    assert!(Name::new(r"\255.local").is_ok());
    assert!(matches!(
        Name::new_mdns(r"\255.local"),
        Err(SimpleDnsError::InvalidUtf8String(_))
    ));
}

#[test]
fn mdns_validates_utf8_of_names_in_record_data() {
    let mut bytes = packet_with(RData::PTR(PTR(Name::new_unchecked("caf\u{e9}.local"))))
        .build_bytes_vec()
        .unwrap();
    assert!(Packet::parse_with(&bytes, mdns()).is_ok());

    // Break the two byte character
    let position = bytes.windows(2).position(|w| w == [0xc3, 0xa9]).unwrap();
    bytes[position + 1] = b'a';

    assert!(Packet::parse(&bytes).is_ok());
    assert!(Packet::parse_with(&bytes, mdns()).is_err());
}
