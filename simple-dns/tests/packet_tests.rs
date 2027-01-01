use simple_dns::{
    rdata::{RData, A},
    Name, Packet, ParsingOptions, ResourceRecord, SimpleDnsError, WritingOptions, CLASS, QCLASS,
    QTYPE, RCODE, TYPE,
};

#[test]
fn parse_ptr_with_compression() {
    let data: &[u8] = &[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x09, 0x5f, 0x73,
        0x65, 0x72, 0x76, 0x69, 0x63, 0x65, 0x73, 0x07, 0x5f, 0x64, 0x6e, 0x73, 0x2d, 0x73, 0x64,
        0x04, 0x5f, 0x75, 0x64, 0x70, 0x05, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x00, 0x00, 0x0c, 0x80,
        0x01, 0xc0, 0x0c, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x11, 0x09, 0x5f,
        0x73, 0x66, 0x74, 0x70, 0x2d, 0x73, 0x73, 0x68, 0x04, 0x5f, 0x74, 0x63, 0x70, 0xc0, 0x23,
    ];

    assert!(Packet::parse_with(data, ParsingOptions::default().mdns(true)).is_ok());
}

#[test]
fn parse_cache_flush_package() {
    let data: &[u8] = &[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x01, 0x33, 0x01,
        0x63, 0x01, 0x63, 0x01, 0x64, 0x01, 0x33, 0x01, 0x36, 0x01, 0x31, 0x01, 0x37, 0x01, 0x65,
        0x01, 0x62, 0x01, 0x38, 0x01, 0x37, 0x01, 0x39, 0x01, 0x38, 0x01, 0x32, 0x01, 0x31, 0x01,
        0x30, 0x01, 0x30, 0x01, 0x30, 0x01, 0x30, 0x01, 0x30, 0x01, 0x30, 0x01, 0x30, 0x01, 0x30,
        0x01, 0x30, 0x01, 0x30, 0x01, 0x30, 0x01, 0x30, 0x01, 0x30, 0x01, 0x38, 0x01, 0x65, 0x01,
        0x66, 0x03, 0x69, 0x70, 0x36, 0x04, 0x61, 0x72, 0x70, 0x61, 0x00, 0x00, 0x0C, 0x80, 0x01,
        0x00, 0x00, 0x00, 0x78, 0x00, 0x13, 0x0B, 0x69, 0x6C, 0x73, 0x6F, 0x6E, 0x2D, 0x75, 0x78,
        0x33, 0x31, 0x65, 0x05, 0x6C, 0x6F, 0x63, 0x61, 0x6C, 0x00, 0xC0, 0x60, 0x00, 0x01, 0x80,
        0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 0xC0, 0xA8, 0x01, 0x48, 0x02, 0x37, 0x32, 0x01,
        0x31, 0x03, 0x31, 0x36, 0x38, 0x03, 0x31, 0x39, 0x32, 0x07, 0x69, 0x6E, 0x2D, 0x61, 0x64,
        0x64, 0x72, 0xC0, 0x50, 0x00, 0x0C, 0x80, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x02, 0xC0,
        0x60, 0xC0, 0x60, 0x00, 0x1C, 0x80, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x10, 0xFE, 0x80,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x89, 0x78, 0xBE, 0x71, 0x63, 0xDC, 0xC3,
    ];

    assert!(Packet::parse_with(data, ParsingOptions::default().mdns(true)).is_ok());
}

#[test]
fn query_google_com() -> Result<(), SimpleDnsError> {
    let bytes = b"\x00\x03\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06\x67\x6f\x6f\x67\x6c\x65\x03\x63\x6f\x6d\x00\x00\x01\x00\x01";
    let packet = Packet::parse(bytes)?;

    assert!(!packet.has_flags(simple_dns::PacketFlag::RESPONSE));
    assert_eq!(1, packet.questions.len());
    assert_eq!("google.com", packet.questions[0].qname.to_string());
    assert_eq!(QTYPE::TYPE(TYPE::A), packet.questions[0].qtype);
    assert_eq!(QCLASS::CLASS(CLASS::IN), packet.questions[0].qclass);

    Ok(())
}

#[test]
fn reply_google_com() -> Result<(), SimpleDnsError> {
    let bytes = b"\x00\x03\x81\x80\x00\x01\x00\x0b\x00\x00\x00\x00\x06\x67\x6f\x6f\x67\x6c\x65\x03\x63\x6f\x6d\x00\
        \x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x04\x00\x04\x4a\x7d\xec\x23\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x04\
        \x00\x04\x4a\x7d\xec\x25\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x04\x00\x04\x4a\x7d\xec\x27\xc0\x0c\x00\x01\x00\x01\x00\x00\
        \x00\x04\x00\x04\x4a\x7d\xec\x20\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x04\x00\x04\x4a\x7d\xec\x28\xc0\x0c\x00\x01\x00\x01\
        \x00\x00\x00\x04\x00\x04\x4a\x7d\xec\x21\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x04\x00\x04\x4a\x7d\xec\x29\xc0\x0c\x00\x01\
        \x00\x01\x00\x00\x00\x04\x00\x04\x4a\x7d\xec\x22\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x04\x00\x04\x4a\x7d\xec\x24\xc0\x0c\
        \x00\x01\x00\x01\x00\x00\x00\x04\x00\x04\x4a\x7d\xec\x2e\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x04\x00\x04\x4a\x7d\xec\x26";

    let packet = Packet::parse(bytes)?;

    assert!(packet.has_flags(simple_dns::PacketFlag::RESPONSE));
    assert_eq!(1, packet.questions.len());
    assert_eq!(11, packet.answers.len());

    assert_eq!("google.com", packet.answers[0].name.to_string());
    assert_eq!(CLASS::IN, packet.answers[0].class);
    assert_eq!(4, packet.answers[0].ttl);

    match &packet.answers[0].rdata {
        RData::A(a) => {
            assert_eq!(1249766435, a.address)
        }
        _ => panic!("invalid RDATA"),
    }

    Ok(())
}

#[test]
fn compression_multiple_names() {
    let mut packet = Packet::new_query(0);

    packet.answers.push(ResourceRecord::new(
        Name::new_unchecked("a._tcp.local"),
        CLASS::IN,
        10,
        RData::A(A { address: 10 }),
    ));
    packet.answers.push(ResourceRecord::new(
        Name::new_unchecked("b._tcp.local"),
        CLASS::IN,
        10,
        RData::A(A { address: 10 }),
    ));

    packet.answers.push(ResourceRecord::new(
        Name::new_unchecked("b._tcp.local"),
        CLASS::IN,
        10,
        RData::A(A { address: 10 }),
    ));

    let buffer = packet
        .build_bytes_vec_with(WritingOptions::default().compression(true))
        .expect("Failed to generate packet");

    assert!(Packet::parse(&buffer[..]).is_ok());
}

#[test]
fn parse_edns_packet() {
    let mut packet = Packet::new_reply(0);
    *packet.rcode_mut() = RCODE::BADVERS;
    *packet.opt_mut() = Some(simple_dns::rdata::OPT {
        opt_codes: Default::default(),
        udp_packet_size: 500,
        version: 3,
        flags: 0,
    });

    let buffer = packet.build_bytes_vec().expect("Failed to write packet");
    let packet = Packet::parse(&buffer[..]).expect("Failed to parse packet");

    assert_eq!(500, packet.opt().map(|opt| opt.udp_packet_size).unwrap());
    assert_eq!(RCODE::BADVERS, packet.rcode());
    assert_eq!(3, packet.opt().map(|opt| opt.version).unwrap());
}

#[test]
fn edns_flags_survive_parse_and_write() {
    // Reply with a single OPT record (RFC 6891 section 6.1):
    // root name, TYPE=41, UDP size=4096, EXTENDED-RCODE=1 (BADVERS), VERSION=0,
    // DO=1 and another flag bit set, RDLENGTH=0
    let bytes = [
        0x00, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x29,
        0x10, 0x00, 0x01, 0x00, 0x80, 0x01, 0x00, 0x00,
    ];

    let packet = Packet::parse(&bytes[..]).expect("Failed to parse packet");
    assert_eq!(RCODE::BADVERS, packet.rcode());

    assert_eq!(&bytes[..], &packet.build_bytes_vec().unwrap()[..]);
    assert_eq!(
        &bytes[..],
        &packet
            .build_bytes_vec_with(WritingOptions::default().compression(true))
            .unwrap()[..]
    );
}

#[test]
fn compressed_rdata_has_correct_length() {
    let bytes = [
        0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x09, 0x5F, 0x73,
        0x65, 0x72, 0x76, 0x69, 0x63, 0x65, 0x73, 0x07, 0x5F, 0x64, 0x6E, 0x73, 0x2D, 0x73, 0x64,
        0x04, 0x5F, 0x75, 0x64, 0x70, 0x05, 0x6C, 0x6F, 0x63, 0x61, 0x6C, 0x00, 0x00, 0x0C, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x1E, 0x00, 0x0F, 0x07, 0x5F, 0x6D, 0x79, 0x5F, 0x62, 0x67, 0x73,
        0x04, 0x5F, 0x74, 0x63, 0x70, 0xC0, 0x23,
    ];

    assert!(Packet::parse(&bytes[..]).is_ok());
}

#[test]
fn build_bytes_vec_after_parsing_compressed_have_correct_length() {
    let name = "foobar";

    let mut original = Packet::new_reply(0);
    original.answers.push(simple_dns::ResourceRecord::new(
        simple_dns::Name::new("a").unwrap(),
        simple_dns::CLASS::IN,
        30,
        simple_dns::rdata::RData::CNAME(simple_dns::Name::new(name).unwrap().into()),
    ));
    original.answers.push(simple_dns::ResourceRecord::new(
        simple_dns::Name::new("a").unwrap(),
        simple_dns::CLASS::IN,
        30,
        simple_dns::rdata::RData::CNAME(simple_dns::Name::new(name).unwrap().into()),
    ));

    let compressed = original
        .build_bytes_vec_with(WritingOptions::default().compression(true))
        .unwrap();
    let decompressed = Packet::parse(&compressed).unwrap();

    let encoded = decompressed.build_bytes_vec().unwrap();

    assert_eq!(encoded, original.build_bytes_vec().unwrap());
    // Error:    mistakenly set the first 2 bits as if it is a pointer ------+
    //                                                                       |
    // encoded:  [ ...header, ...1st answer, 2nd: qname, type, class, ttl, __2__, 6, "foobar", 0]
    // expected: [ ...header, ...1st answer, 2nd: qname, type, class, ttl, __8__, 6, "foobar", 0]

    let parsed = Packet::parse(&encoded).unwrap(); // Err InsufficientData

    assert_eq!(
        parsed.build_bytes_vec().unwrap(),
        original.build_bytes_vec().unwrap()
    );
}

#[test]
fn parse_rejects_packets_following_too_many_pointers() {
    // The first rdata holds a chain of 100 entries, each one label and a pointer to the previous
    // entry, and every later 16 bytes record has an owner that follows the whole chain
    let mut bytes = vec![0u8; 12];
    bytes[2] = 0x80;
    // The type is from the private use range, so the rdata is not interpreted
    bytes.extend_from_slice(&[0, 0xff, 0, 0, 1, 0, 0, 0, 60, 0, 0]);
    let rdata_start = bytes.len();
    bytes.extend_from_slice(&[1, b'a', 0]);
    let mut top = rdata_start;
    for _ in 0..100 {
        let cell = bytes.len();
        bytes.extend_from_slice(&[1, b'a']);
        bytes.extend_from_slice(&(0xC000 | top as u16).to_be_bytes());
        top = cell;
    }
    let rdata_len = (bytes.len() - rdata_start) as u16;
    bytes[rdata_start - 2..rdata_start].copy_from_slice(&rdata_len.to_be_bytes());

    let mut records = 1u16;
    while bytes.len() + 16 <= u16::MAX as usize {
        bytes.extend_from_slice(&(0xC000 | top as u16).to_be_bytes());
        bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        records += 1;
    }
    bytes[6..8].copy_from_slice(&records.to_be_bytes());

    assert!(matches!(
        Packet::parse(&bytes),
        Err(SimpleDnsError::NameDecodeLimitExceeded)
    ));
}

#[test]
fn parse_large_compressed_packet() {
    let name = Name::new("host.service.example.com").unwrap();

    let mut packet = Packet::new_reply(0);
    for i in 0..4000u32 {
        packet.answers.push(ResourceRecord::new(
            name.clone(),
            CLASS::IN,
            30,
            RData::A(A { address: i }),
        ));
    }

    let bytes = packet
        .build_bytes_vec_with(WritingOptions::default().compression(true))
        .unwrap();
    assert!(bytes.len() <= u16::MAX as usize);

    let parsed = Packet::parse(&bytes).unwrap();
    assert_eq!(4000, parsed.answers.len());
    assert!(parsed.answers.iter().all(|rr| rr.name == name));
}

#[test]
fn parse_ip6_arpa_cnames() {
    // Consecutive 34 labels names share most labels, so the packet is densely compressed
    fn reverse_name(address: u32) -> String {
        let mut nibbles: Vec<String> = format!("{address:032x}")
            .chars()
            .map(|c| c.to_string())
            .collect();
        nibbles.reverse();
        format!("{}.ip6.arpa", nibbles.join("."))
    }

    let names: Vec<String> = (0..2700).map(reverse_name).collect();
    let mut packet = Packet::new_reply(0);
    for pair in names.windows(2) {
        packet.answers.push(ResourceRecord::new(
            Name::new_unchecked(&pair[0]),
            CLASS::IN,
            30,
            RData::CNAME(Name::new_unchecked(&pair[1]).into()),
        ));
    }

    let bytes = packet
        .build_bytes_vec_with(WritingOptions::default().compression(true))
        .unwrap();
    assert!(bytes.len() <= u16::MAX as usize);
    assert_eq!(
        packet.answers.len(),
        Packet::parse(&bytes).unwrap().answers.len()
    );
}

#[test]
fn parse_with_pointer_budget_applies_the_given_limit() {
    // Each name adds one label to the previous one, so it is compressed to that label and a
    // pointer to the previous name. Parsing them takes 0, 1, 2, 3 and 4 jumps.
    // The 2 repeats of the last name are a single pointer to it, a chain of 5 jumps each.
    let names = [
        "local",
        "a.local",
        "b.a.local",
        "c.b.a.local",
        "d.c.b.a.local",
        "d.c.b.a.local",
        "d.c.b.a.local",
    ];
    let mut packet = Packet::new_reply(0);
    for name in names {
        packet.questions.push(simple_dns::Question::new(
            Name::new(name).unwrap(),
            QTYPE::TYPE(TYPE::A),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
    }
    let bytes = packet
        .build_bytes_vec_with(WritingOptions::default().compression(true))
        .unwrap();

    // 0 + 1 + 2 + 3 + 4 + 5 + 5 jumps
    assert!(matches!(
        Packet::parse_with(&bytes, ParsingOptions::default().mdns(true).with_budget(19)),
        Err(SimpleDnsError::NameDecodeLimitExceeded)
    ));
    assert!(
        Packet::parse_with(&bytes, ParsingOptions::default().mdns(true).with_budget(20)).is_ok()
    );
    assert!(
        Packet::parse_with(&bytes, ParsingOptions::default().mdns(true).with_budget(21)).is_ok()
    );
}

#[test]
fn unassigned_opcode_and_rcode_are_written_back_unchanged() {
    // ID=1, flags: OPCODE=3, RCODE=11 (both unassigned in RFC 1035), no sections
    let wire = b"\x00\x01\x18\x0b\x00\x00\x00\x00\x00\x00\x00\x00";

    let packet = Packet::parse(wire).unwrap();

    assert_eq!(&wire[..], &packet.build_bytes_vec().unwrap()[..]);
}

#[test]
fn unassigned_extended_rcode_is_written_back_unchanged() {
    // ID=1, header RCODE=7, one additional record: root name, TYPE=41, UDP size=4096,
    // EXTENDED-RCODE=1, VERSION=0, no flags, RDLENGTH=0. The full RCODE is 23
    let wire = b"\x00\x01\x00\x07\x00\x00\x00\x00\x00\x00\x00\x01\
                 \x00\x00\x29\x10\x00\x01\x00\x00\x00\x00\x00";

    let packet = Packet::parse(wire).unwrap();

    assert_eq!(&wire[..], &packet.build_bytes_vec().unwrap()[..]);
}
