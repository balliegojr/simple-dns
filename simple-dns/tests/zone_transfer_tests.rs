use simple_dns::{
    rdata::{RData, A, SOA},
    Name, Packet, Question, ResourceRecord, CLASS, QTYPE, TYPE,
};

fn soa(serial: u32) -> ResourceRecord<'static> {
    ResourceRecord::new(
        Name::new_unchecked("example.com"),
        CLASS::IN,
        3600,
        RData::SOA(SOA {
            mname: Name::new_unchecked("ns.example.com"),
            rname: Name::new_unchecked("admin.example.com"),
            serial,
            refresh: 7200,
            retry: 900,
            expire: 604800,
            minimum: 300,
        }),
    )
}

fn address(address: u32) -> ResourceRecord<'static> {
    ResourceRecord::new(
        Name::new_unchecked("host.example.com"),
        CLASS::IN,
        3600,
        RData::A(A { address }),
    )
}

fn question(qtype: QTYPE) -> Question<'static> {
    Question::new(
        Name::new_unchecked("example.com"),
        qtype,
        CLASS::IN.into(),
        false,
    )
}

#[test]
fn ixfr_query_has_the_client_soa_in_the_authority_section() {
    let mut query = Packet::new_query(1);
    query.questions.push(question(QTYPE::IXFR));
    query.name_servers.push(soa(1));

    let bytes = query.build_bytes_vec().unwrap();
    let parsed = Packet::parse(&bytes).unwrap();

    assert_eq!(QTYPE::IXFR, parsed.questions[0].qtype);
    assert_eq!(query.name_servers, parsed.name_servers);
}

// RFC 1995 section 4: the order of the records gives the meaning of the response
#[test]
fn ixfr_response_keeps_the_record_order() {
    let mut response = Packet::new_reply(1);
    response.questions.push(question(QTYPE::IXFR));
    response.answers = vec![soa(2), soa(1), address(1), soa(2), address(2), soa(2)];

    let bytes = response.build_bytes_vec().unwrap();
    let parsed = Packet::parse(&bytes).unwrap();

    assert_eq!(response.answers, parsed.answers);
}

// RFC 5936 section 2.2.2: only the first message of a response needs the question
#[test]
fn axfr_response_message_without_question() {
    let mut response = Packet::new_reply(1);
    response.answers = vec![address(1), soa(1)];

    let bytes = response.build_bytes_vec().unwrap();
    let parsed = Packet::parse(&bytes).unwrap();

    assert!(parsed.questions.is_empty());
    assert_eq!(response.answers, parsed.answers);
}

#[test]
fn zone_transfers_match_no_record() {
    for record in [soa(1), address(1)] {
        assert!(!record.match_qtype(QTYPE::AXFR));
        assert!(!record.match_qtype(QTYPE::IXFR));
        assert!(record.match_qtype(QTYPE::ANY));
    }
    assert!(address(1).match_qtype(TYPE::A.into()));
}
