#![cfg(all(feature = "sync", feature = "async-tokio"))]
#![cfg(not(target_os = "macos"))]

use std::{
    net::{Ipv4Addr, UdpSocket},
    thread,
    time::Duration,
};

use simple_dns::{
    rdata::TXT, Name, Packet, PacketFlag, Question, ResourceRecord, WritingOptions, CLASS, OPCODE,
    QCLASS, RCODE, TYPE,
};
use simple_mdns::{
    async_discovery, conversion_utils::ip_addr_to_resource_record, sync_discovery,
    InstanceInformation,
};

const MULTICAST: &str = "224.0.0.251:5353";

fn query(name: &str, qtype: TYPE, id: u16) -> Packet<'_> {
    let mut packet = Packet::new_query(id);
    packet.questions.push(Question::new(
        Name::new_unchecked(name),
        qtype.into(),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    packet
}

fn address(name: &str, ip: [u8; 4]) -> ResourceRecord<'_> {
    ip_addr_to_resource_record(&Name::new_unchecked(name), Ipv4Addr::from(ip).into(), 120)
}

fn bytes(packet: &Packet) -> Vec<u8> {
    packet
        .build_bytes_vec_with(WritingOptions::new().mdns(true))
        .unwrap()
}

/// A socket on another port than 5353, so it receives the replies by unicast
fn legacy_socket() -> UdpSocket {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(1500)))
        .unwrap();
    socket
}

fn receive(socket: &UdpSocket) -> Option<Vec<u8>> {
    let mut buf = [0u8; 9000];
    let (count, _) = socket.recv_from(&mut buf).ok()?;
    Some(buf[..count].to_vec())
}

/// Sends the datagrams to the multicast group after giving the caller time to send its query
fn send_later(datagrams: Vec<Vec<u8>>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(200));
        let socket = legacy_socket();
        for datagram in datagrams {
            socket.send_to(&datagram, MULTICAST).unwrap();
        }
    })
}

/// Checks a responder that has the addresses 10.0.0.1 and 10.0.0.2 for `name`
fn check_responder(name: &str) {
    let socket = legacy_socket();

    let mut ignored = query(name, TYPE::A, 1);
    *ignored.opcode_mut() = OPCODE::ServerStatusRequest;
    socket.send_to(&bytes(&ignored), MULTICAST).unwrap();
    let mut ignored = query(name, TYPE::A, 2);
    *ignored.rcode_mut() = RCODE::ServerFailure;
    socket.send_to(&bytes(&ignored), MULTICAST).unwrap();
    assert_eq!(None, receive(&socket));

    // The known answers of a truncated query are in the packets that follow it
    let mut first = query(name, TYPE::A, 3);
    first.set_flags(PacketFlag::TRUNCATION);
    socket.send_to(&bytes(&first), MULTICAST).unwrap();
    thread::sleep(Duration::from_millis(100));
    let mut known = Packet::new_query(3);
    known.answers.push(address(name, [10, 0, 0, 1]));
    socket.send_to(&bytes(&known), MULTICAST).unwrap();

    let reply = receive(&socket).expect("No reply");
    let reply = Packet::parse(&reply).unwrap();
    assert_eq!(3, reply.id());
    assert_eq!(
        vec![address(name, [10, 0, 0, 2])],
        reply.answers,
        "the known answer must not be sent"
    );
    assert_eq!(None, receive(&socket), "only one reply is expected");
}

#[test]
fn sync_responder() {
    let name = "_rfc_sync._tcp.local";
    let mut responder = sync_discovery::SimpleMdnsResponder::default();
    responder.add_resource(address(name, [10, 0, 0, 1]).into_owned());
    responder.add_resource(address(name, [10, 0, 0, 2]).into_owned());
    thread::sleep(Duration::from_millis(300));

    check_responder(name);
}

#[tokio::test(flavor = "multi_thread")]
async fn async_responder() {
    let name = "_rfc_async._tcp.local";
    let mut responder = async_discovery::SimpleMdnsResponder::default();
    responder
        .add_resource(address(name, [10, 0, 0, 1]).into_owned())
        .await;
    responder
        .add_resource(address(name, [10, 0, 0, 2]).into_owned())
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    tokio::task::spawn_blocking(|| check_responder(name))
        .await
        .unwrap();
}

fn instance() -> InstanceInformation {
    InstanceInformation::new("a".into())
        .with_ip_address(Ipv4Addr::new(10, 0, 0, 1).into())
        .with_ip_address(Ipv4Addr::new(10, 0, 0, 2).into())
}

#[test]
fn sync_service_discovery() {
    let _discovery =
        sync_discovery::ServiceDiscovery::new(instance(), "_rfc_sd._tcp.local", 120).unwrap();
    thread::sleep(Duration::from_millis(1500));

    check_responder("a._rfc_sd._tcp.local");
}

#[tokio::test(flavor = "multi_thread")]
async fn async_service_discovery() {
    let _discovery =
        async_discovery::ServiceDiscovery::new(instance(), "_rfc_asd._tcp.local", 120).unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;

    tokio::task::spawn_blocking(|| check_responder("a._rfc_asd._tcp.local"))
        .await
        .unwrap();
}

/// A valid response to `name` preceded by datagrams that the resolvers must skip
fn skipped_and_valid_responses(name: &str) -> Vec<Vec<u8>> {
    let mut wrong_opcode = Packet::new_reply(0);
    *wrong_opcode.opcode_mut() = OPCODE::ServerStatusRequest;
    wrong_opcode.answers.push(address(name, [10, 0, 0, 1]));

    let mut wrong_rcode = Packet::new_reply(0);
    *wrong_rcode.rcode_mut() = RCODE::ServerFailure;
    wrong_rcode.answers.push(address(name, [10, 0, 0, 2]));

    let mut unrelated = Packet::new_reply(0);
    unrelated
        .answers
        .push(address("unrelated.local", [10, 0, 0, 3]));

    let mut valid = Packet::new_reply(0);
    valid.answers.push(address(name, [10, 0, 0, 4]));
    // Larger than 4096 bytes
    for i in 0..30 {
        let text = format!("{i}={}", "x".repeat(200));
        valid.additional_records.push(ResourceRecord::new(
            Name::new_unchecked("large.local"),
            CLASS::IN,
            120,
            simple_dns::rdata::RData::TXT(TXT::new().with_string(&text).unwrap().into_owned()),
        ));
    }
    let valid = bytes(&valid);
    assert!(valid.len() > 4096);

    vec![
        vec![0; 5],
        bytes(&wrong_opcode),
        bytes(&wrong_rcode),
        bytes(&unrelated),
        valid,
    ]
}

#[test]
fn sync_resolver() {
    let name = "rfc-sync-resolver.local";
    let resolver = sync_discovery::OneShotMdnsResolver::new().unwrap();

    let datagrams = skipped_and_valid_responses(name);
    let expected = datagrams.last().cloned();
    let sender = send_later(datagrams);
    // The ID of the response is 0, not the one of the query
    let response = resolver.query_packet(query(name, TYPE::A, 7)).unwrap();
    sender.join().unwrap();
    assert_eq!(expected, response);

    let sender = send_later(skipped_and_valid_responses(name));
    let found = resolver.query_service_address(name).unwrap();
    sender.join().unwrap();
    assert_eq!(Some(Ipv4Addr::new(10, 0, 0, 4).into()), found);
}

#[tokio::test(flavor = "multi_thread")]
async fn async_resolver() {
    let name = "rfc-async-resolver.local";
    let resolver = async_discovery::OneShotMdnsResolver::new().unwrap();

    let datagrams = skipped_and_valid_responses(name);
    let expected = datagrams.last().cloned();
    let sender = send_later(datagrams);
    let response = resolver
        .query_packet(query(name, TYPE::A, 7))
        .await
        .unwrap();
    sender.join().unwrap();
    assert_eq!(expected, response);

    let sender = send_later(skipped_and_valid_responses(name));
    let found = resolver.query_service_address(name).await.unwrap();
    sender.join().unwrap();
    assert_eq!(Some(Ipv4Addr::new(10, 0, 0, 4).into()), found);
}

#[tokio::test]
async fn async_resolver_discards_datagrams_received_before_the_query() {
    let name = "rfc-async-stale.local";
    let mut resolver = async_discovery::OneShotMdnsResolver::new().unwrap();
    resolver.set_query_timeout(Duration::from_millis(300));
    // Nothing answers, so the resolver finds its socket empty
    assert_eq!(None, resolver.query_service_address(name).await.unwrap());

    let mut old = Packet::new_reply(0);
    old.answers.push(address(name, [10, 0, 0, 1]));
    let socket = legacy_socket();
    for _ in 0..3 {
        socket.send_to(&bytes(&old), MULTICAST).unwrap();
    }
    // Blocks the runtime, so it has not seen the datagrams when the query starts
    thread::sleep(Duration::from_millis(100));

    assert_eq!(None, resolver.query_service_address(name).await.unwrap());
}

/// Checks that the responder still replies after a query whose reply doesn't fit in a datagram.
/// `name` must have more than 64 KiB of TXT records and one address
fn check_responder_survives_send_failure(name: &str) {
    let socket = legacy_socket();

    socket
        .send_to(&bytes(&query(name, TYPE::TXT, 1)), MULTICAST)
        .unwrap();
    assert_eq!(None, receive(&socket));

    socket
        .send_to(&bytes(&query(name, TYPE::A, 2)), MULTICAST)
        .unwrap();
    let reply = receive(&socket).expect("The responder stopped");
    assert_eq!(2, Packet::parse(&reply).unwrap().id());
}

/// An address and 300 different TXT records of more than 250 bytes each
fn oversized_records(name: &'static str) -> Vec<ResourceRecord<'static>> {
    let mut records = vec![address(name, [10, 0, 0, 1])];
    records.extend((0..300).map(|i| {
        let text = format!("{i:0>250}");
        let txt = TXT::new().with_string(&text).unwrap().into_owned();
        ResourceRecord::new(
            Name::new_unchecked(name),
            CLASS::IN,
            120,
            simple_dns::rdata::RData::TXT(txt),
        )
    }));
    records
}

#[test]
fn sync_responder_survives_send_failure() {
    let name = "_sync_send_failure.local";
    let mut responder = sync_discovery::SimpleMdnsResponder::new(10);
    for record in oversized_records(name) {
        responder.add_resource(record);
    }
    thread::sleep(Duration::from_millis(200));

    check_responder_survives_send_failure(name);
}

#[tokio::test(flavor = "multi_thread")]
async fn async_responder_survives_send_failure() {
    let name = "_async_send_failure.local";
    let mut responder = async_discovery::SimpleMdnsResponder::new(10);
    for record in oversized_records(name) {
        responder.add_resource(record).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    tokio::task::spawn_blocking(move || check_responder_survives_send_failure(name))
        .await
        .unwrap();
}
