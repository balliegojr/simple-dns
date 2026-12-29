#![cfg(feature = "sync")]
#![cfg(not(target_os = "macos"))]

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    str::FromStr,
    thread,
    time::Duration,
};

use simple_dns::{
    rdata::{RData, SRV},
    Name, Packet, ResourceRecord, CLASS,
};
use simple_mdns::{
    conversion_utils::{ip_addr_to_resource_record, socket_addr_to_srv_and_address},
    sync_discovery::{OneShotMdnsResolver, SimpleMdnsResponder},
};

fn get_oneshot_responder(srv_name: Name<'static>) -> SimpleMdnsResponder {
    let mut responder = SimpleMdnsResponder::default();
    let (r1, r2) = socket_addr_to_srv_and_address(
        &srv_name,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
        0,
    );
    responder.add_resource(r1);
    responder.add_resource(r2);
    responder
}

#[test]
fn one_shot_resolver_timeout_with_other_traffic() {
    let mut other_response = simple_dns::Packet::new_reply(0);
    let (_, address) = socket_addr_to_srv_and_address(
        &Name::new_unchecked("_sync_other._tcp.local"),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
        10,
    );
    other_response.answers.push(address);
    let response = other_response.build_bytes_vec().unwrap();
    let query = simple_dns::Packet::new_query(0).build_bytes_vec().unwrap();

    // The gaps between the packets are shorter than the read timeout of the resolver
    let traffic = thread::spawn(move || {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        for _ in 0..200 {
            socket.send_to(&response, "224.0.0.251:5353").unwrap();
            socket.send_to(&query, "224.0.0.251:5353").unwrap();
            thread::sleep(Duration::from_millis(10));
        }
    });

    let mut resolver = OneShotMdnsResolver::new().expect("Failed to create resolver");
    resolver.set_query_timeout(Duration::from_millis(300));
    let start = std::time::Instant::now();
    let answer = resolver.query_service_address("_sync_miss_traffic._tcp.local");
    let elapsed = start.elapsed();
    traffic.join().unwrap();

    assert!(answer.unwrap().is_none());
    assert!(
        elapsed < Duration::from_secs(1),
        "timeout after {elapsed:?}"
    );
}

#[test]
fn one_shot_resolver_address_query() {
    let _responder = get_oneshot_responder(Name::new_unchecked("_sync._tcp.local"));
    thread::sleep(Duration::from_millis(500));

    let mut resolver = OneShotMdnsResolver::new().expect("Failed to create resolver");
    resolver.set_unicast_response(false);
    let answer = resolver.query_service_address("_sync._tcp.local");

    assert!(answer.is_ok());
    let answer = answer.unwrap();
    assert!(answer.is_some());
    assert_eq!(Ipv4Addr::LOCALHOST, answer.unwrap());

    let answer = resolver.query_service_address_and_port("_sync._tcp.local");
    assert!(answer.is_ok());
    let answer = answer.unwrap();
    assert!(answer.is_some());
    assert_eq!(
        SocketAddr::from_str("127.0.0.1:8080").unwrap(),
        answer.unwrap()
    )
}

#[test]
fn one_shot_resolver_timeout() {
    let resolver = OneShotMdnsResolver::new().expect("Failed to create resolver");
    let answer = resolver.query_service_address("_sync_miss._tcp.local");
    assert!(answer.is_ok());
    let answer = answer.unwrap();
    assert!(answer.is_none());
}

#[test]
fn one_shot_resolver_uses_the_address_of_the_srv_target() {
    let host = Name::new_unchecked("_sync_target_host.local");
    let mut response = Packet::new_reply(0);
    response.answers.push(ResourceRecord::new(
        Name::new_unchecked("_sync_target._tcp.local"),
        CLASS::IN,
        10,
        RData::SRV(SRV {
            priority: 0,
            weight: 0,
            port: 8080,
            target: host.clone(),
        }),
    ));
    response.additional_records.push(ip_addr_to_resource_record(
        &host,
        Ipv4Addr::LOCALHOST.into(),
        10,
    ));
    let response = response.build_bytes_vec().unwrap();

    let resolver = OneShotMdnsResolver::new().expect("Failed to create resolver");
    let responder = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.send_to(&response, "224.0.0.251:5353").unwrap();
    });

    let answer = resolver.query_service_address_and_port("_sync_target._tcp.local");
    responder.join().unwrap();
    assert_eq!(
        Some(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 8080)),
        answer.unwrap()
    );
}

#[test]
fn one_shot_resolver_skips_records_of_other_types() {
    let name = Name::new_unchecked("_sync_many._tcp.local");
    let mut response = Packet::new_reply(0);
    let (srv, address) = socket_addr_to_srv_and_address(
        &name,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
        10,
    );
    response.answers.push(srv);
    response.answers.push(address);
    let response = response.build_bytes_vec().unwrap();

    let resolver = OneShotMdnsResolver::new().expect("Failed to create resolver");
    let responder = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.send_to(&response, "224.0.0.251:5353").unwrap();
    });

    let answer = resolver.query_service_address("_sync_many._tcp.local");
    responder.join().unwrap();
    assert_eq!(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), answer.unwrap());
}
