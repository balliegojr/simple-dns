#![cfg(feature = "async-tokio")]
#![cfg(not(target_os = "macos"))]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::str::FromStr;
use std::time::Duration;

use simple_dns::{
    rdata::{RData, SRV},
    Name, Packet, ResourceRecord, CLASS,
};
use simple_mdns::async_discovery::{OneShotMdnsResolver, SimpleMdnsResponder};

use simple_mdns::conversion_utils::{ip_addr_to_resource_record, socket_addr_to_srv_and_address};

async fn get_oneshot_responder(srv_name: Name<'static>) -> SimpleMdnsResponder {
    let mut responder = SimpleMdnsResponder::default();
    let (r1, r2) = socket_addr_to_srv_and_address(
        &srv_name,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
        0,
    );
    responder.add_resource(r1).await;
    responder.add_resource(r2).await;
    responder
}

#[tokio::test]
async fn one_shot_resolver_address_query() {
    let _responder = get_oneshot_responder(Name::new_unchecked("_async._tcp.local")).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut resolver = OneShotMdnsResolver::new().expect("Failed to create resolver");
    resolver.set_unicast_response(false);
    let answer = resolver.query_service_address("_async._tcp.local").await;

    assert!(answer.is_ok());
    let answer = answer.unwrap();
    assert!(answer.is_some());
    assert_eq!(Ipv4Addr::LOCALHOST, answer.unwrap());

    let answer = resolver
        .query_service_address_and_port("_async._tcp.local")
        .await;
    assert!(answer.is_ok());
    let answer = answer.unwrap();
    assert!(answer.is_some());
    assert_eq!(
        SocketAddr::from_str("127.0.0.1:8080").unwrap(),
        answer.unwrap()
    )
}

#[tokio::test]
async fn one_shot_resolver_timeout() {
    let resolver = OneShotMdnsResolver::new().expect("Failed to create resolver");
    let answer = resolver
        .query_service_address("_async_miss._tcp.local")
        .await;
    assert!(answer.is_ok());
    let answer = answer.unwrap();
    assert!(answer.is_none());
}

#[tokio::test]
async fn one_shot_resolver_uses_the_address_of_the_srv_target() {
    let host = Name::new_unchecked("_async_target_host.local");
    let mut response = Packet::new_reply(0);
    response.answers.push(ResourceRecord::new(
        Name::new_unchecked("_async_target._tcp.local"),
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

    let answer = resolver
        .query_service_address_and_port("_async_target._tcp.local")
        .await;
    responder.join().unwrap();
    assert_eq!(
        Some(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 8080)),
        answer.unwrap()
    );
}

#[tokio::test]
async fn one_shot_resolver_skips_records_of_other_types() {
    let name = Name::new_unchecked("_async_many._tcp.local");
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

    let answer = resolver
        .query_service_address("_async_many._tcp.local")
        .await;
    responder.join().unwrap();
    assert_eq!(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), answer.unwrap());
}
