//! Each test changes the network, so it runs again inside its own network namespace. They are
//! skipped if unprivileged namespaces are not available
#![cfg(all(target_os = "linux", feature = "async-tokio", feature = "sync"))]

use std::{
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    process::Command,
    time::{Duration, Instant},
};

use simple_dns::{
    rdata::RData, rdata::SRV, Name, Packet, PacketFlag, Question, ResourceRecord, CLASS, TYPE,
};
use simple_mdns::{
    async_discovery::ServiceDiscovery, sync_discovery, InstanceInformation, NetworkScope,
    SimpleMdnsError,
};
use socket2::{Domain, Socket, Type};

const IN_NAMESPACE: &str = "SIMPLE_MDNS_TEST_NAMESPACE";

/// Returns true inside the namespace. Otherwise runs `test` again in a new one
fn in_own_namespace(test: &str) -> bool {
    if std::env::var_os(IN_NAMESPACE).is_some() {
        run("ip link set lo up");
        return true;
    }

    let available = Command::new("unshare")
        .args(["-rn", "ip", "link", "set", "lo", "up"])
        .status()
        .is_ok_and(|status| status.success());
    if !available {
        eprintln!("Skipping {test}, a network namespace can't be created");
        return false;
    }

    let status = Command::new("unshare")
        .arg("-rn")
        .arg(std::env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture"])
        .env(IN_NAMESPACE, "1")
        .status()
        .unwrap();
    assert!(status.success(), "{test} failed");

    false
}

fn run(command: &str) {
    let mut args = command.split(' ');
    let status = Command::new(args.next().unwrap())
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "{command} failed");
}

fn add_network() {
    run("ip link add d0 type dummy");
    run("ip link set d0 multicast on up");
    run("ip addr add 10.0.0.1/24 dev d0");
    run("ip route add default dev d0");
}

fn instance(name: &str) -> InstanceInformation {
    InstanceInformation::new(name.into()).with_socket_address("10.0.0.1:8080".parse().unwrap())
}

async fn sleep(millis: u64) {
    tokio::time::sleep(Duration::from_millis(millis)).await
}

#[tokio::test]
async fn discovery_starts_when_the_network_becomes_available() {
    if !in_own_namespace("discovery_starts_when_the_network_becomes_available") {
        return;
    }

    let service = "_startup._tcp.local";
    let mut a = ServiceDiscovery::new(instance("a"), service, 60).unwrap();
    sleep(500).await;
    let result = a.announce(false).await;
    assert!(
        matches!(result, Err(ref err) if !matches!(err, SimpleMdnsError::ServiceDiscoveryStopped)),
        "{result:?}"
    );

    add_network();
    sleep(3000).await;
    let b = ServiceDiscovery::new(instance("b"), service, 60).unwrap();
    sleep(2000).await;

    assert_eq!(1, a.get_known_services().await.len());
    assert_eq!(1, b.get_known_services().await.len());
}

const MULTICAST: &str = "224.0.0.251:5353";

/// A socket that receives everything sent to the multicast group
fn observer() -> UdpSocket {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
    socket.set_reuse_address(true).unwrap();
    socket.set_reuse_port(true).unwrap();
    let address: SocketAddr = MULTICAST.parse().unwrap();
    socket.bind(&address.into()).unwrap();
    socket
        .join_multicast_v4(&Ipv4Addr::new(224, 0, 0, 251), &Ipv4Addr::UNSPECIFIED)
        .unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    socket.into()
}

fn count_queries(socket: &UdpSocket, during: Duration) -> usize {
    let end = Instant::now() + during;
    let mut buffer = [0u8; 9000];
    let mut queries = 0;
    while Instant::now() < end {
        if let Ok((count, _)) = socket.recv_from(&mut buffer) {
            let packet = Packet::parse(&buffer[..count]).unwrap();
            queries += usize::from(!packet.has_flags(PacketFlag::RESPONSE));
        }
    }

    queries
}

/// Announces a peer that expires shortly after
fn announce_peer(socket: &UdpSocket, service: &str) {
    let name = format!("peer.{service}");
    let name = Name::new_unchecked(&name);
    let srv = SRV {
        port: 8080,
        priority: 0,
        weight: 0,
        target: name.clone(),
    };
    let mut packet = Packet::new_reply(0);
    packet.answers.push(ResourceRecord::new(
        name.clone(),
        CLASS::IN,
        2,
        RData::SRV(srv),
    ));
    socket
        .send_to(&packet.build_bytes_vec().unwrap(), MULTICAST)
        .unwrap();
}

/// The queries are sent with an increasing interval, which starts again when a peer is lost
fn assert_periodic_queries(observer: &UdpSocket, service: &str) {
    // At 0, 1 and 3 seconds
    assert!(count_queries(observer, Duration::from_millis(4500)) >= 3);

    // The next ones are at 7, 15 and 31 seconds
    count_queries(observer, Duration::from_millis(11500));
    announce_peer(observer, service);
    // The refresh of the peer alone sends at most two queries
    assert!(count_queries(observer, Duration::from_secs(11)) >= 4);
}

#[test]
fn sync_discovery_keeps_querying() {
    if !in_own_namespace("sync_discovery_keeps_querying") {
        return;
    }

    add_network();
    let observer = observer();
    let service = "_syncquery._tcp.local";
    let _discovery = sync_discovery::ServiceDiscovery::new(instance("a"), service, 60).unwrap();
    assert_periodic_queries(&observer, service);
}

#[test]
fn async_discovery_keeps_querying() {
    if !in_own_namespace("async_discovery_keeps_querying") {
        return;
    }

    add_network();
    let observer = observer();
    let service = "_asyncquery._tcp.local";
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _guard = runtime.enter();
    let _discovery = ServiceDiscovery::new(instance("a"), service, 60).unwrap();
    assert_periodic_queries(&observer, service);
}

#[tokio::test]
async fn discovery_keeps_running_while_the_channel_is_full() {
    if !in_own_namespace("discovery_keeps_running_while_the_channel_is_full") {
        return;
    }

    add_network();
    let service = "_full._tcp.local";
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    tx.send(instance("first")).await.unwrap();
    let mut a =
        ServiceDiscovery::new_with_scope(instance("a"), service, 60, Some(tx), NetworkScope::V4)
            .unwrap();
    sleep(500).await;
    let _b = ServiceDiscovery::new(instance("b"), service, 60).unwrap();
    sleep(2000).await;

    let announced = tokio::time::timeout(Duration::from_secs(1), a.announce(false)).await;
    assert!(matches!(announced, Ok(Ok(()))), "{announced:?}");
    assert_eq!(1, a.get_known_services().await.len());

    assert_eq!("first", rx.recv().await.unwrap().unescaped_instance_name());
    assert_eq!("b", rx.recv().await.unwrap().unescaped_instance_name());
}

/// Sends a query to the address of this host instead of the multicast group
fn assert_direct_query_is_answered(service: &str) {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let mut query = Packet::new_query(7);
    query.questions.push(Question::new(
        Name::new_unchecked(service),
        TYPE::PTR.into(),
        CLASS::IN.into(),
        false,
    ));
    socket
        .send_to(&query.build_bytes_vec().unwrap(), "10.0.0.1:5353")
        .unwrap();

    let mut buffer = [0u8; 9000];
    let (count, _) = socket.recv_from(&mut buffer).expect("No reply");
    assert_eq!(7, Packet::parse(&buffer[..count]).unwrap().id());
}

#[test]
fn sync_discovery_answers_direct_queries() {
    if !in_own_namespace("sync_discovery_answers_direct_queries") {
        return;
    }

    add_network();
    let service = "_syncdirect._tcp.local";
    let _discovery = sync_discovery::ServiceDiscovery::new(instance("a"), service, 60).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert_direct_query_is_answered(service);
}

#[test]
fn async_discovery_answers_direct_queries() {
    if !in_own_namespace("async_discovery_answers_direct_queries") {
        return;
    }

    add_network();
    let service = "_asyncdirect._tcp.local";
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _guard = runtime.enter();
    let _discovery = ServiceDiscovery::new(instance("a"), service, 60).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert_direct_query_is_answered(service);
}

const SECOND_INTERFACE: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 1);

fn add_second_interface() {
    run("ip link add d1 type dummy");
    run("ip link set d1 multicast on up");
    run("ip addr add 10.0.1.1/24 dev d1");
}

fn recreate_second_interface() {
    run("ip link del d1");
    add_second_interface();
}

/// Sends a query to the multicast group through the second interface. The socket doesn't join the
/// group, so the query is only received if the service did
fn is_answering(service: &str) -> bool {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket2::SockRef::from(&socket)
        .set_multicast_if_v4(&SECOND_INTERFACE)
        .unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let mut query = Packet::new_query(7);
    query.questions.push(Question::new(
        Name::new_unchecked(service),
        TYPE::PTR.into(),
        CLASS::IN.into(),
        false,
    ));
    socket
        .send_to(&query.build_bytes_vec().unwrap(), MULTICAST)
        .unwrap();

    socket.recv_from(&mut [0u8; 9000]).is_ok()
}

/// The service is created before its interface, which is later recreated: once quickly, and once
/// staying away long enough to be noticed
fn assert_follows_the_interface(service: &str) {
    // Nothing can leave through the other interface
    let observer = observer();
    let mut buffer = [0u8; 9000];
    let end = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < end {
        assert!(observer.recv_from(&mut buffer).is_err());
    }
    drop(observer);

    add_second_interface();
    std::thread::sleep(Duration::from_secs(3));
    assert!(is_answering(service), "not attached to the new interface");

    recreate_second_interface();
    std::thread::sleep(Duration::from_secs(6));
    assert!(is_answering(service), "not attached after a quick change");

    run("ip link del d1");
    std::thread::sleep(Duration::from_secs(6));
    add_second_interface();
    std::thread::sleep(Duration::from_secs(8));
    assert!(is_answering(service), "not attached after being removed");
}

#[test]
fn sync_discovery_follows_the_interface() {
    if !in_own_namespace("sync_discovery_follows_the_interface") {
        return;
    }

    add_network();
    let service = "_synciface._tcp.local";
    let scope = NetworkScope::V4WithInterface(SECOND_INTERFACE);
    let _discovery =
        sync_discovery::ServiceDiscovery::new_with_scope(instance("a"), service, 60, None, scope)
            .unwrap();
    assert_follows_the_interface(service);
}

#[test]
fn async_discovery_follows_the_interface() {
    if !in_own_namespace("async_discovery_follows_the_interface") {
        return;
    }

    add_network();
    let service = "_asynciface._tcp.local";
    let scope = NetworkScope::V4WithInterface(SECOND_INTERFACE);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _guard = runtime.enter();
    let _discovery =
        ServiceDiscovery::new_with_scope(instance("a"), service, 60, None, scope).unwrap();
    assert_follows_the_interface(service);
}
