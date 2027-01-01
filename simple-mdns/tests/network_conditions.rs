//! Each test changes the network, so it runs again inside its own network namespace. They are
//! skipped if unprivileged namespaces are not available
#![cfg(all(target_os = "linux", feature = "async-tokio"))]

use std::{process::Command, time::Duration};

use simple_mdns::{async_discovery::ServiceDiscovery, InstanceInformation, SimpleMdnsError};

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
