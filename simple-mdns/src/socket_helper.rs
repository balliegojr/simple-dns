#![allow(unused_imports)]
#![allow(unused)]

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    time::Duration,
};

use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};

use crate::{
    network_scope::{MULTICAST_ADDR_IPV4, MULTICAST_ADDR_IPV6, MULTICAST_PORT},
    NetworkScope,
};

/// Creates the socket that sends the messages of `network_scope`, through its interface
pub fn sender_socket(network_scope: NetworkScope) -> io::Result<UdpSocket> {
    let socket = unattached_sender_socket(network_scope)?;
    set_outgoing_interface(&SockRef::from(&socket), network_scope)?;

    Ok(socket)
}

/// Like [`sender_socket`], but the interface has to be set with [`set_outgoing_interface`]
pub fn unattached_sender_socket(network_scope: NetworkScope) -> io::Result<UdpSocket> {
    let (domain, unspecified) = if network_scope.is_v4() {
        (Domain::IPV4, IpAddr::from(Ipv4Addr::UNSPECIFIED))
    } else {
        (Domain::IPV6, IpAddr::from(Ipv6Addr::UNSPECIFIED))
    };

    let socket = create_socket(domain)?;
    // Keeps the IPv4 multicast messages out of the IPv6 socket
    if !network_scope.is_v4() {
        socket.set_only_v6(true)?;
    }

    // The socket is read for the messages sent to this host, the multicast ones are received by
    // the socket of `join_multicast`
    #[cfg(target_os = "linux")]
    if network_scope.is_v4() {
        socket.set_multicast_all_v4(false)?;
    } else {
        socket.set_multicast_all_v6(false)?;
    }

    // RFC 6762 §6: mDNS messages MUST be sent from UDP source port 5353
    socket.bind(&SockAddr::from(SocketAddr::new(
        unspecified,
        MULTICAST_PORT,
    )))?;

    Ok(socket.into())
}

/// Without this the multicast messages leave through the default interface
pub fn set_outgoing_interface(socket: &SockRef, network_scope: NetworkScope) -> io::Result<()> {
    match network_scope {
        NetworkScope::V4WithInterface(ref interface) => socket.set_multicast_if_v4(interface),
        NetworkScope::V6WithInterface(interface) => socket.set_multicast_if_v6(interface),
        NetworkScope::V4 | NetworkScope::V6 => Ok(()),
    }
}

/// Creates the socket that receives the multicast messages, it has to join the group with
/// [`join_group`]
pub fn receiver_socket(network_scope: NetworkScope) -> io::Result<UdpSocket> {
    let socket = if network_scope.is_v4() {
        let socket = create_socket(Domain::IPV4)?;
        bind_multicast(socket, &MULTICAST_ADDR_IPV4.into(), MULTICAST_PORT)?
    } else {
        let socket = create_socket(Domain::IPV6)?;
        socket.set_only_v6(true)?;
        bind_multicast(socket, &IpAddr::V6(MULTICAST_ADDR_IPV6), MULTICAST_PORT)?
    };

    Ok(socket.into())
}

/// Joins the multicast group on the interface of `network_scope`
pub fn join_group(socket: &SockRef, network_scope: NetworkScope) -> io::Result<()> {
    match network_scope {
        NetworkScope::V4 => socket.join_multicast_v4(&MULTICAST_ADDR_IPV4, &Ipv4Addr::UNSPECIFIED),
        NetworkScope::V4WithInterface(ref interface) => {
            socket.join_multicast_v4(&MULTICAST_ADDR_IPV4, interface)
        }
        NetworkScope::V6 => socket.join_multicast_v6(&MULTICAST_ADDR_IPV6, 0),
        NetworkScope::V6WithInterface(interface) => {
            socket.join_multicast_v6(&MULTICAST_ADDR_IPV6, interface)
        }
    }
}

pub fn join_multicast(network_scope: NetworkScope) -> io::Result<UdpSocket> {
    let socket = receiver_socket(network_scope)?;
    join_group(&SockRef::from(&socket), network_scope)?;

    Ok(socket)
}

#[cfg(feature = "async-tokio")]
pub fn nonblocking(socket: UdpSocket) -> io::Result<tokio::net::UdpSocket> {
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}

fn create_socket(domain: Domain) -> io::Result<Socket> {
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    socket.set_reuse_address(true)?;

    #[cfg(not(windows))]
    socket.set_reuse_port(true)?;

    Ok(socket)
}

#[cfg(unix)]
fn bind_multicast(socket: Socket, address: &IpAddr, port: u16) -> io::Result<Socket> {
    // FIXME: this should not be necessary, why is it not possible to bind on the address for ipv6?
    let addr = match address {
        IpAddr::V4(_) => SockAddr::from(SocketAddr::new(*address, port)),
        IpAddr::V6(_) => SockAddr::from(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port)),
    };

    socket.bind(&addr)?;

    Ok(socket)
}

#[cfg(windows)]
fn bind_multicast(socket: Socket, address: &IpAddr, port: u16) -> io::Result<Socket> {
    let addr = match address {
        IpAddr::V4(_) => SockAddr::from(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port)),
        IpAddr::V6(_) => SockAddr::from(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port)),
    };

    socket.bind(&addr)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_socket_uses_the_interface_of_the_scope() {
        let interface = Ipv4Addr::LOCALHOST;
        let socket = sender_socket(NetworkScope::V4WithInterface(interface)).unwrap();
        assert_eq!(interface, SockRef::from(&socket).multicast_if_v4().unwrap());

        // The loopback interface
        let socket = sender_socket(NetworkScope::V6WithInterface(1)).unwrap();
        assert_eq!(1, SockRef::from(&socket).multicast_if_v6().unwrap());
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    pub fn test_can_bind_multicast() {
        join_multicast(NetworkScope::V4).expect("Failed to join IPV4 multicast");
        join_multicast(NetworkScope::V6).expect("Failed to join IPV6 multicast");
    }
}
