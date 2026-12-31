use crate::{
    socket_helper::{join_multicast, nonblocking, sender_socket},
    NetworkScope, SimpleMdnsError, MAX_MDNS_PACKET_SIZE, UNICAST_RESPONSE,
};
use simple_dns::{
    rdata::RData, Name, Packet, Question, ResourceRecord, WritingOptions, CLASS, TYPE,
};

use std::{
    io::ErrorKind,
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use socket2::SockRef;

use tokio::{
    net::UdpSocket,
    time::{timeout_at, Duration, Instant},
};

const MAX_DISCARDED: usize = 1024;

/// Provides One Shot queries (legacy mDNS)
///
/// Every query will timeout after `query_timeout` elapses (defaults to 3 seconds)
///
/// One Shot queries returns only the first valid response to arrive
/// ```no_run
///     use simple_mdns::async_discovery::OneShotMdnsResolver;
///     use std::time::Duration;
///     
///     let mut resolver = OneShotMdnsResolver::new().expect("Can't create one shot resolver");
///     resolver.set_query_timeout(Duration::from_secs(1));
///     
///     # async {
///     // querying for IP Address
///     let answer = resolver.query_service_address("_myservice._tcp.local").await.expect("Failed to query service address");
///     println!("{:?}", answer);
///     // IpV4Addr or IpV6Addr, depending on what was returned
///    
///     let answer = resolver.query_service_address_and_port("_myservice._tcp.local").await.expect("Failed to query service address and port");
///     println!("{:?}", answer);
///     // SocketAddr, "127.0.0.1:8080", with a ipv4 or ipv6
///
///     # };
/// ```
pub struct OneShotMdnsResolver {
    query_timeout: Duration,
    unicast_response: bool,
    receiver_socket: UdpSocket,
    sender_socket: UdpSocket,
    network_scope: NetworkScope,
}

impl OneShotMdnsResolver {
    /// Creates a new OneShotMdnsResolver using IP V4 with unspecified interface
    pub fn new() -> Result<Self, SimpleMdnsError> {
        Self::new_with_scope(NetworkScope::V4)
    }

    /// Creates a new OneShotMdnsResolver with the specified scope
    pub fn new_with_scope(network_scope: NetworkScope) -> Result<Self, SimpleMdnsError> {
        Ok(Self {
            query_timeout: Duration::from_secs(3),
            unicast_response: UNICAST_RESPONSE,
            sender_socket: sender_socket(network_scope.is_v4()).and_then(nonblocking)?,
            network_scope,
            receiver_socket: join_multicast(network_scope).and_then(nonblocking)?,
        })
    }

    /// Send a query packet and returns the first response
    pub async fn query_packet(
        &self,
        packet: Packet<'_>,
    ) -> Result<Option<Vec<u8>>, SimpleMdnsError> {
        self.discard_received();
        self.sender_socket
            .send_to(
                &packet
                    .build_bytes_vec_with(WritingOptions::default().mdns().with_compression())?,
                self.network_scope.socket_address(),
            )
            .await?;
        let deadline = Instant::now() + self.query_timeout;
        self.get_next_response(|r| crate::answers_any(&packet.questions, r), deadline)
            .await
    }

    /// Send a query for A or AAAA (IP v4 and v6 respectively) resources and return the first address
    pub async fn query_service_address(
        &self,
        service_name: &str,
    ) -> Result<Option<std::net::IpAddr>, SimpleMdnsError> {
        let mut packet = Packet::new_query(0);
        let service_name = Name::new(service_name)?;
        packet.questions.push(Question::new(
            service_name.clone(),
            TYPE::A.into(),
            CLASS::IN.into(),
            self.unicast_response,
        ));

        self.discard_received();
        self.sender_socket
            .send_to(
                &packet
                    .build_bytes_vec_with(WritingOptions::default().mdns().with_compression())?,
                self.network_scope.socket_address(),
            )
            .await?;

        let is_address = |r: &ResourceRecord| {
            r.name == service_name && matches!(r.rdata, RData::A(_) | RData::AAAA(_))
        };
        let deadline = Instant::now() + self.query_timeout;
        loop {
            let buffer = match self.get_next_response(is_address, deadline).await {
                Ok(Some(packet)) => packet,
                Ok(None) => break,
                Err(err) => {
                    log::error!("Received invalid packet: {}", err);
                    continue;
                }
            };

            let response = match crate::parse_packet(&buffer) {
                Ok(packet) => packet,
                Err(err) => {
                    log::error!("Received invalid packet: {}", err);
                    continue;
                }
            };

            for anwser in response.answers {
                if anwser.name != service_name {
                    continue;
                }

                match anwser.rdata {
                    RData::A(a) => return Ok(Some(IpAddr::V4(Ipv4Addr::from(a.address)))),
                    RData::AAAA(aaaa) => return Ok(Some(IpAddr::V6(Ipv6Addr::from(aaaa.address)))),
                    // Records of other types can have the same name
                    _ => continue,
                }
            }
        }

        Ok(None)
    }

    /// Send a query for SRV resources and return the first address and port
    pub async fn query_service_address_and_port(
        &self,
        service_name: &str,
    ) -> Result<Option<std::net::SocketAddr>, SimpleMdnsError> {
        let mut packet = Packet::new_query(0);
        let parsed_name_service = Name::new(service_name)?;
        packet.questions.push(Question::new(
            parsed_name_service.clone(),
            TYPE::SRV.into(),
            CLASS::IN.into(),
            self.unicast_response,
        ));

        self.discard_received();
        self.sender_socket
            .send_to(
                &packet.build_bytes_vec_with(WritingOptions::default().mdns())?,
                self.network_scope.socket_address(),
            )
            .await?;

        let is_service =
            |r: &ResourceRecord| r.name == parsed_name_service && matches!(r.rdata, RData::SRV(_));
        let deadline = Instant::now() + self.query_timeout;
        loop {
            let buffer = match self.get_next_response(is_service, deadline).await {
                Ok(Some(packet)) => packet,
                Ok(None) => break,
                Err(err) => {
                    log::error!("Received invalid packet: {}", err);
                    continue;
                }
            };

            let response = match crate::parse_packet(&buffer) {
                Ok(packet) => packet,
                Err(err) => {
                    log::error!("Received invalid packet: {}", err);
                    continue;
                }
            };

            let Some((srv, address)) = crate::find_service(&response, &parsed_name_service) else {
                continue;
            };

            let address = match address {
                Some(address) => Some(address),
                None => self.query_service_address(&srv.target.to_string()).await?,
            };

            if let Some(address) = address {
                return Ok(Some(SocketAddr::new(address, srv.port)));
            }
        }

        Ok(None)
    }

    /// Set the one shot mdns resolver's query timeout.
    pub fn set_query_timeout(&mut self, query_timeout: Duration) {
        self.query_timeout = query_timeout;
    }

    /// Set the one shot mdns resolver's unicast response.
    pub fn set_unicast_response(&mut self, unicast_response: bool) {
        self.unicast_response = unicast_response;
    }

    /// Discards the datagrams received before a query. Responses are matched by their answers, so an
    /// old one could be taken as the response to the next query
    fn discard_received(&self) {
        // `try_recv_from` of tokio returns `WouldBlock` without reading the socket if the runtime
        // has not seen the datagrams yet, so read the socket directly
        let socket = SockRef::from(&self.receiver_socket);
        let mut buf = [MaybeUninit::uninit(); 1];
        // Bounded, so constant traffic can't block the query
        for _ in 0..MAX_DISCARDED {
            match socket.recv(&mut buf) {
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                // Windows returns an error for a datagram larger than the buffer
                _ => {}
            }
        }
    }

    async fn get_next_response(
        &self,
        accepts: impl Fn(&ResourceRecord) -> bool,
        deadline: Instant,
    ) -> Result<Option<Vec<u8>>, SimpleMdnsError> {
        let mut buf = [0u8; MAX_MDNS_PACKET_SIZE];

        loop {
            match timeout_at(deadline, self.receiver_socket.recv_from(&mut buf[..])).await {
                Ok(read_task) => {
                    let (count, _) = read_task?;
                    if crate::is_response_with(&buf[..count], &accepts) {
                        return Ok(Some(buf[..count].to_vec()));
                    }
                }
                Err(_) => {
                    return Ok(None);
                }
            }
        }
    }
}
