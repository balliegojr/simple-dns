use std::{future::Future, net::SocketAddr, sync::Arc, time::Instant};
use tokio::{net::UdpSocket, select, spawn, sync::RwLock, time::sleep_until};

use simple_dns::{header_buffer, Packet, PacketFlag, ResourceRecord};

use crate::{
    encode_reply,
    query_collector::QueryCollector,
    resource_record_manager::ResourceRecordManager,
    socket_helper::{join_multicast, nonblocking, sender_socket},
    NetworkScope, SimpleMdnsError, MAX_MDNS_PACKET_SIZE,
};

const FIVE_MINUTES: u32 = 60 * 5;

/// A simple mDNS responder aimed for service discovery.
/// In case you don't have a mDNS responder in your network, or for some reason don't want to use the ones available.
///
/// This responder will list for any mDNS query in the network via Multicast and will reply only to the resources that were added.
///
/// ```no_run
///     use simple_mdns::async_discovery::SimpleMdnsResponder;
///     use simple_dns::{Name, CLASS, ResourceRecord, rdata::{RData, A, SRV}};
///     use std::net::Ipv4Addr;
///
///     let mut responder = SimpleMdnsResponder::new(10);
///     let srv_name = Name::new_unchecked("_srvname._tcp.local");
///
///     responder.add_resource(ResourceRecord::new(
///         srv_name.clone(),
///         CLASS::IN,
///         10,
///         RData::A(A { address: Ipv4Addr::LOCALHOST.into() }),
///     ));
///
///     responder.add_resource(ResourceRecord::new(
///         srv_name.clone(),
///         CLASS::IN,
///         10,
///         RData::SRV(SRV {
///             port: 8080,
///             priority: 0,
///             weight: 0,
///             target: srv_name
///         })
///     ));
/// ```
///
/// This struct heavily relies on [`simple_dns`] crate and the same must be added as a dependency
pub struct SimpleMdnsResponder {
    resources: Arc<RwLock<ResourceRecordManager<'static>>>,
    rr_ttl: u32,
}

impl SimpleMdnsResponder {
    /// Creates a new SimpleMdnsResponder with specified ttl and IPV4 scope with UNSPECIFIED
    /// Interface
    pub fn new(rr_ttl: u32) -> Self {
        Self::new_with_scope(rr_ttl, NetworkScope::V4, None::<std::future::Pending<()>>)
    }

    /// Creates a new SimpleMdnsResponder with specified ttl, network scope and optional shutdown
    /// signal.
    ///
    /// The shutdown signal is a any future that, when resolved, will stop the responder internal
    /// loop.
    pub fn new_with_scope<F: Future + Send + 'static>(
        rr_ttl: u32,
        scope: NetworkScope,
        shutdown: Option<F>,
    ) -> Self {
        let responder = Self {
            resources: Arc::new(RwLock::new(ResourceRecordManager::new())),
            rr_ttl,
        };

        let resources = responder.resources.clone();
        spawn(async move {
            if let Err(err) = Self::responder_loop(resources, scope, shutdown).await {
                log::error!("Dns Responder failed: {}", err);
            }
        });
        responder
    }

    /// Register a Resource Record
    pub async fn add_resource(&mut self, resource: ResourceRecord<'static>) {
        let mut resources = self.resources.write().await;
        resources.add_authoritative_resource(resource);
    }

    /// Remove a resource record
    pub async fn remove_resource_record(&mut self, resource: ResourceRecord<'static>) {
        let mut resources = self.resources.write().await;
        resources.remove_resource_record(&resource);
    }

    /// Remove all resource records
    pub async fn clear(&mut self) {
        let mut resources = self.resources.write().await;
        resources.clear();
    }

    async fn responder_loop<F: Future + Send>(
        resources: Arc<RwLock<ResourceRecordManager<'_>>>,
        scope: NetworkScope,
        shutdown: Option<F>,
    ) -> Result<(), SimpleMdnsError> {
        let mut recv_buffer = [0u8; MAX_MDNS_PACKET_SIZE];
        let sender_socket = sender_socket(scope.is_v4()).and_then(nonblocking)?;

        let recv_socket = join_multicast(scope).and_then(nonblocking)?;
        let mut collector = QueryCollector::default();

        let mut recv_and_process = async || -> Result<(), SimpleMdnsError> {
            for (addr, query) in collector.take_due(Instant::now()) {
                Self::send_reply(query, addr, &resources, &sender_socket, &scope).await?;
            }

            let deadline = collector.next_deadline();
            let (count, addr) = select! {
                received = recv_socket.recv_from(&mut recv_buffer) => match received {
                    Ok(received) => received,
                    Err(err) => {
                        log::error!("Failed to read network information {err}");
                        return Ok(());
                    }
                },
                // The expression is evaluated even when the branch is disabled
                _ = sleep_until(deadline.unwrap_or_else(Instant::now).into()), if deadline.is_some() => {
                    return Ok(());
                }
            };

            if header_buffer::has_flags(&recv_buffer[..count], PacketFlag::RESPONSE).unwrap_or(true)
            {
                return Ok(());
            }

            match crate::parse_packet(&recv_buffer[..count]) {
                Ok(packet) if crate::is_standard_message(&packet) => {
                    if let Some(query) = collector.receive(packet, addr, Instant::now()) {
                        Self::send_reply(query, addr, &resources, &sender_socket, &scope).await?;
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    log::error!("Received Invalid packet {err}");
                }
            }

            Ok(())
        };

        match shutdown {
            Some(shutdown) => {
                tokio::pin!(shutdown);

                loop {
                    select! {
                        // The future can't be polled again after it completes
                        _ = &mut shutdown => return Ok(()),
                        _ = recv_and_process() => {}
                    }
                }
            }
            None => loop {
                recv_and_process().await?
            },
        }
    }

    async fn send_reply(
        query: Packet<'_>,
        source: SocketAddr,
        resources: &RwLock<ResourceRecordManager<'_>>,
        sender_socket: &UdpSocket,
        scope: &NetworkScope,
    ) -> Result<(), SimpleMdnsError> {
        let reply = encode_reply(
            query,
            &*resources.read().await,
            source,
            scope.socket_address(),
        );

        match reply {
            Ok(Some((reply, reply_addr))) => {
                // The reply and its address depend on the query, which comes from the
                // network, so a failure here must not stop the responder
                if let Err(err) = sender_socket.send_to(&reply, reply_addr).await {
                    log::error!("Failed to send reply {err}");
                }
            }
            Ok(None) => {}
            Err(err) => log::error!("Failed to build reply {err}"),
        }

        Ok(())
    }

    /// Set the simple mdns responder's rr default ttl in seconds (defaults to 300).
    pub fn set_rr_ttl(&mut self, rr_default_ttl: u32) {
        self.rr_ttl = rr_default_ttl;
    }
}

impl Default for SimpleMdnsResponder {
    fn default() -> Self {
        Self::new(FIVE_MINUTES)
    }
}
