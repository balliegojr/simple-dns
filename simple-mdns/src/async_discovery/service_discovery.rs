use simple_dns::{rdata::RData, MdnsName, Packet, Question, WritingOptions, CLASS, TYPE};
use tokio::{
    net::UdpSocket,
    select, spawn,
    sync::{
        mpsc::{channel, error::SendError, OwnedPermit, Receiver, Sender},
        RwLock,
    },
    time::{sleep_until, Instant},
};

use socket2::SockRef;
use std::{
    collections::{HashSet, VecDeque},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use crate::{
    attachment::{Attachment, Check},
    backoff::{Backoff, MAX_QUERY_INTERVAL},
    query_collector::QueryCollector,
    resource_record_manager::{
        service_discovery_resource_manager, DomainResourceFilter, ResourceRecordManager,
    },
    socket_helper::{nonblocking, receiver_socket, unattached_sender_socket},
    InstanceInformation, NetworkScope, SimpleMdnsError, MAX_MDNS_PACKET_SIZE,
};

/// Notifications kept while the `on_discovery` channel is full
const MAX_PENDING_NOTIFICATIONS: usize = 256;

type AnnounceResult = tokio::sync::oneshot::Sender<Result<(), SimpleMdnsError>>;

/// Service Discovery implementation using DNS-SD.
/// This implementation advertise all the registered addresses, query for the same service on the same network and
/// keeps a cache of known service instances
///
/// Notice that this crate does not provide any means of finding your own ip address. There are crates that provide this kind of feature.
///
/// ## Example
/// ```no_run
/// use simple_mdns::async_discovery::ServiceDiscovery;
/// use simple_mdns::InstanceInformation;
/// use std::str::FromStr;
///
/// let mut discovery = ServiceDiscovery::new(
///     InstanceInformation::new("a".into()).with_socket_address("192.168.1.22:8090".parse().expect("Invalid Socket Address")),
///     "_mysrv._tcp.local",
///     60
/// ).expect("Failed to create service discovery");
///
/// ```
pub struct ServiceDiscovery {
    resource_manager: Arc<RwLock<ResourceRecordManager<'static>>>,
    instance_name: MdnsName<'static>,

    advertise_tx: Sender<(bool, Option<AnnounceResult>)>,
}
impl ServiceDiscovery {
    /// Creates a new ServiceDiscovery by providing `instance_information`, `service_name`, `resource ttl`. The service will be created using IPV4 scope with UNSPECIFIED Interface
    ///
    /// `service_name` must be in the standard specified by the mdns RFC, example: **_my_service._tcp.local**
    /// `resource_ttl` refers to the amount of time in seconds your service will be cached in the dns responder.
    pub fn new(
        instance_information: InstanceInformation,
        service_name: &str,
        resource_ttl: u32,
    ) -> Result<Self, SimpleMdnsError> {
        Self::new_with_scope(
            instance_information,
            service_name,
            resource_ttl,
            None,
            NetworkScope::V4,
        )
    }

    /// Creates a new ServiceDiscovery by providing `instance_information`, `service_name`, `resource ttl`, `on_disovery` and `network_scope`
    ///
    /// `service_name` must be in the standard specified by the mdns RFC, example: **_my_service._tcp.local**
    /// `resource_ttl` refers to the amount of time in seconds your service will be cached in the dns responder.
    /// `on_discovery` channel, if provided, will receive every instance information when
    /// discovered. The service keeps running while the channel is full, and the oldest
    /// notifications are dropped if more than 256 are waiting
    /// `network_scope` to be used. If its interface doesn't exist, or is removed, the service
    /// waits until it is available
    pub fn new_with_scope(
        instance_information: InstanceInformation,
        service_name: &str,
        resource_ttl: u32,
        on_discovery: Option<tokio::sync::mpsc::Sender<InstanceInformation>>,
        network_scope: NetworkScope,
    ) -> Result<Self, SimpleMdnsError> {
        let instance_full_name = format!(
            "{}.{service_name}",
            instance_information.escaped_instance_name()
        );
        let instance_name = MdnsName::new(&instance_full_name)?.into_owned();

        let resource_manager =
            service_discovery_resource_manager(&instance_name, resource_ttl, instance_information)?;

        let resource_manager = Arc::new(RwLock::new(resource_manager));
        let service_discovery = ServiceDiscoveryExecutor {
            instance_name: instance_name.clone(),
            resource_manager: resource_manager.clone(),
            sender_socket: unattached_sender_socket(network_scope).and_then(nonblocking)?,
            network_scope,
        };

        let recv_socket = receiver_socket(network_scope).and_then(nonblocking)?;

        let (advertise_tx, advertise_rx) = channel(10);
        spawn(async {
            if let Err(err) = service_discovery
                .execution_loop(recv_socket, advertise_rx, on_discovery)
                .await
            {
                log::error!("Service discovery failed {err}");
            }
        });

        let announce = advertise_tx.clone();
        spawn(async move {
            let _ = announce.send((false, None)).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            let _ = announce.send((false, None)).await;
        });

        Ok(Self {
            resource_manager,
            instance_name,
            advertise_tx,
        })
    }

    /// Remove service from discovery by announcing with a cache flush and
    /// removing all the internal resource records
    pub async fn remove_service_from_discovery(&mut self) {
        if (self.announce(true).await).is_err() {
            log::error!("Failed to advertise cache flush");
        };
    }

    /// Announce the service by sending a packet with all the resource records in the answers
    /// section. It is not necessary to call this method manually, it will be called automatically
    /// when the instance is added to the discovery.
    ///
    /// if `cache_flush` is true, then the resources are announced as gone, with a TTL of zero, this
    /// will cause them to be removed from any cache that receives the packet.
    pub async fn announce(&mut self, cache_flush: bool) -> Result<(), SimpleMdnsError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.advertise_tx
            .send((cache_flush, Some(tx)))
            .await
            .map_err(|_| SimpleMdnsError::ServiceDiscoveryStopped)?;

        rx.await
            .map_err(|_| SimpleMdnsError::ServiceDiscoveryStopped)?
    }

    /// Return the [`InstanceInformation`] of all known services
    pub async fn get_known_services(&self) -> HashSet<InstanceInformation> {
        self.resource_manager.read().await.get_known_instances(
            self.instance_name
                .get_service_name()
                .expect("invalid instance name")
                .as_ref(),
        )
    }
}

struct ServiceDiscoveryExecutor {
    instance_name: MdnsName<'static>,
    resource_manager: Arc<RwLock<ResourceRecordManager<'static>>>,
    sender_socket: UdpSocket,
    network_scope: NetworkScope,
}

impl ServiceDiscoveryExecutor {
    async fn execution_loop(
        self,
        mut recv_socket: UdpSocket,
        mut advertise: Receiver<(bool, Option<AnnounceResult>)>,
        on_discovery: Option<Sender<InstanceInformation>>,
    ) -> Result<(), SimpleMdnsError> {
        let mut notifications = Notifications::new(on_discovery);
        let mut recv_buffer = [0u8; MAX_MDNS_PACKET_SIZE];
        let mut direct_buffer = [0u8; MAX_MDNS_PACKET_SIZE];
        // Elsewhere the multicast messages can't be kept out of the sender socket
        let direct_socket = cfg!(target_os = "linux").then_some(&self.sender_socket);
        let mut collector = QueryCollector::default();
        let mut next_expiration = Instant::now() + Duration::from_secs(5);

        let now = std::time::Instant::now();
        let mut attachment = Attachment::new(self.network_scope, now);
        let mut query_schedule = Backoff::new(MAX_QUERY_INTERVAL, now);
        // The announcements are lost if they can't be sent
        let mut announce_again = false;

        loop {
            let now = std::time::Instant::now();
            if let Check::Reattached(replacement) = attachment.check(
                &SockRef::from(&self.sender_socket),
                &SockRef::from(&recv_socket),
                now,
            ) {
                match replacement.map(nonblocking).transpose() {
                    Ok(Some(socket)) => recv_socket = socket,
                    Ok(None) => {}
                    Err(err) => log::error!("Failed to replace the socket {err}"),
                }
                query_schedule.reset(now);
                announce_again = true;
            }

            // Peers that were missed, or lost, are found again by querying periodically
            if attachment.is_attached() && query_schedule.is_due(now) {
                match self.query_service_instances().await {
                    Ok(()) => {
                        query_schedule.advance(now);
                        if announce_again {
                            announce_again = false;
                            self.announce_again().await;
                        }
                    }
                    Err(err) => {
                        log::error!("There was an error querying service instances. {err}");
                        announce_again = true;
                        query_schedule.advance_after_failure(now);
                    }
                }
            }

            let mut wake_at = attachment.next_check();
            if attachment.is_attached() {
                wake_at = wake_at.min(query_schedule.deadline());
            }
            let wake_at = Instant::from_std(wake_at);

            for (addr, query) in collector.take_due(std::time::Instant::now()) {
                if attachment.is_attached()
                    && let Err(err) = self.send_reply(query, addr).await
                {
                    log::error!("Failed to send reply {err}");
                }
            }
            let reply_deadline = collector.next_deadline().map(Instant::from_std);

            select! {
                packet = recv_socket.recv_from(&mut recv_buffer) => {
                    match packet {
                        Ok((count, addr)) => {
                            if let Err(err) = self.process_packet(&recv_buffer[..count], addr, &mut collector, &mut notifications).await {
                                log::error!("Failed to process received packet {err}");
                            }
                        }
                        Err(err) => log::error!("Failed to read network information {err}"),
                    }
                }
                packet = receive(direct_socket, &mut direct_buffer) => {
                    match packet {
                        Ok((count, addr)) => {
                            if let Some(query) = crate::parse_direct_query(&direct_buffer[..count], addr)
                                && let Err(err) = self.send_reply(query, addr).await
                            {
                                log::error!("Failed to send reply {err}");
                            }
                        }
                        Err(err) => log::error!("Failed to read network information {err}"),
                    }
                }
                permit = reserve(notifications.waiting_channel()) => {
                    notifications.deliver(permit);
                }
                // The expression is evaluated even when the branch is disabled
                _ = sleep_until(reply_deadline.unwrap_or_else(Instant::now)), if reply_deadline.is_some() => {}
                _ = sleep_until(wake_at) => {}
                _ = sleep_until(next_expiration) => {
                    let (new_expiration, expired) = self.refresh_known_instances(attachment.is_attached()).await;
                    next_expiration = new_expiration;
                    if expired {
                        query_schedule.reset(std::time::Instant::now());
                    }
                }
                cache_flush = advertise.recv() => {
                    match cache_flush {
                        Some((cache_flush, notify)) => {
                            let result = if attachment.is_attached() {
                                self.advertise_service(cache_flush).await
                            } else {
                                Err(std::io::Error::from(std::io::ErrorKind::NotConnected).into())
                            };
                            if let Err(err) = &result {
                                log::error!("Failed to advertise service {err}");
                            }
                            // The service is removed even if the goodbye could not be sent
                            if cache_flush {
                                self.resource_manager.write().await.clear_authoritative();
                            }
                            if let Some(notify) = notify {
                                let _ = notify.send(result);
                            }
                        }
                        None => {
                            break Ok(())
                        }
                    }
                }
            };
        }
    }

    async fn announce_again(&self) {
        if let Err(err) = self.advertise_service(false).await {
            log::error!("Failed to advertise service {err}");
        }
    }

    /// Returns when to run again, and whether any cached record expired
    async fn refresh_known_instances(&self, attached: bool) -> (Instant, bool) {
        log::info!("Refreshing known services");
        let now = Instant::now();
        let (next_expiration, expired) = self
            .resource_manager
            .write()
            .await
            .refresh_and_remove_expired();
        let next_expiration = next_expiration.map(Instant::from_std);

        log::trace!("next expiration: {:?}", next_expiration);
        if let Some(expiration) = next_expiration {
            if expiration <= now {
                if attached && let Err(err) = self.query_service_instances().await {
                    log::error!("There was an error querying service instances. {err}");
                }
            } else {
                return (expiration, expired);
            }
        }

        (now + Duration::from_secs(5), expired)
    }

    async fn process_packet(
        &self,
        buf: &[u8],
        origin_addr: SocketAddr,
        collector: &mut QueryCollector,
        notifications: &mut Notifications,
    ) -> Result<(), SimpleMdnsError> {
        let packet = crate::parse_packet(buf)?;
        if !crate::is_standard_message(&packet) {
            return Ok(());
        }

        if packet.has_flags(simple_dns::PacketFlag::RESPONSE) {
            log::trace!("received response packet {}", packet.id());
            let instance_information = add_response_to_resources(
                packet,
                &self.instance_name,
                &self.resource_manager,
                notifications.is_enabled(),
            )
            .await;
            if let Some(instance_information) = instance_information {
                notifications.push(instance_information);
            }
        } else if let Some(query) =
            collector.receive(packet, origin_addr, std::time::Instant::now())
        {
            self.send_reply(query, origin_addr).await?;
        }

        Ok(())
    }

    async fn send_reply(
        &self,
        query: Packet<'_>,
        source: SocketAddr,
    ) -> Result<(), SimpleMdnsError> {
        let reply = crate::encode_reply(
            query,
            &*self.resource_manager.read().await,
            source,
            self.network_scope.socket_address(),
        )?;

        match reply {
            Some((reply, reply_addr)) => {
                self.sender_socket.send_to(&reply, &reply_addr).await?;
            }
            None => {
                log::debug!("No reply to send");
            }
        }

        Ok(())
    }

    async fn advertise_service(&self, cache_flush: bool) -> Result<(), SimpleMdnsError> {
        log::info!("Advertising service");
        let mut packet = Packet::new_reply(0);
        let resource_manager = self.resource_manager.read().await;
        let mut additional_records = HashSet::new();

        // FIXME: include only the resources with appropriate network scope
        for d_resources in resource_manager.get_domain_resources(
            self.instance_name.get_service_name().unwrap().as_ref(),
            DomainResourceFilter::authoritative(true),
        ) {
            if cache_flush {
                d_resources
                    .filter(|r| r.match_qclass(CLASS::IN.into()))
                    .for_each(|r| packet.answers.push(crate::goodbye_record(r)));
            } else {
                d_resources.cloned().for_each(|resource| {
                    if let RData::SRV(srv) = &resource.rdata {
                        let target = resource_manager
                            .get_domain_resources(
                                &srv.target,
                                DomainResourceFilter::authoritative(false),
                            )
                            .flatten()
                            .filter(|r| {
                                (r.match_qtype(TYPE::A.into()) || r.match_qtype(TYPE::AAAA.into()))
                                    && r.match_qclass(CLASS::IN.into())
                            })
                            .cloned();

                        additional_records.extend(target);
                    }

                    packet.answers.push(resource);
                });
            };
        }

        for additional_record in additional_records {
            packet.additional_records.push(additional_record)
        }

        if packet.answers.is_empty() {
            log::info!("Failed to advertise service, no answers to send");
            return Ok(());
        }

        let bytes =
            packet.build_bytes_vec_with(WritingOptions::new().mdns(true).compression(true))?;
        self.sender_socket
            .send_to(&bytes, &self.network_scope.socket_address())
            .await?;

        Ok(())
    }

    async fn query_service_instances(&self) -> Result<(), SimpleMdnsError> {
        log::trace!("probing service instances");
        let mut packet = Packet::new_query(0);
        // RFC 6763 §4 — discover service instances via PTR query on the service type name
        let service_name = self
            .instance_name
            .get_service_name()
            .unwrap()
            .as_name()
            .into_owned();

        packet.questions.push(Question::new(
            service_name,
            TYPE::PTR.into(),
            CLASS::IN.into(),
            false,
        ));

        self.sender_socket
            .send_to(
                &packet.build_bytes_vec_with(WritingOptions::new().mdns(true).compression(true))?,
                &self.network_scope.socket_address(),
            )
            .await?;

        Ok(())
    }
}

/// Never returns while there is no socket
async fn receive(
    socket: Option<&UdpSocket>,
    buffer: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buffer).await,
        None => std::future::pending().await,
    }
}

/// Instances waiting to be sent to the `on_discovery` channel, which must not block the service
struct Notifications {
    channel: Option<Sender<InstanceInformation>>,
    pending: VecDeque<InstanceInformation>,
}

impl Notifications {
    fn new(channel: Option<Sender<InstanceInformation>>) -> Self {
        Self {
            channel,
            pending: VecDeque::new(),
        }
    }

    fn is_enabled(&self) -> bool {
        self.channel.is_some()
    }

    fn push(&mut self, instance_information: InstanceInformation) {
        if self.pending.len() >= MAX_PENDING_NOTIFICATIONS {
            log::warn!("The discovery channel is full, dropping the oldest notification");
            self.pending.pop_front();
        }
        self.pending.push_back(instance_information);
    }

    /// The channel to reserve a slot in, if there is something to send
    fn waiting_channel(&self) -> Option<Sender<InstanceInformation>> {
        self.channel.clone().filter(|_| !self.pending.is_empty())
    }

    fn deliver(&mut self, permit: Result<OwnedPermit<InstanceInformation>, SendError<()>>) {
        match permit {
            Ok(permit) => {
                if let Some(instance_information) = self.pending.pop_front() {
                    permit.send(instance_information);
                }
            }
            // The receiver was dropped
            Err(_) => {
                self.channel = None;
                self.pending.clear();
            }
        }
    }
}

/// Never returns while there is no channel
async fn reserve(
    channel: Option<Sender<InstanceInformation>>,
) -> Result<OwnedPermit<InstanceInformation>, SendError<()>> {
    match channel {
        Some(channel) => channel.reserve_owned().await,
        None => std::future::pending().await,
    }
}

/// Caches the records of the response, returning the instance they describe if `notify` is true
async fn add_response_to_resources(
    packet: Packet<'_>,
    instance_name: &MdnsName<'_>,
    resource_manager: &RwLock<ResourceRecordManager<'static>>,
    notify: bool,
) -> Option<InstanceInformation> {
    let mut resource_manager = resource_manager.write().await;
    let resources = resource_manager.filter_service_records(packet, instance_name);

    // A TTL of zero announces that the record is gone
    let instance_information = notify
        .then(|| {
            InstanceInformation::from_records(
                instance_name.get_service_name().unwrap().as_ref(),
                resources.iter().filter(|r| r.ttl > 0),
            )
        })
        .flatten();

    for resource in resources {
        resource_manager.add_cached_resource(resource);
    }

    instance_information
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_oldest_notifications_are_dropped_when_too_many_wait() {
        let (tx, mut rx) = channel(1);
        let mut notifications = Notifications::new(Some(tx));
        assert!(notifications.waiting_channel().is_none());

        for i in 0..=MAX_PENDING_NOTIFICATIONS {
            notifications.push(InstanceInformation::new(i.to_string()));
        }
        assert_eq!(MAX_PENDING_NOTIFICATIONS, notifications.pending.len());

        let permit = reserve(notifications.waiting_channel()).await;
        notifications.deliver(permit);
        assert_eq!("1", rx.recv().await.unwrap().unescaped_instance_name());
    }

    #[tokio::test]
    async fn notifications_stop_when_the_receiver_is_dropped() {
        let (tx, rx) = channel(1);
        let mut notifications = Notifications::new(Some(tx));
        notifications.push(InstanceInformation::new("a".into()));
        drop(rx);

        let permit = reserve(notifications.waiting_channel()).await;
        notifications.deliver(permit);
        assert!(!notifications.is_enabled());
        assert!(notifications.pending.is_empty());
    }
}
