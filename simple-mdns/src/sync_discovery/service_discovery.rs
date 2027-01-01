use simple_dns::{rdata::RData, MdnsName, Packet, Question, WritingOptions, CLASS, TYPE};

use socket2::SockRef;
use std::{
    collections::HashSet,
    error::Error,
    io::ErrorKind,
    net::{SocketAddr, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, RwLock,
    },
    time::{Duration, Instant},
};

use crate::{
    attachment::{Attachment, Check},
    backoff::{Backoff, MAX_QUERY_INTERVAL},
    query_collector::QueryCollector,
    resource_record_manager::{
        service_discovery_resource_manager, DomainResourceFilter, ResourceRecordManager,
    },
    socket_helper::{receiver_socket, unattached_sender_socket},
    InstanceInformation, NetworkScope, SimpleMdnsError, MAX_MDNS_PACKET_SIZE,
};

/// Service Discovery implementation using DNS-SD.
/// This implementation advertise all the registered addresses, query for the same service on the same network and
/// keeps a cache of known service instances
///
/// Notice that this crate does not provide any means of finding your own ip address. There are crates that provide this kind of feature.
///
/// ## Example
/// ```
/// use simple_mdns::sync_discovery::ServiceDiscovery;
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
    instance_name: MdnsName<'static>,
    resource_manager: Arc<RwLock<ResourceRecordManager<'static>>>,
    sender_socket: UdpSocket,
    network_scope: NetworkScope,
    /// False while the network interface is not available, nothing is sent then
    attached: Arc<AtomicBool>,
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
    /// discovered
    /// `network_scope` to be used. If its interface doesn't exist, or is removed, the service
    /// waits until it is available
    pub fn new_with_scope(
        instance_information: InstanceInformation,
        service_name: &str,
        resource_ttl: u32,
        on_discovery: Option<std::sync::mpsc::Sender<InstanceInformation>>,
        network_scope: NetworkScope,
    ) -> Result<Self, SimpleMdnsError> {
        let instance_full_name = format!(
            "{}.{service_name}",
            instance_information.escaped_instance_name()
        );
        let instance_name = MdnsName::new(&instance_full_name)?.into_owned();

        let resource_manager =
            service_discovery_resource_manager(&instance_name, resource_ttl, instance_information)?;

        let service_discovery = Self {
            instance_name,
            resource_manager: Arc::new(RwLock::new(resource_manager)),
            sender_socket: unattached_sender_socket(network_scope)?,
            network_scope,
            attached: Default::default(),
        };

        let mut worker = service_discovery.worker(on_discovery)?;
        worker.check_attachment(Instant::now());
        // Elsewhere the multicast messages can't be kept out of the sender socket
        if cfg!(target_os = "linux") {
            service_discovery.receive_direct_queries_loop()?;
        }
        service_discovery.announce(false);
        std::thread::spawn(move || worker.run());

        Ok(service_discovery)
    }

    fn worker(
        &self,
        on_discovery: Option<std::sync::mpsc::Sender<InstanceInformation>>,
    ) -> std::io::Result<Worker> {
        let now = Instant::now();
        Ok(Worker {
            instance_name: self.instance_name.clone(),
            resource_manager: self.resource_manager.clone(),
            sender_socket: self.sender_socket.try_clone()?,
            recv_socket: receiver_socket(self.network_scope)?,
            network_scope: self.network_scope,
            attached: self.attached.clone(),
            attachment: Attachment::new(self.network_scope, now),
            query_schedule: Backoff::new(MAX_QUERY_INTERVAL, now),
            next_refresh: now,
            collector: Default::default(),
            on_discovery,
        })
    }

    /// Remove service from discovery by announcing with a cache flush and
    /// removing all the internal resource records
    pub fn remove_service_from_discovery(&mut self) {
        self.announce(true);
        self.resource_manager.write().unwrap().clear_authoritative();
    }

    /// Return the [`InstanceInformation`] of all known services
    pub fn get_known_services(&self) -> HashSet<InstanceInformation> {
        self.resource_manager.read().unwrap().get_known_instances(
            self.instance_name
                .get_service_name()
                .expect("invalid instance name")
                .as_ref(),
        )
    }

    /// Announce the service by sending a packet with all the resource records in the answers
    /// section. It is not necessary to call this method manually, it will be called automatically
    /// when the instance is added to the discovery.
    ///
    /// if `cache_flush` is true, then the resources are announced as gone, with a TTL of zero, this
    /// will cause them to be removed from any cache that receives the packet.
    pub fn announce(&self, cache_flush: bool) {
        if !self.attached.load(Ordering::Relaxed) {
            log::warn!("Failed to advertise service, the network interface is not available");
            return;
        }

        send_announcement(
            &self.instance_name,
            &self.resource_manager,
            &self.sender_socket,
            &self.network_scope.socket_address(),
            cache_flush,
        );
    }

    /// Answers the queries sent to this host instead of to the multicast group
    fn receive_direct_queries_loop(&self) -> std::io::Result<()> {
        let resources = self.resource_manager.clone();
        let multicast_address = self.network_scope.socket_address();
        let socket = self.sender_socket.try_clone()?;
        socket.set_read_timeout(None)?;

        std::thread::spawn(move || {
            let mut recv_buffer = [0u8; MAX_MDNS_PACKET_SIZE];
            loop {
                let (count, addr) = match socket.recv_from(&mut recv_buffer) {
                    Ok(received) => received,
                    Err(err) => {
                        log::error!("Failed to read network information {err}");
                        continue;
                    }
                };

                let Some(query) = crate::parse_direct_query(&recv_buffer[..count], addr) else {
                    continue;
                };
                match crate::encode_reply(
                    query,
                    &resources.read().unwrap(),
                    addr,
                    multicast_address,
                ) {
                    Ok(Some((reply, reply_addr))) => send_packet(&socket, &reply, &reply_addr),
                    Ok(None) => log::debug!("No reply to send"),
                    Err(err) => log::error!("Failed to build reply {err}"),
                }
            }
        });

        Ok(())
    }
}

/// Runs in the background, it receives the multicast messages and sends the queries
struct Worker {
    instance_name: MdnsName<'static>,
    resource_manager: Arc<RwLock<ResourceRecordManager<'static>>>,
    sender_socket: UdpSocket,
    recv_socket: UdpSocket,
    network_scope: NetworkScope,
    attached: Arc<AtomicBool>,
    attachment: Attachment,
    query_schedule: Backoff,
    next_refresh: Instant,
    collector: QueryCollector,
    on_discovery: Option<std::sync::mpsc::Sender<InstanceInformation>>,
}

impl Worker {
    fn run(mut self) {
        loop {
            let now = Instant::now();
            self.check_attachment(now);
            if self.next_refresh <= now {
                self.refresh_known_instances(now);
            }

            // Peers that were missed, or lost, are found again by querying periodically
            if self.attachment.is_attached() && self.query_schedule.is_due(now) {
                match self.query() {
                    Ok(()) => self.query_schedule.advance(now),
                    Err(err) => {
                        log::error!("There was an error querying service instances. {err}");
                        self.query_schedule.advance_after_failure(now);
                    }
                }
            }

            for (addr, query) in self.collector.take_due(Instant::now()) {
                self.send_reply(query, addr);
            }

            self.receive_packet();
        }
    }

    fn check_attachment(&mut self, now: Instant) {
        let check = self.attachment.check(
            &SockRef::from(&self.sender_socket),
            &SockRef::from(&self.recv_socket),
            now,
        );
        self.attached
            .store(self.attachment.is_attached(), Ordering::Relaxed);

        if let Check::Reattached(replacement) = check {
            if let Some(socket) = replacement {
                self.recv_socket = socket;
            }
            self.query_schedule.reset(now);
            send_announcement(
                &self.instance_name,
                &self.resource_manager,
                &self.sender_socket,
                &self.network_scope.socket_address(),
                false,
            );
        }
    }

    fn refresh_known_instances(&mut self, now: Instant) {
        log::info!("Refreshing known services");
        let (next_expiration, expired) = self
            .resource_manager
            .write()
            .unwrap()
            .refresh_and_remove_expired();
        if expired {
            self.query_schedule.reset(now);
        }

        log::trace!("next expiration: {:?}", next_expiration);
        self.next_refresh = match next_expiration {
            Some(expiration) if expiration > now => expiration,
            Some(_) => {
                if self.attachment.is_attached()
                    && let Err(err) = self.query()
                {
                    log::error!("There was an error querying service instances. {err}");
                }
                now + Duration::from_secs(5)
            }
            None => now + Duration::from_secs(5),
        };
    }

    fn query(&self) -> Result<(), Box<dyn Error>> {
        query_service_instances(
            &self.instance_name,
            &self.sender_socket,
            &self.network_scope.socket_address(),
        )
    }

    fn send_reply(&self, query: Packet, source: SocketAddr) {
        if !self.attachment.is_attached() {
            return;
        }

        match crate::encode_reply(
            query,
            &self.resource_manager.read().unwrap(),
            source,
            self.network_scope.socket_address(),
        ) {
            Ok(Some((reply, reply_addr))) => {
                log::debug!("sending reply");
                send_packet(&self.sender_socket, &reply, &reply_addr);
            }
            Ok(None) => {
                log::debug!("No reply to send");
            }
            Err(err) => {
                log::error!("Failed to build reply {err}");
            }
        }
    }

    /// Waits for a message until there is something else to do
    fn receive_packet(&mut self) {
        let mut wake_at = self.next_refresh.min(self.attachment.next_check());
        if self.attachment.is_attached() {
            wake_at = wake_at.min(self.query_schedule.deadline());
        }
        if let Some(deadline) = self.collector.next_deadline() {
            wake_at = wake_at.min(deadline);
        }

        // A zero timeout is an error
        let timeout = wake_at
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        if let Err(err) = self.recv_socket.set_read_timeout(Some(timeout)) {
            log::error!("Failed to set the read timeout {err}");
        }

        let mut recv_buffer = [0u8; MAX_MDNS_PACKET_SIZE];
        let (count, addr) = match self.recv_socket.recv_from(&mut recv_buffer) {
            Ok(received) => received,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return;
            }
            Err(err) => {
                log::error!("Failed to read network information {err}");
                return;
            }
        };

        match crate::parse_packet(&recv_buffer[..count]) {
            Ok(packet) if !crate::is_standard_message(&packet) => {}
            Ok(packet) => {
                if packet.has_flags(simple_dns::PacketFlag::RESPONSE) {
                    add_response_to_resources(
                        packet,
                        &self.instance_name,
                        &mut self.resource_manager.write().unwrap(),
                        &mut self.on_discovery,
                    )
                } else if let Some(query) = self.collector.receive(packet, addr, Instant::now()) {
                    self.send_reply(query, addr);
                }
            }
            Err(err) => {
                log::error!("Received Invalid Packet {err}");
            }
        }
    }
}

fn send_announcement(
    instance_name: &MdnsName,
    resource_manager: &RwLock<ResourceRecordManager>,
    socket: &UdpSocket,
    address: &SocketAddr,
    cache_flush: bool,
) {
    let mut packet = Packet::new_reply(0);
    let resource_manager = resource_manager.read().unwrap();
    let mut additional_records = HashSet::new();

    for d_resources in resource_manager.get_domain_resources(
        instance_name
            .get_service_name()
            .expect("invalid instance name")
            .as_ref(),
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

    if !packet.answers.is_empty()
        && packet
            .build_bytes_vec_with(WritingOptions::new().mdns(true).compression(true))
            .map(|bytes| send_packet(socket, &bytes, address))
            .is_err()
    {
        log::info!("Failed to advertise service");
    }
}

fn query_service_instances(
    instance_name: &MdnsName,
    socket: &UdpSocket,
    address: &SocketAddr,
) -> Result<(), Box<dyn Error>> {
    log::trace!("probing service instances");
    let mut packet = Packet::new_query(0);
    let service_name = instance_name
        .get_service_name()
        .expect("invalid instance name")
        .as_name()
        .into_owned();
    // RFC 6763 §4 — discover service instances via PTR query on the service type name
    packet.questions.push(Question::new(
        service_name,
        TYPE::PTR.into(),
        CLASS::IN.into(),
        false,
    ));

    socket.send_to(
        &packet.build_bytes_vec_with(WritingOptions::new().mdns(true).compression(true))?,
        address,
    )?;

    Ok(())
}

fn send_packet(socket: &UdpSocket, packet_bytes: &[u8], address: &SocketAddr) {
    if let Err(err) = socket.send_to(packet_bytes, address) {
        log::error!("There was an error sending the  packet: {err}");
    }
}

fn add_response_to_resources(
    packet: Packet,
    instance_name: &MdnsName,
    owned_resources: &mut ResourceRecordManager,
    on_discovery: &mut Option<std::sync::mpsc::Sender<InstanceInformation>>,
) {
    let resources = owned_resources.filter_service_records(packet, instance_name);

    if let Some(channel) = on_discovery {
        // A TTL of zero announces that the record is gone
        let active_resources = resources.iter().filter(|r| r.ttl > 0);
        if let Some(instance_information) = InstanceInformation::from_records(
            instance_name
                .get_service_name()
                .expect("invalid instance name")
                .as_ref(),
            active_resources,
        ) && channel.send(instance_information).is_err()
        {
            *on_discovery = None
        }
    }

    for resource in resources {
        owned_resources.add_cached_resource(resource);
    }
}
