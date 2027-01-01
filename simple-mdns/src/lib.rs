#![warn(missing_docs)]
#![doc = include_str!("../README.md")]
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
};

use resource_record_manager::DomainResourceFilter;
use simple_dns::{
    rdata::RData, Packet, PacketFlag, ParsingOptions, Question, ResourceRecord, WritingOptions,
    OPCODE, RCODE, TYPE,
};

pub mod conversion_utils;

mod attachment;

mod backoff;

mod instance_information;
pub use instance_information::InstanceInformation;

mod network_scope;
pub use network_scope::NetworkScope;

mod query_collector;

mod resource_record_manager;

mod simple_mdns_error;
pub use simple_mdns_error::SimpleMdnsError;

mod socket_helper;

#[cfg(feature = "async-tokio")]
pub mod async_discovery;

#[cfg(feature = "sync")]
pub mod sync_discovery;

#[allow(unused)]
const UNICAST_RESPONSE: bool = cfg!(not(test));

/// Largest mDNS message, RFC 6762 §17
#[allow(unused)]
pub(crate) const MAX_MDNS_PACKET_SIZE: usize = 9000;

/// Largest TTL of a reply to a legacy unicast query, RFC 6762 §6.7
const MAX_LEGACY_TTL: u32 = 10;

/// Parses a received mDNS packet
#[allow(unused)]
pub(crate) fn parse_packet(data: &[u8]) -> simple_dns::Result<Packet<'_>> {
    // The same pointer limit as `Packet::parse`, the data comes from the network
    let options = ParsingOptions::default()
        .mdns(true)
        .with_budget(data.len().saturating_mul(4));

    Packet::parse_with(data, options)
}

/// Messages with another opcode or a response code must be ignored, RFC 6762 §18.3 and §18.11
#[allow(unused)]
pub(crate) fn is_standard_message(packet: &Packet) -> bool {
    let standard = packet.opcode() == OPCODE::StandardQuery && packet.rcode() == RCODE::NoError;
    if !standard {
        log::debug!("Ignoring message with non-zero opcode or response code");
    }

    standard
}

/// Return true if `data` is a response with at least one answer accepted by `accepts`. The message
/// ID is not compared, RFC 6762 §18.1
#[allow(unused)]
pub(crate) fn is_response_with(data: &[u8], accepts: impl Fn(&ResourceRecord) -> bool) -> bool {
    match parse_packet(data) {
        Ok(packet) => {
            packet.has_flags(PacketFlag::RESPONSE)
                && is_standard_message(&packet)
                && packet.answers.iter().any(accepts)
        }
        Err(err) => {
            log::debug!("Received invalid packet: {err}");
            false
        }
    }
}

/// Return true if `record` answers any of the `questions`
#[allow(unused)]
pub(crate) fn answers_any(questions: &[Question], record: &ResourceRecord) -> bool {
    questions.iter().any(|q| {
        record.name == q.qname
            && record.match_qclass(q.qclass)
            && (record.match_qtype(q.qtype) || record.match_qtype(TYPE::CNAME.into()))
    })
}

/// Addresses that can't be reached from outside the local network
fn is_local_address(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local() || ip.is_loopback(),
        IpAddr::V6(ip) => {
            let prefix = ip.segments()[0];
            // Link-local and unique local addresses
            ip.is_loopback() || prefix & 0xffc0 == 0xfe80 || prefix & 0xfe00 == 0xfc00
        }
    }
}

/// Parses a message sent directly to this host instead of to the multicast group, returning it if
/// it is a query to answer. Only the local network is answered, and responses are not accepted,
/// RFC 6762 §5.5 and §11
#[allow(unused)]
pub(crate) fn parse_direct_query(data: &[u8], source: SocketAddr) -> Option<Packet<'_>> {
    if !is_local_address(source.ip()) {
        return None;
    }

    let mut packet = parse_packet(data).ok()?;
    if packet.has_flags(PacketFlag::RESPONSE) || !is_standard_message(&packet) {
        return None;
    }

    // The reply is sent directly too
    for question in &mut packet.questions {
        question.unicast_response = true;
    }

    Some(packet)
}

/// Legacy unicast queries are not sent from the mDNS port, RFC 6762 §6.7
fn is_legacy_query(source: SocketAddr) -> bool {
    source.port() != network_scope::MULTICAST_PORT
}

/// Builds the reply to `query`, returning its bytes and the address to send them to
#[allow(unused)]
pub(crate) fn encode_reply<'b>(
    query: Packet,
    resources: &'b resource_record_manager::ResourceRecordManager<'b>,
    source: SocketAddr,
    multicast_address: SocketAddr,
) -> simple_dns::Result<Option<(Vec<u8>, SocketAddr)>> {
    let Some((reply, unicast_response)) = build_reply(query, resources, source) else {
        return Ok(None);
    };

    // Legacy queriers don't understand the cache-flush bit nor compressed SRV targets
    let mut options = WritingOptions::default().compression(true);
    if !is_legacy_query(source) {
        options = options.mdns(true);
    }

    let address = if unicast_response {
        source
    } else {
        multicast_address
    };

    Ok(Some((reply.build_bytes_vec_with(options)?, address)))
}

/// The record that announces that `record` is gone, with a TTL of zero, RFC 6762 §10.1
#[allow(unused)]
pub(crate) fn goodbye_record<'a>(record: &ResourceRecord<'a>) -> ResourceRecord<'a> {
    // PTR records are shared with other responders, they can't have the cache-flush bit, §10.2
    let cache_flush = !matches!(record.rdata, RData::PTR(_));
    let mut goodbye = record.clone().with_cache_flush(cache_flush);
    goodbye.ttl = 0;
    goodbye
}

/// Known-answer suppression, RFC 6762 §7.1. The comparison ignores the TTL and the cache-flush bit
fn is_known_answer(known_answers: &[ResourceRecord], answer: &ResourceRecord) -> bool {
    known_answers
        .iter()
        .any(|known| known == answer && known.ttl >= answer.ttl.div_ceil(2))
}

/// Finds the SRV record of `service_name` in the packet, and the address of the host it targets if
/// the packet has it
#[allow(unused)]
pub(crate) fn find_service<'b>(
    packet: &'b Packet<'b>,
    service_name: &simple_dns::Name<'_>,
) -> Option<(&'b simple_dns::rdata::SRV<'b>, Option<std::net::IpAddr>)> {
    let srv = packet.answers.iter().find_map(|r| match &r.rdata {
        RData::SRV(srv) if r.name == *service_name => Some(srv),
        _ => None,
    })?;

    let addresses = || {
        packet
            .answers
            .iter()
            .chain(&packet.additional_records)
            .filter(|r| r.name == srv.target)
    };
    let ipv4 = addresses().find_map(|r| match &r.rdata {
        RData::A(a) => Some(std::net::Ipv4Addr::from(a.address).into()),
        _ => None,
    });
    let address = ipv4.or_else(|| {
        addresses().find_map(|r| match &r.rdata {
            RData::AAAA(aaaa) => Some(std::net::Ipv6Addr::from(aaaa.address).into()),
            _ => None,
        })
    });

    Some((srv, address))
}

#[allow(unused)]
pub(crate) fn build_reply<'b>(
    packet: simple_dns::Packet,
    resources: &'b resource_record_manager::ResourceRecordManager<'b>,
    source: SocketAddr,
) -> Option<(Packet<'b>, bool)> {
    let legacy = is_legacy_query(source);
    // Multicast responses have ID 0, RFC 6762 §18.1
    let mut reply_packet = Packet::new_reply(if legacy { packet.id() } else { 0 });

    let mut unicast_response = legacy;
    let mut additional_query: HashSet<(&simple_dns::Name<'_>, TYPE)> = HashSet::new();

    // The same record can answer more than one question
    let mut answered = HashSet::new();

    for question in packet.questions.iter() {
        if question.unicast_response {
            unicast_response = question.unicast_response
        }

        // FIXME: send negative response for IPv4 or IPv6 if necessary
        for answer in resources
            .get_domain_resources(&question.qname, DomainResourceFilter::authoritative(true))
            .flatten()
            .filter(|r| r.match_qclass(question.qclass) && r.match_qtype(question.qtype))
            .filter(|r| !is_known_answer(&packet.answers, r))
        {
            if !answered.insert(answer) {
                continue;
            }
            reply_packet.answers.push(answer.clone());

            if let RData::SRV(srv) = &answer.rdata {
                additional_query.insert((&srv.target, TYPE::A));
                additional_query.insert((&srv.target, TYPE::AAAA));
            }

            if let RData::PTR(ptr) = &answer.rdata {
                additional_query.insert((ptr, TYPE::A));
                additional_query.insert((ptr, TYPE::AAAA));
                additional_query.insert((ptr, TYPE::TXT));
                additional_query.insert((ptr, TYPE::SRV));
            }
        }
    }

    for (domain, _type) in additional_query {
        let addr_records = resources
            .get_domain_resources(domain, DomainResourceFilter::authoritative(true))
            .flatten()
            .filter(|r| r.match_qtype(_type.into()))
            .cloned();

        reply_packet.additional_records.extend(addr_records);
    }

    if legacy {
        reply_packet.questions = packet
            .questions
            .iter()
            .cloned()
            .map(Question::into_owned)
            .collect();

        for record in reply_packet
            .answers
            .iter_mut()
            .chain(&mut reply_packet.additional_records)
        {
            record.ttl = record.ttl.min(MAX_LEGACY_TTL);
            record.cache_flush = false;
        }
    }

    if !reply_packet.answers.is_empty() {
        Some((reply_packet, unicast_response))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use simple_dns::Name;
    use std::{
        convert::TryInto,
        net::{Ipv4Addr, Ipv6Addr},
    };

    use simple_dns::Question;

    use simple_dns::ResourceRecord;

    use crate::{
        build_reply,
        conversion_utils::{ip_addr_to_resource_record, port_to_srv_record},
        resource_record_manager::ResourceRecordManager,
    };

    use super::*;

    fn mdns_source() -> SocketAddr {
        "192.0.2.1:5353".parse().unwrap()
    }

    fn legacy_source() -> SocketAddr {
        "192.0.2.1:40000".parse().unwrap()
    }

    fn query_for(name: &'static str, qtype: TYPE, id: u16) -> Packet<'static> {
        let mut packet = Packet::new_query(id);
        packet.questions.push(Question::new(
            Name::new_unchecked(name),
            qtype.into(),
            simple_dns::CLASS::IN.into(),
            false,
        ));
        packet
    }

    #[test]
    fn only_local_queries_are_answered_directly() {
        let bytes = query_for("host.local", TYPE::A, 1)
            .build_bytes_vec()
            .unwrap();
        for local in [
            "192.168.1.2:5353",
            "[fe80::1]:40000",
            "[::ffff:10.0.0.1]:5353",
        ] {
            let query = parse_direct_query(&bytes, local.parse().unwrap()).unwrap();
            assert!(query.questions[0].unicast_response);
        }
        for remote in ["8.8.8.8:5353", "[2001:db8::1]:5353"] {
            assert!(parse_direct_query(&bytes, remote.parse().unwrap()).is_none());
        }

        let response = Packet::new_reply(1).build_bytes_vec().unwrap();
        assert!(parse_direct_query(&response, "10.0.0.1:5353".parse().unwrap()).is_none());
    }

    #[test]
    fn parse_packet_reads_mdns_messages() {
        let mut packet = Packet::new_query(0);
        for name in ["_a._tcp.local", "_b._tcp.local"] {
            packet.questions.push(Question::new(
                Name::new_unchecked(name),
                TYPE::PTR.into(),
                simple_dns::CLASS::IN.into(),
                true,
            ));
        }

        let bytes = packet
            .build_bytes_vec_with(simple_dns::WritingOptions::default().mdns(true))
            .unwrap();
        let parsed = parse_packet(&bytes).unwrap();

        assert_eq!(2, parsed.questions.len());
        assert!(parsed.questions.iter().all(|q| q.unicast_response));
    }

    fn get_resources() -> ResourceRecordManager<'static> {
        let mut resources = ResourceRecordManager::new();
        resources.add_authoritative_resource(port_to_srv_record(
            &Name::new_unchecked("_res1._tcp.com"),
            8080,
            0,
        ));
        resources.add_authoritative_resource(ip_addr_to_resource_record(
            &Name::new_unchecked("_res1._tcp.com"),
            Ipv4Addr::LOCALHOST.into(),
            0,
        ));
        resources.add_authoritative_resource(ip_addr_to_resource_record(
            &Name::new_unchecked("_res1._tcp.com"),
            Ipv6Addr::LOCALHOST.into(),
            0,
        ));

        resources.add_authoritative_resource(port_to_srv_record(
            &Name::new_unchecked("_res2._tcp.com"),
            8080,
            0,
        ));
        resources.add_authoritative_resource(ip_addr_to_resource_record(
            &Name::new_unchecked("_res2._tcp.com"),
            Ipv4Addr::LOCALHOST.into(),
            0,
        ));
        resources
    }

    #[test]
    fn test_build_reply_with_no_questions() {
        let resources = get_resources();

        let packet = Packet::new_query(1);
        assert!(build_reply(packet, &resources, mdns_source()).is_none());
    }

    #[test]
    fn test_build_reply_without_valid_answers() {
        let resources = get_resources();

        let mut packet = Packet::new_query(1);
        packet.questions.push(Question::new(
            "_res3._tcp.com".try_into().unwrap(),
            simple_dns::QTYPE::ANY,
            simple_dns::QCLASS::ANY,
            false,
        ));

        assert!(build_reply(packet, &resources, mdns_source()).is_none());
    }

    #[test]
    fn test_build_reply_with_valid_answer() {
        let resources = get_resources();

        let mut packet = Packet::new_query(1);
        packet.questions.push(Question::new(
            "_res1._tcp.com".try_into().unwrap(),
            simple_dns::TYPE::A.into(),
            simple_dns::QCLASS::ANY,
            true,
        ));

        let (reply, unicast_response) = build_reply(packet, &resources, mdns_source()).unwrap();

        assert!(unicast_response);
        assert_eq!(1, reply.answers.len());
        assert_eq!(0, reply.additional_records.len());
    }

    #[test]
    fn repeated_questions_do_not_repeat_answers() {
        let resources = get_resources();
        let question = Question::new(
            "_res1._tcp.com".try_into().unwrap(),
            simple_dns::TYPE::A.into(),
            simple_dns::QCLASS::ANY,
            false,
        );

        let mut packet = Packet::new_query(1);
        packet.questions = vec![question; 100];

        let (reply, _) = build_reply(packet, &resources, mdns_source()).unwrap();

        assert_eq!(1, reply.answers.len());
    }

    #[test]
    fn test_build_reply_for_ptr_includes_additional_records() {
        // RFC 6763 §12.1: PTR response must include SRV, TXT, and A/AAAA as additional records
        let instance_name = Name::new_unchecked("myinst._res3._tcp.com");
        let service_name = Name::new_unchecked("_res3._tcp.com");

        let mut resources = ResourceRecordManager::new();
        resources.add_authoritative_resource(ResourceRecord::new(
            service_name.clone(),
            simple_dns::CLASS::IN,
            0,
            simple_dns::rdata::RData::PTR(instance_name.clone().into()),
        ));
        resources.add_authoritative_resource(port_to_srv_record(&instance_name, 9090, 0));
        resources.add_authoritative_resource(ip_addr_to_resource_record(
            &instance_name,
            Ipv4Addr::LOCALHOST.into(),
            0,
        ));
        resources.add_authoritative_resource(
            crate::conversion_utils::hashmap_to_txt(&instance_name, Default::default(), 0).unwrap(),
        );

        let mut packet = Packet::new_query(1);
        packet.questions.push(Question::new(
            service_name,
            simple_dns::TYPE::PTR.into(),
            simple_dns::QCLASS::ANY,
            false,
        ));

        let (reply, _) = build_reply(packet, &resources, mdns_source()).unwrap();

        assert_eq!(1, reply.answers.len(), "PTR should be the only answer");
        // additional records: SRV + TXT + A  = 3
        assert_eq!(
            3,
            reply.additional_records.len(),
            "SRV, TXT, and A should be additional records"
        );
    }

    #[test]
    fn test_build_reply_for_srv() {
        let resources = get_resources();

        let mut packet = Packet::new_query(1);
        packet.questions.push(Question::new(
            "_res1._tcp.com".try_into().unwrap(),
            simple_dns::TYPE::SRV.into(),
            simple_dns::QCLASS::ANY,
            false,
        ));

        let (reply, unicast_response) = build_reply(packet, &resources, mdns_source()).unwrap();

        assert!(!unicast_response);
        assert_eq!(1, reply.answers.len());
        assert_eq!(2, reply.additional_records.len());
    }

    #[test]
    fn find_service_uses_the_address_of_the_target() {
        let service = Name::new_unchecked("inst._http._tcp.local");
        let host = Name::new_unchecked("host.local");
        let mut packet = Packet::new_reply(0);
        let mut srv = port_to_srv_record(&service, 8080, 60);
        if let RData::SRV(srv) = &mut srv.rdata {
            srv.target = host.clone();
        }

        assert!(find_service(&packet, &service).is_none());

        packet.answers.push(srv);
        let (found, address) = find_service(&packet, &service).unwrap();
        assert_eq!((8080, &host), (found.port, &found.target));
        assert_eq!(None, address);

        // An address of another host is not the one of the service
        packet.additional_records.push(ip_addr_to_resource_record(
            &Name::new_unchecked("other.local"),
            Ipv4Addr::BROADCAST.into(),
            60,
        ));
        assert_eq!(None, find_service(&packet, &service).unwrap().1);

        for address in [
            std::net::IpAddr::from(Ipv6Addr::LOCALHOST),
            // IPv4 is preferred
            Ipv4Addr::LOCALHOST.into(),
        ] {
            packet
                .additional_records
                .push(ip_addr_to_resource_record(&host, address, 60));
            assert_eq!(Some(address), find_service(&packet, &service).unwrap().1);
        }
    }

    #[test]
    fn test_build_reply_for_meta_query() {
        let service_name = Name::new_unchecked("_res1._tcp.com");
        let meta_name = Name::new_unchecked("_services._dns-sd._udp.local");

        let info = InstanceInformation::new("my-instance".into())
            .with_socket_address("127.0.0.1:8080".parse().unwrap());

        let instance_full_name = format!("{}.{service_name}", info.escaped_instance_name());
        let instance_name = simple_dns::MdnsName::new_instance_name(&instance_full_name).unwrap();

        let resources =
            resource_record_manager::service_discovery_resource_manager(&instance_name, 300, info)
                .expect("failed to create resource manager");

        let mut packet = Packet::new_query(1);
        packet.questions.push(Question::new(
            meta_name,
            simple_dns::TYPE::PTR.into(),
            simple_dns::QCLASS::ANY,
            false,
        ));

        let (reply, _) = dbg!(build_reply(packet, &resources, mdns_source()).unwrap());

        assert_eq!(
            1,
            reply.answers.len(),
            "meta-query PTR should be the only answer"
        );
        // additional records: SRV + A + AAAA for _res1._tcp.com = 3
        assert_eq!(
            3,
            reply.additional_records.len(),
            "SRV, A, and AAAA for the service type should be additional records"
        );
    }

    #[test]
    fn only_standard_messages_are_accepted() {
        let mut packet = Packet::new_reply(0);
        assert!(is_standard_message(&packet));

        *packet.opcode_mut() = OPCODE::ServerStatusRequest;
        assert!(!is_standard_message(&packet));

        *packet.opcode_mut() = OPCODE::StandardQuery;
        *packet.rcode_mut() = RCODE::NameError;
        assert!(!is_standard_message(&packet));
    }

    #[test]
    fn multicast_replies_have_id_zero() {
        let resources = get_resources();
        let query = query_for("_res1._tcp.com", TYPE::SRV, 42);

        let (reply, unicast_response) = build_reply(query, &resources, mdns_source()).unwrap();

        assert!(!unicast_response);
        assert_eq!(0, reply.id());
        assert!(reply.questions.is_empty());
    }

    #[test]
    fn legacy_replies_follow_the_rules_of_dns() {
        let host = Name::new_unchecked("host.res.local");
        let mut resources = ResourceRecordManager::new();
        let mut srv = port_to_srv_record(&Name::new_unchecked("inst.res.local"), 80, 120);
        if let RData::SRV(srv) = &mut srv.rdata {
            srv.target = host.clone();
        }
        resources.add_authoritative_resource(srv.with_cache_flush(true));
        resources.add_authoritative_resource(
            ip_addr_to_resource_record(&host, Ipv4Addr::LOCALHOST.into(), 120)
                .with_cache_flush(true),
        );

        let query = query_for("inst.res.local", TYPE::SRV, 42);
        let (bytes, address) = encode_reply(query, &resources, legacy_source(), mdns_source())
            .unwrap()
            .unwrap();
        assert_eq!(legacy_source(), address);

        // Parsed as DNS, a cache-flush bit would be read as part of the class
        let reply = Packet::parse(&bytes).unwrap();
        assert_eq!(42, reply.id());
        assert_eq!(1, reply.questions.len());
        assert_eq!(
            Name::new_unchecked("inst.res.local"),
            reply.questions[0].qname
        );
        assert_eq!(1, reply.additional_records.len());
        for record in reply.answers.iter().chain(&reply.additional_records) {
            assert_eq!(10, record.ttl);
            assert_eq!(simple_dns::CLASS::IN, record.class);
        }

        // The SRV target is written in full
        assert!(bytes
            .windows(16)
            .any(|w| w == b"\x04host\x03res\x05local\x00"));
    }

    #[test]
    fn known_answers_are_suppressed_from_half_of_the_ttl() {
        let name = Name::new_unchecked("known.local");
        let record = ip_addr_to_resource_record(&name, Ipv4Addr::LOCALHOST.into(), 121);
        let mut resources = ResourceRecordManager::new();
        resources.add_authoritative_resource(record.clone());

        for (ttl, suppressed) in [(121, true), (61, true), (60, false), (0, false)] {
            let mut query = query_for("known.local", TYPE::A, 0);
            let mut known = record.clone().with_cache_flush(true);
            known.name = Name::new_unchecked("KNOWN.local");
            known.ttl = ttl;
            query.answers.push(known);

            let reply = build_reply(query, &resources, mdns_source());
            assert_eq!(suppressed, reply.is_none(), "TTL {ttl}");
        }

        // Other record data is another answer
        let mut query = query_for("known.local", TYPE::A, 0);
        query.answers.push(ip_addr_to_resource_record(
            &name,
            Ipv4Addr::BROADCAST.into(),
            121,
        ));
        assert!(build_reply(query, &resources, mdns_source()).is_some());
    }
}
