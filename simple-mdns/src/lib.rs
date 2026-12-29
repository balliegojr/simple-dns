#![warn(missing_docs)]
#![doc = include_str!("../README.md")]
use std::collections::HashSet;

use resource_record_manager::DomainResourceFilter;
use simple_dns::{rdata::RData, Packet, ParsingOptions, TYPE};

pub mod conversion_utils;

mod instance_information;
pub use instance_information::InstanceInformation;

mod network_scope;
pub use network_scope::NetworkScope;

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

/// Parses a received mDNS packet
#[allow(unused)]
pub(crate) fn parse_packet(data: &[u8]) -> simple_dns::Result<Packet<'_>> {
    // The same pointer limit as `Packet::parse`, the data comes from the network
    let options = ParsingOptions::default()
        .mdns()
        .with_budget(data.len().saturating_mul(4));

    Packet::parse_with(data, options)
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
) -> Option<(Packet<'b>, bool)> {
    let mut reply_packet = Packet::new_reply(packet.id());

    let mut unicast_response = false;
    let mut additional_query: HashSet<(&simple_dns::Name<'_>, TYPE)> = HashSet::new();

    for question in packet.questions.iter() {
        if question.unicast_response {
            unicast_response = question.unicast_response
        }

        // FIXME: send negative response for IPv4 or IPv6 if necessary
        for answer in resources
            .get_domain_resources(&question.qname, DomainResourceFilter::authoritative(true))
            .flatten()
            .filter(|r| r.match_qclass(question.qclass) && r.match_qtype(question.qtype))
        {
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
            .build_bytes_vec_with(simple_dns::WritingOptions::default().mdns())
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
        assert!(build_reply(packet, &resources).is_none());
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

        assert!(build_reply(packet, &resources).is_none());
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

        let (reply, unicast_response) = build_reply(packet, &resources).unwrap();

        assert!(unicast_response);
        assert_eq!(1, reply.answers.len());
        assert_eq!(0, reply.additional_records.len());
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

        let (reply, _) = build_reply(packet, &resources).unwrap();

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

        let (reply, unicast_response) = build_reply(packet, &resources).unwrap();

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
        let instance_full_name = Name::new_unchecked(&instance_full_name);

        let resources = resource_record_manager::service_discovery_resource_manager(
            &service_name,
            &instance_full_name,
            300,
            info,
        )
        .expect("failed to create resource manager");

        let mut packet = Packet::new_query(1);
        packet.questions.push(Question::new(
            meta_name,
            simple_dns::TYPE::PTR.into(),
            simple_dns::QCLASS::ANY,
            false,
        ));

        let (reply, _) = dbg!(build_reply(packet, &resources).unwrap());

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
}
