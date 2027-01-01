#![allow(unused)]
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use radix_trie::{Trie, TrieCommon};
use simple_dns::rdata::RData;
use simple_dns::{MdnsName, Name, Packet, ResourceRecord};

use crate::{InstanceInformation, SimpleMdnsError};

/// Records received less than one second before a record with the cache-flush bit are part of the
/// same set, and are not replaced by it. Replaced and removed records are kept for this long before
/// they expire, see RFC 6762 sections 10.1 and 10.2
const FLUSH_DELAY: Duration = Duration::from_secs(1);

#[derive(Debug)]
pub struct ResourceRecordManager<'a> {
    authoritative: Trie<Vec<u8>, HashSet<ResourceRecord<'a>>>,
    cached: Trie<Vec<u8>, HashMap<ResourceRecord<'a>, ExpirationInfo>>,
}

impl<'a> ResourceRecordManager<'a> {
    pub fn new() -> Self {
        Self {
            authoritative: Default::default(),
            cached: Default::default(),
        }
    }

    /// Register a Resource Record
    pub fn add_authoritative_resource(&mut self, resource: ResourceRecord<'a>) {
        let key = get_key(&resource.name);
        match self.authoritative.get_mut(&key) {
            Some(resources) => {
                resources.insert(resource);
            }
            None => {
                let mut resources = HashSet::new();
                resources.insert(resource);

                self.authoritative.insert(key.clone(), resources);
            }
        }

        // FIXME: the trie implementation is not able to find subtries unless the parent prefix has
        // been manually added, this workaround is required to be able to find cached resources
        // related to subdomains. This assumes the main domain will be added in the authoritative
        // resources at some point
        if self.cached.get(&key).is_none() {
            self.cached.insert(key, Default::default());
        }
    }

    pub fn add_cached_resource(&mut self, resource: ResourceRecord<'a>) {
        let key = get_key(&resource.name);

        let exp_info = ExpirationInfo::new(resource.ttl);
        // A TTL of zero announces that the record is gone
        let goodbye = resource.ttl == 0;
        match self.cached.get_mut(&key) {
            Some(resources) => {
                if resource.cache_flush {
                    for (cached, cached_info) in resources.iter_mut() {
                        if cached.class == resource.class
                            && cached.rdata.type_code() == resource.rdata.type_code()
                            && exp_info.added.duration_since(cached_info.added) > FLUSH_DELAY
                        {
                            cached_info.expire_soon(exp_info.added);
                        }
                    }
                }

                if !goodbye {
                    resources.insert(resource, exp_info);
                } else if let Some(cached_info) = resources.get_mut(&resource) {
                    cached_info.expire_soon(exp_info.added);
                }
            }
            None if !goodbye => {
                let mut resources = HashMap::new();
                resources.insert(resource, exp_info);

                self.cached.insert(key, resources);
            }
            None => {}
        }
    }

    /// Returns the records of a response that belong to the service: the ones under the service
    /// name of `instance_name`, except those of `instance_name` itself, and the addresses of the hosts targeted by the
    /// SRV records of the service
    pub fn filter_service_records<'p>(
        &'a self,
        packet: Packet<'p>,
        instance_name: &MdnsName<'_>,
    ) -> Vec<ResourceRecord<'static>> {
        let service_name = instance_name
            .get_service_name()
            .expect("invalid instance name");
        let service_name = service_name.as_ref();

        let (mut records, others): (Vec<_>, Vec<_>) = packet
            .answers
            .into_iter()
            .chain(packet.additional_records)
            .map(ResourceRecord::into_owned)
            .partition(|r| r.name.is_subdomain_of(service_name));
        records.retain(|r| r.name.ne(instance_name.as_ref()));

        // The SRV record of a host may have been received in an earlier response
        let targets: HashSet<Vec<u8>> = records
            .iter()
            .chain(
                self.get_domain_resources(service_name, DomainResourceFilter::cached())
                    .flatten(),
            )
            .filter_map(|r| match &r.rdata {
                RData::SRV(srv) => Some(get_key(&srv.target)),
                _ => None,
            })
            .collect();

        records.extend(
            others
                .into_iter()
                .filter(|r| is_address(r) && targets.contains(&get_key(&r.name))),
        );

        records
    }

    /// Returns the information of every cached instance of the service
    pub fn get_known_instances(&'a self, service_name: &Name<'a>) -> HashSet<InstanceInformation> {
        self.get_domain_resources(service_name, DomainResourceFilter::cached())
            .filter_map(|records| {
                let records: Vec<_> = records.collect();
                // The target of a SRV record doesn't have to be the instance name
                let addresses = records
                    .iter()
                    .filter_map(|r| match &r.rdata {
                        RData::SRV(srv) => self.cached.get(&get_key(&srv.target)),
                        _ => None,
                    })
                    .flatten()
                    .filter(|(r, exp_info)| is_address(r) && !exp_info.is_expired())
                    .map(|(r, _)| r);

                InstanceInformation::from_records(
                    service_name,
                    records.iter().copied().chain(addresses),
                )
            })
            .collect()
    }

    pub fn remove_resource_record(&mut self, resource_record: &ResourceRecord<'a>) {
        let key = get_key(&resource_record.name);
        let remove_key = self
            .authoritative
            .get_mut(&key)
            .map(|resources| {
                resources.remove(&resource_record.clone());
                resources.is_empty()
            })
            .unwrap_or_default();

        if remove_key {
            self.authoritative.remove(&key);
        }
    }

    pub fn remove_domain_resources(&mut self, name: &Name) -> usize {
        let key = get_key(name);
        self.authoritative
            .remove(&key)
            .map(|resources| resources.len())
            .unwrap_or(0)
    }

    /// Remove all the authoritative resource records, the cached ones are kept
    pub fn clear_authoritative(&mut self) {
        self.authoritative = Default::default();
    }

    /// Remove all resource records
    pub fn clear(&mut self) {
        self.authoritative = Default::default();
        self.cached = Default::default();
    }

    /// Returns true if any record was removed
    pub fn remove_expired(&mut self) -> bool {
        let expired: Vec<_> = self
            .cached
            .iter()
            .filter(|(_, resources)| resources.values().any(ExpirationInfo::is_expired))
            .map(|(key, _)| key.clone())
            .collect();
        let removed = !expired.is_empty();

        for key in expired {
            let Some(resources) = self.cached.get_mut(&key) else {
                continue;
            };
            resources.retain(|_, exp_info| !exp_info.is_expired());

            // The keys of authoritative resources must stay, see `add_authoritative_resource`
            if resources.is_empty() && self.authoritative.get(&key).is_none() {
                self.cached.remove(&key);
            }
        }

        removed
    }

    /// Returns the next refresh, then removes the expired records. The flag is true if any was
    /// removed.
    ///
    /// The order matters, a record that expired since the previous call still asks for a refresh
    /// before it is removed
    pub fn refresh_and_remove_expired(&mut self) -> (Option<Instant>, bool) {
        let next_refresh = self.get_next_refresh();
        let removed = self.remove_expired();
        (next_refresh, removed)
    }

    pub fn get_next_refresh(&self) -> Option<Instant> {
        self.cached
            .iter()
            .flat_map(|(_, resources)| {
                resources.values().filter_map(|exp_info| {
                    if !exp_info.should_refresh() {
                        None
                    } else {
                        Some(exp_info.refresh_at)
                    }
                })
            })
            .min_by(|a, b| a.cmp(b))
    }

    /// Get all the resources matching the filter criteria and returns the results grouped by
    /// domain.
    ///
    /// if the filter does not include subdomains, the resulting iterator will contain a single
    /// value (the requested domain) and all the resource records for that domain.
    ///
    /// otherwise, the resulting iterator will contain one item for each subdomain found.
    pub fn get_domain_resources<'b>(
        &'a self,
        name: &'b Name,
        filter: DomainResourceFilter,
    ) -> impl Iterator<Item = impl Iterator<Item = &'a ResourceRecord<'a>>> {
        let key = get_key(name);
        let mut found: Vec<Vec<&'a ResourceRecord>> = Vec::new();

        fn filter_expired<'b>(
            (resource, exp_info): (&'b ResourceRecord<'b>, &'b ExpirationInfo),
        ) -> Option<&'b ResourceRecord<'b>> {
            if exp_info.is_expired() {
                None
            } else {
                Some(resource)
            }
        }

        if filter.subdomain {
            let mut domain_resources: BTreeMap<&Vec<u8>, HashSet<&ResourceRecord>> =
                Default::default();
            if filter.authoritative
                && let Some(authoritative) = self.authoritative.subtrie(&key) {
                    for (domain, resources) in authoritative.iter() {
                        domain_resources
                            .entry(domain)
                            .or_default()
                            .extend(resources);
                    }
                }

            if filter.cached
                && let Some(cached) = self.cached.subtrie(&key) {
                    for (domain, resources) in cached.iter() {
                        let non_expired: Vec<&ResourceRecord> =
                            resources.iter().filter_map(filter_expired).collect();

                        if !non_expired.is_empty() {
                            domain_resources
                                .entry(domain)
                                .or_default()
                                .extend(non_expired);
                        }
                    }
                }

            found.extend(
                domain_resources
                    .into_values()
                    .filter(|resources| !resources.is_empty())
                    .map(|inner| inner.into_iter().collect()),
            );
        } else {
            let mut resources = Vec::new();
            if filter.authoritative
                && let Some(authoritative) = self.authoritative.get(&key) {
                    resources.extend(authoritative);
                }

            if filter.cached
                && let Some(cached) = self.cached.get(&key) {
                    resources.extend(cached.iter().filter_map(filter_expired));
                }

            if !resources.is_empty() {
                found.push(resources);
            }
        }

        found
            .into_iter()
            .filter(|resources| !resources.is_empty())
            .map(|inner| inner.into_iter())
    }
}

#[derive(Debug)]
pub struct DomainResourceFilter {
    subdomain: bool,
    authoritative: bool,
    cached: bool,
}

impl DomainResourceFilter {
    pub fn authoritative(include_subdomains: bool) -> Self {
        Self {
            authoritative: true,
            subdomain: include_subdomains,
            cached: false,
        }
    }
    pub fn cached() -> Self {
        Self {
            authoritative: false,
            subdomain: true,
            cached: true,
        }
    }
    #[allow(dead_code)]
    pub fn all() -> Self {
        Self {
            authoritative: true,
            subdomain: true,
            cached: true,
        }
    }
}

fn is_address(record: &ResourceRecord) -> bool {
    matches!(record.rdata, RData::A(_) | RData::AAAA(_))
}

/// Returns the labels of `name` from last to first, so the key of a domain is a prefix of the keys
/// of its subdomains, and of no other key.
///
/// Each label is preceded by its length, as in the wire format, and is in lowercase because names
/// are case-insensitive
fn get_key(name: &Name) -> Vec<u8> {
    let mut key = Vec::new();
    for label in name.get_labels().iter().rev() {
        key.push(label.len() as u8);
        key.extend(label.as_ref().iter().map(u8::to_ascii_lowercase));
    }

    key
}

/// Provides known service expiration and refresh times
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
struct ExpirationInfo {
    added: Instant,
    refresh_at: Instant,
    expire_at: Instant,
}

impl ExpirationInfo {
    pub fn new(ttl: u32) -> Self {
        let ttl = ttl as u64;
        let added = Instant::now();
        let expire_at = added + Duration::from_secs(ttl);
        let refresh_at = match ttl {
            0 => expire_at,
            ttl if ttl < 60 => added + Duration::from_secs(ttl / 2),
            ttl => added + Duration::from_secs(ttl / 10 * 8),
        };

        Self {
            added,
            expire_at,
            refresh_at,
        }
    }

    /// Expire the record after [`FLUSH_DELAY`], it is not due for a refresh before that
    pub fn expire_soon(&mut self, now: Instant) {
        self.expire_at = self.expire_at.min(now + FLUSH_DELAY);
        self.refresh_at = self.expire_at;
    }

    pub fn should_refresh(&self) -> bool {
        self.refresh_at < Instant::now()
    }

    pub fn is_expired(&self) -> bool {
        self.expire_at < Instant::now()
    }
}

pub fn service_discovery_resource_manager<'a>(
    instance_name: &MdnsName<'a>,
    resource_ttl: u32,
    instance_information: InstanceInformation,
) -> Result<ResourceRecordManager<'a>, SimpleMdnsError> {
    let service_name = instance_name
        .get_service_name()
        .ok_or(simple_dns::SimpleDnsError::InvalidServiceName)?
        .as_name()
        .into_owned();

    let mut resource_manager = ResourceRecordManager::new();
    resource_manager.add_authoritative_resource(ResourceRecord::new(
        service_name.clone(),
        simple_dns::CLASS::IN,
        resource_ttl,
        RData::PTR(instance_name.as_ref().clone().into()),
    ));

    // RFC 6763 §9 — register the service type under the meta-query name so that
    // browsers like avahi-discover can enumerate all service types on the network
    resource_manager.add_authoritative_resource(ResourceRecord::new(
        Name::new("_services._dns-sd._udp.local")?.into_owned(),
        simple_dns::CLASS::IN,
        resource_ttl,
        RData::PTR(service_name.into()),
    ));

    for resource in instance_information.into_records(instance_name.as_ref(), resource_ttl)? {
        resource_manager.add_authoritative_resource(resource);
    }

    Ok(resource_manager)
}

#[cfg(test)]
mod tests {
    use std::{convert::TryInto, net::Ipv4Addr, str::FromStr};

    use simple_dns::{rdata::RData, rdata::A, rdata::TXT, Name};

    use super::*;

    #[test]
    pub fn test_add_authoritative_resource() {
        let mut resources = ResourceRecordManager::new();
        resources.add_authoritative_resource(ResourceRecord::new(
            Name::new_unchecked("_srv1._tcp"),
            simple_dns::CLASS::IN,
            0,
            RData::TXT(TXT::new().with_string("version=1").unwrap()),
        ));

        assert_eq!(1, resources.authoritative.len());
    }

    #[test]
    pub fn test_add_cached_resource() {
        let mut resources = ResourceRecordManager::new();
        resources.add_cached_resource(ResourceRecord::new(
            Name::new_unchecked("_srv1._tcp"),
            simple_dns::CLASS::IN,
            60,
            RData::TXT(TXT::new().with_string("version=1").unwrap()),
        ));

        assert_eq!(1, resources.cached.len());
    }

    #[test]
    pub fn test_add_cached_resource_dont_override_authoritative() {
        let name = Name::new_unchecked("_srv1._tcp");
        let mut resources = ResourceRecordManager::new();
        resources.add_authoritative_resource(ResourceRecord::new(
            name.clone(),
            simple_dns::CLASS::IN,
            0,
            RData::TXT(TXT::new().with_string("version=1").unwrap()),
        ));

        resources.add_cached_resource(ResourceRecord::new(
            name.clone(),
            simple_dns::CLASS::IN,
            0,
            RData::TXT(TXT::new().with_string("version=2").unwrap()),
        ));

        assert_eq!(
            ResourceRecord::new(
                name.clone(),
                simple_dns::CLASS::IN,
                0,
                RData::TXT(TXT::new().with_string("version=1").unwrap()),
            ),
            *resources
                .authoritative
                .get(&get_key(&name))
                .unwrap()
                .iter()
                .next()
                .unwrap()
        );
    }

    fn txt_record(value: &'static str, ttl: u32) -> ResourceRecord<'static> {
        ResourceRecord::new(
            Name::new_unchecked("a._srv1._tcp.local"),
            simple_dns::CLASS::IN,
            ttl,
            RData::TXT(TXT::new().with_string(value).unwrap()),
        )
    }

    fn cached_records<'a>(resources: &'a ResourceRecordManager<'a>) -> Vec<&'a ResourceRecord<'a>> {
        resources
            .get_domain_resources(
                &Name::new_unchecked("a._srv1._tcp.local"),
                DomainResourceFilter::cached(),
            )
            .flatten()
            .collect()
    }

    #[test]
    pub fn test_cache_flush_record_is_cached() {
        let mut resources = ResourceRecordManager::new();
        resources.add_cached_resource(txt_record("version=1", 60).with_cache_flush(true));
        assert_eq!(
            vec![&txt_record("version=1", 60)],
            cached_records(&resources)
        );

        // Refreshing the same record keeps it
        resources.add_cached_resource(txt_record("version=1", 60).with_cache_flush(true));
        assert_eq!(1, cached_records(&resources).len());
    }

    #[test]
    pub fn test_cache_flush_replaces_only_older_records_of_the_same_type() {
        let mut resources = ResourceRecordManager::new();
        resources.add_cached_resource(txt_record("version=1", 60));
        resources.add_cached_resource(ResourceRecord::new(
            Name::new_unchecked("a._srv1._tcp.local"),
            simple_dns::CLASS::IN,
            60,
            RData::A(A::from(Ipv4Addr::LOCALHOST)),
        ));

        // Records received within a second are part of the same set
        resources.add_cached_resource(txt_record("version=2", 60).with_cache_flush(true));
        assert_eq!(3, cached_records(&resources).len());

        std::thread::sleep(Duration::from_millis(1100));
        resources.add_cached_resource(txt_record("version=3", 60).with_cache_flush(true));
        // The replaced records are kept for one more second
        assert_eq!(4, cached_records(&resources).len());
        std::thread::sleep(Duration::from_millis(1100));

        let cached = cached_records(&resources);
        assert_eq!(2, cached.len());
        assert!(cached.contains(&&txt_record("version=3", 60)));
        assert!(cached.iter().any(|r| matches!(r.rdata, RData::A(_))));
    }

    #[test]
    pub fn test_ttl_zero_removes_cached_record() {
        for cache_flush in [false, true] {
            let mut resources = ResourceRecordManager::new();
            resources.add_cached_resource(txt_record("version=1", 60));
            resources.add_cached_resource(txt_record("version=1", 0).with_cache_flush(cache_flush));
            assert_eq!(1, cached_records(&resources).len());
            assert!(resources.get_next_refresh().is_none());

            std::thread::sleep(Duration::from_millis(1100));
            assert!(cached_records(&resources).is_empty());
        }
    }

    #[test]
    pub fn test_goodbye_of_unknown_record_is_not_cached() {
        let mut resources = ResourceRecordManager::new();
        resources.add_cached_resource(txt_record("version=1", 0));
        assert!(cached_records(&resources).is_empty());
        assert!(resources.get_next_refresh().is_none());
    }

    #[test]
    pub fn test_addresses_of_srv_targets_are_part_of_the_service() {
        let instance_name =
            MdnsName::new_instance_name("own._srv1._tcp.local").expect("invalid instance name");
        let srv = ResourceRecord::new(
            Name::new_unchecked("a._srv1._tcp.local"),
            simple_dns::CLASS::IN,
            60,
            RData::SRV(simple_dns::rdata::SRV {
                priority: 0,
                weight: 0,
                port: 8080,
                target: Name::new_unchecked("Host.local"),
            }),
        );

        let mut resources = ResourceRecordManager::new();
        resources.add_authoritative_resource(host_record("_srv1._tcp.local"));

        let mut packet = Packet::new_reply(0);
        packet.answers.push(srv);
        packet.additional_records.push(host_record("host.local"));
        packet.additional_records.push(host_record("other.local"));
        let records = resources.filter_service_records(packet, &instance_name);
        assert_eq!(2, records.len());
        records
            .into_iter()
            .for_each(|r| resources.add_cached_resource(r));

        let instances =
            resources.get_known_instances(&instance_name.get_service_name().unwrap().as_name());
        let instance = instances.iter().next().unwrap();
        assert_eq!(
            vec![std::net::IpAddr::from(Ipv4Addr::LOCALHOST)],
            instance.ip_addresses.iter().copied().collect::<Vec<_>>()
        );

        // An address received after the SRV record is also accepted
        let mut packet = Packet::new_reply(0);
        packet.answers.push(host_record("host.local"));
        assert_eq!(
            1,
            resources
                .filter_service_records(packet, &instance_name)
                .len()
        );
    }

    #[test]
    pub fn test_get_domain_resources() {
        let mut resources = ResourceRecordManager::new();
        resources.add_authoritative_resource(ResourceRecord::new(
            "a._srv._tcp.local".try_into().unwrap(),
            simple_dns::CLASS::IN,
            0,
            RData::A(A::from(Ipv4Addr::from_str("127.0.0.1").unwrap())),
        ));
        resources.add_cached_resource(ResourceRecord::new(
            "b._srv._tcp.local".try_into().unwrap(),
            simple_dns::CLASS::IN,
            60,
            RData::A(A::from(Ipv4Addr::from_str("127.0.0.2").unwrap())),
        ));
        resources.add_authoritative_resource(ResourceRecord::new(
            "_srv._tcp.local".try_into().unwrap(),
            simple_dns::CLASS::IN,
            0,
            RData::A(A::from(Ipv4Addr::from_str("127.0.0.3").unwrap())),
        ));

        let get_records =
            |domain: &str, filter: DomainResourceFilter| -> Vec<Vec<&ResourceRecord>> {
                resources
                    .get_domain_resources(&domain.try_into().unwrap(), filter)
                    .map(|r| r.collect())
                    .collect()
            };

        let compare_ips = |record: &ResourceRecord, ip: &str| {
            if let RData::A(address) = &record.rdata {
                assert_eq!(
                    Ipv4Addr::from(address.address),
                    Ipv4Addr::from_str(ip).unwrap()
                )
            } else {
                panic!("something is wrong");
            }
        };

        let records = get_records(
            "a._srv._tcp.local",
            DomainResourceFilter::authoritative(false),
        );
        assert_eq!(1, records.len());
        compare_ips(records[0][0], "127.0.0.1");

        let records = get_records("b._srv._tcp.local", DomainResourceFilter::cached());
        assert_eq!(1, records.len());
        compare_ips(records[0][0], "127.0.0.2");

        let records = get_records("_srv._tcp.local", DomainResourceFilter::authoritative(true));
        assert_eq!(2, records.len());
        compare_ips(records[0][0], "127.0.0.3");
        compare_ips(records[1][0], "127.0.0.1");

        let records = get_records("_srv._tcp.local", DomainResourceFilter::all());
        assert_eq!(3, records.len());

        assert!(get_records(
            "_xxx._tcp.local",
            DomainResourceFilter::authoritative(false)
        )
        .is_empty());
        assert!(get_records(
            "b._srv._tcp.local",
            DomainResourceFilter::authoritative(false)
        )
        .is_empty());
        assert!(get_records(
            "_xxx._tcp.local",
            DomainResourceFilter::authoritative(false)
        )
        .is_empty());
    }

    fn find<'a>(
        resources: &'a ResourceRecordManager<'a>,
        name: &'static str,
        filter: DomainResourceFilter,
    ) -> Vec<String> {
        let mut names: Vec<_> = resources
            .get_domain_resources(&Name::new_unchecked(name), filter)
            .flatten()
            .map(|r| r.name.to_string())
            .collect();
        names.sort();
        names
    }

    fn host_record(name: &'static str) -> ResourceRecord<'static> {
        ResourceRecord::new(
            Name::new_unchecked(name),
            simple_dns::CLASS::IN,
            60,
            RData::A(A::from(Ipv4Addr::LOCALHOST)),
        )
    }

    #[test]
    pub fn test_names_are_case_insensitive() {
        let mut resources = ResourceRecordManager::new();
        resources.add_authoritative_resource(host_record("MyHost.local"));

        for name in ["MyHost.local", "myhost.local", "MYHOST.LOCAL"] {
            let found = find(&resources, name, DomainResourceFilter::authoritative(true));
            assert_eq!(vec!["MyHost.local"], found);
        }
    }

    #[test]
    pub fn test_names_are_compared_by_label() {
        let mut resources = ResourceRecordManager::new();
        for name in ["host.local", "host2.local", "a.host.local", "b.ca", "ab.c"] {
            resources.add_authoritative_resource(host_record(name));
        }

        let authoritative = DomainResourceFilter::authoritative;
        assert_eq!(
            vec!["a.host.local", "host.local"],
            find(&resources, "host.local", authoritative(true))
        );
        assert_eq!(vec!["b.ca"], find(&resources, "b.ca", authoritative(false)));
        assert_eq!(vec!["ab.c"], find(&resources, "ab.c", authoritative(false)));
    }

    #[test]
    pub fn test_remove_expired() {
        let record = |name: &'static str, ttl| {
            ResourceRecord::new(
                Name::new_unchecked(name),
                simple_dns::CLASS::IN,
                ttl,
                RData::A(A::from(Ipv4Addr::LOCALHOST)),
            )
        };
        let mut resources = ResourceRecordManager::new();
        resources.add_authoritative_resource(record("_srv._tcp.local", 60));
        resources.add_cached_resource(record("_srv._tcp.local", 1));
        resources.add_cached_resource(record("a._srv._tcp.local", 1));
        resources.add_cached_resource(record("b._srv._tcp.local", 60));
        std::thread::sleep(Duration::from_millis(1100));

        // An expired record asks for a refresh until it is removed
        assert!(resources.get_next_refresh().is_some());
        resources.remove_expired();
        assert!(resources.get_next_refresh().is_none());

        assert!(resources
            .cached
            .get(&get_key(&Name::new_unchecked("a._srv._tcp.local")))
            .is_none());
        assert_eq!(
            1,
            resources.cached.values().map(HashMap::len).sum::<usize>()
        );
        // The remaining record can still be found from the service name
        assert_eq!(
            1,
            resources
                .get_domain_resources(
                    &Name::new_unchecked("_srv._tcp.local"),
                    DomainResourceFilter::cached()
                )
                .count()
        );
    }

    #[test]
    pub fn test_expired_record_asks_for_one_refresh() {
        let mut resources = ResourceRecordManager::new();
        resources.add_cached_resource(txt_record("version=1", 1));
        // The record expires without being checked while it was due for a refresh
        std::thread::sleep(Duration::from_millis(1100));

        assert!(resources.refresh_and_remove_expired().0.is_some());
        assert!(resources.refresh_and_remove_expired().0.is_none());
    }

    #[test]
    pub fn test_remove_resources() {
        let mut resources = ResourceRecordManager::new();
        resources.add_authoritative_resource(ResourceRecord::new(
            "a._srv._tcp.local".try_into().unwrap(),
            simple_dns::CLASS::IN,
            0,
            RData::A(A::from(Ipv4Addr::from_str("127.0.0.1").unwrap())),
        ));
        resources.add_cached_resource(ResourceRecord::new(
            "b._srv._tcp.local".try_into().unwrap(),
            simple_dns::CLASS::IN,
            60,
            RData::A(A::from(Ipv4Addr::from_str("127.0.0.2").unwrap())),
        ));
        resources.add_authoritative_resource(ResourceRecord::new(
            "_srv._tcp.local".try_into().unwrap(),
            simple_dns::CLASS::IN,
            0,
            RData::A(A::from(Ipv4Addr::from_str("127.0.0.3").unwrap())),
        ));

        assert_eq!(
            1,
            resources.remove_domain_resources(&Name::new_unchecked("a._srv._tcp.local"))
        );

        assert_eq!(
            1,
            resources.remove_domain_resources(&Name::new_unchecked("_srv._tcp.local"))
        );
    }
}
