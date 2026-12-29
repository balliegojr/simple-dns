#![allow(unused)]
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use radix_trie::{Trie, TrieCommon};
use simple_dns::rdata::RData;
use simple_dns::{Name, ResourceRecord};

use crate::{InstanceInformation, SimpleMdnsError};

/// Records received less than one second before a record with the cache-flush bit are part of the
/// same set, and are not replaced by it, see RFC 6762 section 10.2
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
        match self.cached.get_mut(&key) {
            Some(resources) => {
                if resource.cache_flush {
                    resources.retain(|cached, cached_info| {
                        cached.class != resource.class
                            || cached.rdata.type_code() != resource.rdata.type_code()
                            || exp_info.added.duration_since(cached_info.added) <= FLUSH_DELAY
                    });
                }

                // A record with a TTL of zero expires right away
                resources.insert(resource, exp_info);
            }
            None => {
                let mut resources = HashMap::new();
                resources.insert(resource, exp_info);

                self.cached.insert(key, resources);
            }
        }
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
            if filter.authoritative {
                if let Some(authoritative) = self.authoritative.subtrie(&key) {
                    for (domain, resources) in authoritative.iter() {
                        domain_resources
                            .entry(domain)
                            .or_default()
                            .extend(resources);
                    }
                }
            }

            if filter.cached {
                if let Some(cached) = self.cached.subtrie(&key) {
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
            }

            found.extend(
                domain_resources
                    .into_values()
                    .filter(|resources| !resources.is_empty())
                    .map(|inner| inner.into_iter().collect()),
            );
        } else {
            let mut resources = Vec::new();
            if filter.authoritative {
                if let Some(authoritative) = self.authoritative.get(&key) {
                    resources.extend(authoritative);
                }
            }

            if filter.cached {
                if let Some(cached) = self.cached.get(&key) {
                    resources.extend(cached.iter().filter_map(filter_expired));
                }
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

    pub fn should_refresh(&self) -> bool {
        self.refresh_at < Instant::now()
    }

    pub fn is_expired(&self) -> bool {
        self.expire_at < Instant::now()
    }
}

pub fn service_discovery_resource_manager<'a>(
    service_name: &Name<'a>,
    instance_full_name: &Name<'a>,
    resource_ttl: u32,
    instance_information: InstanceInformation,
) -> Result<ResourceRecordManager<'a>, SimpleMdnsError> {
    let mut resource_manager = ResourceRecordManager::new();
    resource_manager.add_authoritative_resource(ResourceRecord::new(
        service_name.clone(),
        simple_dns::CLASS::IN,
        resource_ttl,
        RData::PTR(instance_full_name.clone().into()),
    ));

    // RFC 6763 §9 — register the service type under the meta-query name so that
    // browsers like avahi-discover can enumerate all service types on the network
    resource_manager.add_authoritative_resource(ResourceRecord::new(
        Name::new("_services._dns-sd._udp.local")?.into_owned(),
        simple_dns::CLASS::IN,
        resource_ttl,
        RData::PTR(service_name.clone().into()),
    ));

    for resource in instance_information.into_records(instance_full_name, resource_ttl)? {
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
            0,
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
            std::thread::sleep(Duration::from_millis(1));
            assert!(cached_records(&resources).is_empty());
        }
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
