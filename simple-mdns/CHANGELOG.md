# Unreleased

### Breaking Changes
- `InstanceInformation::ip_addresses` and `InstanceInformation::ports` are now `BTreeSet`, so that
  equal values have equal hashes
- `ServiceDiscovery::new` and `new_with_scope` return an error if the service name has no
  `_name._tcp` or `_name._udp` labels

### Fixed
- On Linux, `ServiceDiscovery` answers the queries from the local network that are sent directly
  to the host
- `V4WithInterface` and `V6WithInterface` also set the interface that messages are sent through.
  Creating a responder or resolver now fails if the interface doesn't exist
- `ServiceDiscovery` waits for a network interface that doesn't exist yet, and recovers when the
  interface is removed and created again
- A full `on_discovery` channel no longer stops the async `ServiceDiscovery`
- `ServiceDiscovery` queries for the service periodically, with an increasing interval of at most
  one hour, so peers that were missed or that expired are found again
- The async `ServiceDiscovery` no longer stops for good when the network is not ready at startup,
  and `announce` returns the error if it can't send
- A reply that can't be sent no longer stops `SimpleMdnsResponder`, which a single query could
  cause
- Repeated questions no longer repeat the answers in a reply
- The async responder and `ServiceDiscovery` keep running after an error reading from the network
- Records with the cache-flush bit are cached, so `ServiceDiscovery` finds the services of
  responders that set it. The bit replaces the older records of the same name, type and class
- Removed services are announced with a TTL of zero, without the cache-flush bit on PTR records.
  A removed or replaced record stays in the cache for one more second
- `ServiceDiscovery` finds the addresses of services whose SRV target is not the instance name
- Expired records are removed from the discovery cache, and no longer cause repeated queries
- Messages with a non-zero opcode or response code are ignored
- Multicast replies and announcements have ID 0
- Legacy unicast queries, not sent from port 5353, get a unicast reply that echoes the ID and the
  question, has TTLs of at most 10 seconds, no cache-flush bits and uncompressed SRV targets
- The responders don't send the answers that the query already lists with at least half of their
  TTL
- The responders wait for the known answers of truncated queries before replying
- The one-shot resolvers no longer cut off responses larger than 4096 bytes, and skip datagrams
  shorter than a header

### Changed
- The one-shot resolvers ignore the ID of responses and match the answers by name and type instead.
  `query_packet` now returns only a response with an answer to one of the questions of the packet,
  so it never returns one for a packet without questions
- The one-shot resolvers discard the datagrams received before each query
- Packets are parsed and written with the mDNS options of `simple-dns`. Names in SRV and NSEC
  records are now compressed
- The responders no longer answer `AXFR` questions, which used to return every record of the name

# 0.7.0 (2026-05-15)

### Breaking Changes

- Async `SimpleMdnsResponder::new_with_scope` expects an optional future for graceful shutdown.
- Correct resolution of Dns-Sd metaquery

# 0.6.3 (2026-02-13)

### Fixed

- Proper handling of cache flush records


# 0.6.2 (2024-03-25)
- Update dependencies

# 0.6.1 (2024-01-06)

### Fixed
- Implement Clone for `InstanceInformation`

# 0.6.0 (2024-01-06)

### Breaking Changes
- `InstanceInformation` now has the instance name.
- `ServiceDiscovery::new` receives an `InstanceInformation` instead of a instance name.
- `ServiceDiscovery` notification channel no longer sends a tuple of `instance name` nad `InstanceInformation`. Only `InstanceInformation` is sent now.
- Removed the function `add_service_info` from both sync and async `ServiceDiscovery`
- No longer send cached resources when replying or announcing service. 

# 0.5.0 (2023-10-17)

### Breaking changes
- Change `get_known_services` to return instance name
- Add notification channel to service discovery

# 0.4.2 (2023-10-04)
### Fixed
- Uses correct tokio features for worspace resolver 2

# 0.4.1 (2023-07-09)

### Fixed
- Resources not being properly refreshed

# 0.4.0 (2022-12-10)

### Breaking changes
- Moves **sync** structs to module `sync_discovery` behind `sync` feature

### Added
- support for IPV6 queries and network interface choice
- async service discovery (tokio runtime)
- **sync** and **async-tokio** features

# 0.3.10
- Update dependencies 
- Remove thiserror

# 0.3.8
- Update dependencies

# 0.3.7
- Fix timeout condition

# 0.3.6
- Update dependencies

# 0.3.5
- Update dependencies

# 0.3.4
- Add TXT records to service queries

# 0.3

- Increase simple-dns version
- Add attributes information (TXT records) and instance name to service discovery
- Changes resource manager internal structure to a Trie
- Replaces specific functions to add information to service discovery in flavor of a more generic one


# 0.2.2

Increase simple-dns version

# 0.2.1

Fix a bug that caused the refresh on the service discovery to panic
Increase socket2 version number

# 0.2.0

Remove Futures and Tokio dependencies by switching to a simple thread implementation

# 0.1.0

Initial project release

Add oneshot resolver, simple responder and service discovery implementations
