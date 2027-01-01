# Unreleased

### Added
- DNS Stateful Operations (RFC 8490): `OPCODE::DSO`, the `dso` module and `Packet::dso_tlvs`

### Breaking
- `Name::is_link_local`, `Name::is_valid_service_name`, `Name::is_valid_instance_name` and
  `Name::is_valid_sub_type_name` moved to `MdnsName`, use `MdnsName::try_from(name)`
- `OPCODE` has a new variant, `DSO`, and `RCODE` has new variants for DSOTYPENI (11) and for
  BADKEY to BADCOOKIE (17 to 23). These values were `Unknown` before
- DSO messages with a non zero section count or a truncated TLV fail to parse, and their reserved
  flags are ignored
- `ResourceRecord::match_qtype` returns false for `QTYPE::AXFR`, as it does for `QTYPE::IXFR`
- `CLASS` has a new variant, `Unknown(u16)`, and can no longer be cast with `as`, use `u16::from`
  instead. `CLASS` is built with `From<u16>`, and `SimpleDnsError::InvalidClass` was removed
- Without mDNS, a set cache-flush or unicast-response bit is now part of an unknown class
- `ISDN::sa` is now an `Option`
- `rdata::NSAP` holds the address bytes instead of its fields, and has a lifetime. `NSAP::gosip`
  gives the fields of a US GOSIP address
- `RData` is now `#[non_exhaustive]`, and has new variants for `X25` and each of the added record
  types. The data of those types was given as `RData::NULL` before, and is now rejected when
  malformed
- `SVCParam::Ech` is now `SVCParam::EchConfigList`, and holds the whole `ECHConfigList` including
  its 2 octet length, which the previous variant left out [#92]
- mDNS behaviour must be enabled with `ParsingOptions::mdns(true)` and `WritingOptions::mdns(true)`.
  Without it:
  - the cache-flush and unicast-response bits are not written, and are read as part of the class
  - a query with more than one question fails to parse with `SimpleDnsError::TooManyQuestions`
    (RFC 9619)
- With mDNS enabled, parsing a name that is not UTF-8 fails with
  `SimpleDnsError::InvalidUtf8String`, as does `MdnsName::new`
- With mDNS enabled, the header Z bit is ignored, names can be one octet longer, and compression
  also applies to the names in KX, SRV, NSEC, DNAME and PX records
- `OPCODE::Reserved` and `RCODE::Reserved` were replaced by `Unknown(u16)`, which keeps the value.
  These enums can no longer be cast with `as`, use `u16::from` instead
- `OPT` has a new field, `flags`, which must be given when building one
- The values of `rdata::OPT` wire masks `RCODE_MASK` and `VERSION_MASK` changed, if used directly
- Removed `SimpleDnsError::InvalidQType`, which is no longer returned since unknown
  QTYPE values are accepted

### Fix
- Writing an IPSECKEY record in an uncompressed packet no longer gives an RDLENGTH 2 bytes too
  large, which made the packet fail to parse. `IPSECKEY::len()` now returns the written length [#103]
- Writing fails, instead of truncating values, for an OPCODE above 15, an RCODE that does not fit (above 15 without an
  OPT record) and for section counts or lengths that are too large
- The names in RP, AFSDB, RT and NSAP-PTR records are no longer compressed outside of mDNS
- Records with any class, ISDN records without a subaddress, X25 records, NSAP addresses of any
  length and IPSECKEY or LOC records in an unknown format are accepted
- Record data with leftover bytes, misplaced or repeated OPT records, malformed SVCB parameters,
  empty NSEC bitmap blocks and invalid CAA tags are rejected
- SVCB and HTTPS records with a compressed target name, empty address hints or `no-default-alpn`
  without `alpn` are rejected (RFC 9460)
- A TTL with the top bit set is read as zero (RFC 2181)
- Name labels that are not UTF-8 are displayed as `\DDD` escapes, so the text gives back the same
  name
- `into_reply` copies the RD and CD bits
- `QTYPE::MAILA` matches MD and MF records instead of MX
- An OPCODE or RCODE without a variant of its own is kept when a packet is written again. Before,
  OPCODE 3 was written as 6 and RCODE 11 as FormatError [#102]
- The OPT TTL follows the RFC 6891 layout: the extended RCODE is in the top byte and the EDNS
  version in the second one. Before, a DO bit was read as version 128, the extended RCODE of a
  packet such as BADVERS was lost, and written packets were not understood by other
  implementations [#99]
- The DO bit and the other EDNS flags of a parsed packet are kept when it is written again [#99]
- Parsing a question with an unknown QTYPE no longer fails, the value is kept as
  `QTYPE::TYPE(TYPE::Unknown(_))` [#94]
- `Packet::parse` returns `SimpleDnsError::NameDecodeLimitExceeded` when the names of a packet
  follow more than 4 compression pointers per byte of the packet, so many names can't keep walking
  the same long chain of pointers. Labels are not counted [#87]
- Parsing a name with more than 3 compression pointers in a row, without a label between them,
  or with more than 128 pointers in total, fails with `SimpleDnsError::InvalidDnsPacket` [#87]
- `Name::new`, `MdnsName::new` and `Label::new` stop early on text that is too long, so the memory
  they allocate no longer grows with the size of the input

### Added
- The AMTRELAY, APL, CDNSKEY, CDS, CSYNC, DLV, DNAME, HIP, KEY, L32, L64, LP, NID, NSEC3,
  NSEC3PARAM, NXT, OPENPGPKEY, PX, RESINFO, SIG, SMIMEA, SPF, SSHFP, TKEY, TLSA, TSIG and URI
  record types
- `OPT::flags`, `OPT::dnssec_ok` and `OPT::set_dnssec_ok`
- `rdata::EDNSOption`, typed EDNS options: NSID (RFC 5001), client subnet (RFC 7871), cookie
  (RFC 7873), TCP keepalive (RFC 7828), padding (RFC 7830), extended errors (RFC 8914) and report
  channel (RFC 9567)
- `OPT::options` and `OPT::add_option`
- `SimpleDnsError::NameDecodeLimitExceeded`
- `CharacterString::as_bytes` and `AsRef<[u8]> for CharacterString`, which give the content
  without a copy and without the UTF-8 conversion of `Display`
- `ParsingOptions` and `WritingOptions`, built with `new` or `default` and changed with their
  methods: `mdns(bool)`, `with_budget`, `with_derived_budget` and `compression(bool)`
- `Packet::parse_with`, to parse a packet as mDNS or with another limit on followed compression
  pointers than `Packet::parse` applies
- `Packet::write_to_with` and `Packet::build_bytes_vec_with`
- `MdnsName`, for mDNS and DNS-SD names, which may be one octet longer than DNS allows
- `SimpleDnsError::TooManyQuestions`
- `NSAP::gosip` and `GosipNsap`, to read the fields of an address in the US GOSIP format

# 0.13.1

### Fix
- Writing a packet to a fixed size output that fills up now returns `SimpleDnsError::FailedToWrite`
  instead of panicking when the writer returns `Ok(0)`
- `Packet::parse` no longer preallocates memory based on the section counts of the header, limiting
  the initial capacity so malformed packets with large counts can't trigger excessive allocations

# 0.13.0

### Fix
- `Label` and `Name` comparison, ordering and hashing are ASCII case-insensitive, conforming with
  RFC 1035 and RFC 6762. Name compression still only matches byte-identical names, so the casing
  of names is preserved by compressed packets [#72]
- Escaped dots (`\.`) in names are handled as part of the label when parsing and displaying a
  `Name`, and `\` is escaped as `\\` when displaying [#71]
- `TXT::iter_raw` no longer yields attributes with an empty key (an empty string or one starting
  with `=`), and `TXT::attributes` matches duplicated keys case-insensitively, keeping the first
  one (RFC 6763 section 6) [#73]

### Added
- `Label::is_valid_hostname`, `Label::is_valid_service_label` and `Label::is_valid_instance_label`
- `Name::is_valid_hostname`, `Name::is_valid_service_name`, `Name::is_valid_instance_name` and
  `Name::is_valid_sub_type_name`, checking names against the RFC 1123, RFC 6335 and RFC 6763 rules
- `Name::new` and `Label::new` accept `\DDD` and `\X` escapes (RFC 1035 section 5.1,
  RFC 4343 section 2.1) [#71]
- `TXT::add_attribute` and `TXT::with_attribute`, to add key/value attributes with binary values
  (RFC 6763 section 6) [#73]
- `From<CLASS> for u16`, `From<A> for Ipv4Addr` and `From<AAAA> for Ipv6Addr` [#74]
- `NSEC::from_types`, `NSEC::contains` and `NSEC::types`, to build and inspect the type bitmaps
  [#74]

### Changed
- **Breaking:** the single `is_valid` check was replaced by the role-specific `is_valid_*` methods.
  `Label::new` and `Name::new` check lengths and escapes, but no longer reject labels by content.
- `TXT::attributes` keys are now lowercased [#73]

# 0.12.0 (2026-07-26) 

### Fix
- Document panic behaviour in header_buffer and change the functions to have a safe and _unchecked version.
- Fixed incorrect resource record len bytes when writing NSEC records
- Fixed incorrect behaviour when writing compressed resource records to fixed size writers

# 0.11.3 (2026-05-15)

### Fix
- Updated bitflags dependency to 2.11.
- Clippy run

# 0.11.2 (2026-01-06)

### Fix
- Fix name compression when the offset is too large PR [#53]

# 0.11.1 (2025-12-27)

### Fix
- Fix CharacterString display implementation to prevent panics

# 0.11.0 (2025-07-23)

### Added
- no-std support
- **std** and **alloc** feature

# 0.10.1 (2025-04-20)

### Fix
- Change Name::get_labels lifetime anotation to be less restrictive

# 0.10.0 (2025-02-22)

### Changes
- Changes internal implementation to use a Buffer struct instead of a byte slice
- Add bind9 compatibility tests

### Fix
- Fix NSec parsing code

### Breaking changes
- Add SVCB Params for SVCB resource records

# 0.9.3 (2025-01-18)

### Fix
- Fix Name and Label display implementation

# 0.9.2 (2025-01-12)

### Fix
- Fix panic when parsing (PR #40)

# 0.9.1 (2024-11-30)

### Fix
- Allow labels starting with numbers (RFC-1123)

### Added
- Add CERT, DNSKEY, DS, EUI48, EUI64, IPSECKEY, KX, RRSIG, ZONEMD, NSEC, DHCID support

# 0.9.0 (2024-10-17)

### Fix
- Correct serialization of OPT resource record for eDNS packets

### Added
- Add `new_with_labels` to `Name` implementation
- Exposes `Label` type

### Breaking Changes
- Add data validation to `Name::new`.

# 0.8.0 (2024-08-27)

### Fix (Breaking)
- Remove the length octet from CAA value serialization

# 0.7.1 (2024-08-13)

### Added
- Add `set_id` function to packet

# 0.7.0 (2024-03-25)

### Fix (Breaking)
- Handle empty rdata parsing (when the lenght is 0)

# 0.6.2 (2024-02-27)

### Added 
-  Add NAPTR record type parsing (RFC 3403)

# 0.6.1 (2024-02-11)

### Fix
- Fixes invalid name lengths when generating uncompressed bytes from a packet that was parsed from compressed data.

# 0.6.0 (2024-01-06)

### Fix
- Fixes invalid rdata length when generating compressed packets.

### Changed (Breaking)
- Anotate TYPE with non_exhaustive
- QCLASS::match_qtype no longer matcher A and AAAA together

### Added (Breaking)
- Add SVBC record type parsing (RFC 9460)

# 0.5.7 (2023-10-17)

### Fix
- TryFrom<'str> for TXT generating invalid CharacterStrings
- `Name::is_subdomain_of` no longer return true for the same domain

### Added
- `Name::without` to extract subdomains from a domain

# 0.5.6 (2023-10-04)

### Fix
- Name compression now considers the full domain when creating pointers.

### Added
- Add TryFrom<'str> and TryInto<'str> for TXT records as a convenience to work with long TXT records

# 0.5.5 (2023-09-14)

### Fix
- Add derived traits to PacketFlag that where removed by the previous version

# 0.5.4 (2023-09-07)

### Added
- Support to parse CAA records

# 0.5.3 (2023-07-09)

### Added
- `write_to` and `write_compressed_to` functions to `Packet`

# 0.5.2 (2023-03-17)
- Add DeRef and DerefMut implemetations for the ResourceRecord wrapper macro

# 0.5.1 (2023-01-17)

### Fixed
- Prevent panic! when trying to parse an empty slice

# 0.5.0 (2022-12-10)

### Fixed
- Fixes parsing for Name, CharacterString and SOA types 

### Changed (Breaking)
- Header flags now use crate [bitflags](https://crates.io/crates/bitflags)
- Removed PacketBuf struct, due to how EDNS0 packets are constructed.  
It is necessary to parse the whole packet to be able to construct the header information, which renders the PacketBuf *on the fly* approach unreliable

### Added
- Add OPT record type from RFC 6891 (EDNS0 support)
- header_buffer module for packet header manipulation
- tests using sample files from bind9


# 0.4.7

- Remove `thiserror` dependency
- Add RFC 2136
- Add RFC 1183
- Add RFC 1706
- Add RFC 1876
- Add NOTIFY code (RFC 1995 and 1996)
- Add new error type `InsufficientData` for stream parsing

# 0.4.6
- Add cache flush bit parsing to resource records

# 0.4.5
- Fix TXT records length

# 0.4.4
-Fix PTR parsing with compression

# 0.4.3
- Improve error handling

# 0.4.2
- Fix Name compression when using multiple pointers

# 0.4.1
- Fix a panic when parsing TXT records of length 0

# 0.4.0
- Change internal data references to use Cow
- Add **into_owned** function to every resource
- Add **is_subdomain_of** for Name comparison
- Change RData::SRV to not use a Box anymore 

# 0.3.0
- Fix TXT Resource Record implementation
- Drop byteorder crate dependency

# 0.2.1
- Fix Name hash function
- Fix SRV compression

# 0.2.0

- Add Name compression
- Change DnsPacketContent visibility to pub(crate)
- Rename PacketSectionIter to QuestionsIter 

# 0.1.0

Initial project release
