use crate::{
    bytes_buffer::BytesBuffer,
    lib::{Hash, Hasher},
    QCLASS, QTYPE,
};
use crate::{ParsingOptions, WritingOptions};

use super::{rdata::RData, Name, Wire, WireParse, WireWrite, WireWriter, CLASS, TYPE};
use core::fmt::Debug;

mod flag {
    pub const CACHE_FLUSH: u16 = 0b1000_0000_0000_0000;
}
/// Resource Records are used to represent the answer, authority, and additional sections in DNS packets.
#[derive(Debug, Eq, Clone)]
pub struct ResourceRecord<'a> {
    /// A [`Name`] to which this resource record pertains.
    pub name: Name<'a>,
    /// A [`CLASS`] that defines the class of the rdata field
    pub class: CLASS,
    /// The time interval (in seconds) that the resource record may becached before it should be discarded.  
    /// Zero values are interpreted to mean that the RR can only be used for the transaction in progress, and should not be cached.
    pub ttl: u32,
    /// A [`RData`] with the contents of this resource record
    pub rdata: RData<'a>,

    /// Indicates if this RR is a cache flush
    pub cache_flush: bool,
}

impl<'a> ResourceRecord<'a> {
    /// Creates a new ResourceRecord
    pub fn new(name: Name<'a>, class: CLASS, ttl: u32, rdata: RData<'a>) -> Self {
        Self {
            name,
            class,
            ttl,
            rdata,
            cache_flush: false,
        }
    }

    /// Consume self and change the cache_flush bit
    pub fn with_cache_flush(mut self, cache_flush: bool) -> Self {
        self.cache_flush = cache_flush;
        self
    }

    /// Returns a cloned self with cache_flush = true
    pub fn to_cache_flush_record(&self) -> Self {
        self.clone().with_cache_flush(true)
    }

    /// Return true if current resource match given query class
    pub fn match_qclass(&self, qclass: QCLASS) -> bool {
        match qclass {
            QCLASS::CLASS(class) => class == self.class,
            QCLASS::ANY => true,
        }
    }

    /// Return true if current resource match given query type
    ///
    /// Zone transfers (`AXFR` and `IXFR`) match no record: what they return depends on the zone,
    /// not on a single record
    pub fn match_qtype(&self, qtype: QTYPE) -> bool {
        let type_code = self.rdata.type_code();
        match qtype {
            QTYPE::ANY => true,
            QTYPE::IXFR | QTYPE::AXFR => false,
            QTYPE::MAILB => type_code == TYPE::MR || type_code == TYPE::MB || type_code == TYPE::MG,
            QTYPE::MAILA => type_code == TYPE::MD || type_code == TYPE::MF,
            QTYPE::TYPE(ty) => ty == type_code,
        }
    }

    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> ResourceRecord<'b> {
        ResourceRecord {
            name: self.name.into_owned(),
            class: self.class,
            ttl: self.ttl,
            rdata: self.rdata.into_owned(),
            cache_flush: self.cache_flush,
        }
    }
}

impl<'a> WireParse<'a> for ResourceRecord<'a> {
    // Disable redundant length check.
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let name = Name::parse(data, options)?;

        let class_value = data.peek_u16_in(2)?;
        let ttl = data.peek_u32_in(4)?;

        let rdata = RData::parse(data, options)?;

        if rdata.type_code() == TYPE::OPT {
            Ok(Self {
                name,
                class: CLASS::IN,
                ttl,
                rdata,
                cache_flush: false,
            })
        } else {
            // RFC 2181 section 8, a TTL with the top bit set is zero
            let ttl = if ttl > i32::MAX as u32 { 0 } else { ttl };

            // Outside of mDNS the top bit is part of the class
            let cache_flush = options.mdns && class_value & flag::CACHE_FLUSH != 0;
            let class = if cache_flush {
                class_value & !flag::CACHE_FLUSH
            } else {
                class_value
            }
            .into();

            Ok(Self {
                name,
                class,
                ttl,
                rdata,
                cache_flush,
            })
        }
    }
}

impl<'a> WireWrite<'a> for ResourceRecord<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        self.name.write_to(out, options)?;
        out.write_all(&u16::from(self.rdata.type_code()).to_be_bytes())?;

        if let RData::OPT(ref opt) = self.rdata {
            out.write_all(&opt.udp_packet_size.to_be_bytes())?;
        } else {
            let class = if self.cache_flush && options.mdns {
                (u16::from(self.class) | flag::CACHE_FLUSH).to_be_bytes()
            } else {
                u16::from(self.class).to_be_bytes()
            };

            out.write_all(&class)?;
        }

        out.write_all(&self.ttl.to_be_bytes())?;
        out.write_rdata(&self.rdata, options)
    }
}

impl<'a> Wire<'a> for ResourceRecord<'a> {
    const MINIMUM_LEN: usize = 10;

    fn len(&self) -> usize {
        self.name.len() + self.rdata.len() + Self::MINIMUM_LEN
    }
}

impl Hash for ResourceRecord<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name.hash(state);
        self.class.hash(state);
        self.rdata.hash(state);
    }
}

impl PartialEq for ResourceRecord<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.class == other.class && self.rdata == other.rdata
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::Plain;
    use crate::{
        dns::rdata::NULL,
        lib::{ToString, Vec},
    };

    #[cfg(feature = "std")]
    use crate::rdata::TXT;

    #[test]
    fn test_parse() {
        let bytes = b"\x04_srv\x04_udp\x05local\x00\x00\x01\x00\x01\x00\x00\x00\x0a\x00\x04\xff\xff\xff\xff";
        let rr =
            ResourceRecord::parse(&mut BytesBuffer::new(bytes), &mut Default::default()).unwrap();

        assert_eq!("_srv._udp.local", rr.name.to_string());
        assert_eq!(CLASS::IN, rr.class);
        assert_eq!(10, rr.ttl);
        assert_eq!(4, rr.rdata.len());
        assert!(!rr.cache_flush);

        match rr.rdata {
            RData::A(a) => assert_eq!(4294967295, a.address),
            _ => panic!("invalid rdata"),
        }
    }

    #[test]
    fn test_empty_rdata() {
        let rr = ResourceRecord {
            class: CLASS::NONE,
            name: "_srv._udp.local".try_into().unwrap(),
            ttl: 0,
            rdata: RData::Empty(TYPE::A),
            cache_flush: false,
        };

        assert_eq!(rr.rdata.type_code(), TYPE::A);
        assert_eq!(rr.rdata.len(), 0);

        let mut data = Vec::new();
        rr.write_to(&mut Plain(&mut data), &Default::default())
            .expect("failed to write");

        let parsed_rr =
            ResourceRecord::parse(&mut BytesBuffer::new(&data), &mut Default::default())
                .expect("failed to parse");
        assert_eq!(parsed_rr.rdata.type_code(), TYPE::A);
        assert_eq!(parsed_rr.rdata.len(), 0);
        assert!(matches!(parsed_rr.rdata, RData::Empty(TYPE::A)));
    }

    #[test]
    fn test_cache_flush_parse() {
        let bytes = b"\x04_srv\x04_udp\x05local\x00\x00\x01\x80\x01\x00\x00\x00\x0a\x00\x04\xff\xff\xff\xff";
        let rr = ResourceRecord::parse(
            &mut BytesBuffer::new(bytes),
            &mut ParsingOptions::default().mdns(true),
        )
        .unwrap();

        assert_eq!(CLASS::IN, rr.class);
        assert!(rr.cache_flush);
    }

    #[test]
    fn test_write() {
        let mut out = Vec::new();
        let rdata = [255u8; 4];

        let rr = ResourceRecord {
            class: CLASS::IN,
            name: "_srv._udp.local".try_into().unwrap(),
            ttl: 10,
            rdata: RData::NULL(0, NULL::new(&rdata).unwrap()),
            cache_flush: false,
        };

        assert!(rr
            .write_to(&mut Plain(&mut out), &Default::default())
            .is_ok());
        assert_eq!(
            b"\x04_srv\x04_udp\x05local\x00\x00\x00\x00\x01\x00\x00\x00\x0a\x00\x04\xff\xff\xff\xff",
            &out[..]
        );
        assert_eq!(out.len(), rr.len());
    }

    #[test]
    fn test_append_to_vec_cache_flush() {
        let mut out = Vec::new();
        let rdata = [255u8; 4];

        let rr = ResourceRecord {
            class: CLASS::IN,
            name: "_srv._udp.local".try_into().unwrap(),
            ttl: 10,
            rdata: RData::NULL(0, NULL::new(&rdata).unwrap()),
            cache_flush: true,
        };

        assert!(rr
            .write_to(&mut Plain(&mut out), &WritingOptions::default().mdns(true))
            .is_ok());
        assert_eq!(
            b"\x04_srv\x04_udp\x05local\x00\x00\x00\x80\x01\x00\x00\x00\x0a\x00\x04\xff\xff\xff\xff",
            &out[..]
        );
        assert_eq!(out.len(), rr.len());
    }

    #[test]
    fn test_match_qclass() {
        let rr = ResourceRecord {
            class: CLASS::IN,
            name: "_srv._udp.local".try_into().unwrap(),
            ttl: 10,
            rdata: RData::NULL(0, NULL::new(&[255u8; 4]).unwrap()),
            cache_flush: false,
        };

        assert!(rr.match_qclass(QCLASS::ANY));
        assert!(rr.match_qclass(CLASS::IN.into()));
        assert!(!rr.match_qclass(CLASS::CS.into()));
    }

    #[test]
    fn test_match_qtype() {
        let rr = ResourceRecord {
            class: CLASS::IN,
            name: "_srv._udp.local".try_into().unwrap(),
            ttl: 10,
            rdata: RData::A(crate::rdata::A { address: 0 }),
            cache_flush: false,
        };

        assert!(rr.match_qtype(QTYPE::ANY));
        assert!(rr.match_qtype(TYPE::A.into()));
        assert!(!rr.match_qtype(TYPE::WKS.into()));
    }

    #[test]
    #[cfg(feature = "std")]
    fn test_eq() {
        let a = ResourceRecord::new(
            Name::new_unchecked("_srv.local"),
            CLASS::IN,
            10,
            RData::TXT(TXT::new().with_string("text").unwrap()),
        );
        let b = ResourceRecord::new(
            Name::new_unchecked("_srv.local"),
            CLASS::IN,
            10,
            RData::TXT(TXT::new().with_string("text").unwrap()),
        );

        assert_eq!(a, b);
        assert_eq!(get_hash(&a), get_hash(&b));
    }

    #[test]
    #[cfg(feature = "std")]
    fn test_hash_ignore_ttl() {
        let a = ResourceRecord::new(
            Name::new_unchecked("_srv.local"),
            CLASS::IN,
            10,
            RData::TXT(TXT::new().with_string("text").unwrap()),
        );
        let mut b = ResourceRecord::new(
            Name::new_unchecked("_srv.local"),
            CLASS::IN,
            10,
            RData::TXT(TXT::new().with_string("text").unwrap()),
        );

        assert_eq!(get_hash(&a), get_hash(&b));
        b.ttl = 50;

        assert_eq!(get_hash(&a), get_hash(&b));
    }

    #[cfg(feature = "std")]
    fn get_hash(rr: &ResourceRecord) -> u64 {
        let mut hasher = std::hash::DefaultHasher::default();
        rr.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_sample_files() -> Result<(), Box<dyn std::error::Error>> {
        for file_path in std::fs::read_dir("samples/zonefile")? {
            let bytes = std::fs::read(file_path?.path())?;
            let mut data = BytesBuffer::new(&bytes);
            while data.has_remaining() {
                crate::ResourceRecord::parse(&mut data, &mut Default::default())?;
            }
        }

        Ok(())
    }

    #[test]
    #[cfg(feature = "std")]
    fn write_compressed_to_should_not_seed_to_end() {
        let mut q = crate::Packet::new_reply(2);
        q.answers.push(ResourceRecord::new(
            Name::new("a.example.com").unwrap(),
            CLASS::IN,
            60,
            RData::A(crate::rdata::A { address: 1 }),
        ));
        q.answers.push(ResourceRecord::new(
            Name::new("b.example.com").unwrap(),
            CLASS::IN,
            60,
            RData::A(crate::rdata::A { address: 2 }),
        ));

        // (A) misplaced record: pre-sized Vec cursor
        let mut c = std::io::Cursor::new(vec![0u8; 300]);
        q.write_to_with(&mut c, WritingOptions::default().compression(true))
            .unwrap();
        assert_eq!(c.into_inner().len(), 300);

        // (B) panic: 512-byte slice cursor
        let mut buf = [0u8; 512];
        let mut c = crate::cursor::Cursor::new(&mut buf[..]);
        q.write_to_with(&mut c, WritingOptions::default().compression(true))
            .unwrap();
    }

    #[test]
    fn rdata_length_is_not_truncated() {
        use crate::{lib::vec, rdata::TXT, Packet, WritingOptions};

        let data = vec![0u8; 65536];
        let mut packet = Packet::new_reply(0);
        packet.answers.push(ResourceRecord::new(
            Name::new_unchecked("a"),
            CLASS::IN,
            10,
            RData::NULL(65280, NULL::new(&data[..65535]).unwrap()),
        ));
        assert!(packet.build_bytes_vec().is_ok());

        let mut txt = TXT::new();
        for _ in 0..300 {
            txt.add_char_string("a".repeat(255).try_into().unwrap());
        }
        let mut packet = Packet::new_reply(0);
        packet.answers.push(ResourceRecord::new(
            Name::new_unchecked("a"),
            CLASS::IN,
            10,
            RData::TXT(txt),
        ));
        assert!(packet.build_bytes_vec().is_err());
        assert!(packet
            .build_bytes_vec_with(WritingOptions::default().compression(true))
            .is_err());
    }

    #[test]
    fn unknown_classes_are_kept() {
        use crate::dns::test_utils::{assert_round_trip, message, record, ROOT};

        for class in [255, 42, 0x8001] {
            assert_round_trip(&message([
                &[record(ROOT, 1, class, 10, &[127, 0, 0, 1])],
                &[],
                &[],
            ]));
        }
    }

    #[test]
    fn ttl_with_top_bit_is_zero() {
        use crate::{
            dns::test_utils::{message, record, ROOT},
            Packet,
        };

        for (ttl, expected) in [(0x7FFF_FFFF, 0x7FFF_FFFF), (0x8000_0000, 0), (u32::MAX, 0)] {
            let bytes = message([&[record(ROOT, 1, 1, ttl, &[127, 0, 0, 1])], &[], &[]]);
            assert_eq!(expected, Packet::parse(&bytes).unwrap().answers[0].ttl);
        }
    }

    #[test]
    fn maila_matches_md_and_mf() {
        use crate::{dns::test_utils::answer, Packet};

        let maila = |rtype, rdata: &[u8]| {
            let bytes = answer(rtype, rdata);
            Packet::parse(&bytes).unwrap().answers[0].match_qtype(QTYPE::MAILA)
        };
        assert!(maila(3, b"\x01a\x00"));
        assert!(maila(4, b"\x01a\x00"));
        assert!(!maila(15, b"\x00\x01\x01a\x00"));
    }
}
