use crate::{
    bytes_buffer::BytesBuffer,
    dns::{header::Header, Wire, WireParse, WireWrite, WireWriter},
    lib::Cow,
    lib::TryFrom,
    lib::Vec,
    RCODE,
};
use crate::{ParsingOptions, WritingOptions};

use super::{EDNSOption, RR};

pub mod masks {
    pub const RCODE_MASK: u32 = 0b1111_1111_0000_0000_0000_0000_0000_0000;
    pub const VERSION_MASK: u32 = 0b0000_0000_1111_1111_0000_0000_0000_0000;
    pub const FLAGS_MASK: u32 = 0b0000_0000_0000_0000_1111_1111_1111_1111;
    /// DNSSEC OK (DO) bit of the [OPT flags](super::OPT::flags), see RFC 3225
    pub const DNSSEC_OK: u16 = 0b1000_0000_0000_0000;
}

/// OPT is a pseudo-rr used to carry control information  
/// If an OPT record is present in a received request, responders MUST include an OPT record in their respective responses.  
/// OPT RRs MUST NOT be cached, forwarded, or stored in or loaded from master files.  
///
/// There must be only one OPT record in the message.
/// If a query message with more than one OPT RR is received, a FORMERR (RCODE=1) MUST be returned.
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct OPT<'a> {
    /// The variable part of this OPT RR
    pub opt_codes: Vec<OPTCode<'a>>,
    /// UDP packet size supported by the responder
    pub udp_packet_size: u16,

    /// EDNS version supported by the responder
    pub version: u8,

    /// The 16 bits of EDNS flags: the DO bit followed by the Z bits.
    /// Unassigned bits are kept as they were received
    pub flags: u16,
}

impl RR for OPT<'_> {
    const TYPE_CODE: u16 = 41;
}

impl<'a> WireParse<'a> for OPT<'a> {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        // first 2 bytes where already skiped in the RData parse

        // udp packet size comes from CLASS
        let udp_packet_size = data.get_u16()?;
        // version comes from ttl
        let ttl = data.get_u32()?;
        let version = ((ttl & masks::VERSION_MASK) >> masks::VERSION_MASK.trailing_zeros()) as u8;

        let flags = (ttl & masks::FLAGS_MASK) as u16;

        data.advance(2)?;

        let mut opt_codes = Vec::new();
        while data.has_remaining() {
            let code = data.get_u16()?;
            let length = data.get_u16()? as usize; // length is the length of the data field in bytes

            let inner_data = Cow::Borrowed(data.get_slice(length)?);
            opt_codes.push(OPTCode {
                code,
                data: inner_data,
            });
        }

        Ok(Self {
            opt_codes,
            udp_packet_size,
            version,
            flags,
        })
    }
}

impl<'a> WireWrite<'a> for OPT<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        for code in self.opt_codes.iter() {
            out.write_all(&code.code.to_be_bytes())?;
            let len = u16::try_from(code.data.len())
                .map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)?;
            out.write_all(&len.to_be_bytes())?;
            out.write_all(&code.data)?;
        }

        Ok(())
    }
}

impl<'a> Wire<'a> for OPT<'a> {
    const MINIMUM_LEN: usize = 10;

    fn len(&self) -> usize {
        self.opt_codes.iter().map(|o| o.data.len() + 4).sum()
    }
}

impl<'a> OPT<'a> {
    /// Decodes each of the [opt_codes](Self::opt_codes). An option with invalid data gives an
    /// error, without preventing the others from being read
    pub fn options(&self) -> impl Iterator<Item = crate::Result<EDNSOption<'a>>> + '_ {
        self.opt_codes
            .iter()
            .map(|option| EDNSOption::try_from(option.clone()))
    }

    /// Appends an option to [opt_codes](Self::opt_codes)
    pub fn add_option(&mut self, option: EDNSOption<'a>) {
        self.opt_codes.push(option.into());
    }
}

impl OPT<'_> {
    pub(crate) fn extract_rcode_from_ttl(ttl: u32, header: &Header) -> RCODE {
        let mut rcode = ((ttl & masks::RCODE_MASK) >> masks::RCODE_MASK.trailing_zeros()) << 4;
        rcode |= u32::from(u16::from(header.response_code));
        RCODE::from(rcode as u16)
    }

    pub(crate) fn encode_ttl(&self, header: &Header) -> u32 {
        let extended_rcode = (u32::from(u16::from(header.response_code)) >> 4) & 0xFF;
        let mut ttl = extended_rcode << masks::RCODE_MASK.trailing_zeros();
        ttl |= (self.version as u32) << masks::VERSION_MASK.trailing_zeros();
        ttl |= u32::from(self.flags);
        ttl
    }

    /// Returns true if the DNSSEC OK (DO) bit is set
    pub fn dnssec_ok(&self) -> bool {
        self.flags & masks::DNSSEC_OK != 0
    }

    /// Sets or clears the DNSSEC OK (DO) bit, the other flags are not changed
    pub fn set_dnssec_ok(&mut self, dnssec_ok: bool) {
        if dnssec_ok {
            self.flags |= masks::DNSSEC_OK;
        } else {
            self.flags &= !masks::DNSSEC_OK;
        }
    }

    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> OPT<'b> {
        OPT {
            // length: self.length,
            udp_packet_size: self.udp_packet_size,
            version: self.version,
            flags: self.flags,
            opt_codes: self.opt_codes.into_iter().map(|o| o.into_owned()).collect(),
        }
    }
}

/// Represents the variable part of an OPT rr
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct OPTCode<'a> {
    /// Assigned by the Expert Review process as defined by the DNSEXT working group and the IESG.
    pub code: u16,
    /// Varies per OPTION-CODE.  MUST be treated as a bit field.
    pub data: Cow<'a, [u8]>,
}

impl OPTCode<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> OPTCode<'b> {
        OPTCode {
            code: self.code,
            data: self.data.into_owned().into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::dns::Plain;
    use crate::lib::vec;
    use crate::{rdata::RData, Name, ResourceRecord};

    use super::*;

    fn parse_opt(wire: &[u8]) -> (ResourceRecord<'_>, OPT<'_>) {
        let rr = ResourceRecord::parse(&mut wire.into(), &mut Default::default())
            .expect("failed to parse");
        let opt = match &rr.rdata {
            RData::OPT(opt) => opt.clone(),
            _ => unreachable!(),
        };
        (rr, opt)
    }

    fn write_opt(opt: OPT<'_>, response_code: RCODE) -> Vec<u8> {
        let mut header = Header::new_reply(1, crate::OPCODE::StandardQuery);
        header.response_code = response_code;
        header.opt = Some(opt);

        let mut data = Vec::new();
        let rr = header.opt_rr().unwrap();
        rr.write_to(&mut Plain(&mut data), &Default::default())
            .unwrap();
        assert_eq!(data.len(), rr.len());
        data
    }

    #[test]
    fn parse_and_write_opt_empty() {
        // Root name, TYPE=41, UDP size=500, EXTENDED-RCODE=1, VERSION=2, no flags, RDLENGTH=0
        let wire = b"\x00\x00\x29\x01\xf4\x01\x02\x00\x00\x00\x00";

        let (rr, opt) = parse_opt(wire);
        assert_eq!(500, opt.udp_packet_size);
        assert_eq!(2, opt.version);
        assert_eq!(0, opt.flags);
        assert!(!opt.dnssec_ok());
        assert!(opt.opt_codes.is_empty());

        let header = Header::new_reply(1, crate::OPCODE::StandardQuery);
        assert_eq!(RCODE::BADVERS, OPT::extract_rcode_from_ttl(rr.ttl, &header));
        assert_eq!(&wire[..], &write_opt(opt, RCODE::BADVERS)[..]);
    }

    #[test]
    fn parse_and_write_opt() {
        // UDP size=500, VERSION=2, RDLENGTH=13, options 1 (2 bytes) and 2 (3 bytes)
        let wire = b"\x00\x00\x29\x01\xf4\x00\x02\x00\x00\x00\x0d\
                     \x00\x01\x00\x02\xff\xff\x00\x02\x00\x03\xff\xff\xff";

        let (_, opt) = parse_opt(wire);
        assert_eq!(
            vec![
                OPTCode {
                    code: 1,
                    data: Cow::Owned(vec![255, 255]),
                },
                OPTCode {
                    code: 2,
                    data: Cow::Owned(vec![255, 255, 255]),
                },
            ],
            opt.opt_codes
        );
        assert_eq!(&wire[..], &write_opt(opt, RCODE::NoError)[..]);
    }

    #[test]
    fn parse_and_write_opt_flags() {
        // VERSION=0, DO=1 and the lowest Z bit set
        let wire = b"\x00\x00\x29\x10\x00\x00\x00\x80\x01\x00\x00";

        let (_, opt) = parse_opt(wire);
        assert_eq!(0, opt.version);
        assert_eq!(0x8001, opt.flags);
        assert!(opt.dnssec_ok());
        assert_eq!(&wire[..], &write_opt(opt.into_owned(), RCODE::NoError)[..]);
    }

    #[test]
    fn set_dnssec_ok_keeps_other_flags() {
        let (_, mut opt) = parse_opt(b"\x00\x00\x29\x10\x00\x00\x00\x00\x01\x00\x00");

        opt.set_dnssec_ok(true);
        assert_eq!(0x8001, opt.flags);
        opt.set_dnssec_ok(false);
        assert_eq!(0x0001, opt.flags);
    }

    #[test]
    fn opt_ttl_matches_rfc6891_wire_layout() {
        let mut header = Header::new_reply(1, crate::OPCODE::StandardQuery);
        header.response_code = RCODE::BADVERS;

        let opt = OPT {
            udp_packet_size: 4096,
            version: 2,
            flags: 0,
            opt_codes: Vec::new(),
        };

        // RFC 6891 Section 6.1.3:
        // Byte 0: EXTENDED-RCODE (0x01 for BADVERS = 16)
        // Byte 1: VERSION (0x02)
        // Bytes 2..4: DO + Z (0x0000)
        assert_eq!(0x0102_0000, opt.encode_ttl(&header));

        let opt_rr = ResourceRecord {
            ttl: opt.encode_ttl(&header),
            name: Name::new_unchecked("."),
            class: crate::CLASS::IN,
            cache_flush: false,
            rdata: RData::OPT(opt),
        };
        let mut data = Vec::new();
        opt_rr
            .write_to(&mut Plain(&mut data), &Default::default())
            .unwrap();
        // Root name (1) + TYPE (2) + CLASS/UDP size (2) + TTL (4) + RDLENGTH (2)
        assert_eq!(&[0x01, 0x02, 0x00, 0x00], &data[5..9]);
    }

    #[test]
    fn parse_opt_with_do_bit_and_extended_rcode() {
        // Root (0x00), TYPE=OPT (41), UDP size=4096 (0x1000),
        // TTL: EXTENDED-RCODE=1 (BADVERS), VERSION=0, DO=1 (0x8000), RDLENGTH=0
        let wire = [
            0x00, 0x00, 0x29, 0x10, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00,
        ];

        let rr = ResourceRecord::parse(&mut wire[..].into(), &mut Default::default())
            .expect("failed to parse");
        assert_eq!(0x0100_8000, rr.ttl);

        let opt = match rr.rdata {
            RData::OPT(opt) => opt,
            _ => unreachable!(),
        };
        assert_eq!(4096, opt.udp_packet_size);
        assert_eq!(0, opt.version);
        assert!(opt.dnssec_ok());

        let header = Header::new_reply(1, crate::OPCODE::StandardQuery);
        assert_eq!(RCODE::BADVERS, OPT::extract_rcode_from_ttl(rr.ttl, &header));
    }
}
