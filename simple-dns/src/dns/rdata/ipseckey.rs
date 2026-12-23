use super::RR;
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
    lib::{Cow, Ipv4Addr, Ipv6Addr},
    Name,
};
use crate::{ParsingOptions, WritingOptions};

/// IPSECKEY record type stores information about IPsec key material
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct IPSECKEY<'a> {
    /// Precedence for this record, lower values are preferred
    pub precedence: u8,
    /// Public key algorithm (1=DSA, 2=RSA)
    pub algorithm: u8,
    /// Domain name of the gateway
    pub gateway: Gateway<'a>,
    /// The public key material
    pub public_key: Cow<'a, [u8]>,
}

/// Gateway type for IPSECKEY records
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub enum Gateway<'a> {
    /// No gateway
    None,
    /// IPv4 gateway
    IPv4(Ipv4Addr),
    /// IPv6 gateway
    IPv6(Ipv6Addr),
    /// Domain gateway
    Domain(Name<'a>),
}

impl Gateway<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> Gateway<'b> {
        match self {
            Gateway::None => Gateway::None,
            Gateway::IPv4(x) => Gateway::IPv4(x),
            Gateway::IPv6(x) => Gateway::IPv6(x),
            Gateway::Domain(x) => Gateway::Domain(x.into_owned()),
        }
    }
}

impl RR for IPSECKEY<'_> {
    const TYPE_CODE: u16 = 45;
}

impl<'a> WireParse<'a> for IPSECKEY<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let precedence = data.get_u8()?;
        let gateway_type = data.get_u8()?;
        let algorithm = data.get_u8()?;
        let gateway = match gateway_type {
            0 => Gateway::None,
            1 => Gateway::IPv4(data.get_u32()?.into()),
            2 => Gateway::IPv6(data.get_u128()?.into()),
            3 => Gateway::Domain(Name::parse(data, options)?),
            _ => return Err(crate::SimpleDnsError::AttemptedInvalidOperation),
        };
        let public_key = data.get_remaining();
        Ok(Self {
            precedence,
            algorithm,
            gateway,
            public_key: Cow::Borrowed(public_key),
        })
    }
}

impl<'a> WireWrite<'a> for IPSECKEY<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        match &self.gateway {
            Gateway::None => {
                out.write_all(&[self.precedence, 0, self.algorithm])?;
            }
            Gateway::IPv4(ipv4_addr) => {
                out.write_all(&[self.precedence, 1, self.algorithm])?;
                out.write_all(&ipv4_addr.octets())?
            }
            Gateway::IPv6(ipv6_addr) => {
                out.write_all(&[self.precedence, 2, self.algorithm])?;
                out.write_all(&ipv6_addr.octets())?
            }
            Gateway::Domain(name) => {
                out.write_all(&[self.precedence, 3, self.algorithm])?;
                name.write_to(out, &options.disable_compression())?
            }
        };
        out.write_all(&self.public_key)?;
        Ok(())
    }
}

impl<'a> Wire<'a> for IPSECKEY<'a> {
    const MINIMUM_LEN: usize = 3;

    fn len(&self) -> usize {
        (match &self.gateway {
            Gateway::None => 0,
            Gateway::IPv4(_) => 4,
            Gateway::IPv6(_) => 16,
            Gateway::Domain(name) => name.len(),
        }) + self.public_key.len()
            + Self::MINIMUM_LEN
    }
}

impl IPSECKEY<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> IPSECKEY<'b> {
        IPSECKEY {
            precedence: self.precedence,
            algorithm: self.algorithm,
            gateway: self.gateway.into_owned(),
            public_key: self.public_key.into_owned().into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::Plain;
    use crate::lib::Vec;

    #[test]
    fn parse_and_write_ipseckey() {
        let ipseckey = IPSECKEY {
            precedence: 10,
            algorithm: 2,
            gateway: Gateway::IPv4(Ipv4Addr::new(192,0,2,38)),
            public_key: Cow::Borrowed(b"\x01\x03\x51\x53\x79\x86\xed\x35\x53\x3b\x60\x64\x47\x8e\xee\xb2\x7b\x5b\xd7\x4d\xae\x14\x9b\x6e\x81\xba\x3a\x05\x21\xaf\x82\xab\x78\x01"),
        };

        let mut data = Vec::new();
        ipseckey
            .write_to(&mut Plain(&mut data), &Default::default())
            .unwrap();
        assert_eq!(data.len(), ipseckey.len());

        let ipseckey = IPSECKEY::parse(&mut (&data[..]).into(), &mut Default::default()).unwrap();
        assert_eq!(data.len(), ipseckey.len());
        assert_eq!(ipseckey.precedence, 10);
        assert_eq!(ipseckey.algorithm, 2);
        assert_eq!(
            ipseckey.gateway,
            Gateway::IPv4(Ipv4Addr::new(192, 0, 2, 38))
        );
        assert_eq!(*ipseckey.public_key, *b"\x01\x03\x51\x53\x79\x86\xed\x35\x53\x3b\x60\x64\x47\x8e\xee\xb2\x7b\x5b\xd7\x4d\xae\x14\x9b\x6e\x81\xba\x3a\x05\x21\xaf\x82\xab\x78\x01");
    }

    #[test]
    fn ipseckey_len_matches_wire_format_for_all_gateways() {
        use crate::{rdata::RData, ResourceRecord, CLASS};

        let gateways = [
            Gateway::None,
            Gateway::IPv4(Ipv4Addr::new(192, 0, 2, 38)),
            Gateway::IPv6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            Gateway::Domain(Name::new("gateway.example.com.").unwrap()),
        ];

        for gateway in gateways {
            let ipseckey = IPSECKEY {
                precedence: 10,
                algorithm: 2,
                gateway,
                public_key: Cow::Borrowed(b"\x01\x02\x03\x04"),
            };

            let mut rdata_bytes = Vec::new();
            ipseckey
                .write_to(&mut Plain(&mut rdata_bytes), &Default::default())
                .unwrap();
            assert_eq!(rdata_bytes.len(), ipseckey.len());

            let rr = ResourceRecord::new(
                Name::new("host.example.com.").unwrap(),
                CLASS::IN,
                60,
                RData::IPSECKEY(ipseckey.clone()),
            );
            let mut rr_bytes = Vec::new();
            rr.write_to(&mut Plain(&mut rr_bytes), &Default::default())
                .unwrap();
            assert_eq!(rr_bytes.len(), rr.len());

            let parsed =
                ResourceRecord::parse(&mut (&rr_bytes[..]).into(), &mut Default::default())
                    .unwrap();
            assert_eq!(rr, parsed);
        }
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{rdata::RData, ResourceRecord};
        let sample_file = std::fs::read("samples/zonefile/IPSECKEY.sample")?;

        let sample_rr =
            ResourceRecord::parse(&mut (&sample_file[..]).into(), &mut Default::default())?;
        let mut written = Vec::new();
        sample_rr.write_to(&mut Plain(&mut written), &Default::default())?;
        assert_eq!(sample_file, written);
        assert_eq!(sample_file.len(), sample_rr.len());

        let sample_rdata = match sample_rr.rdata {
            RData::IPSECKEY(rdata) => rdata,
            _ => unreachable!(),
        };

        assert_eq!(sample_rdata.precedence, 10);
        assert_eq!(sample_rdata.algorithm, 2);
        assert_eq!(
            sample_rdata.gateway,
            Gateway::IPv4(Ipv4Addr::new(192, 0, 2, 38))
        );
        assert_eq!(*sample_rdata.public_key, *b"\x01\x03\x51\x53\x79\x86\xed\x35\x53\x3b\x60\x64\x47\x8e\xee\xb2\x7b\x5b\xd7\x4d\xae\x14\x9b\x6e\x81\xba\x3a\x05\x21\xaf\x82\xab\x78\x01");

        Ok(())
    }

    #[test]
    fn ipseckey_gateway_is_not_compressed() {
        use crate::dns::wire::test_utils::assert_name_is_not_compressed;

        let name = Name::new_unchecked("host.example.com");
        let rdata = IPSECKEY {
            precedence: 10,
            algorithm: 2,
            gateway: Gateway::Domain(name.clone()),
            public_key: crate::lib::Cow::Borrowed(b"key"),
        };
        assert_name_is_not_compressed(&rdata, &name);
    }

    #[test]
    fn unknown_gateway_type_is_kept_opaque() {
        use crate::{
            dns::test_utils::{answer, assert_round_trip},
            Packet, QTYPE, TYPE,
        };

        // gateway type 4
        let bytes = answer(45, &[10, 4, 2, 1, 2, 3]);
        assert_round_trip(&bytes);

        let packet = Packet::parse(&bytes).unwrap();
        assert!(packet.answers[0].match_qtype(QTYPE::TYPE(TYPE::IPSECKEY)));
    }
}
