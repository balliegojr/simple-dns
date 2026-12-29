use super::Gateway;
use super::RR;
use crate::Name;
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

/// Automatic multicast tunneling relay, [RFC 8777](https://www.rfc-editor.org/rfc/rfc8777)
///
/// Records with an unknown relay type are kept as [`RData::NULL`](super::RData::NULL)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct AMTRELAY<'a> {
    /// Lower values are preferred
    pub precedence: u8,
    /// The D bit, a request can be sent without AMT discovery
    pub discovery_optional: bool,
    /// Address or name of the relay
    pub relay: Gateway<'a>,
}

impl RR for AMTRELAY<'_> {
    const TYPE_CODE: u16 = 260;
}

impl<'a> WireParse<'a> for AMTRELAY<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self> {
        let precedence = data.get_u8()?;
        let relay_type = data.get_u8()?;
        let relay = match relay_type & 0x7f {
            0 => Gateway::None,
            1 => Gateway::IPv4(data.get_u32()?.into()),
            2 => Gateway::IPv6(data.get_u128()?.into()),
            3 => Gateway::Domain(Name::parse(data, &mut options.prevent_compression())?),
            _ => return Err(crate::SimpleDnsError::InvalidDnsPacket),
        };

        Ok(Self {
            precedence,
            discovery_optional: relay_type & 0x80 != 0,
            relay,
        })
    }
}

impl<'a> WireWrite<'a> for AMTRELAY<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        let discovery = u8::from(self.discovery_optional) << 7;
        match &self.relay {
            Gateway::None => out.write_all(&[self.precedence, discovery]),
            Gateway::IPv4(address) => {
                out.write_all(&[self.precedence, discovery | 1])?;
                out.write_all(&address.octets())
            }
            Gateway::IPv6(address) => {
                out.write_all(&[self.precedence, discovery | 2])?;
                out.write_all(&address.octets())
            }
            Gateway::Domain(name) => {
                out.write_all(&[self.precedence, discovery | 3])?;
                name.write_to(out, &options.disable_compression())
            }
        }
    }
}

impl<'a> Wire<'a> for AMTRELAY<'a> {
    const MINIMUM_LEN: usize = 2;

    fn len(&self) -> usize {
        Self::MINIMUM_LEN
            + match &self.relay {
                Gateway::None => 0,
                Gateway::IPv4(_) => 4,
                Gateway::IPv6(_) => 16,
                Gateway::Domain(name) => name.len(),
            }
    }
}

impl AMTRELAY<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> AMTRELAY<'b> {
        AMTRELAY {
            precedence: self.precedence,
            discovery_optional: self.discovery_optional,
            relay: self.relay.into_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() {
        use crate::rdata::Gateway;
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::AMTRELAY(rdata) = sample_rdata("AMTRELAY") else {
            unreachable!()
        };
        assert_eq!((10, false), (rdata.precedence, rdata.discovery_optional));
        assert_eq!(Gateway::IPv4([203, 0, 113, 15].into()), rdata.relay);
    }

    #[test]
    fn invalid_amtrelay_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        // Truncated address
        assert_rejected(&answer(260, &[0, 1, 1, 2, 3]));
        // Leftover bytes
        assert_rejected(&answer(260, &[0, 0, 0]));
    }

    #[test]
    fn unknown_relay_type_is_kept_opaque() {
        use crate::{
            dns::test_utils::{answer, assert_round_trip},
            rdata::RData,
            Packet,
        };

        let bytes = answer(260, &[10, 0x84, 1, 2, 3]);
        assert_round_trip(&bytes);

        let packet = Packet::parse(&bytes).unwrap();
        assert!(matches!(packet.answers[0].rdata, RData::NULL(260, _)));
    }

    #[test]
    fn relay_name_is_not_compressed() {
        use super::*;
        use crate::{dns::wire::test_utils::assert_name_is_not_compressed, Name};

        let name = Name::new_unchecked("host.example.com");
        let rdata = AMTRELAY {
            precedence: 1,
            discovery_optional: true,
            relay: Gateway::Domain(name.clone()),
        };
        assert_name_is_not_compressed(&rdata, &name);
    }

    #[test]
    fn compressed_name_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        // A pointer to the owner of the record
        assert_rejected(&answer(260, &[0, 3, 0xc0, 12]));
    }
}
