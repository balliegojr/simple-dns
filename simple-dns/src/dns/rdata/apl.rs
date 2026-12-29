use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
    lib::{Cow, Vec},
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// Address prefix list, [RFC 3123](https://www.rfc-editor.org/rfc/rfc3123)
///
/// The list can be empty. Empty data of a class other than IN is parsed as
/// [`RData::Empty`](super::RData::Empty)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct APL<'a> {
    /// The items of the list, in the order they appear
    pub items: Vec<APLItem<'a>>,
}

/// A single prefix of an [`APL`] record
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct APLItem<'a> {
    /// Address family, 1 is IPv4 and 2 is IPv6
    pub address_family: u16,
    /// Prefix length in bits
    pub prefix: u8,
    /// The prefix is negated
    pub negation: bool,
    /// Address, at most 127 octets. Senders must leave out its trailing zero octets
    pub address: Cow<'a, [u8]>,
}

/// Returns `true` if the prefix and the address fit in the address family
fn fits_family(address_family: u16, prefix: u8, address: &[u8]) -> bool {
    let (max_prefix, max_length) = match address_family {
        1 => (32, 4),
        2 => (128, 16),
        _ => (u8::MAX, 127),
    };
    prefix <= max_prefix && address.len() <= max_length
}

impl RR for APL<'_> {
    const TYPE_CODE: u16 = 42;
}

impl<'a> WireParse<'a> for APL<'a> {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self> {
        let mut items = Vec::new();
        while data.has_remaining() {
            let address_family = data.get_u16()?;
            let prefix = data.get_u8()?;
            let length = data.get_u8()?;
            let address = data.get_slice((length & 0x7f) as usize)?;

            if !fits_family(address_family, prefix, address) {
                return Err(crate::SimpleDnsError::InvalidDnsPacket);
            }

            items.push(APLItem {
                address_family,
                prefix,
                negation: length & 0x80 != 0,
                address: Cow::Borrowed(address),
            });
        }

        Ok(Self { items })
    }
}

impl<'a> WireWrite<'a> for APL<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        for item in &self.items {
            if !fits_family(item.address_family, item.prefix, &item.address) {
                return Err(crate::SimpleDnsError::AttemptedInvalidOperation);
            }
            // At most 127, checked above
            let length = item.address.len() as u8;

            out.write_all(&item.address_family.to_be_bytes())?;
            out.write_all(&[item.prefix, u8::from(item.negation) << 7 | length])?;
            out.write_all(&item.address)?;
        }

        Ok(())
    }
}

impl<'a> Wire<'a> for APL<'a> {
    const MINIMUM_LEN: usize = 0;

    fn len(&self) -> usize {
        self.items.iter().map(|item| item.address.len() + 4).sum()
    }
}

impl APL<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> APL<'b> {
        APL {
            items: self
                .items
                .into_iter()
                .map(|item| APLItem {
                    address_family: item.address_family,
                    prefix: item.prefix,
                    negation: item.negation,
                    address: item.address.into_owned().into(),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::APL(rdata) = sample_rdata("APL") else {
            unreachable!()
        };
        assert_eq!(2, rdata.items.len());
        assert_eq!(
            (21, false),
            (rdata.items[0].prefix, rdata.items[0].negation)
        );
        assert_eq!((28, true), (rdata.items[1].prefix, rdata.items[1].negation));
        assert_eq!([192, 168, 38], *rdata.items[1].address);
    }

    #[test]
    fn invalid_apl_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        // Truncated address
        assert_rejected(&answer(42, &[0, 1, 8, 2, 10]));
        // Prefix too long
        assert_rejected(&answer(42, &[0, 1, 33, 1, 10]));
        // Address too long
        assert_rejected(&answer(42, &[0, 1, 32, 5, 1, 2, 3, 4, 5]));
    }

    #[test]
    fn invalid_apl_is_not_written() {
        use super::*;
        use crate::dns::test_utils::assert_not_written;

        for (address_family, prefix, length) in [(1, 33, 1), (1, 32, 5), (2, 129, 1), (3, 0, 128)] {
            assert_not_written(&APL {
                items: crate::lib::vec![APLItem {
                    address_family,
                    prefix,
                    negation: false,
                    address: crate::lib::vec![1; length].into(),
                }],
            });
        }
    }

    #[test]
    fn empty_apl_is_parsed() {
        use crate::{
            dns::test_utils::{answer, assert_round_trip},
            rdata::RData,
            Packet,
        };

        let bytes = answer(42, &[]);
        assert_round_trip(&bytes);

        let packet = Packet::parse(&bytes).unwrap();
        assert!(matches!(&packet.answers[0].rdata, RData::APL(apl) if apl.items.is_empty()));
    }

    #[test]
    fn empty_rdata_of_an_update_is_not_an_apl() {
        use crate::{rdata::RData, Packet, ResourceRecord, CLASS, TYPE};

        // RFC 2136, classes ANY and NONE are used with empty rdata to refer to RRsets
        for class in [CLASS::NONE, CLASS::from(255)] {
            let mut packet = Packet::new_query(1);
            packet.answers.push(ResourceRecord::new(
                crate::Name::new_unchecked("example.com"),
                class,
                0,
                RData::Empty(TYPE::APL),
            ));

            let bytes = packet.build_bytes_vec().unwrap();
            let parsed = Packet::parse(&bytes).unwrap();
            assert_eq!(RData::Empty(TYPE::APL), parsed.answers[0].rdata);
        }
    }

    #[test]
    fn trailing_zeros_are_accepted() {
        use crate::dns::test_utils::{answer, assert_round_trip};

        // Trailing zero octets are kept as received
        assert_round_trip(&answer(42, &[0, 1, 8, 2, 10, 0]));
    }
}
