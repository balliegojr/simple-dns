use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
    lib::{Cow, Vec},
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// Address prefix list, [RFC 3123](https://www.rfc-editor.org/rfc/rfc3123)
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

            let (max_prefix, max_length) = match address_family {
                1 => (32, 4),
                2 => (128, 16),
                _ => (u8::MAX, 127),
            };
            if prefix > max_prefix || address.len() > max_length {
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
            let length = u8::try_from(item.address.len())
                .ok()
                .filter(|len| *len <= 0x7f)
                .ok_or(crate::SimpleDnsError::AttemptedInvalidOperation)?;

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
    fn trailing_zeros_are_accepted() {
        use crate::dns::test_utils::{answer, assert_round_trip};

        // Trailing zero octets are kept as received
        assert_round_trip(&answer(42, &[0, 1, 8, 2, 10, 0]));
    }
}
