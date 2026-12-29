use super::RR;
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{lib::Cow, Name};
use crate::{ParsingOptions, WritingOptions};

/// Next domain (Obsolete - use NSEC), [RFC 2535](https://www.rfc-editor.org/rfc/rfc2535#section-5)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct NXT<'a> {
    /// The next owner name in the zone
    pub next_name: Name<'a>,
    /// One bit for each type present, starting at type 0
    pub type_bit_map: Cow<'a, [u8]>,
}

/// A set first bit announces another format, which was never defined. Without it, the map covers
/// at most the types up to 127
fn is_valid_bit_map(type_bit_map: &[u8]) -> bool {
    type_bit_map
        .first()
        .is_some_and(|first| first & 0x80 != 0 || type_bit_map.len() <= 16)
}

impl RR for NXT<'_> {
    const TYPE_CODE: u16 = 30;
}

impl<'a> WireParse<'a> for NXT<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self> {
        let next_name = Name::parse(data, options)?;
        let type_bit_map = data.get_remaining();

        if !is_valid_bit_map(type_bit_map) {
            return Err(crate::SimpleDnsError::InvalidDnsPacket);
        }

        Ok(Self {
            next_name,
            type_bit_map: Cow::Borrowed(type_bit_map),
        })
    }
}

impl<'a> WireWrite<'a> for NXT<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        if !is_valid_bit_map(&self.type_bit_map) {
            return Err(crate::SimpleDnsError::AttemptedInvalidOperation);
        }

        self.next_name
            .write_to(out, &options.disable_compression())?;
        out.write_all(&self.type_bit_map)
    }
}

impl<'a> Wire<'a> for NXT<'a> {
    const MINIMUM_LEN: usize = 0;

    fn len(&self) -> usize {
        self.next_name.len() + self.type_bit_map.len()
    }
}

impl NXT<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> NXT<'b> {
        NXT {
            next_name: self.next_name.into_owned(),
            type_bit_map: self.type_bit_map.into_owned().into(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() {
        use crate::Name;
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::NXT(rdata) = sample_rdata("NXT") else {
            unreachable!()
        };
        assert_eq!(Name::new_unchecked("big.foo.nil"), rdata.next_name);
        assert_eq!([0x22, 0, 0, 0x42], *rdata.type_bit_map);
    }

    #[test]
    fn invalid_nxt_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        // Missing bit map
        assert_rejected(&answer(30, &[0]));
    }

    #[test]
    fn invalid_nxt_is_not_written() {
        use super::*;
        use crate::{dns::test_utils::assert_not_written, Name};

        for type_bit_map in [crate::lib::vec![], crate::lib::vec![0; 17]] {
            assert_not_written(&NXT {
                next_name: Name::new_unchecked("example.com"),
                type_bit_map: type_bit_map.into(),
            });
        }
    }

    #[test]
    fn trailing_zeros_are_accepted() {
        use crate::dns::test_utils::{answer, assert_round_trip};

        // Trailing zero octets are kept as received
        assert_round_trip(&answer(30, &[0, 0x40, 0]));
    }
}
