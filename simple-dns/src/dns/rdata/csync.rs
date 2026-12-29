use super::RR;
use super::{type_bitmap, NsecTypeBitMap, TYPE};
use crate::lib::Vec;
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

/// Child to parent synchronization, [RFC 7477](https://www.rfc-editor.org/rfc/rfc7477)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct CSYNC<'a> {
    /// SOA serial of the child zone
    pub soa_serial: u32,
    /// 0x0001 is immediate, 0x0002 is soaminimum
    pub flags: u16,
    /// Types present, see [`NsecTypeBitMap`]
    pub type_bit_maps: Vec<NsecTypeBitMap<'a>>,
}

impl RR for CSYNC<'_> {
    const TYPE_CODE: u16 = 62;
}

impl<'a> WireParse<'a> for CSYNC<'a> {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self> {
        let soa_serial = data.get_u32()?;
        let flags = data.get_u16()?;
        let type_bit_maps = type_bitmap::parse(data)?;
        Ok(Self {
            soa_serial,
            flags,
            type_bit_maps,
        })
    }
}

impl<'a> WireWrite<'a> for CSYNC<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.soa_serial.to_be_bytes())?;
        out.write_all(&self.flags.to_be_bytes())?;
        type_bitmap::write(&self.type_bit_maps, out)
    }
}

impl<'a> Wire<'a> for CSYNC<'a> {
    const MINIMUM_LEN: usize = 6;

    fn len(&self) -> usize {
        Self::MINIMUM_LEN + type_bitmap::len(&self.type_bit_maps)
    }
}

impl CSYNC<'_> {
    /// Returns `true` if the type bit maps indicate the presence of `ty`.
    pub fn contains(&self, ty: TYPE) -> bool {
        type_bitmap::contains(&self.type_bit_maps, ty)
    }

    /// Iterates over all [`TYPE`]s represented in the type bit maps.
    pub fn types(&self) -> impl Iterator<Item = TYPE> + '_ {
        type_bitmap::types(&self.type_bit_maps)
    }

    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> CSYNC<'b> {
        CSYNC {
            soa_serial: self.soa_serial,
            flags: self.flags,
            type_bit_maps: type_bitmap::into_owned(self.type_bit_maps),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};
        use crate::{
            lib::{vec, Vec},
            TYPE,
        };

        let RData::CSYNC(rdata) = sample_rdata("CSYNC") else {
            unreachable!()
        };
        assert_eq!((66, 3), (rdata.soa_serial, rdata.flags));
        assert_eq!(
            vec![TYPE::A, TYPE::NS, TYPE::AAAA],
            rdata.types().collect::<Vec<_>>()
        );
    }

    #[test]
    fn invalid_csync_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        // Truncated
        assert_rejected(&answer(62, &[0; 5]));
        // Empty bitmap block
        assert_rejected(&answer(62, &[0, 0, 0, 1, 0, 0, 0, 0]));
    }

    #[test]
    fn trailing_zeros_are_accepted() {
        use crate::dns::test_utils::{answer, assert_round_trip};

        // Trailing zero octets are kept as received
        assert_round_trip(&answer(62, &[0, 0, 0, 1, 0, 0, 0, 2, 0x40, 0]));
    }
}
