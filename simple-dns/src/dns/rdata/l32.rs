use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// ILNP 32 bit locator, [RFC 6742](https://www.rfc-editor.org/rfc/rfc6742)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct L32 {
    /// Lower values are preferred
    pub preference: u16,
    /// 32 bit locator
    pub locator: u32,
}

impl RR for L32 {
    const TYPE_CODE: u16 = 105;
}

impl<'a> WireParse<'a> for L32 {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self> {
        let preference = data.get_u16()?;
        let locator = data.get_u32()?;
        Ok(Self {
            preference,
            locator,
        })
    }
}

impl<'a> WireWrite<'a> for L32 {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.preference.to_be_bytes())?;
        out.write_all(&self.locator.to_be_bytes())
    }
}

impl<'a> Wire<'a> for L32 {
    const MINIMUM_LEN: usize = 6;

    fn len(&self) -> usize {
        Self::MINIMUM_LEN
    }
}

impl L32 {
    /// Transforms the inner data into its owned type
    pub fn into_owned(self) -> Self {
        self
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::L32(rdata) = sample_rdata("L32") else {
            unreachable!()
        };
        assert_eq!((10, 0x0a01_0200), (rdata.preference, rdata.locator));
    }

    #[test]
    fn invalid_l32_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        // Truncated
        assert_rejected(&answer(105, &[0; 5]));
        // Leftover bytes
        assert_rejected(&answer(105, &[0; 7]));
    }
}
