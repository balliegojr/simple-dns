use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// ILNP 64 bit locator, [RFC 6742](https://www.rfc-editor.org/rfc/rfc6742)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct L64 {
    /// Lower values are preferred
    pub preference: u16,
    /// 64 bit locator
    pub locator: u64,
}

impl RR for L64 {
    const TYPE_CODE: u16 = 106;
}

impl<'a> WireParse<'a> for L64 {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self> {
        let preference = data.get_u16()?;
        let locator = u64::from_be_bytes(data.get_array()?);
        Ok(Self {
            preference,
            locator,
        })
    }
}

impl<'a> WireWrite<'a> for L64 {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.preference.to_be_bytes())?;
        out.write_all(&self.locator.to_be_bytes())
    }
}

impl<'a> Wire<'a> for L64 {
    const MINIMUM_LEN: usize = 10;

    fn len(&self) -> usize {
        Self::MINIMUM_LEN
    }
}

impl L64 {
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

        let RData::L64(rdata) = sample_rdata("L64") else {
            unreachable!()
        };
        assert_eq!(
            (10, 0x2001_0db8_1140_1000),
            (rdata.preference, rdata.locator)
        );
    }

    #[test]
    fn truncated_l64_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        assert_rejected(&answer(106, &[0; 9]));
    }
}
