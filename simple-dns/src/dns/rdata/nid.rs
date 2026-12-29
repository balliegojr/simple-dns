use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// ILNP node identifier, [RFC 6742](https://www.rfc-editor.org/rfc/rfc6742)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct NID {
    /// Lower values are preferred
    pub preference: u16,
    /// Node identifier
    pub node_id: u64,
}

impl RR for NID {
    const TYPE_CODE: u16 = 104;
}

impl<'a> WireParse<'a> for NID {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self> {
        let preference = data.get_u16()?;
        let node_id = u64::from_be_bytes(data.get_array()?);
        Ok(Self {
            preference,
            node_id,
        })
    }
}

impl<'a> WireWrite<'a> for NID {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.preference.to_be_bytes())?;
        out.write_all(&self.node_id.to_be_bytes())
    }
}

impl<'a> Wire<'a> for NID {
    const MINIMUM_LEN: usize = 10;

    fn len(&self) -> usize {
        Self::MINIMUM_LEN
    }
}

impl NID {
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

        let RData::NID(rdata) = sample_rdata("NID") else {
            unreachable!()
        };
        assert_eq!(
            (10, 0x0014_4fff_ff20_ee64),
            (rdata.preference, rdata.node_id)
        );
    }

    #[test]
    fn truncated_nid_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        assert_rejected(&answer(104, &[0; 9]));
    }
}
