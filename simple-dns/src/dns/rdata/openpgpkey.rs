use super::RR;
use crate::lib::Cow;
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

/// OpenPGP public key, [RFC 7929](https://www.rfc-editor.org/rfc/rfc7929)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct OPENPGPKEY<'a> {
    /// OpenPGP transferable public key, without ASCII armor
    pub public_key: Cow<'a, [u8]>,
}

impl RR for OPENPGPKEY<'_> {
    const TYPE_CODE: u16 = 61;
}

impl<'a> WireParse<'a> for OPENPGPKEY<'a> {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self> {
        let public_key = Cow::Borrowed(data.get_remaining());
        Ok(Self { public_key })
    }
}

impl<'a> WireWrite<'a> for OPENPGPKEY<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.public_key)
    }
}

impl<'a> Wire<'a> for OPENPGPKEY<'a> {
    const MINIMUM_LEN: usize = 0;

    fn len(&self) -> usize {
        self.public_key.len()
    }
}

impl OPENPGPKEY<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> OPENPGPKEY<'b> {
        OPENPGPKEY {
            public_key: self.public_key.into_owned().into(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::OPENPGPKEY(rdata) = sample_rdata("OPENPGPKEY") else {
            unreachable!()
        };
        assert_eq!(24, rdata.public_key.len());
    }
}
