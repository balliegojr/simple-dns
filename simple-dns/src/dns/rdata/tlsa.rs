use super::RR;
use crate::lib::Cow;
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

/// TLS certificate association, [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct TLSA<'a> {
    /// How the association is used to verify the certificate
    pub cert_usage: u8,
    /// Which part of the certificate is matched
    pub selector: u8,
    /// How the certificate association is presented
    pub matching_type: u8,
    /// Certificate association data
    pub data: Cow<'a, [u8]>,
}

impl RR for TLSA<'_> {
    const TYPE_CODE: u16 = 52;
}

impl<'a> WireParse<'a> for TLSA<'a> {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self> {
        let cert_usage = data.get_u8()?;
        let selector = data.get_u8()?;
        let matching_type = data.get_u8()?;
        let data = Cow::Borrowed(data.get_remaining());
        Ok(Self {
            cert_usage,
            selector,
            matching_type,
            data,
        })
    }
}

impl<'a> WireWrite<'a> for TLSA<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&[self.cert_usage, self.selector, self.matching_type])?;
        out.write_all(&self.data)
    }
}

impl<'a> Wire<'a> for TLSA<'a> {
    const MINIMUM_LEN: usize = 3;

    fn len(&self) -> usize {
        Self::MINIMUM_LEN + self.data.len()
    }
}

impl TLSA<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> TLSA<'b> {
        TLSA {
            cert_usage: self.cert_usage,
            selector: self.selector,
            matching_type: self.matching_type,
            data: self.data.into_owned().into(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::TLSA(rdata) = sample_rdata("TLSA") else {
            unreachable!()
        };
        assert_eq!(
            (3, 0, 1),
            (rdata.cert_usage, rdata.selector, rdata.matching_type)
        );
        assert_eq!(32, rdata.data.len());
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_smimea_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::SMIMEA(rdata) = sample_rdata("SMIMEA") else {
            unreachable!()
        };
        assert_eq!(32, rdata.data.len());
    }

    #[test]
    fn truncated_tlsa_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        assert_rejected(&answer(52, &[0, 0]));
    }

    #[test]
    fn truncated_smimea_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        assert_rejected(&answer(53, &[0, 0]));
    }
}
