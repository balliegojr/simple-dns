use super::RR;
use crate::lib::Cow;
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

/// SSH public key fingerprint, [RFC 4255](https://www.rfc-editor.org/rfc/rfc4255)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct SSHFP<'a> {
    /// Algorithm of the public key
    pub algorithm: u8,
    /// Digest used for the fingerprint
    pub fingerprint_type: u8,
    /// Fingerprint of the public key
    pub fingerprint: Cow<'a, [u8]>,
}

impl RR for SSHFP<'_> {
    const TYPE_CODE: u16 = 44;
}

impl<'a> WireParse<'a> for SSHFP<'a> {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self> {
        let algorithm = data.get_u8()?;
        let fingerprint_type = data.get_u8()?;
        let fingerprint = Cow::Borrowed(data.get_remaining());
        Ok(Self {
            algorithm,
            fingerprint_type,
            fingerprint,
        })
    }
}

impl<'a> WireWrite<'a> for SSHFP<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&[self.algorithm, self.fingerprint_type])?;
        out.write_all(&self.fingerprint)
    }
}

impl<'a> Wire<'a> for SSHFP<'a> {
    const MINIMUM_LEN: usize = 2;

    fn len(&self) -> usize {
        Self::MINIMUM_LEN + self.fingerprint.len()
    }
}

impl SSHFP<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> SSHFP<'b> {
        SSHFP {
            algorithm: self.algorithm,
            fingerprint_type: self.fingerprint_type,
            fingerprint: self.fingerprint.into_owned().into(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::SSHFP(rdata) = sample_rdata("SSHFP") else {
            unreachable!()
        };
        assert_eq!((4, 2), (rdata.algorithm, rdata.fingerprint_type));
        assert_eq!(32, rdata.fingerprint.len());
    }

    #[test]
    fn truncated_sshfp_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        assert_rejected(&answer(44, &[1]));
    }
}
