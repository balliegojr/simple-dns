use super::RR;
use crate::lib::Cow;
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

/// Parameters of the [`NSEC3`](super::NSEC3) records of a zone, [RFC 5155](https://www.rfc-editor.org/rfc/rfc5155#section-4)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct NSEC3PARAM<'a> {
    /// Hash algorithm, 1 is SHA-1
    pub hash_algorithm: u8,
    /// 0x01 is opt-out
    pub flags: u8,
    /// Additional times the hash is applied
    pub iterations: u16,
    /// Salt appended to the name before hashing
    pub salt: Cow<'a, [u8]>,
}

impl RR for NSEC3PARAM<'_> {
    const TYPE_CODE: u16 = 51;
}

impl<'a> WireParse<'a> for NSEC3PARAM<'a> {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self> {
        let hash_algorithm = data.get_u8()?;
        let flags = data.get_u8()?;
        let iterations = data.get_u16()?;
        let salt_length = data.get_u8()? as usize;
        let salt = Cow::Borrowed(data.get_slice(salt_length)?);
        Ok(Self {
            hash_algorithm,
            flags,
            iterations,
            salt,
        })
    }
}

impl<'a> WireWrite<'a> for NSEC3PARAM<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        let salt_length = u8::try_from(self.salt.len())
            .map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)?;
        out.write_all(&[self.hash_algorithm, self.flags])?;
        out.write_all(&self.iterations.to_be_bytes())?;
        out.write_all(&[salt_length])?;
        out.write_all(&self.salt)
    }
}

impl<'a> Wire<'a> for NSEC3PARAM<'a> {
    const MINIMUM_LEN: usize = 5;

    fn len(&self) -> usize {
        Self::MINIMUM_LEN + self.salt.len()
    }
}

impl NSEC3PARAM<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> NSEC3PARAM<'b> {
        NSEC3PARAM {
            hash_algorithm: self.hash_algorithm,
            flags: self.flags,
            iterations: self.iterations,
            salt: self.salt.into_owned().into(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::NSEC3PARAM(rdata) = sample_rdata("NSEC3PARAM") else {
            unreachable!()
        };
        assert_eq!(
            (1, 0, 12),
            (rdata.hash_algorithm, rdata.flags, rdata.iterations)
        );
    }

    #[test]
    fn truncated_nsec3param_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        assert_rejected(&answer(51, &[1, 0, 0, 0, 1]));
    }
}
