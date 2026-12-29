use super::RR;
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{lib::Cow, Name};
use crate::{ParsingOptions, WritingOptions};

/// Transaction key, [RFC 2930](https://www.rfc-editor.org/rfc/rfc2930)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct TKEY<'a> {
    /// Name of the algorithm
    pub algorithm: Name<'a>,
    /// Start of validity, seconds since 1970
    pub inception: u32,
    /// End of validity, seconds since 1970
    pub expiration: u32,
    /// Key agreement mode
    pub mode: u16,
    /// Extended response code
    pub error: u16,
    /// Key exchange data
    pub key: Cow<'a, [u8]>,
    /// Other data
    pub other: Cow<'a, [u8]>,
}

impl RR for TKEY<'_> {
    const TYPE_CODE: u16 = 249;
}

impl<'a> WireParse<'a> for TKEY<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self> {
        let algorithm = Name::parse(data, options)?;
        let inception = data.get_u32()?;
        let expiration = data.get_u32()?;
        let mode = data.get_u16()?;
        let error = data.get_u16()?;
        let key_length = data.get_u16()? as usize;
        let key = Cow::Borrowed(data.get_slice(key_length)?);
        let other_length = data.get_u16()? as usize;
        let other = Cow::Borrowed(data.get_slice(other_length)?);

        Ok(Self {
            algorithm,
            inception,
            expiration,
            mode,
            error,
            key,
            other,
        })
    }
}

impl<'a> WireWrite<'a> for TKEY<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        let key_length = u16::try_from(self.key.len())
            .map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)?;
        let other_length = u16::try_from(self.other.len())
            .map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)?;

        self.algorithm
            .write_to(out, &options.disable_compression())?;
        out.write_all(&self.inception.to_be_bytes())?;
        out.write_all(&self.expiration.to_be_bytes())?;
        out.write_all(&self.mode.to_be_bytes())?;
        out.write_all(&self.error.to_be_bytes())?;
        out.write_all(&key_length.to_be_bytes())?;
        out.write_all(&self.key)?;
        out.write_all(&other_length.to_be_bytes())?;
        out.write_all(&self.other)?;
        Ok(())
    }
}

impl<'a> Wire<'a> for TKEY<'a> {
    const MINIMUM_LEN: usize = 16;

    fn len(&self) -> usize {
        Self::MINIMUM_LEN + self.algorithm.len() + self.key.len() + self.other.len()
    }
}

impl TKEY<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> TKEY<'b> {
        TKEY {
            algorithm: self.algorithm.into_owned(),
            inception: self.inception,
            expiration: self.expiration,
            mode: self.mode,
            error: self.error,
            key: self.key.into_owned().into(),
            other: self.other.into_owned().into(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::TKEY(rdata) = sample_rdata("TKEY") else {
            unreachable!()
        };
        assert_eq!(
            (1, 2, 3, 0),
            (rdata.inception, rdata.expiration, rdata.mode, rdata.error)
        );
        assert_eq!(*b"key", *rdata.key);
        assert!(rdata.other.is_empty());
    }

    #[test]
    fn truncated_tkey_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        assert_rejected(&answer(249, &[0; 16]));
    }
}
