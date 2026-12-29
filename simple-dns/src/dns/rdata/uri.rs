use super::RR;
use crate::lib::Cow;
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

/// Uniform resource identifier, [RFC 7553](https://www.rfc-editor.org/rfc/rfc7553)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct URI<'a> {
    /// Lower values are preferred
    pub priority: u16,
    /// Relative weight among records of the same priority
    pub weight: u16,
    /// The URI, which can't be empty
    pub target: Cow<'a, [u8]>,
}

impl RR for URI<'_> {
    const TYPE_CODE: u16 = 256;
}

impl<'a> WireParse<'a> for URI<'a> {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self> {
        let priority = data.get_u16()?;
        let weight = data.get_u16()?;
        let target = Cow::Borrowed(data.get_remaining());
        if target.is_empty() {
            return Err(crate::SimpleDnsError::InvalidDnsPacket);
        }

        Ok(Self {
            priority,
            weight,
            target,
        })
    }
}

impl<'a> WireWrite<'a> for URI<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        if self.target.is_empty() {
            return Err(crate::SimpleDnsError::AttemptedInvalidOperation);
        }

        out.write_all(&self.priority.to_be_bytes())?;
        out.write_all(&self.weight.to_be_bytes())?;
        out.write_all(&self.target)
    }
}

impl<'a> Wire<'a> for URI<'a> {
    const MINIMUM_LEN: usize = 4;

    fn len(&self) -> usize {
        Self::MINIMUM_LEN + self.target.len()
    }
}

impl URI<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> URI<'b> {
        URI {
            priority: self.priority,
            weight: self.weight,
            target: self.target.into_owned().into(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::URI(rdata) = sample_rdata("URI") else {
            unreachable!()
        };
        assert_eq!((10, 1), (rdata.priority, rdata.weight));
        assert_eq!(*b"https://www.isc.org/", *rdata.target);
    }

    #[test]
    fn invalid_uri_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        // Truncated
        assert_rejected(&answer(256, &[0, 1, 0]));
        // Empty target
        assert_rejected(&answer(256, &[0, 1, 0, 1]));
    }

    #[test]
    fn empty_target_is_not_written() {
        use super::*;
        use crate::dns::test_utils::assert_not_written;

        assert_not_written(&URI {
            priority: 1,
            weight: 1,
            target: b"".to_vec().into(),
        });
    }
}
