use super::RR;
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{lib::Cow, Name};
use crate::{ParsingOptions, WritingOptions};

/// Transaction signature, [RFC 8945](https://www.rfc-editor.org/rfc/rfc8945)
///
/// The signature is neither created nor verified by this crate
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct TSIG<'a> {
    /// Name of the algorithm
    pub algorithm: Name<'a>,
    /// Seconds since 1970, only 48 bits can be written
    pub time_signed: u64,
    /// Seconds of error permitted in `time_signed`
    pub fudge: u16,
    /// Message authentication code
    pub mac: Cow<'a, [u8]>,
    /// Id of the original message
    pub original_id: u16,
    /// Extended response code
    pub error: u16,
    /// Other data
    pub other: Cow<'a, [u8]>,
}

impl RR for TSIG<'_> {
    const TYPE_CODE: u16 = 250;
}

impl<'a> WireParse<'a> for TSIG<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self> {
        let algorithm = Name::parse(data, &mut options.prevent_compression())?;
        let mut time = [0; 8];
        time[2..].copy_from_slice(&data.get_array::<6>()?);
        let time_signed = u64::from_be_bytes(time);
        let fudge = data.get_u16()?;
        let mac_length = data.get_u16()? as usize;
        let mac = Cow::Borrowed(data.get_slice(mac_length)?);
        let original_id = data.get_u16()?;
        let error = data.get_u16()?;
        let other_length = data.get_u16()? as usize;
        let other = Cow::Borrowed(data.get_slice(other_length)?);

        Ok(Self {
            algorithm,
            time_signed,
            fudge,
            mac,
            original_id,
            error,
            other,
        })
    }
}

impl<'a> WireWrite<'a> for TSIG<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        if self.time_signed >> 48 != 0 {
            return Err(crate::SimpleDnsError::AttemptedInvalidOperation);
        }
        let mac_length = u16::try_from(self.mac.len())
            .map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)?;
        let other_length = u16::try_from(self.other.len())
            .map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)?;

        self.algorithm
            .write_to(out, &options.disable_compression())?;
        out.write_all(&self.time_signed.to_be_bytes()[2..])?;
        out.write_all(&self.fudge.to_be_bytes())?;
        out.write_all(&mac_length.to_be_bytes())?;
        out.write_all(&self.mac)?;
        out.write_all(&self.original_id.to_be_bytes())?;
        out.write_all(&self.error.to_be_bytes())?;
        out.write_all(&other_length.to_be_bytes())?;
        out.write_all(&self.other)?;
        Ok(())
    }
}

impl<'a> Wire<'a> for TSIG<'a> {
    const MINIMUM_LEN: usize = 16;

    fn len(&self) -> usize {
        Self::MINIMUM_LEN + self.algorithm.len() + self.mac.len() + self.other.len()
    }
}

impl TSIG<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> TSIG<'b> {
        TSIG {
            algorithm: self.algorithm.into_owned(),
            time_signed: self.time_signed,
            fudge: self.fudge,
            original_id: self.original_id,
            error: self.error,
            mac: self.mac.into_owned().into(),
            other: self.other.into_owned().into(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() {
        use crate::Name;
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::TSIG(rdata) = sample_rdata("TSIG") else {
            unreachable!()
        };
        assert_eq!(Name::new_unchecked("hmac-sha256"), rdata.algorithm);
        assert_eq!((1737000000, 300), (rdata.time_signed, rdata.fudge));
        assert_eq!(*b"mac!", *rdata.mac);
        assert_eq!(1234, rdata.original_id);
    }

    #[test]
    fn truncated_tsig_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        assert_rejected(&answer(250, &[0; 16]));
    }

    #[test]
    fn compressed_name_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        // A pointer to the owner of the record
        assert_rejected(&answer(
            250,
            &[0xc0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ));
    }
}
