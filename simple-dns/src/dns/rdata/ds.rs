use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
    lib::Cow,
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// A DS record see [rfc4034](https://www.rfc-editor.org/rfc/rfc4034#section-5)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct DS<'a> {
    /// The key tag is a 16-bit value used to identify the DNSKEY record referenced by this DS record
    pub key_tag: u16,
    /// The algorithm number identifying the cryptographic algorithm used to create the signature
    pub algorithm: u8,
    /// The digest type number identifying the cryptographic hash algorithm used to create the digest
    pub digest_type: u8,
    /// The digest value calculated over the referenced DNSKEY record
    pub digest: Cow<'a, [u8]>,
}

impl RR for DS<'_> {
    const TYPE_CODE: u16 = 43;
}

impl<'a> WireParse<'a> for DS<'a> {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let key_tag = data.get_u16()?;
        let algorithm = data.get_u8()?;
        let digest_type = data.get_u8()?;
        let digest = Cow::Borrowed(data.get_remaining());

        Ok(Self {
            key_tag,
            algorithm,
            digest_type,
            digest,
        })
    }
}

impl<'a> WireWrite<'a> for DS<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.key_tag.to_be_bytes())?;
        out.write_all(&[self.algorithm, self.digest_type])?;
        out.write_all(&self.digest)?;

        Ok(())
    }
}

impl<'a> Wire<'a> for DS<'a> {
    const MINIMUM_LEN: usize = 4;

    fn len(&self) -> usize {
        self.digest.len() + Self::MINIMUM_LEN
    }
}

impl DS<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> DS<'b> {
        DS {
            key_tag: self.key_tag,
            algorithm: self.algorithm,
            digest_type: self.digest_type,
            digest: Cow::Owned(self.digest.into_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::Plain;
    use crate::lib::{vec, Vec};

    #[test]
    fn parse_and_write_ds() {
        let key_tag = 12345u16;
        let algorithm = 8u8;
        let digest_type = 2u8;
        let digest = vec![1, 2, 3, 4, 5];
        let rdata = DS {
            key_tag,
            algorithm,
            digest_type,
            digest: Cow::Owned(digest),
        };
        let mut writer = Vec::new();
        rdata
            .write_to(&mut Plain(&mut writer), &Default::default())
            .unwrap();
        let rdata = DS::parse(&mut (&writer[..]).into(), &mut Default::default()).unwrap();
        assert_eq!(rdata.key_tag, key_tag);
        assert_eq!(rdata.algorithm, algorithm);
        assert_eq!(rdata.digest_type, digest_type);
        assert_eq!(&*rdata.digest, &[1, 2, 3, 4, 5]);
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{rdata::RData, ResourceRecord};
        let sample_file = std::fs::read("samples/zonefile/DS.sample")?;

        let sample_rdata =
            match ResourceRecord::parse(&mut (&sample_file[..]).into(), &mut Default::default())?
                .rdata
            {
                RData::DS(rdata) => rdata,
                _ => unreachable!(),
            };

        assert_eq!(sample_rdata.algorithm, 5);
        assert_eq!(sample_rdata.digest_type, 1);
        assert_eq!(sample_rdata.key_tag, 60485);
        assert_eq!(
            *sample_rdata.digest,
            *b"\x2B\xB1\x83\xAF\x5F\x22\x58\x81\x79\xA5\x3B\x0A\x98\x63\x1F\xAD\x1A\x29\x21\x18"
        );

        Ok(())
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_cds_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::CDS(rdata) = sample_rdata("CDS") else {
            unreachable!()
        };
        assert_eq!(12892, rdata.key_tag);
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_dlv_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::DLV(rdata) = sample_rdata("DLV") else {
            unreachable!()
        };
        assert_eq!(12892, rdata.key_tag);
    }

    #[test]
    fn truncated_cds_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        assert_rejected(&answer(59, &[0; 3]));
    }

    #[test]
    fn truncated_dlv_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        assert_rejected(&answer(32769, &[0; 3]));
    }
}
