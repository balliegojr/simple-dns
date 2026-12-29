use super::RR;
use crate::Name;
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

/// ILNP locator pointer, [RFC 6742](https://www.rfc-editor.org/rfc/rfc6742)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct LP<'a> {
    /// Lower values are preferred
    pub preference: u16,
    /// Name which has the L32 or L64 records
    pub fqdn: Name<'a>,
}

impl RR for LP<'_> {
    const TYPE_CODE: u16 = 107;
}

impl<'a> WireParse<'a> for LP<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self> {
        let preference = data.get_u16()?;
        let fqdn = Name::parse(data, &mut options.prevent_compression())?;
        Ok(Self { preference, fqdn })
    }
}

impl<'a> WireWrite<'a> for LP<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.preference.to_be_bytes())?;
        self.fqdn.write_to(out, &options.disable_compression())
    }
}

impl<'a> Wire<'a> for LP<'a> {
    const MINIMUM_LEN: usize = 2;

    fn len(&self) -> usize {
        Self::MINIMUM_LEN + self.fqdn.len()
    }
}

impl LP<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> LP<'b> {
        LP {
            preference: self.preference,
            fqdn: self.fqdn.into_owned(),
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

        let RData::LP(rdata) = sample_rdata("LP") else {
            unreachable!()
        };
        assert_eq!(Name::new_unchecked("l64-subnet1.example.com"), rdata.fqdn);
    }

    #[test]
    fn truncated_lp_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        assert_rejected(&answer(107, &[0, 1]));
    }

    #[test]
    fn lp_name_is_not_compressed() {
        use super::*;
        use crate::{dns::wire::test_utils::assert_name_is_not_compressed, Name};

        let name = Name::new_unchecked("host.example.com");
        let rdata = LP {
            preference: 1,
            fqdn: name.clone(),
        };
        assert_name_is_not_compressed(&rdata, &name);
    }

    #[test]
    fn compressed_name_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        // A pointer to the owner of the record
        assert_rejected(&answer(107, &[0, 1, 0xc0, 12]));
    }
}
