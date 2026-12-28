use crate::{
    bytes_buffer::BytesBuffer,
    dns::{CharacterString, Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// An ISDN (Integrated Service Digital Network) number is simply a telephone number.
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct ISDN<'a> {
    /// A [CharacterString](`CharacterString`) which specifies the address.
    pub address: CharacterString<'a>,
    /// A [CharacterString](`CharacterString`) which specifies the subaddress.
    pub sa: CharacterString<'a>,
}

impl RR for ISDN<'_> {
    const TYPE_CODE: u16 = 20;
}

impl ISDN<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> ISDN<'b> {
        ISDN {
            address: self.address.into_owned(),
            sa: self.sa.into_owned(),
        }
    }
}

impl<'a> WireParse<'a> for ISDN<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let address = CharacterString::parse(data, options)?;
        let sa = CharacterString::parse(data, options)?;

        Ok(Self { address, sa })
    }
}

impl<'a> WireWrite<'a> for ISDN<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        self.address.write_to(out, options)?;
        self.sa.write_to(out, options)
    }
}

impl<'a> Wire<'a> for ISDN<'a> {
    const MINIMUM_LEN: usize = 0;

    fn len(&self) -> usize {
        self.address.len() + self.sa.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::Plain;
    use crate::lib::{ToString, Vec};

    #[test]
    fn parse_and_write_isdn() {
        let isdn = ISDN {
            address: CharacterString::new(b"150862028003217").unwrap(),
            sa: CharacterString::new(b"004").unwrap(),
        };

        let mut data = Vec::new();
        assert!(isdn
            .write_to(&mut Plain(&mut data), &Default::default())
            .is_ok());

        let isdn = ISDN::parse(&mut (&data[..]).into(), &mut Default::default());
        assert!(isdn.is_ok());
        let isdn = isdn.unwrap();

        assert_eq!(data.len(), isdn.len());
        assert_eq!("150862028003217", isdn.address.to_string());
        assert_eq!("004", isdn.sa.to_string());
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{rdata::RData, ResourceRecord};
        let sample_file = std::fs::read("samples/zonefile/ISDN.sample")?;

        let sample_rdata =
            match ResourceRecord::parse(&mut (&sample_file[..]).into(), &mut Default::default())?
                .rdata
            {
                RData::ISDN(rdata) => rdata,
                _ => unreachable!(),
            };

        assert_eq!(sample_rdata.address, "isdn-address".try_into()?);
        assert_eq!(sample_rdata.sa, "subaddress".try_into()?);
        Ok(())
    }
}
