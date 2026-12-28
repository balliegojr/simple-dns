use crate::{
    bytes_buffer::BytesBuffer,
    dns::{CharacterString, Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// HINFO records are used to acquire general information about a host.  
/// The main use is for protocols such as FTP that can use special procedures
/// when talking between machines or operating systems of the same type.
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct HINFO<'a> {
    /// A [CharacterString](`CharacterString`) which specifies the CPU type.
    pub cpu: CharacterString<'a>,
    /// A [CharacterString](`CharacterString`) which specifies the operating system type.
    pub os: CharacterString<'a>,
}

impl RR for HINFO<'_> {
    const TYPE_CODE: u16 = 13;
}

impl HINFO<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> HINFO<'b> {
        HINFO {
            cpu: self.cpu.into_owned(),
            os: self.os.into_owned(),
        }
    }
}

impl<'a> WireParse<'a> for HINFO<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let cpu = CharacterString::parse(data, options)?;
        let os = CharacterString::parse(data, options)?;

        Ok(Self { cpu, os })
    }
}

impl<'a> WireWrite<'a> for HINFO<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        self.cpu.write_to(out, options)?;
        self.os.write_to(out, options)
    }
}

impl<'a> Wire<'a> for HINFO<'a> {
    const MINIMUM_LEN: usize = 0;

    fn len(&self) -> usize {
        self.cpu.len() + self.os.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::Plain;
    use crate::lib::{ToString, Vec};

    #[test]
    fn parse_and_write_hinfo() {
        let hinfo = HINFO {
            cpu: CharacterString::new(b"\"some cpu").unwrap(),
            os: CharacterString::new(b"\"some os").unwrap(),
        };

        let mut data = Vec::new();
        assert!(hinfo
            .write_to(&mut Plain(&mut data), &Default::default())
            .is_ok());

        let hinfo = HINFO::parse(&mut (&data[..]).into(), &mut Default::default());
        assert!(hinfo.is_ok());
        let hinfo = hinfo.unwrap();

        assert_eq!(data.len(), hinfo.len());
        assert_eq!("\"some cpu", hinfo.cpu.to_string());
        assert_eq!("\"some os", hinfo.os.to_string());
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{rdata::RData, ResourceRecord};
        let sample_file = std::fs::read("samples/zonefile/HINFO.sample")?;

        let sample_rdata =
            match ResourceRecord::parse(&mut (&sample_file[..]).into(), &mut Default::default())?
                .rdata
            {
                RData::HINFO(rdata) => rdata,
                _ => unreachable!(),
            };

        assert_eq!(sample_rdata.cpu, "Generic PC clone".try_into()?);
        assert_eq!(sample_rdata.os, "NetBSD-1.4".try_into()?);
        Ok(())
    }
}
