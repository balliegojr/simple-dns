use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Name, Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// AFSDB records represents servers with ASD cells
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct AFSDB<'a> {
    /// An integer that represents the subtype
    pub subtype: u16,
    /// A [name](`Name`) of a host that has a server for the cell named by the owner name of the RR
    pub hostname: Name<'a>,
}

impl RR for AFSDB<'_> {
    const TYPE_CODE: u16 = 18;
}

impl AFSDB<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> AFSDB<'b> {
        AFSDB {
            subtype: self.subtype,
            hostname: self.hostname.into_owned(),
        }
    }
}

impl<'a> WireParse<'a> for AFSDB<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let subtype = data.get_u16()?;
        let hostname = Name::parse(data, options)?;

        Ok(Self { subtype, hostname })
    }
}

impl<'a> WireWrite<'a> for AFSDB<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.subtype.to_be_bytes())?;
        let options = options.disable_compression_if_dns();
        self.hostname.write_to(out, &options)
    }
}

impl<'a> Wire<'a> for AFSDB<'a> {
    const MINIMUM_LEN: usize = 2;

    fn len(&self) -> usize {
        self.hostname.len() + Self::MINIMUM_LEN
    }
}

#[cfg(test)]
mod tests {
    use crate::dns::Plain;
    use crate::lib::{ToString, Vec};

    use super::*;

    #[test]
    fn parse_and_write_afsdb() {
        let afsdb = AFSDB {
            subtype: 1,
            hostname: Name::new("e.hostname.com").unwrap(),
        };

        let mut data = Vec::new();
        assert!(afsdb
            .write_to(&mut Plain(&mut data), &Default::default())
            .is_ok());

        let afsdb = AFSDB::parse(&mut BytesBuffer::new(&data), &mut Default::default());
        assert!(afsdb.is_ok());
        let afsdb = afsdb.unwrap();

        assert_eq!(data.len(), afsdb.len());
        assert_eq!(1, afsdb.subtype);
        assert_eq!("e.hostname.com", afsdb.hostname.to_string());
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{rdata::RData, ResourceRecord};
        let sample_file = std::fs::read("samples/zonefile/AFSDB.sample")?;

        let sample_rdata = match ResourceRecord::parse(
            &mut BytesBuffer::new(&sample_file),
            &mut Default::default(),
        )?
        .rdata
        {
            RData::AFSDB(rdata) => rdata,
            _ => unreachable!(),
        };

        assert_eq!(sample_rdata.subtype, 0);
        assert_eq!(sample_rdata.hostname, "hostname.sample".try_into()?);
        Ok(())
    }

    #[test]
    fn name_is_not_compressed_outside_of_mdns() {
        use crate::{rdata::RData, Packet, ResourceRecord, WritingOptions, CLASS};

        let name = || Name::new_unchecked("host.example.com");
        let mut packet = Packet::new_reply(0);
        packet.answers.push(ResourceRecord::new(
            name(),
            CLASS::IN,
            10,
            RData::AFSDB(AFSDB {
                subtype: 1,
                hostname: name(),
            }),
        ));

        let compressed = packet
            .build_bytes_vec_with(WritingOptions::default().with_compression())
            .unwrap();
        assert_eq!(packet.build_bytes_vec().unwrap(), compressed);
    }
}
