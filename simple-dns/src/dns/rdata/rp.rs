use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Name, Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// RP Responsible Person, [RFC 1183](https://datatracker.ietf.org/doc/html/rfc1183#section-2.2)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct RP<'a> {
    /// A [Name](`Name`) which specifies a mailbox for the responsble person.
    pub mbox: Name<'a>,
    /// A [Name](`Name`) which specifies a domain name the TXT records.
    pub txt: Name<'a>,
}

impl RR for RP<'_> {
    const TYPE_CODE: u16 = 17;
}

impl RP<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> RP<'b> {
        RP {
            mbox: self.mbox.into_owned(),
            txt: self.txt.into_owned(),
        }
    }
}

impl<'a> WireParse<'a> for RP<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let mbox = Name::parse(data, options)?;
        let txt = Name::parse(data, options)?;

        Ok(RP { mbox, txt })
    }
}

impl<'a> WireWrite<'a> for RP<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        let options = options.disable_compression_if_dns();
        self.mbox.write_to(out, &options)?;
        self.txt.write_to(out, &options)
    }
}

impl<'a> Wire<'a> for RP<'a> {
    const MINIMUM_LEN: usize = 0;

    fn len(&self) -> usize {
        self.txt.len() + self.mbox.len()
    }
}

#[cfg(test)]
mod tests {
    use crate::dns::Plain;

    use super::*;
    use crate::lib::{ToString, Vec};

    #[test]
    fn parse_and_write_rp() {
        let rp = RP {
            mbox: Name::new("mbox.rp.com").unwrap(),
            txt: Name::new("txt.rp.com").unwrap(),
        };

        let mut data = Vec::new();
        assert!(rp
            .write_to(&mut Plain(&mut data), &Default::default())
            .is_ok());

        let rp = RP::parse(&mut data[..].into(), &mut Default::default());
        assert!(rp.is_ok());
        let rp = rp.unwrap();

        assert_eq!(data.len(), rp.len());
        assert_eq!("mbox.rp.com", rp.mbox.to_string());
        assert_eq!("txt.rp.com", rp.txt.to_string());
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{rdata::RData, ResourceRecord};
        let sample_file = std::fs::read("samples/zonefile/RP.sample")?;

        let sample_rdata = match ResourceRecord::parse(
            &mut sample_file[..].into(),
            &mut Default::default(),
        )?
        .rdata
        {
            RData::RP(rdata) => rdata,
            _ => unreachable!(),
        };

        assert_eq!(sample_rdata.mbox, "mbox-dname.sample".try_into()?);
        assert_eq!(sample_rdata.txt, "txt-dname.sample".try_into()?);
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
            RData::RP(RP {
                mbox: name(),
                txt: name(),
            }),
        ));

        let compressed = packet
            .build_bytes_vec_with(WritingOptions::default().with_compression())
            .unwrap();
        assert_eq!(packet.build_bytes_vec().unwrap(), compressed);
    }
}
