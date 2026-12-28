use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Name, Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// The RT resource record provides a route-through binding for hosts that do not have their own direct wide area network addresses
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct RouteThrough<'a> {
    /// A 16 bit integer which specifies the preference given to this RR among others at the same owner.  
    /// Lower values are preferred.
    pub preference: u16,

    /// A [Name](`Name`) which specifies a host which will serve as an intermediate in reaching the host specified by **owner**.
    pub intermediate_host: Name<'a>,
}

impl RR for RouteThrough<'_> {
    const TYPE_CODE: u16 = 21;
}

impl RouteThrough<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> RouteThrough<'b> {
        RouteThrough {
            preference: self.preference,
            intermediate_host: self.intermediate_host.into_owned(),
        }
    }
}

impl<'a> WireParse<'a> for RouteThrough<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let preference = data.get_u16()?;
        let intermediate_host = Name::parse(data, options)?;

        Ok(Self {
            preference,
            intermediate_host,
        })
    }
}

impl<'a> WireWrite<'a> for RouteThrough<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.preference.to_be_bytes())?;
        let options = options.disable_compression_if_dns();
        self.intermediate_host.write_to(out, &options)
    }
}

impl<'a> Wire<'a> for RouteThrough<'a> {
    const MINIMUM_LEN: usize = 2;

    fn len(&self) -> usize {
        self.intermediate_host.len() + Self::MINIMUM_LEN
    }
}

#[cfg(test)]
mod tests {
    use crate::dns::Plain;

    use super::*;
    use crate::lib::{ToString, Vec};

    #[test]
    fn parse_and_write_route_through() {
        let rt = RouteThrough {
            preference: 10,
            intermediate_host: Name::new("e.exchange.com").unwrap(),
        };

        let mut data = Vec::new();
        assert!(rt
            .write_to(&mut Plain(&mut data), &Default::default())
            .is_ok());

        let rt = RouteThrough::parse(&mut data[..].into(), &mut Default::default());
        assert!(rt.is_ok());
        let rt = rt.unwrap();

        assert_eq!(data.len(), rt.len());
        assert_eq!(10, rt.preference);
        assert_eq!("e.exchange.com", rt.intermediate_host.to_string());
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{rdata::RData, ResourceRecord};
        let sample_file = std::fs::read("samples/zonefile/RT.sample")?;

        let sample_rdata = match ResourceRecord::parse(
            &mut sample_file[..].into(),
            &mut Default::default(),
        )?
        .rdata
        {
            RData::RouteThrough(rdata) => rdata,
            _ => unreachable!(),
        };

        assert_eq!(sample_rdata.preference, 0);
        assert_eq!(
            sample_rdata.intermediate_host,
            "intermediate-host.sample".try_into()?
        );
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
            RData::RouteThrough(RouteThrough {
                preference: 1,
                intermediate_host: name(),
            }),
        ));

        let compressed = packet
            .build_bytes_vec_with(WritingOptions::default().with_compression())
            .unwrap();
        assert_eq!(packet.build_bytes_vec().unwrap(), compressed);
    }
}
