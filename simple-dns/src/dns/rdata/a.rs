use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
    lib::Ipv4Addr,
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// Represents a Resource Address (IPv4)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct A {
    /// a 32 bit ip address
    pub address: u32,
}

impl RR for A {
    const TYPE_CODE: u16 = 1;
}

impl<'a> WireParse<'a> for A {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        data.get_u32().map(|address| Self { address })
    }
}

impl<'a> WireWrite<'a> for A {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.address.to_be_bytes())
    }
}

impl<'a> Wire<'a> for A {
    const MINIMUM_LEN: usize = 4;
}

impl A {
    /// Transforms the inner data into its owned type
    pub fn into_owned(self) -> Self {
        self
    }
}

impl From<Ipv4Addr> for A {
    fn from(addr: Ipv4Addr) -> Self {
        Self {
            address: addr.into(),
        }
    }
}

impl From<A> for Ipv4Addr {
    fn from(a: A) -> Self {
        a.address.into()
    }
}

#[cfg(test)]
mod tests {
    use crate::dns::Plain;
    use crate::lib::Vec;

    use super::*;

    #[test]
    fn parse_and_write_a() {
        let a = A {
            address: 2130706433,
        };

        let mut bytes = Vec::new();
        assert!(a
            .write_to(&mut Plain(&mut bytes), &Default::default())
            .is_ok());

        let a = A::parse(&mut BytesBuffer::new(&bytes), &mut Default::default());
        assert!(a.is_ok());
        let a = a.unwrap();

        assert_eq!(2130706433, a.address);
        assert_eq!(bytes.len(), a.len());
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{rdata::RData, ResourceRecord};
        let sample_a = std::fs::read("samples/zonefile/A.sample.A")?;
        let sample_ip: u32 = "26.3.0.103".parse::<Ipv4Addr>()?.into();

        let sample_a_rdata =
            match ResourceRecord::parse(&mut BytesBuffer::new(&sample_a), &mut Default::default())?
                .rdata
            {
                RData::A(a) => a,
                _ => unreachable!(),
            };

        assert_eq!(sample_a_rdata.address, sample_ip);
        Ok(())
    }

    #[test]
    fn test_from_conversions() {
        let ip = Ipv4Addr::new(127, 0, 0, 1);
        let a = A::from(ip);
        assert_eq!(ip, Ipv4Addr::from(a));
    }
}
