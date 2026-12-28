use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
    lib::Ipv6Addr,
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// Represents a Resource Address (IPv6) [rfc3596](https://tools.ietf.org/html/rfc3596)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct AAAA {
    /// a 128 bit ip address
    pub address: u128,
}

impl RR for AAAA {
    const TYPE_CODE: u16 = 28;
}

impl WireParse<'_> for AAAA {
    fn parse(data: &mut BytesBuffer, _options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        data.get_u128().map(|address| Self { address })
    }
}

impl<'a> WireWrite<'a> for AAAA {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.address.to_be_bytes())
    }
}

impl Wire<'_> for AAAA {
    const MINIMUM_LEN: usize = 16;
}

impl AAAA {
    /// Transforms the inner data into its owned type
    pub fn into_owned(self) -> Self {
        self
    }
}

impl From<Ipv6Addr> for AAAA {
    fn from(ip: Ipv6Addr) -> Self {
        Self { address: ip.into() }
    }
}

impl From<AAAA> for Ipv6Addr {
    fn from(aaaa: AAAA) -> Self {
        aaaa.address.into()
    }
}

#[cfg(test)]
mod tests {
    use crate::dns::Plain;
    use crate::lib::FromStr;
    use crate::lib::Vec;

    use super::*;

    #[test]
    fn parse_and_write_a() {
        let address = Ipv6Addr::from_str("FF02::FB").unwrap();
        let aaaa = AAAA {
            address: address.into(),
        };

        let mut bytes = Vec::new();
        assert!(aaaa
            .write_to(&mut Plain(&mut bytes), &Default::default())
            .is_ok());

        let aaaa = AAAA::parse(&mut BytesBuffer::new(&bytes), &mut Default::default());
        assert!(aaaa.is_ok());
        let aaaa = aaaa.unwrap();

        assert_eq!(address, Ipv6Addr::from(aaaa.address));
        assert_eq!(bytes.len(), aaaa.len());
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{rdata::RData, ResourceRecord};

        let sample_file = std::fs::read("samples/zonefile/AAAA.sample")?;
        let sample_ip: u128 = "fd92:7065:b8e:ffff::5".parse::<Ipv6Addr>()?.into();

        let sample_rdata = match ResourceRecord::parse(
            &mut BytesBuffer::new(&sample_file),
            &mut Default::default(),
        )?
        .rdata
        {
            RData::AAAA(rdata) => rdata,
            _ => unreachable!(),
        };

        assert_eq!(sample_rdata.address, sample_ip);
        Ok(())
    }

    #[test]
    fn test_from_conversions() {
        let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let aaaa = AAAA::from(ip);
        assert_eq!(ip, Ipv6Addr::from(aaaa));
    }
}
