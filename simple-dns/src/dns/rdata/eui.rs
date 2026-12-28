use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// A 48 bit mac address
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct EUI48 {
    /// A 48 bit mac address
    pub address: [u8; 6],
}

/// A 64 bit mac address
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct EUI64 {
    /// A 64 bit mac address
    pub address: [u8; 8],
}

impl RR for EUI48 {
    const TYPE_CODE: u16 = 108;
}

impl RR for EUI64 {
    const TYPE_CODE: u16 = 109;
}

impl WireParse<'_> for EUI48 {
    fn parse(data: &mut BytesBuffer, _options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let address = data.get_array()?;
        Ok(Self { address })
    }
}

impl<'a> WireWrite<'a> for EUI48 {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.address)
    }
}

impl Wire<'_> for EUI48 {
    const MINIMUM_LEN: usize = 6;
}

impl WireParse<'_> for EUI64 {
    fn parse(data: &mut BytesBuffer, _options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let address = data.get_array()?;
        Ok(Self { address })
    }
}

impl<'a> WireWrite<'a> for EUI64 {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.address)
    }
}

impl Wire<'_> for EUI64 {
    const MINIMUM_LEN: usize = 8;
}

impl EUI48 {
    /// Transforms the inner data into its owned type
    pub fn into_owned(self) -> Self {
        self
    }
}

impl EUI64 {
    /// Transforms the inner data into its owned type
    pub fn into_owned(self) -> Self {
        self
    }
}

impl From<EUI48> for [u8; 6] {
    fn from(value: EUI48) -> Self {
        value.address
    }
}

impl From<EUI64> for [u8; 8] {
    fn from(value: EUI64) -> Self {
        value.address
    }
}

#[cfg(test)]
mod tests {
    use crate::dns::Plain;
    use crate::lib::Vec;
    #[cfg(feature = "std")]
    use crate::{rdata::RData, ResourceRecord};

    use super::*;

    #[test]
    fn parse_and_write_eui48() {
        let mac = [0, 0, 0, 0, 0, 0];
        let rdata = EUI48 { address: mac };
        let mut writer = Vec::new();
        rdata
            .write_to(&mut Plain(&mut writer), &Default::default())
            .unwrap();
        let rdata = EUI48::parse(&mut BytesBuffer::new(&writer), &mut Default::default()).unwrap();
        assert_eq!(rdata.address, mac);
    }

    #[test]
    fn parse_and_write_eui64() {
        let mac = [0, 0, 0, 0, 0, 0, 0, 0];
        let rdata = EUI64 { address: mac };
        let mut writer = Vec::new();
        rdata
            .write_to(&mut Plain(&mut writer), &Default::default())
            .unwrap();
        let rdata = EUI64::parse(&mut (&writer[..]).into(), &mut Default::default()).unwrap();
        assert_eq!(rdata.address, mac);
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_sample_eui48() -> Result<(), Box<dyn std::error::Error>> {
        let sample_file = std::fs::read("samples/zonefile/EUI48.sample")?;

        let sample_rdata =
            match ResourceRecord::parse(&mut (&sample_file[..]).into(), &mut Default::default())?
                .rdata
            {
                RData::EUI48(rdata) => rdata,
                _ => unreachable!(),
            };

        assert_eq!(sample_rdata.address, [0x00, 0x00, 0x5e, 0x00, 0x53, 0x2a]);

        Ok(())
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_sample_eui64() -> Result<(), Box<dyn std::error::Error>> {
        let sample_file = std::fs::read("samples/zonefile/EUI64.sample")?;

        let sample_rdata =
            match ResourceRecord::parse(&mut (&sample_file[..]).into(), &mut Default::default())?
                .rdata
            {
                RData::EUI64(rdata) => rdata,
                _ => unreachable!(),
            };

        assert_eq!(
            sample_rdata.address,
            [0x00, 0x00, 0x5e, 0xef, 0x10, 0x00, 0x00, 0x2a]
        );

        Ok(())
    }
}
