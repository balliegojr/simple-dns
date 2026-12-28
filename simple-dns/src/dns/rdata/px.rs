use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
    Name, ParsingOptions, WritingOptions,
};

use super::RR;

/// X.400 mail mapping information, [RFC 2163](https://tools.ietf.org/html/rfc2163)
///
/// The names are only compressed when writing mDNS packets
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct PX<'a> {
    /// The preference given to this record, lowest values are prioritized
    pub preference: u16,
    /// The RFC 822 part of the mapping
    pub map822: Name<'a>,
    /// The X.400 part of the mapping
    pub mapx400: Name<'a>,
}

impl RR for PX<'_> {
    const TYPE_CODE: u16 = 26;
}

impl<'a> WireParse<'a> for PX<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let preference = data.get_u16()?;
        let map822 = Name::parse(data, options)?;
        let mapx400 = Name::parse(data, options)?;

        Ok(Self {
            preference,
            map822,
            mapx400,
        })
    }
}

impl<'a> WireWrite<'a> for PX<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.preference.to_be_bytes())?;
        let options = options.disable_compression_if_dns();
        self.map822.write_to(out, &options)?;
        self.mapx400.write_to(out, &options)
    }
}

impl<'a> Wire<'a> for PX<'a> {
    const MINIMUM_LEN: usize = 2;

    fn len(&self) -> usize {
        self.map822.len() + self.mapx400.len() + Self::MINIMUM_LEN
    }
}

impl PX<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> PX<'b> {
        PX {
            preference: self.preference,
            map822: self.map822.into_owned(),
            mapx400: self.mapx400.into_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::dns::Plain;
    use crate::lib::Vec;

    use super::*;

    #[test]
    fn parse_and_write_px() {
        let px = PX {
            preference: 10,
            map822: Name::new_unchecked("example.com"),
            mapx400: Name::new_unchecked("px400.example.com"),
        };

        let mut data = Vec::new();
        px.write_to(&mut Plain(&mut data), &Default::default())
            .unwrap();

        let parsed = PX::parse(&mut (&data[..]).into(), &mut Default::default()).unwrap();
        assert_eq!(parsed, px);
        assert_eq!(px.len(), data.len());
    }
}
