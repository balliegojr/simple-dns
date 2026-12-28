use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
    Name, ParsingOptions, WritingOptions,
};

use super::RR;

/// Redirects a whole subtree of the name space, [RFC 6672](https://tools.ietf.org/html/rfc6672)
///
/// The target is only compressed when writing mDNS packets
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct DNAME<'a>(pub Name<'a>);

impl RR for DNAME<'_> {
    const TYPE_CODE: u16 = 39;
}

impl<'a> From<Name<'a>> for DNAME<'a> {
    fn from(value: Name<'a>) -> Self {
        DNAME(value)
    }
}

impl<'a> WireParse<'a> for DNAME<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        Name::parse(data, options).map(DNAME)
    }
}

impl<'a> WireWrite<'a> for DNAME<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        let options = options.disable_compression_if_dns();
        self.0.write_to(out, &options)
    }
}

impl<'a> Wire<'a> for DNAME<'a> {
    const MINIMUM_LEN: usize = 0;

    fn len(&self) -> usize {
        self.0.len()
    }
}

impl DNAME<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> DNAME<'b> {
        DNAME(self.0.into_owned())
    }
}

#[cfg(test)]
mod tests {
    use crate::dns::Plain;
    use crate::lib::Vec;

    use super::*;

    #[test]
    fn parse_and_write_dname() {
        let dname = DNAME(Name::new_unchecked("example.com"));

        let mut data = Vec::new();
        dname
            .write_to(&mut Plain(&mut data), &Default::default())
            .unwrap();

        let parsed = DNAME::parse(&mut (&data[..]).into(), &mut Default::default()).unwrap();
        assert_eq!(parsed, dname);
        assert_eq!(dname.len(), data.len());
    }
}
