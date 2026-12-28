#![allow(non_camel_case_types)]
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
    Name, ParsingOptions, WritingOptions,
};

use super::RR;

/// PTR for NSAP records, [RFC 1348](https://datatracker.ietf.org/doc/rfc1348/)
///
/// The name is never compressed, see [RFC 3597](https://tools.ietf.org/html/rfc3597#section-4)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct NSAP_PTR<'a>(pub Name<'a>);

impl RR for NSAP_PTR<'_> {
    const TYPE_CODE: u16 = 23;
}

impl<'a> From<Name<'a>> for NSAP_PTR<'a> {
    fn from(value: Name<'a>) -> Self {
        NSAP_PTR(value)
    }
}

impl<'a> WireParse<'a> for NSAP_PTR<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        Name::parse(data, options).map(NSAP_PTR)
    }
}

impl<'a> WireWrite<'a> for NSAP_PTR<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        self.0.write_to(out, &options.disable_compression())
    }
}

impl<'a> Wire<'a> for NSAP_PTR<'a> {
    const MINIMUM_LEN: usize = 0;

    fn len(&self) -> usize {
        self.0.len()
    }
}

impl<'a> NSAP_PTR<'a> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> NSAP_PTR<'b> {
        NSAP_PTR(self.0.into_owned())
    }
}

impl<'a> crate::lib::Deref for NSAP_PTR<'a> {
    type Target = Name<'a>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl crate::lib::DerefMut for NSAP_PTR<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_is_not_compressed_outside_of_mdns() {
        use crate::{rdata::RData, Packet, ResourceRecord, WritingOptions, CLASS};

        let name = || Name::new_unchecked("host.example.com");
        let mut packet = Packet::new_reply(0);
        packet.answers.push(ResourceRecord::new(
            name(),
            CLASS::IN,
            10,
            RData::NSAP_PTR(NSAP_PTR(name())),
        ));

        let compressed = packet
            .build_bytes_vec_with(WritingOptions::default().with_compression())
            .unwrap();
        assert_eq!(packet.build_bytes_vec().unwrap(), compressed);
    }
}
