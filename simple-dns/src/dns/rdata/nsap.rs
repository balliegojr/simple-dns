use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
    lib::Cow,
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// NSAP address, [RFC 1706](https://datatracker.ietf.org/doc/html/rfc1706)
///
/// The address has a variable length and its content is not interpreted
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct NSAP<'a> {
    /// The bytes of the NSAP address
    pub address: Cow<'a, [u8]>,
}

impl RR for NSAP<'_> {
    const TYPE_CODE: u16 = 22;
}

/// The fields of an address in the US GOSIP Version 2 format,
/// [RFC 1706 section 4](https://datatracker.ietf.org/doc/html/rfc1706#section-4)
#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
pub struct GosipNsap {
    /// Authority and Format Identifier
    pub afi: u8,
    /// Initial Domain Identifier
    pub idi: u16,
    /// DSP Format Identifier
    pub dfi: u8,
    /// Administrative Authority, 3 octets
    pub aa: u32,
    /// Reserved
    pub rsvd: u16,
    /// Routing Domain Identifier
    pub rd: u16,
    /// Area Identifier
    pub area: u16,
    /// System Identifier, 6 octets
    pub id: u64,
    /// NSAP Selector
    pub sel: u8,
}

impl NSAP<'_> {
    /// Returns the fields of the address if it is in the US GOSIP Version 2 format: 20 octets
    /// with AFI `0x47` and IDI `0x0005`. Returns `None` for any other format.
    pub fn gosip(&self) -> Option<GosipNsap> {
        let address: &[u8; 20] = self.address.as_ref().try_into().ok()?;
        let [afi, i0, i1, dfi, a0, a1, a2, r0, r1, d0, d1, e0, e1, s0, s1, s2, s3, s4, s5, sel] =
            *address;
        let idi = u16::from_be_bytes([i0, i1]);
        if afi != 0x47 || idi != 0x0005 {
            return None;
        }

        Some(GosipNsap {
            afi,
            idi,
            dfi,
            aa: u32::from_be_bytes([0, a0, a1, a2]),
            rsvd: u16::from_be_bytes([r0, r1]),
            rd: u16::from_be_bytes([d0, d1]),
            area: u16::from_be_bytes([e0, e1]),
            id: u64::from_be_bytes([0, 0, s0, s1, s2, s3, s4, s5]),
            sel,
        })
    }

    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> NSAP<'b> {
        NSAP {
            address: self.address.into_owned().into(),
        }
    }
}

impl<'a> WireParse<'a> for NSAP<'a> {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        Ok(Self {
            address: Cow::Borrowed(data.get_remaining()),
        })
    }
}

impl<'a> WireWrite<'a> for NSAP<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.address)
    }
}

impl<'a> Wire<'a> for NSAP<'a> {
    const MINIMUM_LEN: usize = 0;

    fn len(&self) -> usize {
        self.address.len()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() -> Result<(), Box<dyn std::error::Error>> {
        use super::*;
        use crate::{rdata::RData, ResourceRecord};
        let sample_file = std::fs::read("samples/zonefile/NSAP.sample")?;

        let sample_rdata = match ResourceRecord::parse(
            &mut sample_file[..].into(),
            &mut Default::default(),
        )?
        .rdata
        {
            RData::NSAP(rdata) => rdata,
            _ => unreachable!(),
        };

        //  0x47.0005.80.005a00.0000.0001.e133.ffffff000164.00
        assert_eq!(
            [
                0x47, 0x00, 0x05, 0x80, 0x00, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x01, 0xe1, 0x33, 0xff,
                0xff, 0xff, 0x00, 0x01, 0x64, 0x00
            ],
            *sample_rdata.address
        );

        Ok(())
    }

    #[test]
    fn address_has_variable_length() {
        use crate::dns::test_utils::{answer, assert_round_trip};

        assert_round_trip(&answer(22, &[0x47, 0x00, 0x05, 0x80]));
        assert_round_trip(&answer(22, &[0x47; 30]));
    }

    #[test]
    fn gosip_fields() {
        let address = [
            0x47, 0x00, 0x05, 0x80, 0x00, 0x5a, 0x00, 0x00, 0x10, 0x10, 0x00, 0xe1, 0x33, 0xff,
            0xff, 0xff, 0x00, 0x01, 0x64, 0x10,
        ];
        let gosip = |address: &[u8]| {
            super::NSAP {
                address: address.into(),
            }
            .gosip()
        };

        assert_eq!(
            Some(super::GosipNsap {
                afi: 0x47,
                idi: 0x0005,
                dfi: 0x80,
                aa: 0x005a00,
                rsvd: 0x0010,
                rd: 0x1000,
                area: 0xe133,
                id: 0xffffff000164,
                sel: 0x10,
            }),
            gosip(&address)
        );

        // other lengths, AFI and IDI
        assert_eq!(None, gosip(&address[..19]));
        assert_eq!(None, gosip(&[address.as_slice(), &[0]].concat()));
        for index in [0, 2] {
            let mut other = address;
            other[index] += 1;
            assert_eq!(None, gosip(&other));
        }
    }
}
