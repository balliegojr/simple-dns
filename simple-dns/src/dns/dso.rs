//! DNS Stateful Operations (DSO), [RFC 8490](https://tools.ietf.org/html/rfc8490)
//!
//! A DSO message is a [Packet](crate::Packet) with [OPCODE::DSO](crate::OPCODE::DSO). It has no
//! questions, records or OPT, only the [Tlv]s in
//! [`Packet::dso_tlvs`](crate::Packet::dso_tlvs). The first one is the primary TLV.
//!
//! Writing a DSO packet ignores its questions, records and OPT, and writes zero for the section
//! counts. Writing any other packet ignores the TLVs.
//!
//! This module only covers the message format. Sessions, timers, the rules for message ids and
//! which TLVs are required in each message are left to the caller.
//!
//! ```
//! use simple_dns::{dso::TypedTlv, Packet, OPCODE};
//!
//! let mut packet = Packet::new_query(1);
//! *packet.opcode_mut() = OPCODE::DSO;
//! packet.dso_tlvs.push(
//!     TypedTlv::Keepalive {
//!         inactivity_timeout: 15_000,
//!         keepalive_interval: 15_000,
//!     }
//!     .into(),
//! );
//!
//! let bytes = packet.build_bytes_vec().unwrap();
//! let parsed = Packet::parse(&bytes).unwrap();
//! assert_eq!(packet.dso_tlvs, parsed.dso_tlvs);
//! ```

use crate::{
    bytes_buffer::BytesBuffer,
    lib::{Cow, TryFrom, Vec, Write},
};

const KEEPALIVE: u16 = 1;
const RETRY_DELAY: u16 = 2;
const ENCRYPTION_PADDING: u16 = 3;

/// A DSO TLV (type, length, value) as found in the message
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct Tlv<'a> {
    /// The DSO-TYPE
    pub code: u16,
    /// The DSO-DATA, its format depends on the type
    pub data: Cow<'a, [u8]>,
}

impl<'a> Tlv<'a> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> Tlv<'b> {
        Tlv {
            code: self.code,
            data: self.data.into_owned().into(),
        }
    }

    pub(crate) fn parse(data: &mut BytesBuffer<'a>) -> crate::Result<Self> {
        let code = data.get_u16()?;
        let length = usize::from(data.get_u16()?);
        let data = Cow::Borrowed(data.get_slice(length)?);

        Ok(Self { code, data })
    }

    pub(crate) fn write_to<W: Write>(&self, out: &mut W) -> crate::Result<()> {
        let length = u16::try_from(self.data.len())
            .map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)?;

        out.write_all(&self.code.to_be_bytes())?;
        out.write_all(&length.to_be_bytes())?;
        out.write_all(&self.data)?;

        Ok(())
    }
}

/// A decoded [Tlv]
///
/// It is decoded with `try_from`, which fails with
/// [`SimpleDnsError::InvalidDnsPacket`](crate::SimpleDnsError::InvalidDnsPacket) when the data is
/// not valid for its type.
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
#[non_exhaustive]
pub enum TypedTlv<'a> {
    /// Session timeouts, both in milliseconds
    Keepalive {
        /// How long the session can be inactive before the client closes it
        inactivity_timeout: u32,
        /// How often the client must send keepalive traffic
        keepalive_interval: u32,
    },
    /// How long to wait before trying again, in milliseconds
    RetryDelay(u32),
    /// Padding for encrypted transports
    EncryptionPadding(Cow<'a, [u8]>),
    /// A TLV of a type without a variant of its own
    Unknown(Tlv<'a>),
}

impl<'a> TryFrom<Tlv<'a>> for TypedTlv<'a> {
    type Error = crate::SimpleDnsError;

    fn try_from(tlv: Tlv<'a>) -> crate::Result<Self> {
        let read_u32 =
            |data: &[u8]| -> crate::Result<u32> { Ok(u32::from_be_bytes(data.try_into()?)) };

        Ok(match tlv.code {
            KEEPALIVE => {
                if tlv.data.len() != 8 {
                    return Err(crate::SimpleDnsError::InvalidDnsPacket);
                }
                Self::Keepalive {
                    inactivity_timeout: read_u32(&tlv.data[..4])?,
                    keepalive_interval: read_u32(&tlv.data[4..])?,
                }
            }
            RETRY_DELAY => Self::RetryDelay(read_u32(&tlv.data)?),
            ENCRYPTION_PADDING => Self::EncryptionPadding(tlv.data),
            _ => Self::Unknown(tlv),
        })
    }
}

impl<'a> From<TypedTlv<'a>> for Tlv<'a> {
    fn from(tlv: TypedTlv<'a>) -> Self {
        let (code, data): (u16, Cow<'a, [u8]>) = match tlv {
            TypedTlv::Keepalive {
                inactivity_timeout,
                keepalive_interval,
            } => {
                let mut data = Vec::with_capacity(8);
                data.extend_from_slice(&inactivity_timeout.to_be_bytes());
                data.extend_from_slice(&keepalive_interval.to_be_bytes());
                (KEEPALIVE, data.into())
            }
            TypedTlv::RetryDelay(delay) => (RETRY_DELAY, delay.to_be_bytes().to_vec().into()),
            TypedTlv::EncryptionPadding(data) => (ENCRYPTION_PADDING, data),
            TypedTlv::Unknown(tlv) => return tlv,
        };

        Tlv { code, data }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lib::vec;
    use crate::rdata::{RData, A, OPT};
    use crate::{
        Packet, PacketFlag, Question, ResourceRecord, SimpleDnsError, CLASS, OPCODE, RCODE, TYPE,
    };

    // Keepalive request with both timeouts at 15 seconds
    const KEEPALIVE_REQUEST: &[u8] =
        b"\x00\x01\x30\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x08\x00\x00\x3a\x98\x00\x00\x3a\x98";

    #[test]
    fn parse_and_write_keepalive() {
        let packet = Packet::parse(KEEPALIVE_REQUEST).unwrap();
        assert_eq!(OPCODE::DSO, packet.opcode());
        assert_eq!(1, packet.dso_tlvs.len());
        assert_eq!(
            Ok(TypedTlv::Keepalive {
                inactivity_timeout: 15_000,
                keepalive_interval: 15_000
            }),
            TypedTlv::try_from(packet.dso_tlvs[0].clone())
        );
        assert_eq!(KEEPALIVE_REQUEST, packet.build_bytes_vec().unwrap());
    }

    #[test]
    fn typed_tlvs_roundtrip() {
        for tlv in [
            TypedTlv::RetryDelay(1000),
            TypedTlv::EncryptionPadding(vec![0; 4].into()),
            TypedTlv::Unknown(Tlv {
                code: 0xF800,
                data: vec![1].into(),
            }),
        ] {
            assert_eq!(Ok(tlv.clone()), TypedTlv::try_from(Tlv::from(tlv)));
        }
    }

    #[test]
    fn invalid_typed_data_is_rejected() {
        for code in [KEEPALIVE, RETRY_DELAY] {
            let tlv = Tlv {
                code,
                data: vec![0; 5].into(),
            };
            assert_eq!(
                Err(SimpleDnsError::InvalidDnsPacket),
                TypedTlv::try_from(tlv)
            );
        }
    }

    #[test]
    fn z_bits_are_ignored_and_not_written() {
        let mut wire = KEEPALIVE_REQUEST.to_vec();
        wire[2] |= 0x07;
        wire[3] |= 0xF0;

        let packet = Packet::parse(&wire).unwrap();
        assert_eq!(RCODE::NoError, packet.rcode());
        assert!(!packet.has_flags(PacketFlag::TRUNCATION));
        assert_eq!(KEEPALIVE_REQUEST, packet.build_bytes_vec().unwrap());

        let mut packet = packet;
        packet.set_flags(PacketFlag::RECURSION_DESIRED | PacketFlag::AUTHENTIC_DATA);
        assert_eq!(KEEPALIVE_REQUEST, packet.build_bytes_vec().unwrap());
    }

    #[test]
    fn non_zero_counts_are_rejected() {
        for count_offset in [5, 7, 9, 11] {
            let mut wire = KEEPALIVE_REQUEST.to_vec();
            wire[count_offset] = 1;
            assert_eq!(
                Some(SimpleDnsError::InvalidDnsPacket),
                Packet::parse(&wire).err()
            );
        }
    }

    #[test]
    fn truncated_tlv_is_rejected() {
        for len in 13..KEEPALIVE_REQUEST.len() {
            assert!(Packet::parse(&KEEPALIVE_REQUEST[..len]).is_err());
        }
    }

    #[test]
    fn writing_mixed_messages_ignores_the_other_sections() {
        let mut packet = Packet::parse(KEEPALIVE_REQUEST).unwrap();
        let name = crate::Name::new_unchecked("local");
        packet.questions.push(Question::new(
            name.clone(),
            TYPE::A.into(),
            CLASS::IN.into(),
            false,
        ));
        let record = ResourceRecord::new(name, CLASS::IN, 10, RData::A(A { address: 1 }));
        packet.answers.push(record.clone());
        packet.name_servers.push(record.clone());
        packet.additional_records.push(record);
        *packet.opt_mut() = Some(OPT {
            opt_codes: Vec::new(),
            udp_packet_size: 1232,
            version: 0,
            flags: 0,
        });
        assert_eq!(KEEPALIVE_REQUEST, packet.build_bytes_vec().unwrap());

        // The OPT is not written, so it can not hold the upper bits of the RCODE
        *packet.rcode_mut() = RCODE::BADVERS;
        assert_eq!(
            Err(SimpleDnsError::AttemptedInvalidOperation),
            packet.build_bytes_vec()
        );

        let mut packet = Packet::parse(KEEPALIVE_REQUEST).unwrap();
        *packet.opcode_mut() = OPCODE::StandardQuery;
        assert_eq!(
            b"\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            &packet.build_bytes_vec().unwrap()[..]
        );
    }
}
