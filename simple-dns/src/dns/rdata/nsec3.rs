use super::RR;
use super::{type_bitmap, NsecTypeBitMap, TYPE};
use crate::lib::{Cow, Vec};
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

/// Hashed authenticated denial of existence, [RFC 5155](https://www.rfc-editor.org/rfc/rfc5155)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct NSEC3<'a> {
    /// Hash algorithm, 1 is SHA-1
    pub hash_algorithm: u8,
    /// 0x01 is opt-out
    pub flags: u8,
    /// Additional times the hash is applied
    pub iterations: u16,
    /// Salt appended to the name before hashing
    pub salt: Cow<'a, [u8]>,
    /// Binary hash of the next owner name, 1 to 255 octets
    pub next_hashed_owner: Cow<'a, [u8]>,
    /// Types present, see [`NsecTypeBitMap`]
    pub type_bit_maps: Vec<NsecTypeBitMap<'a>>,
}

impl RR for NSEC3<'_> {
    const TYPE_CODE: u16 = 50;
}

impl<'a> WireParse<'a> for NSEC3<'a> {
    fn parse(data: &mut BytesBuffer<'a>, _options: &mut ParsingOptions) -> crate::Result<Self> {
        let hash_algorithm = data.get_u8()?;
        let flags = data.get_u8()?;
        let iterations = data.get_u16()?;
        let salt_length = data.get_u8()? as usize;
        let salt = Cow::Borrowed(data.get_slice(salt_length)?);
        let hash_length = data.get_u8()? as usize;
        if hash_length == 0 {
            return Err(crate::SimpleDnsError::InvalidDnsPacket);
        }
        let next_hashed_owner = Cow::Borrowed(data.get_slice(hash_length)?);
        let type_bit_maps = type_bitmap::parse(data)?;

        Ok(Self {
            hash_algorithm,
            flags,
            iterations,
            salt,
            next_hashed_owner,
            type_bit_maps,
        })
    }
}

impl<'a> WireWrite<'a> for NSEC3<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        _options: &WritingOptions,
    ) -> crate::Result<()> {
        let hash_length = u8::try_from(self.next_hashed_owner.len())
            .ok()
            .filter(|len| *len > 0)
            .ok_or(crate::SimpleDnsError::AttemptedInvalidOperation)?;
        let salt_length = u8::try_from(self.salt.len())
            .map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)?;
        out.write_all(&[self.hash_algorithm, self.flags])?;
        out.write_all(&self.iterations.to_be_bytes())?;
        out.write_all(&[salt_length])?;
        out.write_all(&self.salt)?;
        out.write_all(&[hash_length])?;
        out.write_all(&self.next_hashed_owner)?;
        type_bitmap::write(&self.type_bit_maps, out)
    }
}

impl<'a> Wire<'a> for NSEC3<'a> {
    const MINIMUM_LEN: usize = 6;

    fn len(&self) -> usize {
        Self::MINIMUM_LEN
            + self.salt.len()
            + self.next_hashed_owner.len()
            + type_bitmap::len(&self.type_bit_maps)
    }
}

impl NSEC3<'_> {
    /// Returns `true` if the type bit maps indicate the presence of `ty`.
    pub fn contains(&self, ty: TYPE) -> bool {
        type_bitmap::contains(&self.type_bit_maps, ty)
    }

    /// Iterates over all [`TYPE`]s represented in the type bit maps.
    pub fn types(&self) -> impl Iterator<Item = TYPE> + '_ {
        type_bitmap::types(&self.type_bit_maps)
    }

    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> NSEC3<'b> {
        NSEC3 {
            hash_algorithm: self.hash_algorithm,
            flags: self.flags,
            iterations: self.iterations,
            salt: self.salt.into_owned().into(),
            next_hashed_owner: self.next_hashed_owner.into_owned().into(),
            type_bit_maps: type_bitmap::into_owned(self.type_bit_maps),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};
        use crate::{
            lib::{vec, Vec},
            TYPE,
        };

        let RData::NSEC3(rdata) = sample_rdata("NSEC3") else {
            unreachable!()
        };
        assert_eq!(
            (1, 1, 12),
            (rdata.hash_algorithm, rdata.flags, rdata.iterations)
        );
        assert_eq!([0xaa, 0xbb, 0xcc, 0xdd], *rdata.salt);
        assert_eq!(20, rdata.next_hashed_owner.len());
        assert_eq!(
            vec![TYPE::A, TYPE::RRSIG],
            rdata.types().collect::<Vec<_>>()
        );
    }

    #[test]
    fn invalid_nsec3_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        // Truncated hash
        assert_rejected(&answer(50, &[1, 0, 0, 0, 0, 2, 1]));
        // Empty hash
        assert_rejected(&answer(50, &[1, 0, 0, 0, 0, 0]));
    }

    #[test]
    fn trailing_zeros_are_accepted() {
        use crate::dns::test_utils::{answer, assert_round_trip};

        // Trailing zero octets are kept as received
        assert_round_trip(&answer(50, &[1, 0, 0, 0, 0, 1, 7, 0, 2, 0x40, 0]));
    }
}
