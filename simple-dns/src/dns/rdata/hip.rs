use super::RR;
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
};
use crate::{
    lib::{Cow, Vec},
    Name,
};
use crate::{ParsingOptions, WritingOptions};

/// Host identity protocol, [RFC 8005](https://www.rfc-editor.org/rfc/rfc8005)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct HIP<'a> {
    /// Algorithm of the public key
    pub algorithm: u8,
    /// Host identity tag, can't be empty
    pub hit: Cow<'a, [u8]>,
    /// Host identity public key, can't be empty
    pub public_key: Cow<'a, [u8]>,
    /// Rendezvous servers, in order of preference
    pub rendezvous_servers: Vec<Name<'a>>,
}

impl RR for HIP<'_> {
    const TYPE_CODE: u16 = 55;
}

impl<'a> WireParse<'a> for HIP<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self> {
        let hit_length = data.get_u8()? as usize;
        let algorithm = data.get_u8()?;
        let key_length = data.get_u16()? as usize;
        if hit_length == 0 || key_length == 0 {
            return Err(crate::SimpleDnsError::InvalidDnsPacket);
        }
        let hit = Cow::Borrowed(data.get_slice(hit_length)?);
        let public_key = Cow::Borrowed(data.get_slice(key_length)?);

        let mut rendezvous_servers = Vec::new();
        while data.has_remaining() {
            rendezvous_servers.push(Name::parse(data, &mut options.prevent_compression())?);
        }

        Ok(Self {
            algorithm,
            hit,
            public_key,
            rendezvous_servers,
        })
    }
}

impl<'a> WireWrite<'a> for HIP<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        let hit_length = u8::try_from(self.hit.len())
            .map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)?;
        let key_length = u16::try_from(self.public_key.len())
            .map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)?;

        if hit_length == 0 || key_length == 0 {
            return Err(crate::SimpleDnsError::AttemptedInvalidOperation);
        }

        out.write_all(&[hit_length, self.algorithm])?;
        out.write_all(&key_length.to_be_bytes())?;
        out.write_all(&self.hit)?;
        out.write_all(&self.public_key)?;

        let options = options.disable_compression();
        for server in &self.rendezvous_servers {
            server.write_to(out, &options)?;
        }

        Ok(())
    }
}

impl<'a> Wire<'a> for HIP<'a> {
    const MINIMUM_LEN: usize = 4;

    fn len(&self) -> usize {
        Self::MINIMUM_LEN
            + self.hit.len()
            + self.public_key.len()
            + self.rendezvous_servers.iter().map(Name::len).sum::<usize>()
    }
}

impl HIP<'_> {
    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> HIP<'b> {
        HIP {
            algorithm: self.algorithm,
            hit: self.hit.into_owned().into(),
            public_key: self.public_key.into_owned().into(),
            rendezvous_servers: self
                .rendezvous_servers
                .into_iter()
                .map(Name::into_owned)
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() {
        use crate::lib::vec;
        use crate::Name;
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::HIP(rdata) = sample_rdata("HIP") else {
            unreachable!()
        };
        assert_eq!((2, 16), (rdata.algorithm, rdata.hit.len()));
        assert_eq!(
            vec![
                Name::new_unchecked("rvs1.example.com"),
                Name::new_unchecked("rvs2.example.com")
            ],
            rdata.rendezvous_servers
        );
    }

    #[test]
    fn invalid_hip_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        // Truncated key
        assert_rejected(&answer(55, &[2, 2, 0, 1, 0, 0]));
        // Empty HIT
        assert_rejected(&answer(55, &[0, 2, 0, 1, 1]));
        // Empty key
        assert_rejected(&answer(55, &[1, 2, 0, 0, 1]));
    }

    #[test]
    fn invalid_hip_is_not_written() {
        use super::*;
        use crate::dns::test_utils::assert_not_written;

        for (hit, public_key) in [("", "key"), ("hit", "")] {
            assert_not_written(&HIP {
                algorithm: 2,
                hit: hit.as_bytes().into(),
                public_key: public_key.as_bytes().into(),
                rendezvous_servers: Default::default(),
            });
        }
    }

    #[test]
    fn rendezvous_servers_are_not_compressed() {
        use super::*;
        use crate::{dns::wire::test_utils::assert_name_is_not_compressed, Name};

        let name = Name::new_unchecked("host.example.com");
        let rdata = HIP {
            algorithm: 2,
            hit: b"hit".to_vec().into(),
            public_key: b"key".to_vec().into(),
            rendezvous_servers: crate::lib::vec![name.clone()],
        };
        assert_name_is_not_compressed(&rdata, &name);
    }

    #[test]
    fn compressed_name_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        // A pointer to the owner of the record
        assert_rejected(&answer(55, &[1, 2, 0, 1, 1, 1, 0xc0, 12]));
    }
}
