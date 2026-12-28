use crate::lib::{BTreeMap, BTreeSet, Cow, Vec};
use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Wire, WireParse, WireWrite, WireWriter},
    CharacterString, Name,
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// The SVCB DNS RR type is used to locate alternative endpoints for a service.
/// [RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460).
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct SVCB<'a> {
    /// The priority of this record (relative to others, with lower values preferred).
    ///
    /// A value of 0 indicates AliasMode.
    pub priority: u16,

    /// The domain name of either the alias target (for AliasMode)
    /// or the alternative endpoint (for ServiceMode).
    pub target: Name<'a>,

    /// A list of key=value pairs describing the alternative endpoint at `target`.
    params: BTreeMap<u16, SVCParam<'a>>,
}

impl RR for SVCB<'_> {
    const TYPE_CODE: u16 = 64;
}

impl<'a> SVCB<'a> {
    /// Creates a new `SVCB` instance with no parameters.
    pub fn new(priority: u16, target: Name<'a>) -> Self {
        Self {
            priority,
            target,
            params: BTreeMap::new(),
        }
    }

    /// Sets a parameter, replacing any previous value.
    pub fn set_param(&mut self, param: SVCParam<'a>) {
        self.params.insert(param.key_code(), param);
    }

    /// Same as [`Self::set_param`], but returns `self` for chaining.
    pub fn with_param(mut self, param: SVCParam<'a>) -> Self {
        self.set_param(param);
        self
    }

    /// Sets the "mandatory" parameter.
    ///
    /// If `keys` is empty, this method does nothing.
    pub fn set_mandatory(&mut self, keys: impl Iterator<Item = u16>) {
        let keys: BTreeSet<_> = keys.collect();
        if keys.is_empty() {
            return;
        }

        self.set_param(SVCParam::Mandatory(keys));
    }

    /// Sets the "alpn" parameter.
    ///
    /// if `alpn_ids` is empty, this method does nothing.
    pub fn set_alpn(&mut self, alpn_ids: &[CharacterString<'a>]) {
        if alpn_ids.is_empty() {
            return;
        }

        self.set_param(SVCParam::Alpn(alpn_ids.into()));
    }

    /// Sets the "no-default-alpn" parameter.
    pub fn set_no_default_alpn(&mut self) {
        self.set_param(SVCParam::NoDefaultAlpn);
    }

    /// Sets the "port" parameter.
    pub fn set_port(&mut self, port: u16) {
        self.set_param(SVCParam::Port(port));
    }

    /// Sets the "ipv4hint" parameter.
    ///
    /// if `ips` is empty, this method does nothing.
    pub fn set_ipv4hint(&mut self, ips: &[u32]) {
        if ips.is_empty() {
            return;
        }

        self.set_param(SVCParam::Ipv4Hint(ips.into()));
    }

    /// Sets the "ipv6hint" parameter.
    ///
    /// if `ips` is empty, this method does nothing
    pub fn set_ipv6hint(&mut self, ips: &[u128]) {
        if ips.is_empty() {
            return;
        }

        self.set_param(SVCParam::Ipv6Hint(ips.into()))
    }

    /// Gets a read-only reference to the [`SVCParam`]
    ///
    /// Returns `None` if the key does not exist.
    pub fn get_param(&'a self, key: u16) -> Option<&'a SVCParam<'a>> {
        self.params.get(&key)
    }

    /// Iterates over all parameters.
    pub fn iter_params(&self) -> impl Iterator<Item = &SVCParam<'a>> {
        self.params.values()
    }

    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> SVCB<'b> {
        SVCB {
            priority: self.priority,
            target: self.target.into_owned(),
            params: self
                .params
                .into_iter()
                .map(|(k, v)| (k, v.into_owned()))
                .collect(),
        }
    }
}

impl<'a> WireParse<'a> for SVCB<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let priority = data.get_u16()?;

        // RFC 9460 section 2.2, the TargetName is not compressed. A compressed name never takes
        // as many bytes as the name it stands for
        let start = data.offset();
        let target = Name::parse(data, options)?;
        if data.offset() - start != target.len() {
            return Err(crate::SimpleDnsError::InvalidDnsPacket);
        }
        let mut params = BTreeMap::new();

        // RFC 9460 section 2.4.2, the parameters of a record in AliasMode are ignored
        if priority == 0 {
            data.get_remaining();
        }

        let mut previous_key: Option<u16> = None;
        while data.has_remaining() {
            let param = SVCParam::parse(data, options)?;
            let key = param.key_code();

            if let Some(p_key) = previous_key {
                if key <= p_key {
                    return Err(crate::SimpleDnsError::InvalidDnsPacket);
                }
            }

            previous_key = Some(key);
            params.insert(key, param);
        }

        // RFC 9460 section 8, the mandatory keys must be in the record
        if let Some(SVCParam::Mandatory(keys)) = params.get(&0) {
            if !keys.iter().all(|key| params.contains_key(key)) {
                return Err(crate::SimpleDnsError::InvalidDnsPacket);
            }
        }

        // RFC 9460 section 7.1.1, `no-default-alpn` needs `alpn`
        if params.contains_key(&2) && !params.contains_key(&1) {
            return Err(crate::SimpleDnsError::InvalidDnsPacket);
        }

        Ok(Self {
            priority,
            target,
            params,
        })
    }
}

impl<'a> WireWrite<'a> for SVCB<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.priority.to_be_bytes())?;
        // RFC9460 §2.2 specifically mentions the TargetName is *uncompressed*.
        self.target.write_to(out, &options.disable_compression())?;
        for param in self.params.values() {
            param.write_to(out, options)?;
        }
        Ok(())
    }
}

impl<'a> Wire<'a> for SVCB<'a> {
    const MINIMUM_LEN: usize = 2;

    fn len(&self) -> usize {
        self.target.len() + self.params.values().map(|p| p.len()).sum::<usize>() + Self::MINIMUM_LEN
    }
}

/// The SVC Param section of the SVCB DNS RR type.
/// [RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460).
///
/// Known parameters are defined as variants of this enum and properly parsed.
/// Unknown parameters are stored as [Self::Unknown] variant.
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub enum SVCParam<'a> {
    /// Mandatory keys in this RR. Key Code 0.
    Mandatory(BTreeSet<u16>),

    /// Additional supported protocols. Key Code 1.
    Alpn(Vec<CharacterString<'a>>),

    /// No support for default protocol. Key Code 2.
    NoDefaultAlpn,

    /// Port for alternative endpoint. Key Code 3.
    Port(u16),

    /// IPv4 address hints. Key Code 4.
    Ipv4Hint(Vec<u32>),

    /// Encrypted ClientHello (ECH) configuration. Key Code 5.
    ///
    /// Holds the whole `ECHConfigList`, including the 2 octets with its length, which is what TLS
    /// libraries take. Writing fails if the length does not match the content
    EchConfigList(Cow<'a, [u8]>),

    /// IPv6 address hints. Key Code 6.
    Ipv6Hint(Vec<u128>),

    /// Reserved for invalid keys. Key Code 65535.
    InvalidKey,

    /// Unknown key format.
    Unknown(u16, Cow<'a, [u8]>),
}

impl SVCParam<'_> {
    /// Returns the key code of the parameter
    pub fn key_code(&self) -> u16 {
        match self {
            SVCParam::Mandatory(_) => 0,
            SVCParam::Alpn(_) => 1,
            SVCParam::NoDefaultAlpn => 2,
            SVCParam::Port(_) => 3,
            SVCParam::Ipv4Hint(_) => 4,
            SVCParam::EchConfigList(_) => 5,
            SVCParam::Ipv6Hint(_) => 6,
            SVCParam::InvalidKey => 65535,
            SVCParam::Unknown(key, _) => *key,
        }
    }

    /// Transforms the inner data into its owned
    pub fn into_owned<'b>(self) -> SVCParam<'b> {
        match self {
            SVCParam::Mandatory(keys) => SVCParam::Mandatory(keys),
            SVCParam::Alpn(alpns) => {
                SVCParam::Alpn(alpns.into_iter().map(|a| a.into_owned()).collect())
            }
            SVCParam::NoDefaultAlpn => SVCParam::NoDefaultAlpn,
            SVCParam::Port(port) => SVCParam::Port(port),
            SVCParam::Ipv4Hint(ips) => SVCParam::Ipv4Hint(ips),
            SVCParam::EchConfigList(list) => SVCParam::EchConfigList(list.into_owned().into()),
            SVCParam::Ipv6Hint(ips) => SVCParam::Ipv6Hint(ips),
            SVCParam::InvalidKey => SVCParam::InvalidKey,
            SVCParam::Unknown(key, value) => SVCParam::Unknown(key, value.into_owned().into()),
        }
    }
}

/// Returns true if the first 2 octets hold the length of the rest
fn has_matching_length_prefix(data: &[u8]) -> bool {
    match data {
        [high, low, rest @ ..] => usize::from(u16::from_be_bytes([*high, *low])) == rest.len(),
        _ => false,
    }
}

impl<'a> WireParse<'a> for SVCParam<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let key = data.get_u16()?;
        let len = data.get_u16()? as usize;

        let mut data = data.new_limited_to(len)?;
        let param = match key {
            0 => {
                let mut keys = BTreeSet::new();
                while data.has_remaining() {
                    // In ascending order, without repetitions and without `mandatory` itself
                    let key = data.get_u16()?;
                    if key <= keys.last().copied().unwrap_or(0) {
                        return Err(crate::SimpleDnsError::InvalidDnsPacket);
                    }
                    keys.insert(key);
                }
                if keys.is_empty() {
                    return Err(crate::SimpleDnsError::InvalidDnsPacket);
                }
                SVCParam::Mandatory(keys)
            }
            1 => {
                let mut alpns = Vec::new();
                while data.has_remaining() {
                    let alpn = CharacterString::parse(&mut data, options)?;
                    if alpn.as_bytes().is_empty() {
                        return Err(crate::SimpleDnsError::InvalidDnsPacket);
                    }
                    alpns.push(alpn);
                }
                if alpns.is_empty() {
                    return Err(crate::SimpleDnsError::InvalidDnsPacket);
                }
                SVCParam::Alpn(alpns)
            }
            2 => SVCParam::NoDefaultAlpn,
            3 => SVCParam::Port(data.get_u16()?),
            4 => {
                let mut ips = Vec::new();
                while data.has_remaining() {
                    ips.push(data.get_u32()?);
                }
                if ips.is_empty() {
                    return Err(crate::SimpleDnsError::InvalidDnsPacket);
                }
                SVCParam::Ipv4Hint(ips)
            }
            5 => {
                let list = data.get_remaining();
                if !has_matching_length_prefix(list) {
                    return Err(crate::SimpleDnsError::InvalidDnsPacket);
                }
                SVCParam::EchConfigList(Cow::Borrowed(list))
            }
            6 => {
                let mut ips = Vec::new();
                while data.has_remaining() {
                    ips.push(data.get_u128()?);
                }
                if ips.is_empty() {
                    return Err(crate::SimpleDnsError::InvalidDnsPacket);
                }
                SVCParam::Ipv6Hint(ips)
            }
            // The invalid key, RFC 9460 section 14.3.2
            65535 => return Err(crate::SimpleDnsError::InvalidDnsPacket),
            _ => {
                let value = Cow::Borrowed(data.get_remaining());
                SVCParam::Unknown(key, value)
            }
        };

        if data.has_remaining() {
            return Err(crate::SimpleDnsError::InvalidDnsPacket);
        }

        Ok(param)
    }
}

impl<'a> WireWrite<'a> for SVCParam<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.key_code().to_be_bytes())?;
        let len = u16::try_from(self.len() - 4)
            .map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)?;
        out.write_all(&len.to_be_bytes())?;

        match self {
            SVCParam::Mandatory(keys) => {
                for key in keys {
                    out.write_all(&key.to_be_bytes())?;
                }
            }
            SVCParam::Alpn(alpns) => {
                for alpn in alpns.iter() {
                    alpn.write_to(out, options)?;
                }
            }
            SVCParam::NoDefaultAlpn => {}
            SVCParam::Port(port) => {
                out.write_all(&port.to_be_bytes())?;
            }
            SVCParam::Ipv4Hint(ips) => {
                for ip in ips.iter() {
                    out.write_all(&ip.to_be_bytes())?;
                }
            }
            SVCParam::EchConfigList(list) => {
                if !has_matching_length_prefix(list) {
                    return Err(crate::SimpleDnsError::InvalidDnsPacket);
                }
                out.write_all(list)?;
            }
            SVCParam::Ipv6Hint(ips) => {
                for ip in ips.iter() {
                    out.write_all(&ip.to_be_bytes())?;
                }
            }
            SVCParam::Unknown(_, value) => {
                out.write_all(value)?;
            }
            _ => return Err(crate::SimpleDnsError::InvalidDnsPacket),
        };

        Ok(())
    }
}

impl<'a> Wire<'a> for SVCParam<'a> {
    const MINIMUM_LEN: usize = 4;

    fn len(&self) -> usize {
        // key + param len + param value len
        Self::MINIMUM_LEN
            + match self {
                SVCParam::Mandatory(keys) => keys.len() * 2,
                SVCParam::Alpn(alpns) => alpns.iter().map(|a| a.len()).sum(),
                SVCParam::NoDefaultAlpn => 0,
                SVCParam::Port(_) => 2,
                SVCParam::Ipv4Hint(ips) => ips.len() * 4,
                SVCParam::EchConfigList(list) => list.len(),
                SVCParam::Ipv6Hint(ips) => ips.len() * 16,
                SVCParam::Unknown(_, value) => value.len(),
                _ => 0,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::Plain;

    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{rdata::RData, ResourceRecord};
        // Copy of the answer from `dig crypto.cloudflare.com -t HTTPS`.
        let sample_file = std::fs::read("samples/zonefile/HTTPS.sample")?;

        let sample_rdata = match ResourceRecord::parse(
            &mut sample_file[..].into(),
            &mut Default::default(),
        )?
        .rdata
        {
            RData::HTTPS(rdata) => rdata,
            _ => unreachable!(),
        };

        let mut expected_rdata = SVCB::new(1, Name::new_unchecked(""));
        expected_rdata.set_alpn(&["http/1.1".try_into()?, "h2".try_into()?]);
        expected_rdata.set_ipv4hint(&[0xa2_9f_89_55, 0xa2_9f_8a_55]);
        expected_rdata.set_param(SVCParam::EchConfigList(
            b"\x00\x45\xfe\x0d\x00\x41\x44\x00\x20\x00\x20\x1a\xd1\x4d\x5c\xa9\x52\xda\
                \x88\x18\xae\xaf\xd7\xc6\xc8\x7d\x47\xb4\xb3\x45\x7f\x8e\x58\xbc\
                \x87\xb8\x95\xfc\xb3\xde\x1b\x34\x33\x00\x04\x00\x01\x00\x01\x00\
                \x12cloudflare-ech.com\x00\x00"
                .into(),
        ));
        expected_rdata.set_ipv6hint(&[
            0x2606_4700_0007_0000_0000_0000_a29f_8955,
            0x2606_4700_0007_0000_0000_0000_a29f_8a55,
        ]);

        assert_eq!(*sample_rdata, expected_rdata);

        assert_eq!(
            sample_rdata.get_param(1),
            Some(&SVCParam::Alpn(vec![
                "http/1.1".try_into().unwrap(),
                "h2".try_into().unwrap()
            ]))
        );
        assert_eq!(sample_rdata.get_param(3), None);

        Ok(())
    }

    #[test]
    fn parse_and_write_svcb() {
        // Test vectors are taken from Appendix D.
        // <https://www.rfc-editor.org/rfc/rfc9460.html#name-test-vectors>
        let tests: &[(&str, &[u8], SVCB<'_>)] = &[
            (
                "D.1. AliasMode",
                b"\x00\x00\x03foo\x07example\x03com\x00",
                SVCB::new(0, Name::new_unchecked("foo.example.com")),
            ),
            (
                "D.2.3. TargetName Is '.'",
                b"\x00\x01\x00",
                SVCB::new(1, Name::new_unchecked("")),
            ),
            (
                "D.2.4. Specified a Port",
                b"\x00\x10\x03foo\x07example\x03com\x00\x00\x03\x00\x02\x00\x35",
                {
                    let mut svcb = SVCB::new(16, Name::new_unchecked("foo.example.com"));
                    svcb.set_port(53);
                    svcb
                }
            ),
            (
                "D.2.6. A Generic Key and Quoted Value with a Decimal Escape",
                b"\x00\x01\x03foo\x07example\x03com\x00\x02\x9b\x00\x09hello\xd2qoo",
                {
                    let svcb = SVCB::new(1, Name::new_unchecked("foo.example.com")).with_param(SVCParam::Unknown(667, b"hello\xd2qoo"[..].into()));
                    svcb
                }
            ),
            (
                "D.2.7. Two Quoted IPv6 Hints",
                b"\x00\x01\x03foo\x07example\x03com\x00\x00\x06\x00\x20\
                    \x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\
                    \x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x53\x00\x01",
                {
                    let mut svcb = SVCB::new(1, Name::new_unchecked("foo.example.com"));
                    svcb.set_ipv6hint(&[
                        0x2001_0db8_0000_0000_0000_0000_0000_0001,
                        0x2001_0db8_0000_0000_0000_0000_0053_0001,
                    ]);
                    svcb
                },
            ),
            (
                "D.2.10. SvcParamKey Ordering Is Arbitrary in Presentation Format but Sorted in Wire Format",
                b"\x00\x10\x03foo\x07example\x03org\x00\
                    \x00\x00\x00\x04\x00\x01\x00\x04\
                    \x00\x01\x00\x09\x02h2\x05h3-19\
                    \x00\x04\x00\x04\xc0\x00\x02\x01",
                {
                    let mut svcb = SVCB::new(16, Name::new_unchecked("foo.example.org"));
                    svcb.set_alpn(&["h2".try_into().unwrap(), "h3-19".try_into().unwrap()]);
                    svcb.set_mandatory([1, 4].into_iter());
                    svcb.set_ipv4hint(&[0xc0_00_02_01]);
                    svcb
                },
            ),
        ];

        for (name, expected_bytes, svcb) in tests {
            let mut data = Vec::new();
            svcb.write_to(&mut Plain(&mut data), &Default::default())
                .unwrap();
            assert_eq!(expected_bytes, &data, "Test {name}");

            let svcb2 = SVCB::parse(&mut data[..].into(), &mut Default::default()).unwrap();
            assert_eq!(svcb, &svcb2, "Test {name}");
        }
    }

    #[test]
    fn svcb_and_https_target_is_not_compressed() {
        use crate::dns::wire::test_utils::assert_name_is_not_compressed;

        let name = Name::new_unchecked("host.example.com");
        let rdata = SVCB::new(1, name.clone()).with_param(SVCParam::Port(443));
        assert_name_is_not_compressed(&rdata, &name);

        let https = crate::rdata::HTTPS::from(rdata.clone());
        assert_name_is_not_compressed(&https, &name);
    }

    #[test]
    fn parameters_are_validated() {
        use crate::{
            dns::test_utils::{answer, assert_rejected, assert_round_trip},
            lib::Vec,
            Packet,
        };

        // A SVCB record with a root target
        let svcb = |priority: u16, params: &[(u16, &[u8])]| -> Vec<u8> {
            let mut rdata = priority.to_be_bytes().to_vec();
            rdata.push(0);
            for (key, value) in params {
                rdata.extend(key.to_be_bytes());
                rdata.extend((value.len() as u16).to_be_bytes());
                rdata.extend(*value);
            }
            answer(64, &rdata)
        };

        // mandatory=port
        assert_round_trip(&svcb(1, &[(0, &[0, 3]), (3, &[0, 80])]));

        // mandatory: empty, unordered, duplicated, listing itself or a missing key
        assert_rejected(&svcb(1, &[(0, &[])]));
        assert_rejected(&svcb(
            1,
            &[(0, &[0, 3, 0, 1]), (1, b"\x02h2"), (3, &[0, 80])],
        ));
        assert_rejected(&svcb(1, &[(0, &[0, 3, 0, 3]), (3, &[0, 80])]));
        assert_rejected(&svcb(1, &[(0, &[0, 0])]));
        assert_rejected(&svcb(1, &[(0, &[0, 3])]));
        // extra bytes
        assert_rejected(&svcb(1, &[(3, &[0, 80, 0])]));
        assert_rejected(&svcb(1, &[(1, b"\x02h2"), (2, &[0])]));
        // empty ALPN list and id
        assert_rejected(&svcb(1, &[(1, &[])]));
        assert_rejected(&svcb(1, &[(1, &[0])]));
        // empty address hints
        assert_rejected(&svcb(1, &[(4, &[])]));
        assert_rejected(&svcb(1, &[(6, &[])]));
        // no-default-alpn needs alpn
        assert_rejected(&svcb(1, &[(2, &[])]));
        assert_round_trip(&svcb(1, &[(1, b"\x02h2"), (2, &[])]));
        // invalid key
        assert_rejected(&svcb(1, &[(65535, &[])]));

        // AliasMode parameters are ignored, even malformed ones
        let alias = svcb(0, &[(3, &[0])]);
        let packet = Packet::parse(&alias).unwrap();
        assert_eq!(packet.build_bytes_vec().unwrap(), svcb(0, &[]));
    }

    #[test]
    fn compressed_target_is_rejected() {
        use crate::{
            dns::test_utils::{assert_rejected, message, record},
            lib::vec,
        };

        // Targets pointing at the owner of the record, a name and the root
        for owner in [&b"\x04host\x00"[..], b"\x00"] {
            let rdata = vec![0, 1, 0xc0, 12];
            assert_rejected(&message([&[record(owner, 64, 1, 10, &rdata)], &[], &[]]));
        }
    }

    #[test]
    fn ech_config_list_keeps_its_length_prefix() {
        use crate::{
            dns::test_utils::{answer, assert_round_trip},
            lib::{vec, Vec},
            rdata::RData,
            Packet,
        };

        // key 5 with a list of 3 octets
        let bytes = answer(64, &[0, 1, 0, 0, 5, 0, 5, 0, 3, 1, 2, 3]);
        assert_round_trip(&bytes);

        let packet = Packet::parse(&bytes).unwrap();
        let RData::SVCB(svcb) = &packet.answers[0].rdata else {
            unreachable!()
        };
        assert_eq!(
            Some(&SVCParam::EchConfigList(vec![0, 3, 1, 2, 3].into())),
            svcb.iter_params().next()
        );

        // A list with a wrong prefix, or without one, is not written
        for list in [&[][..], &[0], &[0, 4, 1, 2, 3], &[1, 2, 3]] {
            let mut data = Vec::new();
            let mut out = Plain(&mut data);
            assert!(SVCParam::EchConfigList(list.into())
                .write_to(&mut out, &Default::default())
                .is_err());
        }
    }
}
