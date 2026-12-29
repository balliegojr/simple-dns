use crate::lib::{Cow, Vec};

/// The INFO-CODE of an [ExtendedError], [RFC 8914](https://tools.ietf.org/html/rfc8914#section-4)
///
/// Two values are the same code when they convert to the same `u16`, so `Unknown` should only be
/// used for codes without a variant of their own, which `From<u16>` takes care of.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
#[non_exhaustive]
pub enum InfoCode {
    /// Other (0)
    Other,
    /// Unsupported DNSKEY algorithm (1)
    UnsupportedDnskeyAlgorithm,
    /// Unsupported DS digest type (2)
    UnsupportedDsDigestType,
    /// Stale answer (3)
    StaleAnswer,
    /// Forged answer (4)
    ForgedAnswer,
    /// DNSSEC indeterminate (5)
    DnssecIndeterminate,
    /// DNSSEC bogus (6)
    DnssecBogus,
    /// Signature expired (7)
    SignatureExpired,
    /// Signature not yet valid (8)
    SignatureNotYetValid,
    /// DNSKEY missing (9)
    DnskeyMissing,
    /// RRSIGs missing (10)
    RrsigsMissing,
    /// No zone key bit set (11)
    NoZoneKeyBitSet,
    /// NSEC missing (12)
    NsecMissing,
    /// Cached error (13)
    CachedError,
    /// Not ready (14)
    NotReady,
    /// Blocked (15)
    Blocked,
    /// Censored (16)
    Censored,
    /// Filtered (17)
    Filtered,
    /// Prohibited (18)
    Prohibited,
    /// Stale NXDOMAIN answer (19)
    StaleNxdomainAnswer,
    /// Not authoritative (20)
    NotAuthoritative,
    /// Not supported (21)
    NotSupported,
    /// No reachable authority (22)
    NoReachableAuthority,
    /// Network error (23)
    NetworkError,
    /// Invalid data (24)
    InvalidData,
    /// A code without a variant of its own
    Unknown(u16),
}

impl From<u16> for InfoCode {
    fn from(code: u16) -> Self {
        match code {
            0 => Self::Other,
            1 => Self::UnsupportedDnskeyAlgorithm,
            2 => Self::UnsupportedDsDigestType,
            3 => Self::StaleAnswer,
            4 => Self::ForgedAnswer,
            5 => Self::DnssecIndeterminate,
            6 => Self::DnssecBogus,
            7 => Self::SignatureExpired,
            8 => Self::SignatureNotYetValid,
            9 => Self::DnskeyMissing,
            10 => Self::RrsigsMissing,
            11 => Self::NoZoneKeyBitSet,
            12 => Self::NsecMissing,
            13 => Self::CachedError,
            14 => Self::NotReady,
            15 => Self::Blocked,
            16 => Self::Censored,
            17 => Self::Filtered,
            18 => Self::Prohibited,
            19 => Self::StaleNxdomainAnswer,
            20 => Self::NotAuthoritative,
            21 => Self::NotSupported,
            22 => Self::NoReachableAuthority,
            23 => Self::NetworkError,
            24 => Self::InvalidData,
            code => Self::Unknown(code),
        }
    }
}

impl From<InfoCode> for u16 {
    fn from(code: InfoCode) -> Self {
        match code {
            InfoCode::Other => 0,
            InfoCode::UnsupportedDnskeyAlgorithm => 1,
            InfoCode::UnsupportedDsDigestType => 2,
            InfoCode::StaleAnswer => 3,
            InfoCode::ForgedAnswer => 4,
            InfoCode::DnssecIndeterminate => 5,
            InfoCode::DnssecBogus => 6,
            InfoCode::SignatureExpired => 7,
            InfoCode::SignatureNotYetValid => 8,
            InfoCode::DnskeyMissing => 9,
            InfoCode::RrsigsMissing => 10,
            InfoCode::NoZoneKeyBitSet => 11,
            InfoCode::NsecMissing => 12,
            InfoCode::CachedError => 13,
            InfoCode::NotReady => 14,
            InfoCode::Blocked => 15,
            InfoCode::Censored => 16,
            InfoCode::Filtered => 17,
            InfoCode::Prohibited => 18,
            InfoCode::StaleNxdomainAnswer => 19,
            InfoCode::NotAuthoritative => 20,
            InfoCode::NotSupported => 21,
            InfoCode::NoReachableAuthority => 22,
            InfoCode::NetworkError => 23,
            InfoCode::InvalidData => 24,
            InfoCode::Unknown(code) => code,
        }
    }
}

/// An extended DNS error, [RFC 8914](https://tools.ietf.org/html/rfc8914). A message may have
/// several
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct ExtendedError<'a> {
    info_code: InfoCode,
    extra_text: Cow<'a, str>,
}

impl<'a> ExtendedError<'a> {
    /// Creates an extended error. NUL characters at the end of `extra_text` are removed
    ///
    /// Fails with
    /// [`SimpleDnsError::AttemptedInvalidOperation`](crate::SimpleDnsError::AttemptedInvalidOperation)
    /// if the text starts with a byte order mark, which
    /// [RFC 5198](https://tools.ietf.org/html/rfc5198) forbids
    pub fn new(info_code: InfoCode, mut extra_text: Cow<'a, str>) -> crate::Result<Self> {
        if extra_text.starts_with('\u{feff}') {
            return Err(crate::SimpleDnsError::AttemptedInvalidOperation);
        }

        let length = extra_text.trim_end_matches('\0').len();
        match &mut extra_text {
            Cow::Borrowed(text) => *text = &text[..length],
            Cow::Owned(text) => text.truncate(length),
        }

        Ok(Self {
            info_code,
            extra_text,
        })
    }

    /// The error code
    pub fn info_code(&self) -> InfoCode {
        self.info_code
    }

    /// Additional text for humans, which may be empty
    pub fn extra_text(&self) -> &str {
        &self.extra_text
    }

    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> ExtendedError<'b> {
        ExtendedError {
            info_code: self.info_code,
            extra_text: self.extra_text.into_owned().into(),
        }
    }

    pub(super) fn decode(data: Cow<'a, [u8]>) -> crate::Result<Self> {
        let &[high, low, ..] = &*data else {
            return Err(crate::SimpleDnsError::InvalidDnsPacket);
        };

        let text = match super::skip(data, 2) {
            Cow::Borrowed(text) => core::str::from_utf8(text).ok().map(Cow::Borrowed),
            Cow::Owned(text) => crate::lib::String::from_utf8(text).ok().map(Cow::Owned),
        };

        text.and_then(|text| Self::new(u16::from_be_bytes([high, low]).into(), text).ok())
            .ok_or(crate::SimpleDnsError::InvalidDnsPacket)
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut data = u16::from(self.info_code).to_be_bytes().to_vec();
        data.extend_from_slice(self.extra_text.as_bytes());
        data
    }
}
