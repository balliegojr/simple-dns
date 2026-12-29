//! Typed EDNS options, see [`EDNSOption`]

use crate::lib::{Cow, TryFrom, Vec};

use super::OPTCode;

mod client_subnet;
mod cookie;
mod extended_error;
mod report_channel;

pub use client_subnet::ClientSubnet;
pub use cookie::Cookie;
pub use extended_error::{ExtendedError, InfoCode};
pub use report_channel::ReportChannel;

const CLIENT_SUBNET: u16 = 8;
const NSID: u16 = 3;
const COOKIE: u16 = 10;
const TCP_KEEPALIVE: u16 = 11;
const PADDING: u16 = 12;
const EXTENDED_ERROR: u16 = 15;
const REPORT_CHANNEL: u16 = 18;

/// An EDNS option of an [OPT](super::OPT) record
///
/// An option is decoded from an [OPTCode] with `try_from`, which fails with
/// [`SimpleDnsError::InvalidDnsPacket`](crate::SimpleDnsError::InvalidDnsPacket) when the data is
/// not valid for its code.
///
/// ```
/// # use simple_dns::rdata::{EDNSOption, OPTCode};
/// let raw = OPTCode::from(EDNSOption::TcpKeepalive(Some(100)));
/// assert_eq!(11, raw.code);
/// assert_eq!(Ok(EDNSOption::TcpKeepalive(Some(100))), EDNSOption::try_from(raw));
/// ```
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
#[non_exhaustive]
pub enum EDNSOption<'a> {
    /// Name server identifier, [RFC 5001](https://tools.ietf.org/html/rfc5001). It is empty in a
    /// query
    Nsid(Cow<'a, [u8]>),
    /// Client subnet, [RFC 7871](https://tools.ietf.org/html/rfc7871)
    ClientSubnet(ClientSubnet),
    /// DNS cookie, [RFC 7873](https://tools.ietf.org/html/rfc7873)
    Cookie(Cookie<'a>),
    /// How long an idle TCP connection is kept open, in units of 100 milliseconds,
    /// [RFC 7828](https://tools.ietf.org/html/rfc7828). It is `None` in a query
    TcpKeepalive(Option<u16>),
    /// Padding, [RFC 7830](https://tools.ietf.org/html/rfc7830), see [`EDNSOption::padding`]
    Padding(Cow<'a, [u8]>),
    /// Extended DNS error, [RFC 8914](https://tools.ietf.org/html/rfc8914)
    ExtendedError(ExtendedError<'a>),
    /// Agent domain for error reporting, [RFC 9567](https://tools.ietf.org/html/rfc9567)
    ReportChannel(ReportChannel<'a>),
    /// An option without a variant of its own, including a client subnet of an unknown family
    Unknown(OPTCode<'a>),
}

impl EDNSOption<'_> {
    /// Creates a padding option with `length` zero octets
    pub fn padding(length: u16) -> Self {
        Self::Padding(crate::lib::vec![0; usize::from(length)].into())
    }

    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> EDNSOption<'b> {
        match self {
            Self::Nsid(data) => EDNSOption::Nsid(data.into_owned().into()),
            Self::ClientSubnet(subnet) => EDNSOption::ClientSubnet(subnet),
            Self::Cookie(cookie) => EDNSOption::Cookie(cookie.into_owned()),
            Self::TcpKeepalive(timeout) => EDNSOption::TcpKeepalive(timeout),
            Self::Padding(data) => EDNSOption::Padding(data.into_owned().into()),
            Self::ExtendedError(error) => EDNSOption::ExtendedError(error.into_owned()),
            Self::ReportChannel(channel) => EDNSOption::ReportChannel(channel.into_owned()),
            Self::Unknown(option) => EDNSOption::Unknown(option.into_owned()),
        }
    }
}

impl<'a> TryFrom<OPTCode<'a>> for EDNSOption<'a> {
    type Error = crate::SimpleDnsError;

    fn try_from(option: OPTCode<'a>) -> crate::Result<Self> {
        let data = option.data;
        Ok(match option.code {
            NSID => Self::Nsid(data),
            CLIENT_SUBNET => match ClientSubnet::decode(&data)? {
                Some(subnet) => Self::ClientSubnet(subnet),
                None => Self::Unknown(OPTCode {
                    code: CLIENT_SUBNET,
                    data,
                }),
            },
            COOKIE => Self::Cookie(Cookie::decode(data)?),
            TCP_KEEPALIVE => match *data {
                [] => Self::TcpKeepalive(None),
                [high, low] => Self::TcpKeepalive(Some(u16::from_be_bytes([high, low]))),
                _ => return Err(crate::SimpleDnsError::InvalidDnsPacket),
            },
            PADDING => Self::Padding(data),
            EXTENDED_ERROR => Self::ExtendedError(ExtendedError::decode(data)?),
            REPORT_CHANNEL => Self::ReportChannel(ReportChannel::decode(data)?),
            code => Self::Unknown(OPTCode { code, data }),
        })
    }
}

impl<'a> From<EDNSOption<'a>> for OPTCode<'a> {
    fn from(option: EDNSOption<'a>) -> Self {
        let (code, data) = match option {
            EDNSOption::Nsid(data) => (NSID, data),
            EDNSOption::ClientSubnet(subnet) => (CLIENT_SUBNET, subnet.encode().into()),
            EDNSOption::Cookie(cookie) => (COOKIE, cookie.encode().into()),
            EDNSOption::TcpKeepalive(timeout) => {
                let data = timeout.map_or_else(Vec::new, |t| t.to_be_bytes().to_vec());
                (TCP_KEEPALIVE, data.into())
            }
            EDNSOption::Padding(data) => (PADDING, data),
            EDNSOption::ExtendedError(error) => (EXTENDED_ERROR, error.encode().into()),
            EDNSOption::ReportChannel(channel) => (REPORT_CHANNEL, channel.encode().into()),
            EDNSOption::Unknown(option) => return option,
        };

        OPTCode { code, data }
    }
}

/// Returns `data` without its first `start` octets, borrowing when `data` does
fn skip(data: Cow<'_, [u8]>, start: usize) -> Cow<'_, [u8]> {
    match data {
        Cow::Borrowed(data) => Cow::Borrowed(&data[start..]),
        Cow::Owned(mut data) => {
            data.drain(..start);
            Cow::Owned(data)
        }
    }
}
