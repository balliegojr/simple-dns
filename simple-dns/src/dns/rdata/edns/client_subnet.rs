use crate::lib::{Ipv4Addr, Ipv6Addr, Vec};
use core::net::IpAddr;

const FAMILY_NONE: u16 = 0;
const FAMILY_IPV4: u16 = 1;
const FAMILY_IPV6: u16 = 2;

/// The network a query comes from, [RFC 7871](https://tools.ietf.org/html/rfc7871)
///
/// The bits of the address after the source prefix are always zero.
///
/// ```
/// # use simple_dns::rdata::ClientSubnet;
/// let subnet = ClientSubnet::new("192.0.2.77".parse().unwrap(), 24, 0).unwrap();
/// assert_eq!(Some("192.0.2.0".parse().unwrap()), subnet.address());
/// ```
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct ClientSubnet {
    address: Option<IpAddr>,
    source_prefix_length: u8,
    scope_prefix_length: u8,
}

impl ClientSubnet {
    /// Creates a client subnet, clearing the bits of `address` after the source prefix
    ///
    /// Fails with
    /// [`SimpleDnsError::AttemptedInvalidOperation`](crate::SimpleDnsError::AttemptedInvalidOperation)
    /// if a prefix is longer than the address
    pub fn new(
        address: IpAddr,
        source_prefix_length: u8,
        scope_prefix_length: u8,
    ) -> crate::Result<Self> {
        let max_length = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if source_prefix_length > max_length || scope_prefix_length > max_length {
            return Err(crate::SimpleDnsError::AttemptedInvalidOperation);
        }

        // A shift by the whole width overflows, which means there are no bits to keep
        let address = match address {
            IpAddr::V4(address) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(source_prefix_length))
                    .unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask))
            }
            IpAddr::V6(address) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(source_prefix_length))
                    .unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask))
            }
        };

        Ok(Self {
            address: Some(address),
            source_prefix_length,
            scope_prefix_length,
        })
    }

    /// Creates a client subnet of family 0, which has no address
    pub fn unspecified() -> Self {
        Self {
            address: None,
            source_prefix_length: 0,
            scope_prefix_length: 0,
        }
    }

    /// The address of the network, `None` for family 0
    pub fn address(&self) -> Option<IpAddr> {
        self.address
    }

    /// How many bits of the address were sent by the client
    pub fn source_prefix_length(&self) -> u8 {
        self.source_prefix_length
    }

    /// How many bits of the address the answer applies to, zero in a query
    pub fn scope_prefix_length(&self) -> u8 {
        self.scope_prefix_length
    }

    /// Returns `None` for a family that is not known
    pub(super) fn decode(data: &[u8]) -> crate::Result<Option<Self>> {
        let &[family_high, family_low, source, scope, ref address @ ..] = data else {
            return Err(crate::SimpleDnsError::InvalidDnsPacket);
        };

        let ip = match u16::from_be_bytes([family_high, family_low]) {
            FAMILY_NONE => {
                return if source == 0 && scope == 0 && address.is_empty() {
                    Ok(Some(Self::unspecified()))
                } else {
                    Err(crate::SimpleDnsError::InvalidDnsPacket)
                };
            }
            FAMILY_IPV4 => IpAddr::V4(Ipv4Addr::from(padded::<4>(address)?)),
            FAMILY_IPV6 => IpAddr::V6(Ipv6Addr::from(padded::<16>(address)?)),
            _ => return Ok(None),
        };

        let subnet =
            Self::new(ip, source, scope).map_err(|_| crate::SimpleDnsError::InvalidDnsPacket)?;

        // The address has just the octets of the source prefix, and no bit set after it
        if address.len() != usize::from(source).div_ceil(8) || subnet.address != Some(ip) {
            return Err(crate::SimpleDnsError::InvalidDnsPacket);
        }

        Ok(Some(subnet))
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let length = usize::from(self.source_prefix_length).div_ceil(8);
        let (family, address) = match self.address {
            None => (FAMILY_NONE, Vec::new()),
            Some(IpAddr::V4(address)) => (FAMILY_IPV4, address.octets()[..length].to_vec()),
            Some(IpAddr::V6(address)) => (FAMILY_IPV6, address.octets()[..length].to_vec()),
        };

        let mut data = family.to_be_bytes().to_vec();
        data.push(self.source_prefix_length);
        data.push(self.scope_prefix_length);
        data.extend_from_slice(&address);
        data
    }
}

/// Completes an address prefix with zeros
fn padded<const N: usize>(prefix: &[u8]) -> crate::Result<[u8; N]> {
    let mut address = [0; N];
    address
        .get_mut(..prefix.len())
        .ok_or(crate::SimpleDnsError::InvalidDnsPacket)?
        .copy_from_slice(prefix);
    Ok(address)
}
