use crate::lib::{Cow, Vec};

const CLIENT_LEN: usize = 8;

/// A DNS cookie, [RFC 7873](https://tools.ietf.org/html/rfc7873)
///
/// Server cookies are opaque here, this crate does not create or verify them.
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct Cookie<'a> {
    client: [u8; CLIENT_LEN],
    server: Option<Cow<'a, [u8]>>,
}

impl<'a> Cookie<'a> {
    /// Creates a cookie. Fails with
    /// [`SimpleDnsError::AttemptedInvalidOperation`](crate::SimpleDnsError::AttemptedInvalidOperation)
    /// unless the server cookie has from 8 to 32 octets
    pub fn new(client: [u8; CLIENT_LEN], server: Option<Cow<'a, [u8]>>) -> crate::Result<Self> {
        if server
            .as_ref()
            .is_some_and(|server| !(8..=32).contains(&server.len()))
        {
            return Err(crate::SimpleDnsError::AttemptedInvalidOperation);
        }

        Ok(Self { client, server })
    }

    /// The client cookie
    pub fn client(&self) -> &[u8; CLIENT_LEN] {
        &self.client
    }

    /// The server cookie, if present
    pub fn server(&self) -> Option<&[u8]> {
        self.server.as_deref()
    }

    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> Cookie<'b> {
        Cookie {
            client: self.client,
            server: self.server.map(|server| server.into_owned().into()),
        }
    }

    pub(super) fn decode(data: Cow<'a, [u8]>) -> crate::Result<Self> {
        let client = data
            .get(..CLIENT_LEN)
            .ok_or(crate::SimpleDnsError::InvalidDnsPacket)?
            .try_into()?;
        let server = (data.len() > CLIENT_LEN).then(|| super::skip(data, CLIENT_LEN));

        Self::new(client, server).map_err(|_| crate::SimpleDnsError::InvalidDnsPacket)
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut data = self.client.to_vec();
        data.extend_from_slice(self.server().unwrap_or_default());
        data
    }
}
