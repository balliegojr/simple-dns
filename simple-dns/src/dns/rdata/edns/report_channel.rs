use crate::{
    bytes_buffer::BytesBuffer,
    dns::{Label, Wire, WireParse},
    lib::{format, Cow, Vec},
    Name, ParsingOptions, QTYPE,
};

use super::InfoCode;

/// The agent domain errors are reported to, [RFC 9567](https://tools.ietf.org/html/rfc9567)
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct ReportChannel<'a> {
    agent_domain: Name<'a>,
}

impl<'a> ReportChannel<'a> {
    /// Creates a report channel. Fails with
    /// [`SimpleDnsError::InvalidServiceName`](crate::SimpleDnsError::InvalidServiceName) if the
    /// name or one of its labels is too long
    pub fn new(agent_domain: Name<'a>) -> crate::Result<Self> {
        check_length(&agent_domain)?;
        Ok(Self { agent_domain })
    }

    /// The agent domain
    pub fn agent_domain(&self) -> &Name<'a> {
        &self.agent_domain
    }

    /// Builds the name of the query that reports an error, as in
    /// [RFC 9567 section 6.1.1](https://tools.ietf.org/html/rfc9567#section-6.1.1):
    /// `_er.<qtype>.<qname>.<info code>._er.<agent domain>`
    ///
    /// Fails if the agent domain is the root, which can not receive reports, or if the name would
    /// be too long
    ///
    /// ```
    /// # use simple_dns::{rdata::{InfoCode, ReportChannel}, Name, TYPE};
    /// let channel = ReportChannel::new(Name::new_unchecked("agent.example")).unwrap();
    /// let qname = Name::new_unchecked("broken.test");
    /// let name = channel
    ///     .report_name(&qname, TYPE::A.into(), InfoCode::SignatureExpired)
    ///     .unwrap();
    /// assert_eq!("_er.1.broken.test.7._er.agent.example", name.to_string());
    /// ```
    pub fn report_name(
        &self,
        qname: &Name<'a>,
        qtype: QTYPE,
        info_code: InfoCode,
    ) -> crate::Result<Name<'a>> {
        if self.agent_domain.get_labels().is_empty() {
            return Err(crate::SimpleDnsError::InvalidServiceName);
        }

        let marker = Label::new_unchecked(&b"_er"[..]);
        let number = |value: u16| Label::new_unchecked(format!("{value}").into_bytes());

        let mut labels = crate::lib::vec![marker.clone(), number(qtype.into())];
        labels.extend_from_slice(qname.get_labels());
        labels.push(number(info_code.into()));
        labels.push(marker);
        labels.extend_from_slice(self.agent_domain.get_labels());

        let name = Name::new_with_labels(&labels);
        check_length(&name)?;
        Ok(name)
    }

    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> ReportChannel<'b> {
        ReportChannel {
            agent_domain: self.agent_domain.into_owned(),
        }
    }

    pub(super) fn decode(data: Cow<'a, [u8]>) -> crate::Result<Self> {
        match data {
            Cow::Borrowed(data) => parse_name(data),
            Cow::Owned(data) => parse_name(&data).map(ReportChannel::into_owned),
        }
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut data = Vec::new();
        for label in self.agent_domain.as_bytes() {
            // The length was checked by `new`
            data.push(label.len() as u8);
            data.extend_from_slice(label);
        }
        data.push(0);
        data
    }
}

/// Parses data which holds one uncompressed name and nothing else
fn parse_name(data: &[u8]) -> crate::Result<ReportChannel<'_>> {
    let mut buffer = BytesBuffer::new(data);
    let mut options = ParsingOptions::default().prevent_compression();
    let agent_domain = Name::parse(&mut buffer, &mut options)
        .map_err(|_| crate::SimpleDnsError::InvalidDnsPacket)?;

    if buffer.has_remaining() {
        return Err(crate::SimpleDnsError::InvalidDnsPacket);
    }

    Ok(ReportChannel { agent_domain })
}

fn check_length(name: &Name) -> crate::Result<()> {
    if name.len() > crate::dns::MAX_NAME_LENGTH
        || name
            .as_bytes()
            .any(|label| label.len() > crate::dns::MAX_LABEL_LENGTH)
    {
        return Err(crate::SimpleDnsError::InvalidServiceName);
    }

    Ok(())
}
