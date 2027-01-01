use super::{Name, Wire, WireParse, WireWrite, WireWriter, QCLASS, QTYPE};
use crate::{bytes_buffer::BytesBuffer, lib::TryFrom};
use crate::{ParsingOptions, WritingOptions};

/// Question represents a query in the DNS Packet
#[derive(Debug, Clone)]
pub struct Question<'a> {
    /// a [Name](`Name`)  to query for
    pub qname: Name<'a>,
    /// a [QTYPE](`QTYPE`) which specifies the type of the query.
    pub qtype: QTYPE,
    /// a [QCLASS](`QCLASS`) whire specifics the class of the query, For Example: IN
    pub qclass: QCLASS,
    /// indicates if the queries prefers a unicast response.  
    /// MDNS related, See [RFC 6762](https://tools.ietf.org/html/rfc6762#section-5.4)
    pub unicast_response: bool,
}

impl<'a> Question<'a> {
    /// Creates a new question
    pub fn new(qname: Name<'a>, qtype: QTYPE, qclass: QCLASS, unicast_response: bool) -> Self {
        Self {
            qname,
            qtype,
            qclass,
            unicast_response,
        }
    }

    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> Question<'b> {
        Question {
            qname: self.qname.into_owned(),
            qtype: self.qtype,
            qclass: self.qclass,
            unicast_response: self.unicast_response,
        }
    }
}

impl<'a> WireParse<'a> for Question<'a> {
    // Disable redundant length check.
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self> {
        let qname = Name::parse(data, options)?;

        let qtype = data.get_u16()?;
        let qclass = data.get_u16()?;

        // Outside of mDNS the top bit is part of the class
        let unicast_response = options.mdns && qclass & 0x8000 != 0;
        let qclass = if unicast_response {
            qclass & 0x7FFF
        } else {
            qclass
        };

        Ok(Self {
            qname,
            qtype: QTYPE::try_from(qtype)?,
            qclass: QCLASS::try_from(qclass)?,
            unicast_response,
        })
    }
}

impl<'a> WireWrite<'a> for Question<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        self.qname.write_to(out, options)?;
        let qclass: u16 = match self.unicast_response && options.mdns {
            true => Into::<u16>::into(self.qclass) | 0x8000,
            false => self.qclass.into(),
        };

        out.write_all(&Into::<u16>::into(self.qtype).to_be_bytes())?;
        out.write_all(&qclass.to_be_bytes())?;

        Ok(())
    }
}

impl<'a> Wire<'a> for Question<'a> {
    const MINIMUM_LEN: usize = 4;

    fn len(&self) -> usize {
        self.qname.len() + Self::MINIMUM_LEN
    }
}

#[cfg(test)]
mod tests {
    use crate::dns::Plain;
    use crate::{lib::Vec, Packet, CLASS, TYPE};

    use super::*;

    #[test]
    fn parse_question() {
        let mut bytes = BytesBuffer::new(b"\x00\x00\x04_srv\x04_udp\x05local\x00\x00\x10\x00\x01");
        bytes.advance(2).unwrap();
        let question = Question::parse(&mut bytes, &mut Default::default());

        assert!(question.is_ok());
        let question = question.unwrap();

        assert_eq!(QCLASS::CLASS(CLASS::IN), question.qclass);
        assert_eq!(QTYPE::TYPE(TYPE::TXT), question.qtype);
        assert!(!question.unicast_response);
    }

    #[test]
    fn append_to_vec() {
        let question = Question::new(
            "_srv._udp.local".try_into().unwrap(),
            TYPE::TXT.into(),
            CLASS::IN.into(),
            false,
        );
        let mut bytes = Vec::new();
        question
            .write_to(&mut Plain(&mut bytes), &Default::default())
            .unwrap();

        assert_eq!(b"\x04_srv\x04_udp\x05local\x00\x00\x10\x00\x01", &bytes[..]);
        assert_eq!(bytes.len(), question.len());
    }

    #[test]
    fn unicast_response() {
        let mut bytes = Vec::new();
        Question::new(
            "x.local".try_into().unwrap(),
            TYPE::TXT.into(),
            CLASS::IN.into(),
            true,
        )
        .write_to(
            &mut Plain(&mut bytes),
            &WritingOptions::default().mdns(true),
        )
        .unwrap();
        let parsed = Question::parse(
            &mut BytesBuffer::new(&bytes),
            &mut ParsingOptions::default().mdns(true),
        )
        .unwrap();

        assert!(parsed.unicast_response);
    }

    #[test]
    fn unknown_qtype_round_trips() {
        let qtype = QTYPE::try_from(65280).unwrap();
        assert_eq!(qtype, QTYPE::TYPE(TYPE::Unknown(65280)));
        assert_eq!(u16::from(qtype), 65280);

        let mut packet = Packet::new_query(1);
        packet.questions.push(Question::new(
            "mail.example.com".try_into().unwrap(),
            qtype,
            CLASS::IN.into(),
            false,
        ));

        let bytes = packet.build_bytes_vec().unwrap();
        assert_eq!(Packet::parse(&bytes).unwrap().questions[0].qtype, qtype);
    }
}
