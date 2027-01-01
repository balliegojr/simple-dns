use super::{dso, Compressed, Plain, WireWriter};
use super::{Header, PacketFlag, Question, ResourceRecord, WireParse, WireWrite, OPCODE};
use crate::{
    bytes_buffer::BytesBuffer,
    lib::{Seek, Vec, Write},
    rdata::OPT,
    RCODE,
};
use crate::{ParsingOptions, WritingOptions};

/// Represents a DNS message packet
///
/// When working with EDNS packets, use [Packet::opt] and [Packet::opt_mut] to add or access [OPT] packet information
#[derive(Debug, Clone)]
pub struct Packet<'a> {
    /// Packet header
    header: Header<'a>,
    /// Questions section
    pub questions: Vec<Question<'a>>,
    /// Answers section
    pub answers: Vec<ResourceRecord<'a>>,
    /// Name servers section
    pub name_servers: Vec<ResourceRecord<'a>>,
    /// Aditional records section.  
    /// DO NOT use this field to add OPT record, use [`Packet::opt_mut`] instead
    pub additional_records: Vec<ResourceRecord<'a>>,
    /// TLVs of a DNS Stateful Operations message, the first one is the primary TLV.  
    /// Only written for packets with [OPCODE::DSO], for which the other sections and the OPT
    /// record are not written, see [dso]
    pub dso_tlvs: Vec<dso::Tlv<'a>>,
}

impl<'a> Packet<'a> {
    /// Creates a new empty packet with a query header
    pub fn new_query(id: u16) -> Self {
        Self {
            header: Header::new_query(id),
            questions: Vec::new(),
            answers: Vec::new(),
            name_servers: Vec::new(),
            additional_records: Vec::new(),
            dso_tlvs: Vec::new(),
        }
    }

    /// Creates a new empty packet with a reply header
    pub fn new_reply(id: u16) -> Self {
        Self {
            header: Header::new_reply(id, OPCODE::StandardQuery),
            questions: Vec::new(),
            answers: Vec::new(),
            name_servers: Vec::new(),
            additional_records: Vec::new(),
            dso_tlvs: Vec::new(),
        }
    }

    /// Get packet id
    pub fn id(&self) -> u16 {
        self.header.id
    }

    /// Set packet id
    pub fn set_id(&mut self, id: u16) {
        self.header.id = id;
    }

    /// Set flags in the packet
    pub fn set_flags(&mut self, flags: PacketFlag) {
        self.header.set_flags(flags);
    }

    /// Remove flags present in the packet
    pub fn remove_flags(&mut self, flags: PacketFlag) {
        self.header.remove_flags(flags)
    }

    /// Check if the packet has flags set
    pub fn has_flags(&self, flags: PacketFlag) -> bool {
        self.header.has_flags(flags)
    }

    /// Get this packet [RCODE] information
    pub fn rcode(&self) -> RCODE {
        self.header.response_code
    }

    /// Get a mutable reference for  this packet [RCODE] information
    /// Warning, if the [RCODE] value is greater than 15 (4 bits), you MUST provide an [OPT]
    /// resource record through the [Packet::opt_mut] function
    pub fn rcode_mut(&mut self) -> &mut RCODE {
        &mut self.header.response_code
    }

    /// Get this packet [OPCODE] information
    pub fn opcode(&self) -> OPCODE {
        self.header.opcode
    }

    /// Get a mutable reference for this packet [OPCODE] information
    pub fn opcode_mut(&mut self) -> &mut OPCODE {
        &mut self.header.opcode
    }

    /// Get the [OPT] resource record for this packet, if present
    pub fn opt(&self) -> Option<&OPT<'a>> {
        self.header.opt.as_ref()
    }

    /// Get a mutable reference for this packet [OPT] resource record.  
    pub fn opt_mut(&mut self) -> &mut Option<OPT<'a>> {
        &mut self.header.opt
    }

    /// Changes this packet into a reply packet by replacing its header
    pub fn into_reply(mut self) -> Self {
        // RFC 1035 section 4.1.1 and RFC 4035 section 3.2.2
        let flags =
            self.header.z_flags & (PacketFlag::RECURSION_DESIRED | PacketFlag::CHECKING_DISABLED);

        self.header = Header::new_reply(self.header.id, self.header.opcode);
        self.header.set_flags(flags);
        self
    }

    /// Parses a packet from a slice of bytes
    ///
    /// The packet is read as DNS, use [`Packet::parse_with`] for mDNS. A query with more than one
    /// question fails with [`SimpleDnsError::TooManyQuestions`](crate::SimpleDnsError::TooManyQuestions).
    ///
    /// Fails with [`SimpleDnsError::NameDecodeLimitExceeded`] when the names follow more than 4
    /// compression pointers per byte of the packet, counted across all names. Labels are not
    /// counted.
    ///
    /// Fails with [`SimpleDnsError::InvalidDnsPacket`] when a name follows more than 3 pointers in
    /// a row or more than 128 in total, see [`Name`](crate::Name#compression-pointers).
    ///
    /// [`SimpleDnsError::NameDecodeLimitExceeded`]: crate::SimpleDnsError::NameDecodeLimitExceeded
    /// [`SimpleDnsError::InvalidDnsPacket`]: crate::SimpleDnsError::InvalidDnsPacket
    pub fn parse(data: &'a [u8]) -> crate::Result<Self> {
        Self::parse_with(
            data,
            ParsingOptions::default().with_derived_budget(data.len()),
        )
    }

    /// Parses a packet according to `options`
    ///
    /// The pointer budget is used as given: the default is [`u32::MAX`], while [`Packet::parse`]
    /// limits it to 4 pointers per byte of the packet. Fails with
    /// [`SimpleDnsError::NameDecodeLimitExceeded`] when the names need more. Labels are not
    /// counted, and the per name limits of [`Packet::parse`] apply too.
    ///
    /// [`SimpleDnsError::NameDecodeLimitExceeded`]: crate::SimpleDnsError::NameDecodeLimitExceeded
    pub fn parse_with(data: &'a [u8], mut options: ParsingOptions) -> crate::Result<Self> {
        let options = &mut options;
        let mut data = BytesBuffer::new(data);
        let mut header = Header::parse(&mut data, options)?;

        if header.opcode == OPCODE::DSO {
            return Self::parse_dso(data, header);
        }

        // RFC 9619, mDNS allows several questions
        if !options.mdns && header.opcode == OPCODE::StandardQuery && header.questions > 1 {
            return Err(crate::SimpleDnsError::TooManyQuestions);
        }

        let questions = Self::parse_section(&mut data, header.questions, options)?;
        let answers = Self::parse_section(&mut data, header.answers, options)?;
        let name_servers = Self::parse_section(&mut data, header.name_servers, options)?;
        let mut additional_records: Vec<ResourceRecord> =
            Self::parse_section(&mut data, header.additional_records, options)?;

        // RFC 6891 section 6.1.1: at most one OPT record, in the additional section, owned by
        // the root
        let is_opt = |rr: &&ResourceRecord| rr.rdata.type_code() == crate::TYPE::OPT;
        if answers.iter().chain(&name_servers).any(|rr| is_opt(&rr))
            || additional_records.iter().filter(is_opt).count() > 1
            || additional_records
                .iter()
                .filter(is_opt)
                .any(|rr| !rr.name.get_labels().is_empty())
        {
            return Err(crate::SimpleDnsError::InvalidDnsPacket);
        }

        header.extract_info_from_opt_rr(
            additional_records
                .iter()
                .position(|rr| rr.rdata.type_code() == crate::TYPE::OPT)
                .map(|i| additional_records.remove(i)),
        );

        Ok(Self {
            header,
            questions,
            answers,
            name_servers,
            additional_records,
            dso_tlvs: Default::default(),
        })
    }

    fn parse_dso(mut data: BytesBuffer<'a>, header: Header<'a>) -> crate::Result<Self> {
        if header.questions != 0
            || header.answers != 0
            || header.name_servers != 0
            || header.additional_records != 0
        {
            return Err(crate::SimpleDnsError::InvalidDnsPacket);
        }

        // RFC 8490 section 5.4: the counts are zero and the TLVs take the rest of the message
        let mut dso_tlvs = Vec::new();
        while data.has_remaining() {
            dso_tlvs.push(dso::Tlv::parse(&mut data)?);
        }

        Ok(Self {
            header,
            questions: Default::default(),
            answers: Default::default(),
            name_servers: Default::default(),
            additional_records: Default::default(),
            dso_tlvs,
        })
    }

    fn parse_section<T: WireParse<'a>>(
        data: &mut BytesBuffer<'a>,
        items_count: u16,
        options: &mut ParsingOptions,
    ) -> crate::Result<Vec<T>> {
        // Prevents unnecessary memory allocation for poorly formated or empty packets trying to
        // trigger OOM with count = u16::MAX
        const ITEMS_INITIAL_CAPACITY: usize = 30;
        let mut section_items =
            Vec::with_capacity(ITEMS_INITIAL_CAPACITY.min(items_count as usize));

        for _ in 0..items_count {
            section_items.push(T::parse(data, options)?);
        }

        Ok(section_items)
    }

    /// Creates a new [Vec`<u8>`](`Vec<T>`) and write the contents of this package in wire format
    ///
    /// This call will allocate a `Vec<u8>` of 900 bytes, which is enough for a jumbo UDP packet
    pub fn build_bytes_vec(&self) -> crate::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(900);
        self.write_to(&mut out)?;

        Ok(out)
    }

    /// Creates a new [Vec`<u8>`](`Vec<T>`) and write the contents of this package in wire format
    /// according to `options`
    ///
    /// This call will allocate a `Vec<u8>` of 900 bytes, which is enough for a jumbo UDP packet
    pub fn build_bytes_vec_with(&self, options: WritingOptions) -> crate::Result<Vec<u8>> {
        let mut out = crate::lib::Cursor::new(Vec::with_capacity(900));
        self.write_to_with(&mut out, options)?;

        Ok(out.into_inner())
    }

    /// Creates a new [Vec`<u8>`](`Vec<T>`) and write the contents of this package in wire format
    /// with compression enabled
    ///
    /// This call will allocate a `Vec<u8>` of 900 bytes, which is enough for a jumbo UDP packet
    ///
    /// This call is an alias to `Packet::build_bytes_vec(WritingOptions::new().compression(true))`
    pub fn build_bytes_vec_compressed(&self) -> crate::Result<Vec<u8>> {
        self.build_bytes_vec_with(WritingOptions::new().compression(true))
    }

    /// Write the contents of this package in wire format into the provided writer
    pub fn write_to<T: Write>(&self, out: &mut T) -> crate::Result<()> {
        self.write_sections(&mut Plain(out), &WritingOptions::default())
    }

    /// Write the contents of this package in wire format into the provided writer, according to
    /// `options`
    ///
    /// When compression is enabled, the packet must start at position zero of the writer. Names
    /// are only compressed against byte-identical names. Names that are equal under DNS
    /// case-insensitive comparison but differ in casing (`Foo.local` and `foo.local`) are written
    /// in full, so the casing of every name is preserved when the packet is parsed again.
    pub fn write_to_with<T: Write + Seek>(
        &self,
        out: &mut T,
        options: WritingOptions,
    ) -> crate::Result<()> {
        if options.compression {
            self.write_sections(&mut Compressed::new(out), &options)
        } else {
            self.write_sections(&mut Plain(out), &options)
        }
    }

    /// Write the contents of this package in wire format with enabled compression into the provided writer
    ///
    /// This call is an alias to `Packet::write_to_with(out, WritingOptions::default().compression(true))`
    pub fn write_compressed_to<T: Write + Seek>(&self, out: &mut T) -> crate::Result<()> {
        self.write_to_with(out, WritingOptions::default().compression(true))
    }

    fn write_sections<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        // Without an OPT record there are only the 4 bits of the header for the RCODE, and 12
        // bits with one. A DSO message never has an OPT record
        let max_rcode = if self.header.opt.is_some() && self.header.opcode != OPCODE::DSO {
            0x0FFF
        } else {
            0x000F
        };
        if u16::from(self.header.response_code) > max_rcode {
            return Err(crate::SimpleDnsError::AttemptedInvalidOperation);
        }

        // The header has 4 bits for the OPCODE
        if u16::from(self.header.opcode) > 0x000F {
            return Err(crate::SimpleDnsError::AttemptedInvalidOperation);
        }

        self.write_header(out, options)?;

        // Only the TLVs of a DSO message are written, its other sections and OPT are ignored.
        // The TLVs are ignored in any other message
        if self.header.opcode == OPCODE::DSO {
            for tlv in &self.dso_tlvs {
                tlv.write_to(out)?;
            }

            out.flush()?;
            return Ok(());
        }

        for e in &self.questions {
            e.write_to(out, options)?;
        }
        for e in &self.answers {
            e.write_to(out, options)?;
        }
        for e in &self.name_servers {
            e.write_to(out, options)?;
        }

        // The OPT record is built on the fly and its name is the root, nothing to compress
        if let Some(rr) = self.header.opt_rr() {
            rr.write_to(&mut Plain(out), options)?;
        }

        for e in &self.additional_records {
            e.write_to(out, options)?;
        }

        out.flush()?;
        Ok(())
    }

    fn write_header<T: Write>(&self, out: &mut T, options: &WritingOptions) -> crate::Result<()> {
        let count = |len: usize| {
            u16::try_from(len).map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)
        };

        // RFC 8490 section 5.4, the counts of a DSO message are zero
        if self.header.opcode == OPCODE::DSO {
            return self.header.write_to(out, 0, 0, 0, 0, options);
        }

        self.header.write_to(
            out,
            count(self.questions.len())?,
            count(self.answers.len())?,
            count(self.name_servers.len())?,
            count(self.additional_records.len() + usize::from(self.header.opt.is_some()))?,
            options,
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        dns::{CLASS, TYPE},
        lib::ToString,
        SimpleDnsError,
    };

    use super::*;

    #[test]
    fn plain_bounded_packet_writer_returns_errors_when_full() {
        bounded_packet_writer_returns_errors_when_full(false);
    }

    #[test]
    fn compressed_bounded_packet_writer_returns_errors_when_full() {
        bounded_packet_writer_returns_errors_when_full(true);
    }

    fn bounded_packet_writer_returns_errors_when_full(compressed: bool) {
        use crate::lib::{vec, Cursor};

        let mut packet = Packet::new_query(17);
        for name in ["_srv._udp.local", "_other._udp.local"] {
            packet.questions.push(Question::new(
                name.try_into().unwrap(),
                TYPE::TXT.into(),
                CLASS::IN.into(),
                false,
            ));
        }

        let expected = if compressed {
            packet
                .build_bytes_vec_with(WritingOptions::default().compression(true))
                .unwrap()
        } else {
            packet.build_bytes_vec().unwrap()
        };
        for capacity in [0, 12, expected.len() - 1, expected.len()] {
            let mut output = vec![0xa5; capacity];
            let result = if compressed {
                packet.write_to_with(
                    &mut Cursor::new(&mut output[..]),
                    WritingOptions::default().compression(true),
                )
            } else {
                packet.write_to(&mut output.as_mut_slice())
            };
            if capacity < expected.len() {
                assert!(matches!(result, Err(SimpleDnsError::FailedToWrite)));
                assert_eq!(output, expected[..capacity]);
            } else {
                result.unwrap();
                assert_eq!(output, expected);
                let parsed =
                    Packet::parse_with(&output, ParsingOptions::default().mdns(true)).unwrap();
                assert_eq!(parsed.questions.len(), packet.questions.len());
                for (actual, expected) in parsed.questions.iter().zip(&packet.questions) {
                    assert_eq!(actual.qname, expected.qname);
                    assert_eq!(actual.qtype, expected.qtype);
                    assert_eq!(actual.qclass, expected.qclass);
                    assert_eq!(actual.unicast_response, expected.unicast_response);
                }
            }
        }
    }

    #[test]
    fn parse_without_data_should_not_panic() {
        assert!(matches!(
            Packet::parse(&[]),
            Err(SimpleDnsError::InsufficientData)
        ));
    }

    #[test]
    fn build_query_correct() {
        let mut query = Packet::new_query(1);
        query.questions.push(Question::new(
            "_srv._udp.local".try_into().unwrap(),
            TYPE::TXT.into(),
            CLASS::IN.into(),
            false,
        ));
        query.questions.push(Question::new(
            "_srv2._udp.local".try_into().unwrap(),
            TYPE::TXT.into(),
            CLASS::IN.into(),
            false,
        ));

        let query = query.build_bytes_vec().unwrap();

        let parsed = Packet::parse_with(&query, ParsingOptions::default().mdns(true));
        assert!(parsed.is_ok());

        let parsed = parsed.unwrap();
        assert_eq!(2, parsed.questions.len());
        assert_eq!("_srv._udp.local", parsed.questions[0].qname.to_string());
        assert_eq!("_srv2._udp.local", parsed.questions[1].qname.to_string());
    }

    #[test]
    fn rcode_above_15_requires_opt() {
        let mut packet = Packet::new_reply(0);
        *packet.rcode_mut() = crate::RCODE::BADVERS;
        assert!(packet.build_bytes_vec().is_err());
    }

    #[test]
    fn opcode_above_15_is_not_truncated() {
        use crate::OPCODE;

        let mut packet = Packet::new_query(0);
        *packet.opcode_mut() = OPCODE::Unknown(15);
        let bytes = packet.build_bytes_vec().unwrap();
        assert_eq!(OPCODE::Unknown(15), Packet::parse(&bytes).unwrap().opcode());

        *packet.opcode_mut() = OPCODE::Unknown(16);
        assert!(packet.build_bytes_vec().is_err());
    }

    #[test]
    fn section_count_is_not_truncated() {
        use crate::{lib::vec, Name, Question};

        let question = Question::new(
            Name::new_unchecked("a"),
            TYPE::A.into(),
            CLASS::IN.into(),
            false,
        );
        let mut packet = Packet::new_reply(0);
        packet.questions = vec![question; 65536];
        assert!(packet.build_bytes_vec().is_err());
    }

    #[test]
    fn opt_must_be_unique_root_and_additional() {
        use crate::dns::test_utils::{assert_rejected, message, record, ROOT};

        let opt = record(ROOT, 41, 512, 0, &[]);
        assert!(Packet::parse(&message([&[], &[], core::slice::from_ref(&opt)])).is_ok());

        assert_rejected(&message([&[], &[], &[opt.clone(), opt.clone()]]));
        assert_rejected(&message([core::slice::from_ref(&opt), &[], &[]]));
        assert_rejected(&message([&[], &[opt], &[]]));
        assert_rejected(&message([
            &[],
            &[],
            &[record(b"\x01a\x00", 41, 512, 0, &[])],
        ]));
    }

    #[test]
    fn reply_copies_rd_and_cd() {
        let mut query = Packet::new_query(1);
        query.set_flags(PacketFlag::RECURSION_DESIRED | PacketFlag::CHECKING_DISABLED);
        query.set_flags(PacketFlag::AUTHENTIC_DATA);

        let reply = query.into_reply();
        assert!(reply.has_flags(PacketFlag::RESPONSE));
        assert!(reply.has_flags(PacketFlag::RECURSION_DESIRED | PacketFlag::CHECKING_DISABLED));
        assert!(!reply.has_flags(PacketFlag::AUTHENTIC_DATA));
    }
}
