//! Whole message helpers, needed for EDNS since part of the OPT information is outside of its RDATA

use std::mem;
use std::ptr;

use super::*;

/// The EDNS information of a message, as bind9 sees it
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edns {
    /// Full 12 bits RCODE, combining the header and the OPT record
    pub rcode: u16,
    pub version: u8,
    pub flags: u16,
    pub udp_size: u16,
    /// OPT RDATA in wire format
    pub options: Vec<u8>,
}

/// Parses a message with bind9 and returns its EDNS information
pub fn parse_edns(data: &[u8]) -> Edns {
    let mut source_bytes = Vec::from(data);

    unsafe {
        let mut mctx: *mut isc_mem_t = ptr::null_mut();
        isc__mem_create(c"bind9-tests".as_ptr(), &mut mctx);

        let mut msg: *mut dns_message_t = ptr::null_mut();
        dns_message_create(
            mctx,
            ptr::null_mut(),
            ptr::null_mut(),
            dns_message_intent_DNS_MESSAGE_INTENTPARSE,
            &mut msg,
        );

        let mut source_buffer = buffer_init_and_set(&mut source_bytes);
        assert_eq!(
            0,
            dns_message_parse(msg, &mut source_buffer, 0),
            "bind9 failed to parse the message"
        );

        let opt = dns_message_getopt(msg);
        assert!(!opt.is_null(), "bind9 found no OPT record");

        let mut rdata: dns_rdata_t = mem::zeroed();
        dns_rdata_init(&mut rdata);
        assert_eq!(0, dns_rdataset_first(opt));
        dns_rdataset_current(opt, &mut rdata);

        let options = match rdata.length {
            0 => Vec::new(),
            len => std::slice::from_raw_parts(rdata.data, len as usize).to_vec(),
        };

        // RFC 6891 section 6.1.3, the CLASS holds the UDP size and the TTL the rest
        let ttl = (*opt).ttl;
        let edns = Edns {
            rcode: (*msg).rcode,
            version: (ttl >> 16) as u8,
            flags: ttl as u16,
            udp_size: (*opt).rdclass,
            options,
        };

        dns_message_detach(&mut msg);
        edns
    }
}

/// Returns true if bind9 is able to parse the message
pub fn accepts_message(data: &[u8]) -> bool {
    let mut source_bytes = Vec::from(data);

    unsafe {
        let mut mctx: *mut isc_mem_t = ptr::null_mut();
        isc__mem_create(c"bind9-tests".as_ptr(), &mut mctx);

        let mut msg: *mut dns_message_t = ptr::null_mut();
        dns_message_create(
            mctx,
            ptr::null_mut(),
            ptr::null_mut(),
            dns_message_intent_DNS_MESSAGE_INTENTPARSE,
            &mut msg,
        );

        let mut source_buffer = buffer_init_and_set(&mut source_bytes);
        let result = dns_message_parse(msg, &mut source_buffer, 0);
        dns_message_detach(&mut msg);

        result == 0
    }
}

/// Renders a reply with bind9, holding only an OPT record with the given information
pub fn render_edns(edns: &Edns) -> Vec<u8> {
    let mut wire_bytes = [0u8; 1024];
    let mut options = edns.options.clone();

    unsafe {
        let mut mctx: *mut isc_mem_t = ptr::null_mut();
        isc__mem_create(c"bind9-tests".as_ptr(), &mut mctx);

        let mut msg: *mut dns_message_t = ptr::null_mut();
        dns_message_create(
            mctx,
            ptr::null_mut(),
            ptr::null_mut(),
            dns_message_intent_DNS_MESSAGE_INTENTRENDER,
            &mut msg,
        );

        (*msg).id = 1;
        (*msg).flags = 0x8000; // QR
        (*msg).rcode = edns.rcode;

        dns_message_ednsinit(
            msg,
            edns.version.into(),
            edns.udp_size,
            edns.flags.into(),
            0,
        );

        let mut remaining = &mut options[..];
        while !remaining.is_empty() {
            let code = u16::from_be_bytes([remaining[0], remaining[1]]);
            let length = u16::from_be_bytes([remaining[2], remaining[3]]);
            let (value, rest) = remaining[4..].split_at_mut(length.into());

            let mut option: dns_ednsopt_t = mem::zeroed();
            option.code = code;
            option.length = length;
            option.value = value.as_mut_ptr();
            assert_eq!(0, dns_message_ednsaddopt(msg, &mut option));

            remaining = rest;
        }

        let mut cctx: dns_compress_t = mem::zeroed();
        dns_compress_init(&mut cctx, mctx, 0);

        let mut wire_buffer = buffer_init(&mut wire_bytes);
        assert_eq!(0, dns_message_setopt(msg));
        assert_eq!(0, dns_message_renderbegin(msg, &mut cctx, &mut wire_buffer));
        assert_eq!(0, dns_message_renderend(msg));

        let rendered = wire_bytes[..wire_buffer.used as usize].to_vec();

        dns_compress_invalidate(&mut cctx);
        dns_message_detach(&mut msg);
        rendered
    }
}
