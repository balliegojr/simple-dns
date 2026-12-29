//! Helpers to write messages by hand, as described in the RFCs
use crate::{
    dns::Plain,
    lib::{vec, Vec},
    Packet, WireWrite,
};
#[cfg(feature = "std")]
use crate::{rdata::RData, ResourceRecord, WireParse};

pub const ROOT: &[u8] = &[0];

pub fn record(owner: &[u8], rtype: u16, class: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut bytes = owner.to_vec();
    bytes.extend(rtype.to_be_bytes());
    bytes.extend(class.to_be_bytes());
    bytes.extend(ttl.to_be_bytes());
    bytes.extend((rdata.len() as u16).to_be_bytes());
    bytes.extend(rdata);
    bytes
}

/// A response with the given records in the answer, authority and additional sections
pub fn message(sections: [&[Vec<u8>]; 3]) -> Vec<u8> {
    let mut bytes = vec![0, 0, 0x80, 0, 0, 0];
    for section in sections {
        bytes.extend((section.len() as u16).to_be_bytes());
    }
    for section in sections {
        section.iter().for_each(|r| bytes.extend(r));
    }
    bytes
}

/// A response with a single answer owned by the root
pub fn answer(rtype: u16, rdata: &[u8]) -> Vec<u8> {
    message([&[record(ROOT, rtype, 1, 10, rdata)], &[], &[]])
}

pub fn assert_round_trip(bytes: &[u8]) {
    let packet = Packet::parse(bytes).expect("failed to parse");
    assert_eq!(bytes, packet.build_bytes_vec().unwrap());
}

pub fn assert_rejected(bytes: &[u8]) {
    assert!(Packet::parse(bytes).is_err(), "{bytes:?} was accepted");
}

/// Checks that writing the rdata fails
pub fn assert_not_written<'a, T: WireWrite<'a>>(rdata: &'a T) {
    let mut written = Vec::new();
    assert!(rdata
        .write_to(&mut Plain(&mut written), &Default::default())
        .is_err());
}

/// Parses the record in `samples/zonefile`, and checks that it is written back as it was
#[cfg(feature = "std")]
pub fn sample_rdata(name: &str) -> RData<'static> {
    let bytes = std::fs::read(std::format!("samples/zonefile/{name}.sample")).unwrap();
    let record = ResourceRecord::parse(&mut bytes[..].into(), &mut Default::default()).unwrap();

    let mut written = Vec::new();
    record
        .write_to(&mut Plain(&mut written), &Default::default())
        .unwrap();
    assert_eq!(bytes, written, "{name}");

    record.rdata.into_owned()
}
