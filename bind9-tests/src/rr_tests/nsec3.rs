use super::{hex, type_bit_maps};
use simple_dns::rdata::*;

#[test]
fn nsec3_bind9_compatible() {
    let text = "1 1 10 76931F AJHVGTICN6K0VDA53GCHFMT219SRRQLM A RRSIG";
    let rdata = NSEC3 {
        hash_algorithm: 1,
        flags: 1,
        iterations: 10,
        salt: (&[0x76, 0x93, 0x1f]).into(),
        next_hashed_owner: hex("54E3F8764CB9A80FB5451C1917DBA20A79BDEAB6").into(),
        type_bit_maps: type_bit_maps(&[0x40, 0, 0, 0, 0, 0x02]),
    };

    check_bind9!(NSEC3, rdata, text);
}

#[test]
fn nsec3_without_salt_and_types_bind9_compatible() {
    let text = "1 0 0 - AJHVGTICN6K0VDA53GCHFMT219SRRQLM";
    let rdata = NSEC3 {
        hash_algorithm: 1,
        flags: 0,
        iterations: 0,
        salt: (&[]).into(),
        next_hashed_owner: hex("54E3F8764CB9A80FB5451C1917DBA20A79BDEAB6").into(),
        type_bit_maps: vec![],
    };
    check_bind9!(NSEC3, rdata, text);
}
