use super::type_bit_maps;
use simple_dns::rdata::*;

#[test]
fn csync_bind9_compatible() {
    let text = "66 3 A NS AAAA";
    let rdata = CSYNC {
        soa_serial: 66,
        flags: 3,
        type_bit_maps: type_bit_maps(&[0x60, 0, 0, 0x08]),
    };

    check_bind9!(CSYNC, rdata, text);
}

#[test]
fn csync_without_types_bind9_compatible() {
    let text = "4294967295 0";
    let rdata = CSYNC {
        soa_serial: u32::MAX,
        flags: 0,
        type_bit_maps: vec![],
    };
    check_bind9!(CSYNC, rdata, text);
}
