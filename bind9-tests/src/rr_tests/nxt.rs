use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn nxt_bind9_compatible() {
    let text = "a.secure. A SIG NXT";
    let rdata = NXT {
        next_name: Name::new_unchecked("a.secure"),
        type_bit_map: (&[0x40, 0, 0, 0x82]).into(),
    };

    check_bind9!(NXT, rdata, text);
}
