use simple_dns::rdata::*;

#[test]
fn nsap_bind9_compatible() {
    let text = "0x47.0005.80.005a00.0010.1000.e133.ffffff000164.10";
    let nsap = NSAP {
        address: (&[
            0x47, 0x00, 0x05, 0x80, 0x00, 0x5a, 0x00, 0x00, 0x10, 0x10, 0x00, 0xe1, 0x33, 0xff,
            0xff, 0xff, 0x00, 0x01, 0x64, 0x10,
        ])
            .into(),
    };

    check_bind9!(NSAP, nsap, &text, text.replace(".", ""));
}
