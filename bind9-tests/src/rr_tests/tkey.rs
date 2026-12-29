use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn tkey_bind9_compatible() {
    let text = "gss-tsig. 1 2 3 0 3 a2V5 0";
    let rdata = TKEY {
        algorithm: Name::new_unchecked("gss-tsig"),
        inception: 1,
        expiration: 2,
        mode: 3,
        error: 0,
        key: (&b"key"[..]).into(),
        other: (&b""[..]).into(),
    };

    check_bind9!(TKEY, rdata, text, "gss-tsig. 1 2 3 NOERROR 3 a2V5 0");
}

#[test]
fn tkey_other_data_bind9_compatible() {
    let text = "gss-tsig. 4294967295 0 65535 BADKEY 3 a2V5 5 b3RoZXI=";
    let rdata = TKEY {
        algorithm: Name::new_unchecked("gss-tsig"),
        inception: u32::MAX,
        expiration: 0,
        mode: 65535,
        error: 17,
        key: (&b"key"[..]).into(),
        other: (&b"other"[..]).into(),
    };
    check_bind9!(TKEY, rdata, text);
}
