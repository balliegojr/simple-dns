use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn tsig_bind9_compatible() {
    let text = "hmac-sha256. 1737000000 300 4 bWFjIQ== 1234 NOERROR 0";
    let rdata = TSIG {
        algorithm: Name::new_unchecked("hmac-sha256"),
        time_signed: 1737000000,
        fudge: 300,
        mac: (&b"mac!"[..]).into(),
        original_id: 1234,
        error: 0,
        other: (&b""[..]).into(),
    };

    // The ANY class
    // bind9 ends the line with a space when there is no other data
    check_bind9!(TSIG, rdata, text, format!("{text} "), 255);
}

#[test]
fn tsig_other_data_bind9_compatible() {
    let text = "hmac-sha256. 281474976710655 65535 0 65535 BADTIME 6 AAAAAAAB";
    let rdata = TSIG {
        algorithm: Name::new_unchecked("hmac-sha256"),
        time_signed: 0xffff_ffff_ffff,
        fudge: 65535,
        mac: (&[]).into(),
        original_id: 65535,
        error: 18,
        other: (&[0, 0, 0, 0, 0, 1]).into(),
    };

    check_bind9!(TSIG, rdata, text, text, 255);
}
