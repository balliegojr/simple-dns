use simple_dns::rdata::*;
use simple_dns::CharacterString;

#[test]
fn caa_bind9_compatible() {
    let text = r#"0 issue "ca1.example.net""#;
    let rdata = CAA {
        flag: 0,
        tag: CharacterString::new(b"issue").unwrap(),
        value: b"ca1.example.net".into(),
    };

    check_bind9!(CAA, rdata, text);
}

#[test]
fn caa_empty_value_bind9_compatible() {
    let text = r#"0 issue """#;
    let rdata = CAA {
        flag: 0,
        tag: CharacterString::new(b"issue").unwrap(),
        value: (&b""[..]).into(),
    };
    check_bind9!(CAA, rdata, text);
}

#[test]
fn caa_critical_binary_value_bind9_compatible() {
    let text = r#"128 tbs "\000 \"\255""#;
    let rdata = CAA {
        flag: 128,
        tag: CharacterString::new(b"tbs").unwrap(),
        value: (&b"\x00 \"\xff"[..]).into(),
    };
    check_bind9!(CAA, rdata, text);
}
