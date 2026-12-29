use simple_dns::rdata::*;
use simple_dns::CharacterString;
use simple_dns::Name;

#[test]
fn naptr_bind9_compatible() {
    let text = r#"65535 65535 "blurgh" "blorf" "blllbb" foo."#;
    let rdata = NAPTR {
        order: 65535,
        preference: 65535,
        flags: CharacterString::new(b"blurgh").unwrap(),
        services: CharacterString::new(b"blorf").unwrap(),
        regexp: CharacterString::new(b"blllbb").unwrap(),
        replacement: Name::new_unchecked("foo"),
    };

    check_bind9!(NAPTR, rdata, &text);
}

#[test]
fn naptr_empty_strings_bind9_compatible() {
    let text = r#"0 0 "" "" "" ."#;
    let rdata = NAPTR {
        order: 0,
        preference: 0,
        flags: CharacterString::new(b"").unwrap(),
        services: CharacterString::new(b"").unwrap(),
        regexp: CharacterString::new(b"").unwrap(),
        replacement: Name::new_unchecked(""),
    };
    check_bind9!(NAPTR, rdata, text);
}
