use simple_dns::rdata::*;
use simple_dns::CharacterString;

#[test]
fn txt_bind9_compatible() {
    let text = r#""\"foo\010bar\"""#;
    let rdata: TXT = "\"foo\nbar\"".try_into().unwrap();

    check_bind9!(TXT, rdata, text);
}

#[test]
fn txt_empty_string_bind9_compatible() {
    let text = r#""""#;
    let rdata = TXT::new().with_string("").unwrap();
    check_bind9!(TXT, rdata, text);
}

#[test]
fn txt_multiple_strings_bind9_compatible() {
    let text = r#""a" "" "b c;d""#;
    let rdata = TXT::new()
        .with_string("a")
        .unwrap()
        .with_string("")
        .unwrap()
        .with_string("b c;d")
        .unwrap();
    check_bind9!(TXT, rdata, text);
}

#[test]
fn txt_binary_string_bind9_compatible() {
    let text = r#""\000\\\127\255""#;
    let rdata = TXT::new().with_char_string(CharacterString::new(&[0, b'\\', 127, 255]).unwrap());
    check_bind9!(TXT, rdata, text);
}

#[test]
fn txt_longest_string_bind9_compatible() {
    let string = "a".repeat(255);
    let text = format!("\"{string}\"");
    let rdata = TXT::new().with_string(&string).unwrap();

    check_bind9!(TXT, rdata, &text, text);
}
