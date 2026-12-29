use simple_dns::rdata::*;
use simple_dns::Label;
use simple_dns::Name;

#[test]
fn cname_bind9_compatible() {
    let text = "host.example.com.";
    let rdata = CNAME(Name::new_unchecked("host.example.com"));
    check_bind9!(CNAME, rdata, text);
}

#[test]
fn cname_root_name_bind9_compatible() {
    let text = ".";
    let rdata = CNAME(Name::new_unchecked(""));
    check_bind9!(CNAME, rdata, text);
}

#[test]
fn cname_longest_name_bind9_compatible() {
    let label = "a".repeat(63);
    let last = "b".repeat(61);
    let name = format!("{label}.{label}.{label}.{last}");
    let text = format!("{name}.");
    let rdata = CNAME(Name::new(&name).unwrap());

    check_bind9!(CNAME, rdata, &text, text);
}

#[test]
fn cname_preserves_case_bind9_compatible() {
    let text = "WwW.ExAmPlE.CoM.";
    let rdata = CNAME(Name::new_unchecked("WwW.ExAmPlE.CoM"));
    check_bind9!(CNAME, rdata, text);
}

#[test]
fn cname_dot_inside_label_bind9_compatible() {
    let text = r"a\.b.example.";
    let rdata = CNAME(Name::new_with_labels(&[
        Label::new_unchecked(&b"a.b"[..]),
        Label::new_unchecked(&b"example"[..]),
    ]));
    check_bind9!(CNAME, rdata, text);
}

#[test]
fn cname_binary_label_bind9_compatible() {
    let text = r"\000\032\255.example.";
    let rdata = CNAME(Name::new_with_labels(&[
        Label::new_unchecked(&[0, b' ', 255][..]),
        Label::new_unchecked(&b"example"[..]),
    ]));
    check_bind9!(CNAME, rdata, text);
}
