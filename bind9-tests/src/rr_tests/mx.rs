use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn mx_bind9_compatible() {
    let text = "10 exchange.";
    let rdata = MX {
        preference: 10,
        exchange: Name::new_unchecked("exchange"),
    };
    check_bind9!(MX, rdata, &text);
}

#[test]
fn mx_null_bind9_compatible() {
    let text = "0 .";
    let rdata = MX {
        preference: 0,
        exchange: Name::new_unchecked(""),
    };
    check_bind9!(MX, rdata, text);
}

#[test]
fn mx_max_preference_bind9_compatible() {
    let text = "65535 mail.example.";
    let rdata = MX {
        preference: 65535,
        exchange: Name::new_unchecked("mail.example"),
    };
    check_bind9!(MX, rdata, text);
}
