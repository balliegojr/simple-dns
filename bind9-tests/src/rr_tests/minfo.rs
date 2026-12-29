use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn minfo_bind9_compatible() {
    let text = "rmailbx. emailbx.";
    let rdata = MINFO {
        rmailbox: Name::new_unchecked("rmailbx"),
        emailbox: Name::new_unchecked("emailbx"),
    };
    check_bind9!(MINFO, rdata, &text);
}
