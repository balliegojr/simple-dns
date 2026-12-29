use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn dname_bind9_compatible() {
    let text = "example.com.";
    let rdata = DNAME(Name::new_unchecked("example.com"));

    check_bind9!(DNAME, rdata, text);
}
