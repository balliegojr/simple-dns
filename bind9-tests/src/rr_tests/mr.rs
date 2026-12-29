use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn mr_bind9_compatible() {
    let text = "host.example.com.";
    let rdata = MR(Name::new_unchecked("host.example.com"));
    check_bind9!(MR, rdata, text);
}

#[test]
fn mr_root_name_bind9_compatible() {
    let text = ".";
    let rdata = MR(Name::new_unchecked(""));
    check_bind9!(MR, rdata, text);
}
