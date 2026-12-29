use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn md_bind9_compatible() {
    let text = "host.example.com.";
    let rdata = MD(Name::new_unchecked("host.example.com"));
    check_bind9!(MD, rdata, text);
}

#[test]
fn md_root_name_bind9_compatible() {
    let text = ".";
    let rdata = MD(Name::new_unchecked(""));
    check_bind9!(MD, rdata, text);
}
