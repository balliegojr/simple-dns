use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn nsap_ptr_bind9_compatible() {
    let text = "host.example.com.";
    let rdata = NSAP_PTR(Name::new_unchecked("host.example.com"));
    check_bind9!(NSAP_PTR, rdata, text);
}

#[test]
fn nsap_ptr_root_name_bind9_compatible() {
    let text = ".";
    let rdata = NSAP_PTR(Name::new_unchecked(""));
    check_bind9!(NSAP_PTR, rdata, text);
}
