use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn ns_bind9_compatible() {
    let text = "host.example.com.";
    let rdata = NS(Name::new_unchecked("host.example.com"));
    check_bind9!(NS, rdata, text);
}

#[test]
fn ns_root_name_bind9_compatible() {
    let text = ".";
    let rdata = NS(Name::new_unchecked(""));
    check_bind9!(NS, rdata, text);
}

#[test]
fn ns_wildcard_and_underscore_bind9_compatible() {
    let text = "*._tcp.example.com.";
    let rdata = NS(Name::new_unchecked("*._tcp.example.com"));
    check_bind9!(NS, rdata, text);
}
