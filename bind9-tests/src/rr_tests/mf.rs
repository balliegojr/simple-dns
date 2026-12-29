use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn mf_bind9_compatible() {
    let text = "host.example.com.";
    let rdata = MF(Name::new_unchecked("host.example.com"));
    check_bind9!(MF, rdata, text);
}

#[test]
fn mf_root_name_bind9_compatible() {
    let text = ".";
    let rdata = MF(Name::new_unchecked(""));
    check_bind9!(MF, rdata, text);
}
