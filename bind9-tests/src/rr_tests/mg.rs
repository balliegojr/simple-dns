use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn mg_bind9_compatible() {
    let text = "host.example.com.";
    let rdata = MG(Name::new_unchecked("host.example.com"));
    check_bind9!(MG, rdata, text);
}

#[test]
fn mg_root_name_bind9_compatible() {
    let text = ".";
    let rdata = MG(Name::new_unchecked(""));
    check_bind9!(MG, rdata, text);
}
