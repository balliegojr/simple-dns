use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn mb_bind9_compatible() {
    let text = "host.example.com.";
    let rdata = MB(Name::new_unchecked("host.example.com"));
    check_bind9!(MB, rdata, text);
}

#[test]
fn mb_root_name_bind9_compatible() {
    let text = ".";
    let rdata = MB(Name::new_unchecked(""));
    check_bind9!(MB, rdata, text);
}
