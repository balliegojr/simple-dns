use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn ptr_bind9_compatible() {
    let text = "host.example.com.";
    let rdata = PTR(Name::new_unchecked("host.example.com"));
    check_bind9!(PTR, rdata, text);
}

#[test]
fn ptr_root_name_bind9_compatible() {
    let text = ".";
    let rdata = PTR(Name::new_unchecked(""));
    check_bind9!(PTR, rdata, text);
}

#[test]
fn ptr_reverse_ipv6_name_bind9_compatible() {
    let text = "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.0.0.0.0.1.2.3.4.ip6.arpa.";
    let rdata = PTR(Name::new_unchecked(
        "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.0.0.0.0.1.2.3.4.ip6.arpa",
    ));
    check_bind9!(PTR, rdata, text);
}
