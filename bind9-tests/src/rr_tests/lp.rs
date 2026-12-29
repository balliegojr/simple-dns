use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn lp_bind9_compatible() {
    let text = "10 l64-subnet1.example.com.";
    let rdata = LP {
        preference: 10,
        fqdn: Name::new_unchecked("l64-subnet1.example.com"),
    };

    check_bind9!(LP, rdata, text);
}
