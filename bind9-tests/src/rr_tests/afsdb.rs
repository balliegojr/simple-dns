use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn afsdb_bind9_compatible() {
    let text = "1 afsdb.hostname.com.";
    let rdata = AFSDB {
        subtype: 1,
        hostname: Name::new("afsdb.hostname.com").unwrap(),
    };

    check_bind9!(AFSDB, rdata, &text);
}
