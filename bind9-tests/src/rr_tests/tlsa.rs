use simple_dns::rdata::*;

use super::{tlsa, ASSOCIATION};

#[test]
fn tlsa_bind9_compatible() {
    let text = format!("3 0 1 {ASSOCIATION}");
    let printed = format!("3 0 1 {} {}", &ASSOCIATION[..56], &ASSOCIATION[56..]);

    check_bind9!(TLSA, tlsa(), &text, printed);
}
