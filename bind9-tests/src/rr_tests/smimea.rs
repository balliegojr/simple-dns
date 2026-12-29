use simple_dns::rdata::*;

use super::{tlsa, ASSOCIATION};

#[test]
fn smimea_bind9_compatible() {
    let text = format!("3 0 1 {ASSOCIATION}");
    let printed = format!("3 0 1 {} {}", &ASSOCIATION[..56], &ASSOCIATION[56..]);
    let rdata: SMIMEA = tlsa().into();

    check_bind9!(SMIMEA, rdata, &text, printed);
}
