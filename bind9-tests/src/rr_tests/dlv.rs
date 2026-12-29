use simple_dns::rdata::*;

use super::{ds, DIGEST};

#[test]
fn dlv_bind9_compatible() {
    let text = format!("12892 5 1 {DIGEST}");
    let rdata: DLV = ds().into();

    check_bind9!(DLV, rdata, &text);
}
