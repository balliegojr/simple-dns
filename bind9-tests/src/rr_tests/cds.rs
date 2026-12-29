use simple_dns::rdata::*;

use super::{ds, DIGEST};

#[test]
fn cds_bind9_compatible() {
    let text = format!("12892 5 1 {DIGEST}");
    let rdata: CDS = ds().into();

    check_bind9!(CDS, rdata, &text);
}

#[test]
fn cds_delete_bind9_compatible() {
    let text = "0 0 0 00";
    let rdata: CDS = DS {
        key_tag: 0,
        algorithm: 0,
        digest_type: 0,
        digest: (&[0]).into(),
    }
    .into();

    check_bind9!(CDS, rdata, text);
}
