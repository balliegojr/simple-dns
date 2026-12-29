use simple_dns::rdata::*;
use simple_dns::Name;

use super::base64;

#[test]
fn sig_bind9_compatible() {
    let text = "NSEC 1 3 3600 20000102030405 19961211100908 2143 foo.nil. MxFcby9k/yvedMfQ";
    let rdata: SIG = RRSIG {
        type_covered: 47,
        algorithm: 1,
        labels: 3,
        original_ttl: 3600,
        signature_expiration: 946782245,
        signature_inception: 850298948,
        key_tag: 2143,
        signer_name: Name::new_unchecked("foo.nil"),
        signature: base64("MxFcby9k/yvedMfQ"),
    }
    .into();

    check_bind9!(SIG, rdata, text);
}
