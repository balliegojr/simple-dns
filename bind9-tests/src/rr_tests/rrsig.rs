use base64::prelude::*;
use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn rrsig_bind9_compatible() {
    let text = "NSEC 1 3 3600 20000102030405 19961211100908 2143 foo.nil. MxFcby9k/yvedMfQgKzhH5er0Mu/vILz45IkskceFGgiWCn/GxHhai6V AuHAoNUz4YoU1tVfSCSqQYn6//11U6Nld80jEeC8aTrO+KKmCaY=";

    let rdata = RRSIG {
        type_covered: 47,
        algorithm: 1,
        labels: 3,
        original_ttl: 3600,
        signature_expiration: 946782245,
        signature_inception: 850298948,
        key_tag: 2143,
        signer_name: Name::new_unchecked("foo.nil"),
        signature: BASE64_STANDARD.decode("MxFcby9k/yvedMfQgKzhH5er0Mu/vILz45IkskceFGgiWCn/GxHhai6VAuHAoNUz4YoU1tVfSCSqQYn6//11U6Nld80jEeC8aTrO+KKmCaY=").unwrap().into(),
    };

    check_bind9!(RRSIG, rdata, text);
}
