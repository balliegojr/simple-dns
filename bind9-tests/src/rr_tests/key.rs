use simple_dns::rdata::*;

use super::base64;

#[test]
fn key_bind9_compatible() {
    let text = "0 0 253 B2V4YW1wbGUA";
    let rdata: KEY = DNSKEY {
        flags: 0,
        protocol: 0,
        algorithm: 253,
        public_key: base64("B2V4YW1wbGUA"),
    }
    .into();

    check_bind9!(KEY, rdata, text);
}
