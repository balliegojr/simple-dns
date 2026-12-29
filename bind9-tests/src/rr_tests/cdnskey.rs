use simple_dns::rdata::*;

use super::base64;

#[test]
fn cdnskey_bind9_compatible() {
    let text = "512 255 1 AQMFD5raczCJHViKtLYhWGz8hMY9UGRu";
    let rdata: CDNSKEY = DNSKEY {
        flags: 512,
        protocol: 255,
        algorithm: 1,
        public_key: base64("AQMFD5raczCJHViKtLYhWGz8hMY9UGRu"),
    }
    .into();

    check_bind9!(CDNSKEY, rdata, text);
}
