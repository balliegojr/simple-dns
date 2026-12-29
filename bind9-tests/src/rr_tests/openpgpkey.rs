use simple_dns::rdata::*;

use super::base64;

#[test]
fn openpgpkey_bind9_compatible() {
    let text = "AQMFD5raczCJHViKtLYhWGz8hMY9UGRu";
    let rdata = OPENPGPKEY {
        public_key: base64(text),
    };

    check_bind9!(OPENPGPKEY, rdata, text);
}
