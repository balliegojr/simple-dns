use base64::prelude::*;
use simple_dns::rdata::*;
use std::borrow::Cow;

#[test]
fn cert_bind9_compatible() {
    let text = "65534 65535 PRIVATEOID MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDDq5a0oiMxJ iOdwaSmkU2NPPJXOWPZVWpIGxB0kczGcCS6Xq0VinNqLe5YI9M1YwXeh ZANiAASeQ9fMKeGOSzWhj7ePMA9Ws1t/wGKbIyFwsSvnc/nqOAFmS1JD Mc8QaRW/awjzaQc/mbu4cNA7iSId8iVCWj5VkcP8tL7HLYZRFMSr/nxU NGfHXtuGhMxm61SvnX3czhg=";
    let rdata = CERT {
            type_code: 65534,
            key_tag: 65535,
            algorithm: 254,
            certificate: Cow::Owned(BASE64_STANDARD.decode("MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDDq5a0oiMxJiOdwaSmkU2NPPJXOWPZVWpIGxB0kczGcCS6Xq0VinNqLe5YI9M1YwXehZANiAASeQ9fMKeGOSzWhj7ePMA9Ws1t/wGKbIyFwsSvnc/nqOAFmS1JDMc8QaRW/awjzaQc/mbu4cNA7iSId8iVCWj5VkcP8tL7HLYZRFMSr/nxUNGfHXtuGhMxm61SvnX3czhg=").unwrap()),
        };

    check_bind9!(CERT, rdata, text);
}

#[test]
fn cert_mnemonics_bind9_compatible() {
    let text = "PKIX 0 RSASHA256 AQID";
    let rdata = CERT {
        type_code: 1,
        key_tag: 0,
        algorithm: 8,
        certificate: (&[1, 2, 3]).into(),
    };
    check_bind9!(CERT, rdata, text);
}
