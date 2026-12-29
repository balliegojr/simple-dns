use simple_dns::rdata::*;

use super::hex;

#[test]
fn sshfp_bind9_compatible() {
    let fingerprint = "A87F1B687AC0E57D2A081A2F282672334D90ED316D2B818CA9580EA384D92401";
    let text = format!("4 2 {fingerprint}");
    let printed = format!("4 2 {} {}", &fingerprint[..56], &fingerprint[56..]);
    let rdata = SSHFP {
        algorithm: 4,
        fingerprint_type: 2,
        fingerprint: hex(fingerprint).into(),
    };

    check_bind9!(SSHFP, rdata, &text, printed);
}
