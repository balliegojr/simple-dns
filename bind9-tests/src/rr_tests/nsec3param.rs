use simple_dns::rdata::*;

#[test]
fn nsec3param_bind9_compatible() {
    let text = "1 0 12 AABBCCDD";
    let rdata = NSEC3PARAM {
        hash_algorithm: 1,
        flags: 0,
        iterations: 12,
        salt: (&[0xaa, 0xbb, 0xcc, 0xdd]).into(),
    };

    check_bind9!(NSEC3PARAM, rdata, text);
}

#[test]
fn nsec3param_without_salt_bind9_compatible() {
    let text = "1 0 0 -";
    let rdata = NSEC3PARAM {
        hash_algorithm: 1,
        flags: 0,
        iterations: 0,
        salt: (&[]).into(),
    };
    check_bind9!(NSEC3PARAM, rdata, text);
}
