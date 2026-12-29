use simple_dns::rdata::*;

#[test]
fn rp_bind9_compatible() {
    let text = "mbox-dname.sample. txt-dname.sample.";
    let rdata = RP {
        mbox: "mbox-dname.sample".try_into().unwrap(),
        txt: "txt-dname.sample".try_into().unwrap(),
    };

    check_bind9!(RP, rdata, text);
}
