use simple_dns::rdata::*;

#[test]
fn nid_bind9_compatible() {
    let text = "10 14:4fff:ff20:ee64";
    let rdata = NID {
        preference: 10,
        node_id: 0x0014_4fff_ff20_ee64,
    };

    check_bind9!(NID, rdata, text);
}

#[test]
fn nid_max_values_bind9_compatible() {
    let text = "65535 ffff:ffff:ffff:ffff";
    let rdata = NID {
        preference: 65535,
        node_id: u64::MAX,
    };
    check_bind9!(NID, rdata, text);
}

#[test]
fn nid_zero_bind9_compatible() {
    let text = "0 0:0:0:0";
    let rdata = NID {
        preference: 0,
        node_id: 0,
    };
    check_bind9!(NID, rdata, text);
}
