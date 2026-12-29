use super::{base64, hex};
use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn hip_bind9_compatible() {
    let text =
        "2 200100107B1A74DF365639CC39F1D578 AwEAAbdxyhNuSutc rvs1.example.com. rvs2.example.com.";
    let rdata = HIP {
        algorithm: 2,
        hit: hex("200100107B1A74DF365639CC39F1D578").into(),
        public_key: base64("AwEAAbdxyhNuSutc"),
        rendezvous_servers: vec![
            Name::new_unchecked("rvs1.example.com"),
            Name::new_unchecked("rvs2.example.com"),
        ],
    };

    check_bind9!(HIP, rdata, text);
}

#[test]
fn hip_without_rendezvous_servers_bind9_compatible() {
    let text = "2 200100107B1A74DF365639CC39F1D578 AwEAAbdxyhNuSutc";
    let rdata = HIP {
        algorithm: 2,
        hit: hex("200100107B1A74DF365639CC39F1D578").into(),
        public_key: base64("AwEAAbdxyhNuSutc"),
        rendezvous_servers: vec![],
    };
    check_bind9!(HIP, rdata, text);
}
