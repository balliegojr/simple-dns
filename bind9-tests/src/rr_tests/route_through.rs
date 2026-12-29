use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn route_through_bind9_compatible() {
    let text = "10 intermediate-host.sample.";
    let rdata = RouteThrough {
        preference: 10,
        intermediate_host: Name::new_unchecked("intermediate-host.sample"),
    };
    check_bind9!(RouteThrough, rdata, &text);
}
