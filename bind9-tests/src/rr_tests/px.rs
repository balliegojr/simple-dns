use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn px_bind9_compatible() {
    let text = "10 map822.example. mapx400.example.";
    let rdata = PX {
        preference: 10,
        map822: Name::new_unchecked("map822.example"),
        mapx400: Name::new_unchecked("mapx400.example"),
    };

    check_bind9!(PX, rdata, text);
}
