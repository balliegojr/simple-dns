use simple_dns::rdata::*;

#[test]
fn loc_bind9_compatible() {
    let text = "60 9 0.000 N 24 39 0.000 E 10.05m 20m 2000m 20m";
    let rdata = LOC {
        version: 0,
        size: 35,
        vertical_precision: 35,
        horizontal_precision: 37,
        altitude: 10001005,
        longitude: -2058743648,
        latitude: -1930943648,
    };
    check_bind9!(LOC, rdata, &text);
}

#[test]
fn loc_minimum_values_bind9_compatible() {
    let text = "90 0 0.000 S 180 0 0.000 W -100000m 0m 0m 0m";
    let rdata = LOC {
        version: 0,
        size: 0,
        horizontal_precision: 0,
        vertical_precision: 0,
        latitude: 1823483648,
        longitude: 1499483648,
        altitude: 0,
    };
    // bind9 prints the centimeters when the altitude is at its minimum
    let printed = "90 0 0.000 S 180 0 0.000 W -100000.00m 0.00m 0.00m 0.00m";

    check_bind9!(LOC, rdata, text, printed);
}

#[test]
fn loc_default_precision_bind9_compatible() {
    let text = "0 0 0.001 S 0 0 0.001 W -0.01m";
    let rdata = LOC {
        version: 0,
        size: 0x12,
        horizontal_precision: 0x16,
        vertical_precision: 0x13,
        latitude: i32::MAX,
        longitude: i32::MAX,
        altitude: 9999999,
    };
    check_bind9!(
        LOC,
        rdata,
        text,
        "0 0 0.001 S 0 0 0.001 W -0.01m 1m 10000m 10m"
    );
}
