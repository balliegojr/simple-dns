use simple_dns::rdata::*;
use simple_dns::Name;

#[test]
fn nsec_bind9_compatible() {
    let text = "host.example.com. A MX RRSIG NSEC TYPE1234";
    let rdata = NSEC {
        next_name: Name::new_unchecked("host.example.com"),
        type_bit_maps: vec![
            NsecTypeBitMap {
                window_block: 0,
                bitmap: (&[0x40, 0x01, 0x00, 0x00, 0x00, 0x03]).into(),
            },
            NsecTypeBitMap {
                window_block: 4,
                bitmap: (&[
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x20,
                ])
                    .into(),
            },
        ],
    };
    check_bind9!(NSEC, rdata, &text);
}

#[test]
fn nsec_multiple_windows_bind9_compatible() {
    let text = "a.example. A CAA TYPE65534";
    let rdata = NSEC {
        next_name: Name::new_unchecked("a.example"),
        type_bit_maps: vec![
            NsecTypeBitMap {
                window_block: 0,
                bitmap: (&[0x40]).into(),
            },
            NsecTypeBitMap {
                window_block: 1,
                bitmap: (&[0x40]).into(),
            },
            {
                let mut bitmap = vec![0; 32];
                bitmap[31] = 0x02;
                NsecTypeBitMap {
                    window_block: 255,
                    bitmap: bitmap.into(),
                }
            },
        ],
    };
    check_bind9!(NSEC, rdata, text);
}
