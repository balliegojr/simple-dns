use std::borrow::Cow;
use std::net::IpAddr;

use simple_dns::rdata::{
    ClientSubnet, Cookie, EDNSOption, ExtendedError, InfoCode, OPTCode, ReportChannel, OPT,
};
use simple_dns::{Name, Packet, SimpleDnsError, QTYPE, TYPE};

fn raw(code: u16, data: &[u8]) -> OPTCode<'_> {
    OPTCode {
        code,
        data: Cow::Borrowed(data),
    }
}

/// Checks that `data` decodes to `option` and that `option` encodes back to `data`
fn assert_wire(code: u16, data: &[u8], option: EDNSOption<'_>) {
    assert_eq!(Ok(option.clone()), EDNSOption::try_from(raw(code, data)));
    assert_eq!(raw(code, data), OPTCode::from(option.clone()));

    // Owned data decodes to the same value
    let owned = raw(code, data).into_owned();
    assert_eq!(Ok(option.into_owned()), EDNSOption::try_from(owned));
}

fn assert_invalid(code: u16, data: &[u8]) {
    assert_eq!(
        Err(SimpleDnsError::InvalidDnsPacket),
        EDNSOption::try_from(raw(code, data)),
        "code {code}, data {data:?}"
    );
}

fn ip(address: &str) -> IpAddr {
    address.parse().unwrap()
}

#[test]
fn unknown_option_is_kept() {
    assert_wire(65001, b"abc", EDNSOption::Unknown(raw(65001, b"abc")));
}

#[test]
fn nsid() {
    assert_wire(3, b"", EDNSOption::Nsid(Cow::Borrowed(b"")));
    assert_wire(3, b"ns1\xff", EDNSOption::Nsid(Cow::Borrowed(b"ns1\xff")));
}

#[test]
fn padding() {
    assert_wire(12, b"\0\0\0", EDNSOption::padding(3));
    assert_wire(
        12,
        b"\x01\x02",
        EDNSOption::Padding(Cow::Borrowed(b"\x01\x02")),
    );
}

#[test]
fn tcp_keepalive() {
    assert_wire(11, b"", EDNSOption::TcpKeepalive(None));
    assert_wire(11, b"\x01\x2c", EDNSOption::TcpKeepalive(Some(300)));
    assert_invalid(11, b"\x01");
    assert_invalid(11, b"\x00\x01\x02");
}

#[test]
fn cookie() {
    let client = *b"abcdefgh";
    let cookie = Cookie::new(client, None).unwrap();
    assert_wire(10, b"abcdefgh", EDNSOption::Cookie(cookie));

    let cookie = Cookie::new(client, Some(Cow::Borrowed(b"12345678"))).unwrap();
    assert_eq!(&client, cookie.client());
    assert_eq!(Some(&b"12345678"[..]), cookie.server());
    assert_wire(10, b"abcdefgh12345678", EDNSOption::Cookie(cookie));

    for length in [0, 7, 9, 15, 41] {
        assert_invalid(10, &vec![0; length]);
    }
    for length in [0, 7, 33] {
        assert_eq!(
            Err(SimpleDnsError::AttemptedInvalidOperation),
            Cookie::new(client, Some(vec![0; length].into()))
        );
    }
}

#[test]
fn client_subnet() {
    let subnet = ClientSubnet::new(ip("192.0.2.0"), 24, 0).unwrap();
    assert_wire(
        8,
        b"\x00\x01\x18\x00\xc0\x00\x02",
        EDNSOption::ClientSubnet(subnet),
    );

    let subnet = ClientSubnet::new(ip("2001:db8::"), 32, 48).unwrap();
    assert_wire(
        8,
        b"\x00\x02\x20\x30\x20\x01\x0d\xb8",
        EDNSOption::ClientSubnet(subnet),
    );

    assert_wire(
        8,
        b"\x00\x00\x00\x00",
        EDNSOption::ClientSubnet(ClientSubnet::unspecified()),
    );
}

#[test]
fn client_subnet_constructor_clears_the_bits_after_the_prefix() {
    let subnet = ClientSubnet::new(ip("192.0.2.255"), 23, 0).unwrap();
    assert_eq!(Some(ip("192.0.2.0")), subnet.address());
    assert_eq!(23, subnet.source_prefix_length());
    assert_eq!(0, subnet.scope_prefix_length());

    assert!(ClientSubnet::new(ip("192.0.2.0"), 33, 0).is_err());
    assert!(ClientSubnet::new(ip("192.0.2.0"), 0, 33).is_err());
    assert!(ClientSubnet::new(ip("::"), 129, 0).is_err());
}

#[test]
fn invalid_client_subnet() {
    // Too short
    assert_invalid(8, b"\x00\x01\x00");
    // Prefix too long
    assert_invalid(8, b"\x00\x01\x21\x00\xc0\x00\x02\x01\x00");
    assert_invalid(8, b"\x00\x01\x00\x21");
    // Address shorter and longer than the prefix
    assert_invalid(8, b"\x00\x01\x18\x00\xc0\x00");
    assert_invalid(8, b"\x00\x01\x18\x00\xc0\x00\x02\x00");
    // Bit set after the prefix
    assert_invalid(8, b"\x00\x01\x17\x00\xc0\x00\x03");
    // Family 0 with a prefix
    assert_invalid(8, b"\x00\x00\x08\x00\x01");
    assert_invalid(8, b"\x00\x00\x00\x08");

    assert_wire(
        8,
        b"\x00\x03\x00\x00",
        EDNSOption::Unknown(raw(8, b"\x00\x03\x00\x00")),
    );
}

#[test]
fn extended_error() {
    let error = ExtendedError::new(InfoCode::DnssecBogus, "bad".into()).unwrap();
    assert_wire(15, b"\x00\x06bad", EDNSOption::ExtendedError(error));

    let error = ExtendedError::new(InfoCode::Unknown(49152), "".into()).unwrap();
    assert_wire(15, b"\xc0\x00", EDNSOption::ExtendedError(error));

    let Ok(EDNSOption::ExtendedError(error)) = EDNSOption::try_from(raw(15, b"\x00\x0fno\0\0"))
    else {
        panic!("not an extended error");
    };
    assert_eq!(InfoCode::Blocked, error.info_code());
    assert_eq!("no", error.extra_text());

    assert_invalid(15, b"\x00");
    assert_invalid(15, b"\x00\x00\xff");
    assert_invalid(15, b"\x00\x00\xef\xbb\xbf");
}

#[test]
fn info_codes_keep_their_value() {
    for code in 0..=u16::MAX {
        assert_eq!(code, u16::from(InfoCode::from(code)));
    }
}

#[test]
fn report_channel() {
    let channel = ReportChannel::new(Name::new_unchecked("a01.agent.example")).unwrap();
    assert_wire(
        18,
        b"\x03a01\x05agent\x07example\x00",
        EDNSOption::ReportChannel(channel),
    );

    assert_invalid(18, b"");
    assert_invalid(18, b"\x01a");
    assert_invalid(18, b"\x01a\x00\x00");
    assert_invalid(18, b"\xc0\x00");
}

#[test]
fn report_name() {
    // Example of RFC 9567 section 4.2
    let channel = ReportChannel::new(Name::new_unchecked("a01.agent-domain.example")).unwrap();
    let qname = Name::new_unchecked("broken.test");
    let name = channel
        .report_name(&qname, QTYPE::TYPE(TYPE::A), InfoCode::SignatureExpired)
        .unwrap();
    assert_eq!(
        Name::new_unchecked("_er.1.broken.test.7._er.a01.agent-domain.example"),
        name
    );

    let label = "a".repeat(63);
    let long = format!("{label}.{label}.{label}.{}", "a".repeat(55));
    assert!(channel
        .report_name(&Name::new_unchecked(&long), TYPE::A.into(), InfoCode::Other)
        .is_err());

    let root = ReportChannel::new(Name::new_unchecked(".")).unwrap();
    assert!(root
        .report_name(&qname, TYPE::A.into(), InfoCode::Other)
        .is_err());
}

#[test]
fn options_of_a_packet() {
    let mut opt = OPT {
        opt_codes: Vec::new(),
        udp_packet_size: 1232,
        version: 0,
        flags: 0,
    };
    opt.add_option(EDNSOption::TcpKeepalive(Some(1)));
    opt.add_option(EDNSOption::Unknown(raw(11, b"\x01")));
    opt.add_option(EDNSOption::padding(2));

    let mut packet = Packet::new_query(1);
    *packet.opt_mut() = Some(opt);
    let bytes = packet.build_bytes_vec().unwrap();

    // A malformed option does not prevent the packet or the other options from being read
    let packet = Packet::parse(&bytes).unwrap();
    let options: Vec<_> = packet.opt().unwrap().options().collect();
    assert_eq!(
        vec![
            Ok(EDNSOption::TcpKeepalive(Some(1))),
            Err(SimpleDnsError::InvalidDnsPacket),
            Ok(EDNSOption::padding(2)),
        ],
        options
    );
}
