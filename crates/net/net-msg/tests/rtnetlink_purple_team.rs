#![forbid(unsafe_code)]

use net_msg::rtnetlink::{
    AF_INET_NL, AF_INET6_NL, ARPHRD_ETHER, ARPHRD_LOOPBACK, DelLinkTarget, IF_OPER_UP,
    IFA_F_PERMANENT, IFADDR_MSG_LEN, IFF_BROADCAST, IFF_LOOPBACK, IFF_RUNNING, IFF_UP,
    IFINFO_MSG_LEN, IFLA_IFNAME, IFLA_MTU, Ipv4AddrSpec, LinkSpec, NLM_F_ACK, NLM_F_CREATE,
    NLM_F_EXCL, NLM_F_MULTI, NLMSG_HDR_LEN, RT_SCOPE_HOST, RT_SCOPE_UNIVERSE, clear_nlm_multi_flag,
    decode_nlmsg_hdr, encode_rtm_newaddr_v4_for, encode_rtm_newlink, encode_rtm_newlink_for,
    link_target_matches, nl_align, parse_rtm_dellink, parse_rtm_getaddr, parse_rtm_getlink,
};

fn push_nlattr(buf: &mut Vec<u8>, ty: u16, value: &[u8]) {
    let len = 4 + value.len();
    buf.extend_from_slice(&(len as u16).to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(value);
    buf.resize(buf.len() + (nl_align(len) - len), 0);
}

fn lo_spec() -> LinkSpec<'static> {
    LinkSpec {
        ifindex: 1,
        ifi_type: ARPHRD_LOOPBACK,
        flags: IFF_UP | IFF_LOOPBACK | IFF_RUNNING,
        name: "lo",
        mtu: 65536,
        operstate: 0,
        address: Some([0; 6]),
        broadcast: Some([0; 6]),
    }
}

fn eth_spec() -> LinkSpec<'static> {
    LinkSpec {
        ifindex: 2,
        ifi_type: ARPHRD_ETHER,
        flags: IFF_UP | IFF_BROADCAST | IFF_RUNNING,
        name: "eth0",
        mtu: 1500,
        operstate: IF_OPER_UP,
        address: Some([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]),
        broadcast: Some([0xff; 6]),
    }
}

#[test]
fn parse_rtm_getlink_rejects_every_truncated_header() {
    for len in 0..IFINFO_MSG_LEN {
        let payload = vec![0u8; len];
        assert_eq!(parse_rtm_getlink(&payload), None, "len={len}");
    }
    let exact_zero = [0u8; IFINFO_MSG_LEN];
    assert_eq!(parse_rtm_getlink(&exact_zero), None);
}

#[test]
fn parse_rtm_getlink_rejects_empty_and_nul_prefixed_ifname() {
    for raw in [b"".as_slice(), b"\0", b"\0\0\0", b"\0eth0", b"\0lo\0"] {
        let mut payload = vec![0u8; IFINFO_MSG_LEN];
        push_nlattr(&mut payload, IFLA_IFNAME, raw);
        assert_eq!(parse_rtm_getlink(&payload), None, "raw={raw:?}");
    }

    // parse_rtm_getlink must be strictly tighter than parse_rtm_dellink on empty IFLA_IFNAME.
    let mut empty_name = vec![0u8; IFINFO_MSG_LEN];
    push_nlattr(&mut empty_name, IFLA_IFNAME, b"\0");
    assert_eq!(
        parse_rtm_dellink(&empty_name),
        Some(DelLinkTarget::ByName(b""))
    );
    assert_eq!(parse_rtm_getlink(&empty_name), None);
}

#[test]
fn parse_rtm_getlink_rejects_malformed_and_overflowing_nlattrs() {
    // nla_len < 4 (0, 1, 2, 3) must fail closed without looping.
    for bad_len in 0u16..4 {
        let mut payload = vec![0u8; IFINFO_MSG_LEN];
        payload.extend_from_slice(&bad_len.to_ne_bytes());
        payload.extend_from_slice(&IFLA_IFNAME.to_ne_bytes());
        payload.extend_from_slice(b"lo\0\0");
        assert_eq!(parse_rtm_getlink(&payload), None, "bad_len={bad_len}");
    }

    // nla_len extending beyond payload boundary or u16::MAX must fail closed.
    for bad_len in [8u16, 100u16, u16::MAX] {
        let mut payload = vec![0u8; IFINFO_MSG_LEN];
        payload.extend_from_slice(&bad_len.to_ne_bytes());
        payload.extend_from_slice(&IFLA_IFNAME.to_ne_bytes());
        payload.extend_from_slice(b"lo");
        assert_eq!(parse_rtm_getlink(&payload), None, "bad_len={bad_len}");
    }

    // Truncated attribute header (fewer than 4 bytes after ifinfomsg).
    for tail in 1..4 {
        let mut payload = vec![0u8; IFINFO_MSG_LEN + tail];
        payload[IFINFO_MSG_LEN] = 4;
        assert_eq!(parse_rtm_getlink(&payload), None, "tail={tail}");
    }

    // Valid nested-flag bit in nla_type is masked with 0x3FFF before matching.
    let mut nested = vec![0u8; IFINFO_MSG_LEN];
    push_nlattr(&mut nested, IFLA_IFNAME | 0x8000, b"eth0\0");
    assert_eq!(
        parse_rtm_getlink(&nested),
        Some(DelLinkTarget::ByName(b"eth0"))
    );

    // Non-matching attribute followed by valid IFLA_IFNAME succeeds cleanly.
    let mut with_mtu = vec![0u8; IFINFO_MSG_LEN];
    push_nlattr(&mut with_mtu, IFLA_MTU, &1500u32.to_ne_bytes());
    push_nlattr(&mut with_mtu, IFLA_IFNAME, b"lo\0");
    assert_eq!(
        parse_rtm_getlink(&with_mtu),
        Some(DelLinkTarget::ByName(b"lo"))
    );
}

#[test]
fn parse_rtm_getlink_handles_non_utf8_oversized_and_index_precedence() {
    // Non-UTF8 bytes do not panic and never match valid UTF-8 interface names.
    let mut non_utf8 = vec![0u8; IFINFO_MSG_LEN];
    push_nlattr(&mut non_utf8, IFLA_IFNAME, b"\xff\xfe\x80\0");
    let target = parse_rtm_getlink(&non_utf8).expect("raw byte name parses");
    assert_eq!(target, DelLinkTarget::ByName(b"\xff\xfe\x80"));
    assert!(!link_target_matches(target, 1, "lo"));
    assert!(!link_target_matches(target, 2, "eth0"));

    // Oversized interface name never panics and fails exact match against real names.
    let mut oversized = vec![b'a'; 512];
    oversized.push(0);
    let mut big_payload = vec![0u8; IFINFO_MSG_LEN];
    push_nlattr(&mut big_payload, IFLA_IFNAME, &oversized);
    let big_target = parse_rtm_getlink(&big_payload).expect("oversized raw bytes parse");
    assert!(!link_target_matches(big_target, 1, "lo"));
    assert!(!link_target_matches(big_target, 2, "eth0"));

    // Exact match forbids prefix confusion.
    assert!(!link_target_matches(DelLinkTarget::ByName(b"lo"), 1, "lo0"));
    assert!(!link_target_matches(
        DelLinkTarget::ByName(b"eth"),
        2,
        "eth0"
    ));

    // Non-zero ifi_index takes precedence even over empty or malformed TLVs.
    let mut idx_wins = vec![0u8; IFINFO_MSG_LEN];
    idx_wins[4..8].copy_from_slice(&2u32.to_ne_bytes());
    push_nlattr(&mut idx_wins, IFLA_IFNAME, b"\0");
    idx_wins.extend_from_slice(&u16::MAX.to_ne_bytes());
    idx_wins.extend_from_slice(&IFLA_IFNAME.to_ne_bytes());
    assert_eq!(
        parse_rtm_getlink(&idx_wins),
        Some(DelLinkTarget::ByIndex(2))
    );
}

#[test]
fn parse_rtm_getaddr_enforces_length_family_and_nonzero_ifindex() {
    for len in 0..IFADDR_MSG_LEN {
        let mut payload = vec![0u8; len];
        if len >= 1 {
            payload[0] = AF_INET_NL;
        }
        assert_eq!(parse_rtm_getaddr(&payload), None, "len={len}");
    }

    // Zero ifa_index is rejected across every permitted address family.
    for family in [0u8, AF_INET_NL, AF_INET6_NL] {
        let mut payload = [0u8; IFADDR_MSG_LEN];
        payload[0] = family;
        assert_eq!(parse_rtm_getaddr(&payload), None, "family={family}");
    }

    // Unsupported families are rejected even when ifa_index is non-zero.
    for family in [1u8, 7, 16, 99, u8::MAX] {
        let mut payload = [0u8; IFADDR_MSG_LEN];
        payload[0] = family;
        payload[4..8].copy_from_slice(&1u32.to_ne_bytes());
        assert_eq!(parse_rtm_getaddr(&payload), None, "family={family}");
    }

    // Maximum valid u32 ifa_index round-trips cleanly.
    let mut max_idx = [0u8; IFADDR_MSG_LEN];
    max_idx[0] = AF_INET_NL;
    max_idx[4..8].copy_from_slice(&u32::MAX.to_ne_bytes());
    assert_eq!(parse_rtm_getaddr(&max_idx), Some(u32::MAX));
}

#[test]
fn clear_nlm_multi_flag_is_safe_on_short_frames_and_preserves_other_bits() {
    for len in 0..NLMSG_HDR_LEN {
        let mut short = vec![0xFFu8; len];
        clear_nlm_multi_flag(&mut short);
        assert!(short.iter().all(|&b| b == 0xFF), "len={len}");
    }

    let mut hdr = [0u8; NLMSG_HDR_LEN];
    let all_bits = u16::MAX;
    hdr[6..8].copy_from_slice(&all_bits.to_ne_bytes());
    clear_nlm_multi_flag(&mut hdr);
    assert_eq!(
        u16::from_ne_bytes([hdr[6], hdr[7]]),
        all_bits & !NLM_F_MULTI
    );

    let keep = NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE;
    hdr[6..8].copy_from_slice(&(keep | NLM_F_MULTI).to_ne_bytes());
    clear_nlm_multi_flag(&mut hdr);
    assert_eq!(u16::from_ne_bytes([hdr[6], hdr[7]]), keep);
}

#[test]
fn unicast_encoders_clear_multi_only_when_filtered_and_drop_mismatches() {
    let lo = lo_spec();
    let eth = eth_spec();

    // Baseline dump retains NLM_F_MULTI.
    let raw_lo = encode_rtm_newlink(1, 2, lo);
    assert_ne!(decode_nlmsg_hdr(&raw_lo).unwrap().flags & NLM_F_MULTI, 0);
    let dump_lo = encode_rtm_newlink_for(1, 2, lo, None).unwrap();
    assert_ne!(decode_nlmsg_hdr(&dump_lo).unwrap().flags & NLM_F_MULTI, 0);

    // Unicast match clears NLM_F_MULTI; non-matching interfaces return None.
    let uni_eth = encode_rtm_newlink_for(1, 2, eth, Some(DelLinkTarget::ByName(b"eth0"))).unwrap();
    assert_eq!(decode_nlmsg_hdr(&uni_eth).unwrap().flags & NLM_F_MULTI, 0);
    assert_eq!(
        encode_rtm_newlink_for(1, 2, lo, Some(DelLinkTarget::ByName(b"eth0"))),
        None
    );
    assert_eq!(
        encode_rtm_newlink_for(1, 2, lo, Some(DelLinkTarget::ByName(b"lo0"))),
        None
    );
    assert_eq!(
        encode_rtm_newlink_for(1, 2, eth, Some(DelLinkTarget::ByIndex(u32::MAX))),
        None
    );

    let lo_addr = Ipv4AddrSpec {
        ifindex: 1,
        addr: [127, 0, 0, 1],
        prefix_len: 8,
        scope: RT_SCOPE_HOST,
        flags: IFA_F_PERMANENT,
        label: "lo",
        broadcast: None,
    };
    let eth_addr = Ipv4AddrSpec {
        ifindex: 2,
        addr: [10, 0, 2, 15],
        prefix_len: 24,
        scope: RT_SCOPE_UNIVERSE,
        flags: IFA_F_PERMANENT,
        label: "eth0",
        broadcast: Some([10, 0, 2, 255]),
    };

    let dump_addr = encode_rtm_newaddr_v4_for(7, 9, eth_addr, None).unwrap();
    assert_ne!(decode_nlmsg_hdr(&dump_addr).unwrap().flags & NLM_F_MULTI, 0);
    let uni_addr = encode_rtm_newaddr_v4_for(7, 9, eth_addr, Some(2)).unwrap();
    assert_eq!(decode_nlmsg_hdr(&uni_addr).unwrap().flags & NLM_F_MULTI, 0);
    assert_eq!(encode_rtm_newaddr_v4_for(7, 9, lo_addr, Some(2)), None);
    assert_eq!(encode_rtm_newaddr_v4_for(7, 9, eth_addr, Some(0)), None);
}
