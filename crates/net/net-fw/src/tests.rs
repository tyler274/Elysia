//! Unit tests for `net-fw` (host + Miri Tree Borrows compatible).

use crate::conntrack::{ConntrackTable, CtError, CtQuota, CtState, TcpState};
use crate::firewall::FirewallEngine;
use crate::nat::{CtDir, NatAction, NatKind, apply_nat_to_packet, create_nat_binding};
use crate::netlink::{
    NFNL_SUBSYS_NFTABLES, NFPROTO_INET, NFTA_CHAIN_NAME, NFTA_CHAIN_POLICY, NFTA_CHAIN_TABLE,
    NFTA_RULE_CHAIN, NFTA_RULE_HANDLE, NFTA_RULE_TABLE, NFTA_SET_FLAGS, NFTA_SET_NAME,
    NFTA_SET_TABLE, NFTA_TABLE_FLAGS, NFTA_TABLE_NAME, NetlinkError, NftMsgBuilder, NftMsgType,
    NlAttrIter, NlMsgHdr, parse_nft_message,
};
use crate::packet::{
    IfName, IpAddr, IpPrefix, L4Proto, MAX_IPV6_EXT_HDRS, PacketError, TcpFlags, internet_checksum,
    parse_ip_packet, update_ipv4_header_checksum, update_l4_checksum,
};
use crate::rpfilter::{RouteEntry, RouteTable, RpFilterMode, RpFilterResult, check_rpfilter};
use crate::rules::{
    CYRENE_TAILSCALE_TCP_PORT, Chain, EvalVerdict, Hook, IpSet, Match, Policy, PortRange,
    RejectReason, Rule, Table, Verdict, build_cyrene_table,
};

fn build_ipv4_tcp_packet(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    flags: u8,
) -> [u8; 40] {
    let mut pkt = [0u8; 40];
    pkt[0] = 0x45; // v4, IHL=5
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[32] = 0x50; // data offset = 5 (20 bytes)
    pkt[33] = flags;
    update_ipv4_header_checksum(&mut pkt).unwrap();
    let parsed = parse_ip_packet(&pkt).unwrap();
    update_l4_checksum(&mut pkt, &parsed).unwrap();
    pkt
}

fn build_ipv4_udp_packet(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> [u8; 32] {
    let mut pkt = [0u8; 32];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&32u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..26].copy_from_slice(&12u16.to_be_bytes()); // 8 hdr + 4 payload
    pkt[28..32].copy_from_slice(b"test");
    update_ipv4_header_checksum(&mut pkt).unwrap();
    let parsed = parse_ip_packet(&pkt).unwrap();
    update_l4_checksum(&mut pkt, &parsed).unwrap();
    pkt
}

fn build_ipv4_icmp_echo(src: [u8; 4], dst: [u8; 4], icmp_type: u8, id: u16) -> [u8; 28] {
    let mut pkt = [0u8; 28];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    pkt[20] = icmp_type;
    pkt[21] = 0;
    pkt[24..26].copy_from_slice(&id.to_be_bytes());
    update_ipv4_header_checksum(&mut pkt).unwrap();
    pkt
}

fn build_ipv6_tcp_packet(
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    flags: u8,
) -> [u8; 60] {
    let mut pkt = [0u8; 60];
    pkt[0] = 0x60; // v6
    pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
    pkt[6] = 6; // TCP
    pkt[7] = 64; // Hop Limit
    pkt[8..24].copy_from_slice(&src);
    pkt[24..40].copy_from_slice(&dst);
    pkt[40..42].copy_from_slice(&sport.to_be_bytes());
    pkt[42..44].copy_from_slice(&dport.to_be_bytes());
    pkt[52] = 0x50;
    pkt[53] = flags;
    let parsed = parse_ip_packet(&pkt).unwrap();
    update_l4_checksum(&mut pkt, &parsed).unwrap();
    pkt
}

#[test]
fn parse_valid_and_malformed_packets() {
    let tcp4 = build_ipv4_tcp_packet([10, 0, 0, 1], [10, 0, 0, 2], 40000, 6768, TcpFlags::SYN.0);
    let parsed = parse_ip_packet(&tcp4).unwrap();
    assert_eq!(parsed.proto, L4Proto::Tcp);
    assert_eq!(parsed.src_port, 40000);
    assert_eq!(parsed.dst_port, 6768);
    assert_eq!(parsed.tcp_flags, TcpFlags::SYN);
    assert_eq!(internet_checksum(&tcp4[..20]), 0);

    // Truncated / empty / invalid version / bad IHL / length mismatch / bad TCP doff
    assert_eq!(parse_ip_packet(&[]), Err(PacketError::Truncated));
    assert_eq!(
        parse_ip_packet(&[0x55; 20]),
        Err(PacketError::InvalidVersion)
    );
    assert_eq!(parse_ip_packet(&[0x44; 20]), Err(PacketError::InvalidIhl));
    assert_eq!(parse_ip_packet(&tcp4[..19]), Err(PacketError::Truncated));
    assert_eq!(
        parse_ip_packet(&tcp4[..39]),
        Err(PacketError::LengthMismatch)
    );

    let mut bad_doff = tcp4;
    bad_doff[32] = 0x40; // 16 bytes < 20
    assert_eq!(
        parse_ip_packet(&bad_doff),
        Err(PacketError::InvalidTcpDataOffset)
    );

    let mut bad_udp = build_ipv4_udp_packet([10, 0, 0, 1], [10, 0, 0, 2], 5000, 53);
    bad_udp[24..26].copy_from_slice(&4u16.to_be_bytes());
    assert_eq!(
        parse_ip_packet(&bad_udp),
        Err(PacketError::InvalidUdpLength)
    );

    let v6 = build_ipv6_tcp_packet(
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        1234,
        443,
        TcpFlags::SYN.0,
    );
    let pv6 = parse_ip_packet(&v6).unwrap();
    assert_eq!(pv6.proto, L4Proto::Tcp);
    assert_eq!(pv6.dst_port, 443);

    // Excessive IPv6 extension headers fail closed
    let mut ext_flood = [0u8; 40 + 9 * 8];
    ext_flood[0] = 0x60;
    ext_flood[4..6].copy_from_slice(&((9 * 8) as u16).to_be_bytes());
    ext_flood[6] = 0; // Hop-by-Hop
    for i in 0..9 {
        let off = 40 + i * 8;
        ext_flood[off] = 0; // chain another Hop-by-Hop
        ext_flood[off + 1] = 0; // 8 bytes
    }
    assert_eq!(
        parse_ip_packet(&ext_flood),
        Err(PacketError::TooManyExtHeaders)
    );
}

#[test]
fn conntrack_tcp_udp_icmp_state_machines() {
    let mut ct: ConntrackTable<8> = ConntrackTable::new(CtQuota::default());

    // TCP 3-way handshake + close
    let syn = parse_ip_packet(&build_ipv4_tcp_packet(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        50000,
        6768,
        TcpFlags::SYN.0,
    ))
    .unwrap();
    let syn_ack = parse_ip_packet(&build_ipv4_tcp_packet(
        [10, 0, 0, 2],
        [10, 0, 0, 1],
        6768,
        50000,
        TcpFlags::SYN.0 | TcpFlags::ACK.0,
    ))
    .unwrap();
    let ack = parse_ip_packet(&build_ipv4_tcp_packet(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        50000,
        6768,
        TcpFlags::ACK.0,
    ))
    .unwrap();
    let rst = parse_ip_packet(&build_ipv4_tcp_packet(
        [10, 0, 0, 2],
        [10, 0, 0, 1],
        6768,
        50000,
        TcpFlags::RST.0,
    ))
    .unwrap();

    // Orphan ACK without prior SYN is Invalid
    assert_eq!(ct.classify(&ack, 0).state, CtState::Invalid);
    // Malformed SYN|FIN is Invalid
    let bad_flags = parse_ip_packet(&build_ipv4_tcp_packet(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        50000,
        6768,
        TcpFlags::SYN.0 | TcpFlags::FIN.0,
    ))
    .unwrap();
    assert_eq!(ct.classify(&bad_flags, 0).state, CtState::Invalid);

    let r1 = ct.track_accepted(&syn, 10, None, None).unwrap();
    assert_eq!(r1.state, CtState::New);
    let r2 = ct.track_accepted(&syn_ack, 20, None, None).unwrap();
    assert_eq!(r2.state, CtState::Established);
    assert_eq!(r2.dir, CtDir::Reply);
    let r3 = ct.track_accepted(&ack, 30, None, None).unwrap();
    assert_eq!(r3.state, CtState::Established);
    assert!(ct.get(r3.index.unwrap()).unwrap().assured);
    let r4 = ct.track_accepted(&rst, 40, None, None).unwrap();
    assert!(r4.index.is_none());
    assert_eq!(ct.len(), 0);

    // UDP flow: New -> SeenReply -> Assured
    let u_orig = parse_ip_packet(&build_ipv4_udp_packet(
        [10, 0, 0, 1],
        [1, 1, 1, 1],
        53000,
        53,
    ))
    .unwrap();
    let u_rep = parse_ip_packet(&build_ipv4_udp_packet(
        [1, 1, 1, 1],
        [10, 0, 0, 1],
        53,
        53000,
    ))
    .unwrap();
    assert_eq!(
        ct.track_accepted(&u_orig, 100, None, None).unwrap().state,
        CtState::New
    );
    assert_eq!(
        ct.track_accepted(&u_rep, 110, None, None).unwrap().state,
        CtState::Established
    );
    let u_assured = ct.track_accepted(&u_orig, 120, None, None).unwrap();
    assert!(ct.get(u_assured.index.unwrap()).unwrap().assured);

    // ICMP echo request/reply
    let req = parse_ip_packet(&build_ipv4_icmp_echo(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        8,
        0x1234,
    ))
    .unwrap();
    let rep = parse_ip_packet(&build_ipv4_icmp_echo(
        [10, 0, 0, 2],
        [10, 0, 0, 1],
        0,
        0x1234,
    ))
    .unwrap();
    assert_eq!(
        ct.track_accepted(&req, 200, None, None).unwrap().state,
        CtState::New
    );
    let icmp_r = ct.track_accepted(&rep, 210, None, None).unwrap();
    assert_eq!(icmp_r.state, CtState::Established);
    assert_eq!(icmp_r.dir, CtDir::Reply);
    let _ = TcpState::Established;
}

#[test]
fn conntrack_rt_m3_quotas_and_eviction() {
    let quota = CtQuota {
        max_entries: 2,
        max_per_src_ip: 2,
        max_tcp_syn: 1,
        evict_unassured_first: true,
        tcp_syn_timeout_ms: 500,
        ..CtQuota::default()
    };
    let mut ct: ConntrackTable<4> = ConntrackTable::new(quota);

    let syn1 = parse_ip_packet(&build_ipv4_tcp_packet(
        [10, 0, 0, 1],
        [10, 0, 0, 9],
        1000,
        80,
        TcpFlags::SYN.0,
    ))
    .unwrap();
    let syn2 = parse_ip_packet(&build_ipv4_tcp_packet(
        [10, 0, 0, 2],
        [10, 0, 0, 9],
        1001,
        80,
        TcpFlags::SYN.0,
    ))
    .unwrap();
    let udp1 = parse_ip_packet(&build_ipv4_udp_packet(
        [10, 0, 0, 3],
        [10, 0, 0, 9],
        2000,
        53,
    ))
    .unwrap();
    let udp2 = parse_ip_packet(&build_ipv4_udp_packet(
        [10, 0, 0, 4],
        [10, 0, 0, 9],
        2001,
        53,
    ))
    .unwrap();

    assert!(ct.track_accepted(&syn1, 10, None, None).is_ok());
    // Second concurrent TCP SYN hits max_tcp_syn=1
    assert_eq!(
        ct.track_accepted(&syn2, 20, None, None),
        Err(CtError::SynQuotaExceeded)
    );
    // Insert UDP -> fills table (len=2)
    assert!(ct.track_accepted(&udp1, 30, None, None).is_ok());
    assert_eq!(ct.len(), 2);
    // Next UDP evicts oldest unassured entry (syn1 at t=10)
    assert!(ct.track_accepted(&udp2, 40, None, None).is_ok());
    assert_eq!(ct.len(), 2);
    assert_eq!(ct.stats().evictions_unassured, 1);

    // After timeout, gc reclaims both
    assert_eq!(ct.gc(100_000), 2);
    assert_eq!(ct.len(), 0);
}

#[test]
fn nft_evaluator_jump_goto_return_set_and_loop_protection() {
    let mut table: Table<4, 4, 2, 2, 4> = Table::new();
    let mut allow_set = IpSet::new();
    allow_set.insert(IpPrefix::v4(10, 42, 0, 0, 16).unwrap());
    let set_id = table.add_set(allow_set).unwrap();

    // Chain 0: base input (default drop), jumps to chain 1
    let mut c0 = Chain::new_base("input", Hook::Input, 0, Policy::Drop);
    c0.add_rule(Rule::new(Verdict::Jump(1)));
    c0.add_rule(Rule::new(Verdict::Accept).with_matches(&[Match::DstPort(PortRange::exact(443))]));
    table.add_chain(c0);

    // Chain 1: if src in allow_set -> Accept; else if dst 8080 -> Goto(2); else Return
    let mut c1 = Chain::new_regular("check_src");
    c1.add_rule(Rule::new(Verdict::Accept).with_matches(&[Match::SrcInSet(set_id)]));
    c1.add_rule(
        Rule::new(Verdict::Goto(2)).with_matches(&[Match::DstPort(PortRange::exact(8080))]),
    );
    c1.add_rule(Rule::new(Verdict::Return));
    table.add_chain(c1);

    // Chain 2: Reject port 8080
    let mut c2 = Chain::new_regular("deny_8080");
    c2.add_rule(Rule::new(Verdict::Reject(RejectReason::TcpReset)));
    table.add_chain(c2);

    let lo = IfName::from_name("eth0").unwrap();
    let p_set = parse_ip_packet(&build_ipv4_tcp_packet(
        [10, 42, 1, 5],
        [10, 0, 0, 1],
        1234,
        9999,
        TcpFlags::SYN.0,
    ))
    .unwrap();
    assert_eq!(
        table
            .evaluate_hook(Hook::Input, &p_set, lo, IfName::EMPTY, CtState::New)
            .verdict,
        EvalVerdict::Accept
    );

    let p_ret = parse_ip_packet(&build_ipv4_tcp_packet(
        [192, 0, 2, 1],
        [10, 0, 0, 1],
        1234,
        443,
        TcpFlags::SYN.0,
    ))
    .unwrap();
    let t_ret = table.evaluate_hook(Hook::Input, &p_ret, lo, IfName::EMPTY, CtState::New);
    assert_eq!(t_ret.verdict, EvalVerdict::Accept);
    assert_eq!(t_ret.matched_rule, Some((0, 1)));

    let p_goto = parse_ip_packet(&build_ipv4_tcp_packet(
        [192, 0, 2, 1],
        [10, 0, 0, 1],
        1234,
        8080,
        TcpFlags::SYN.0,
    ))
    .unwrap();
    assert_eq!(
        table
            .evaluate_hook(Hook::Input, &p_goto, lo, IfName::EMPTY, CtState::New)
            .verdict,
        EvalVerdict::Reject(RejectReason::TcpReset)
    );

    // Self-loop / mutual-loop fails closed to Drop
    let mut loop_tbl: Table<2, 1, 1, 1, 1> = Table::new();
    let mut la = Chain::new_base("a", Hook::Input, 0, Policy::Accept);
    la.add_rule(Rule::new(Verdict::Jump(1)));
    let mut lb = Chain::new_regular("b");
    lb.add_rule(Rule::new(Verdict::Jump(0)));
    loop_tbl.add_chain(la);
    loop_tbl.add_chain(lb);

    let ltrace = loop_tbl.evaluate_hook(Hook::Input, &p_ret, lo, IfName::EMPTY, CtState::New);
    assert_eq!(ltrace.verdict, EvalVerdict::Drop);
    assert!(ltrace.loop_or_depth_exceeded);
    assert!(ltrace.fail_closed);
}

#[test]
fn cyrene_policy_tailscale_6768_and_veth_isolation() {
    let table = build_cyrene_table();
    let mut engine: FirewallEngine<8, 16, 4, 4, 8, 16, 8, 4> =
        FirewallEngine::new(table, CtQuota::default(), RpFilterMode::Disabled);

    let ts0 = IfName::from_name("tailscale0").unwrap();
    let veth0 = IfName::from_name("veth0").unwrap();
    let veth1 = IfName::from_name("veth1").unwrap();
    let eth0 = IfName::from_name("eth0").unwrap();

    // tailscale0 inbound TCP 6768 -> Accept
    let p_6768 = build_ipv4_tcp_packet(
        [100, 64, 0, 5],
        [100, 64, 0, 1],
        45000,
        CYRENE_TAILSCALE_TCP_PORT,
        TcpFlags::SYN.0,
    );
    let d1 = engine.process_packet_bytes(Hook::Input, ts0, IfName::EMPTY, &p_6768, 100);
    assert_eq!(d1.verdict, EvalVerdict::Accept);

    // tailscale0 inbound TCP 22 -> Drop (default policy)
    let p_ssh = build_ipv4_tcp_packet([100, 64, 0, 5], [100, 64, 0, 1], 45001, 22, TcpFlags::SYN.0);
    let d2 = engine.process_packet_bytes(Hook::Input, ts0, IfName::EMPTY, &p_ssh, 110);
    assert_eq!(d2.verdict, EvalVerdict::Drop);

    // Sandbox veth0 -> host input 6768 -> Drop (isolated)
    let d3 = engine.process_packet_bytes(Hook::Input, veth0, IfName::EMPTY, &p_6768, 120);
    assert_eq!(d3.verdict, EvalVerdict::Drop);

    // Sandbox veth0 -> veth1 lateral forward -> Drop
    let p_lat = build_ipv4_udp_packet([172, 18, 0, 2], [172, 18, 0, 3], 4000, 4000);
    let d4 = engine.process_packet_bytes(Hook::Forward, veth0, veth1, &p_lat, 130);
    assert_eq!(d4.verdict, EvalVerdict::Drop);

    // Sandbox veth0 -> tailscale0 cross-plane forward -> Drop
    let d5 = engine.process_packet_bytes(Hook::Forward, veth0, ts0, &p_lat, 140);
    assert_eq!(d5.verdict, EvalVerdict::Drop);

    // Postrouting masquerade resolves egress IP on eth0
    engine.masq.set(eth0, IpAddr::v4(203, 0, 113, 10));
    let mut p_egress = build_ipv4_udp_packet([172, 18, 0, 2], [8, 8, 8, 8], 51000, 53);
    let d6 = engine.process_and_rewrite(Hook::Postrouting, veth0, eth0, &mut p_egress, 150);
    assert_eq!(d6.verdict, EvalVerdict::Accept);
    assert_eq!(d6.nat.unwrap().kind, NatKind::Masquerade);
    let after = parse_ip_packet(&p_egress).unwrap();
    assert_eq!(after.src_ip, IpAddr::v4(203, 0, 113, 10));
    assert_eq!(internet_checksum(&p_egress[..20]), 0);

    // Malformed bytes fail closed to Drop
    let d_bad = engine.process_packet_bytes(Hook::Input, ts0, IfName::EMPTY, &[0xFF; 8], 160);
    assert_eq!(d_bad.verdict, EvalVerdict::Drop);
    assert!(d_bad.malformed);
}

#[test]
fn nat_snat_dnat_roundtrip_and_checksums() {
    let mut orig =
        build_ipv4_tcp_packet([10, 0, 0, 2], [198, 51, 100, 1], 40000, 80, TcpFlags::SYN.0);
    let parsed = parse_ip_packet(&orig).unwrap();
    let (binding, reply_tuple) = create_nat_binding(
        parsed.tuple(),
        NatAction::Snat {
            ip: IpAddr::v4(203, 0, 113, 7),
            port: Some(55555),
        },
        None,
    )
    .unwrap();
    assert_eq!(reply_tuple.dst_ip, IpAddr::v4(203, 0, 113, 7));
    assert_eq!(reply_tuple.dst_port, 55555);

    apply_nat_to_packet(&mut orig, &parsed, &binding, CtDir::Original).unwrap();
    let snatted = parse_ip_packet(&orig).unwrap();
    assert_eq!(snatted.src_ip, IpAddr::v4(203, 0, 113, 7));
    assert_eq!(snatted.src_port, 55555);
    assert_eq!(internet_checksum(&orig[..20]), 0);

    let mut reply = build_ipv4_tcp_packet(
        [198, 51, 100, 1],
        [203, 0, 113, 7],
        80,
        55555,
        TcpFlags::SYN.0 | TcpFlags::ACK.0,
    );
    let parsed_rep = parse_ip_packet(&reply).unwrap();
    apply_nat_to_packet(&mut reply, &parsed_rep, &binding, CtDir::Reply).unwrap();
    let un_snatted = parse_ip_packet(&reply).unwrap();
    assert_eq!(un_snatted.dst_ip, IpAddr::v4(10, 0, 0, 2));
    assert_eq!(un_snatted.dst_port, 40000);
    assert_eq!(internet_checksum(&reply[..20]), 0);

    // DNAT
    let mut dnat_pkt = build_ipv4_udp_packet([198, 51, 100, 5], [203, 0, 113, 7], 4000, 8080);
    let dp = parse_ip_packet(&dnat_pkt).unwrap();
    let (dbind, drep) = create_nat_binding(
        dp.tuple(),
        NatAction::Dnat {
            ip: IpAddr::v4(10, 0, 0, 50),
            port: Some(80),
        },
        None,
    )
    .unwrap();
    assert_eq!(drep.src_ip, IpAddr::v4(10, 0, 0, 50));
    assert_eq!(drep.src_port, 80);
    apply_nat_to_packet(&mut dnat_pkt, &dp, &dbind, CtDir::Original).unwrap();
    let after_dnat = parse_ip_packet(&dnat_pkt).unwrap();
    assert_eq!(after_dnat.dst_ip, IpAddr::v4(10, 0, 0, 50));
    assert_eq!(after_dnat.dst_port, 80);
    assert_eq!(internet_checksum(&dnat_pkt[..20]), 0);
}

#[test]
fn rpfilter_modes_and_longest_prefix_tiebreak() {
    let mut routes: RouteTable<4> = RouteTable::new();
    let eth0 = IfName::from_name("eth0").unwrap();
    let veth0 = IfName::from_name("veth0").unwrap();
    routes.add_route(RouteEntry {
        prefix: IpPrefix::v4(10, 0, 0, 0, 8).unwrap(),
        out_if: eth0,
        metric: 100,
    });
    routes.add_route(RouteEntry {
        prefix: IpPrefix::v4(10, 42, 0, 0, 16).unwrap(),
        out_if: veth0,
        metric: 50,
    });

    assert_eq!(
        check_rpfilter(
            RpFilterMode::Strict,
            &routes,
            IpAddr::v4(10, 42, 1, 2),
            veth0
        ),
        RpFilterResult::Pass
    );
    assert_eq!(
        check_rpfilter(
            RpFilterMode::Strict,
            &routes,
            IpAddr::v4(10, 42, 1, 2),
            eth0
        ),
        RpFilterResult::DropAsymmetric
    );
    assert_eq!(
        check_rpfilter(RpFilterMode::Loose, &routes, IpAddr::v4(10, 42, 1, 2), eth0),
        RpFilterResult::Pass
    );
    assert_eq!(
        check_rpfilter(RpFilterMode::Loose, &routes, IpAddr::v4(192, 0, 2, 1), eth0),
        RpFilterResult::DropNoRoute
    );
    assert_eq!(
        check_rpfilter(
            RpFilterMode::Disabled,
            &routes,
            IpAddr::v4(192, 0, 2, 1),
            eth0
        ),
        RpFilterResult::Pass
    );
}

#[test]
fn netlink_nftables_roundtrip_and_malformed() {
    let mut buf = [0u8; 128];

    // NEWTABLE
    let mut b =
        NftMsgBuilder::start(&mut buf, NftMsgType::NewTable, NFPROTO_INET, 0x0501, 7, 42).unwrap();
    b.put_cstr(NFTA_TABLE_NAME, "cyrene_fw").unwrap();
    b.put_be_u32(NFTA_TABLE_FLAGS, 0x1).unwrap();
    let n = b.finish();
    let msg = parse_nft_message(&buf[..n]).unwrap();
    assert_eq!(msg.msg_type, NftMsgType::NewTable);
    assert_eq!(msg.nfgen.family, NFPROTO_INET);
    assert_eq!(msg.table_name, Some(b"cyrene_fw".as_slice()));
    assert_eq!(msg.flags, Some(1));
    assert_eq!(msg.nlmsg.seq, 7);

    // NEWCHAIN with nested hook
    let mut b =
        NftMsgBuilder::start(&mut buf, NftMsgType::NewChain, NFPROTO_INET, 0, 8, 42).unwrap();
    b.put_cstr(NFTA_CHAIN_TABLE, "cyrene_fw").unwrap();
    b.put_cstr(NFTA_CHAIN_NAME, "input").unwrap();
    b.put_be_u32(NFTA_CHAIN_POLICY, 0).unwrap();
    b.put_chain_hook(Hook::Input as u32, -10).unwrap();
    let n = b.finish();
    let msg = parse_nft_message(&buf[..n]).unwrap();
    assert_eq!(msg.msg_type, NftMsgType::NewChain);
    assert_eq!(msg.chain_name, Some(b"input".as_slice()));
    assert_eq!(msg.chain_policy, Some(0));
    assert_eq!(msg.hook_num, Some(1));
    assert_eq!(msg.hook_priority, Some(-10));

    // NEWRULE
    let mut b =
        NftMsgBuilder::start(&mut buf, NftMsgType::NewRule, NFPROTO_INET, 0, 9, 42).unwrap();
    b.put_cstr(NFTA_RULE_TABLE, "cyrene_fw").unwrap();
    b.put_cstr(NFTA_RULE_CHAIN, "input").unwrap();
    b.put_be_u64(NFTA_RULE_HANDLE, 0xdead_beef_cafe).unwrap();
    let n = b.finish();
    let msg = parse_nft_message(&buf[..n]).unwrap();
    assert_eq!(msg.rule_handle, Some(0xdead_beef_cafe));

    // NEWSET
    let mut b =
        NftMsgBuilder::start(&mut buf, NftMsgType::NewSet, NFPROTO_INET, 0, 10, 42).unwrap();
    b.put_cstr(NFTA_SET_TABLE, "cyrene_fw").unwrap();
    b.put_cstr(NFTA_SET_NAME, "trusted").unwrap();
    b.put_be_u32(NFTA_SET_FLAGS, 0x4).unwrap();
    let n = b.finish();
    let msg = parse_nft_message(&buf[..n]).unwrap();
    assert_eq!(msg.set_name, Some(b"trusted".as_slice()));
    assert_eq!(msg.flags, Some(4));

    // Wrong subsystem fails
    let mut bad = [0u8; 20];
    NlMsgHdr {
        len: 20,
        msg_type: ((NFNL_SUBSYS_NFTABLES as u16 + 1) << 8) | 1,
        flags: 0,
        seq: 0,
        pid: 0,
    }
    .encode(&mut bad)
    .unwrap();
    assert_eq!(parse_nft_message(&bad), Err(NetlinkError::WrongSubsystem));

    // Zero-length nlattr terminates with error instead of looping forever
    let zero_attr = [0u8, 0, 1, 0];
    let mut it = NlAttrIter::new(&zero_attr);
    assert_eq!(it.next(), Some(Err(NetlinkError::InvalidAttrLength)));
    assert_eq!(it.next(), None);
}

#[test]
fn goto_return_unwinds_and_depth_limit_fails_closed() {
    // Chain 0 jumps to Chain 1; Chain 1 goto's Chain 2; Chain 2 returns to Chain 0's rule 1 (Accept).
    let mut tbl: Table<12, 2, 1, 1, 1> = Table::new();
    let mut c0 = Chain::new_base("base", Hook::Input, 0, Policy::Drop);
    c0.add_rule(Rule::new(Verdict::Jump(1)));
    c0.add_rule(Rule::new(Verdict::Accept));
    let mut c1 = Chain::new_regular("mid");
    c1.add_rule(Rule::new(Verdict::Goto(2)));
    c1.add_rule(Rule::new(Verdict::Drop)); // must be skipped on Return from Goto
    let mut c2 = Chain::new_regular("leaf");
    c2.add_rule(Rule::new(Verdict::Return));
    tbl.add_chain(c0);
    tbl.add_chain(c1);
    tbl.add_chain(c2);

    let pkt = parse_ip_packet(&build_ipv4_tcp_packet(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        1000,
        80,
        TcpFlags::SYN.0,
    ))
    .unwrap();
    let trace = tbl.evaluate_hook(
        Hook::Input,
        &pkt,
        IfName::from_name("eth0").unwrap(),
        IfName::EMPTY,
        CtState::New,
    );
    assert_eq!(trace.verdict, EvalVerdict::Accept);
    assert_eq!(trace.matched_rule, Some((0, 1)));

    // Depth chain 0 -> 1 -> ... -> 9 exceeds MAX_JUMP_DEPTH (8) and fails closed to Drop.
    let mut deep: Table<10, 1, 1, 1, 1> = Table::new();
    for i in 0..10usize {
        let mut ch = if i == 0 {
            Chain::new_base("c0", Hook::Input, 0, Policy::Accept)
        } else {
            Chain::new_regular("cx")
        };
        let action = if i < 9 {
            Verdict::Jump(i + 1)
        } else {
            Verdict::Accept
        };
        ch.add_rule(Rule::new(action));
        deep.add_chain(ch);
    }
    let dtrace = deep.evaluate_hook(
        Hook::Input,
        &pkt,
        IfName::from_name("eth0").unwrap(),
        IfName::EMPTY,
        CtState::New,
    );
    assert_eq!(dtrace.verdict, EvalVerdict::Drop);
    assert!(dtrace.loop_or_depth_exceeded);
    assert!(dtrace.fail_closed);
}

#[test]
fn firewall_engine_enforces_rpfilter_and_ipv6_nat() {
    let mut table: Table<2, 2, 2, 1, 1> = Table::new();
    let mut input = Chain::new_base("input", Hook::Input, 0, Policy::Accept);
    input.add_rule(Rule::new(Verdict::Accept).with_nat(NatAction::Dnat {
        ip: IpAddr::v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]),
        port: Some(8443),
    }));
    table.add_chain(input);

    let mut engine: FirewallEngine<2, 2, 2, 1, 1, 4, 2, 1> =
        FirewallEngine::new(table, CtQuota::default(), RpFilterMode::Strict);
    let eth0 = IfName::from_name("eth0").unwrap();
    let veth0 = IfName::from_name("veth0").unwrap();
    engine.routes.add_route(RouteEntry {
        prefix: IpPrefix::v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8).unwrap(),
        out_if: eth0,
        metric: 10,
    });

    let mut v6 = build_ipv6_tcp_packet(
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        40000,
        443,
        TcpFlags::SYN.0,
    );

    // Spoofed arrival on veth0 fails strict rpfilter.
    let d_spoof = engine.process_and_rewrite(Hook::Input, veth0, IfName::EMPTY, &mut v6, 10);
    assert_eq!(d_spoof.verdict, EvalVerdict::Drop);
    assert_eq!(d_spoof.rpfilter, RpFilterResult::DropAsymmetric);

    // Valid arrival on eth0 passes rpfilter and applies IPv6 DNAT.
    let d_ok = engine.process_and_rewrite(Hook::Input, eth0, IfName::EMPTY, &mut v6, 20);
    assert_eq!(d_ok.verdict, EvalVerdict::Accept);
    let after = parse_ip_packet(&v6).unwrap();
    assert_eq!(
        after.dst_ip,
        IpAddr::v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9])
    );
    assert_eq!(after.dst_port, 8443);
}

#[test]
fn cyrene_postrouting_excludes_tailscale0_masquerade() {
    let table = build_cyrene_table();
    let mut engine: FirewallEngine<8, 16, 4, 4, 8, 16, 8, 4> =
        FirewallEngine::new(table, CtQuota::default(), RpFilterMode::Disabled);
    let veth0 = IfName::from_name("veth0").unwrap();
    let ts0 = IfName::from_name("tailscale0").unwrap();
    let eth0 = IfName::from_name("eth0").unwrap();

    engine.masq.set(ts0, IpAddr::v4(100, 64, 0, 1));
    engine.masq.set(eth0, IpAddr::v4(203, 0, 113, 10));

    let mut p_ts = build_ipv4_udp_packet([172, 18, 0, 2], [100, 64, 0, 9], 51001, 6768);
    let d_ts = engine.process_and_rewrite(Hook::Postrouting, veth0, ts0, &mut p_ts, 100);
    assert_eq!(d_ts.verdict, EvalVerdict::Accept);
    assert!(d_ts.nat.is_none());
    assert_eq!(
        parse_ip_packet(&p_ts).unwrap().src_ip,
        IpAddr::v4(172, 18, 0, 2)
    );

    let mut p_eth = build_ipv4_udp_packet([172, 18, 0, 2], [8, 8, 8, 8], 51002, 53);
    let d_eth = engine.process_and_rewrite(Hook::Postrouting, veth0, eth0, &mut p_eth, 110);
    assert_eq!(d_eth.verdict, EvalVerdict::Accept);
    assert_eq!(d_eth.nat.unwrap().kind, NatKind::Masquerade);
    assert_eq!(
        parse_ip_packet(&p_eth).unwrap().src_ip,
        IpAddr::v4(203, 0, 113, 10)
    );
}

#[test]
fn nft_control_plane_batch_commit_abort_and_fail_closed() {
    use crate::control::{
        ControlError, NLMSG_ERROR, NLMSG_ERROR_LEN, NftControlPlane, encode_batch_msg, errno,
    };
    use crate::netlink::{NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFTA_RULE_EXPRESSIONS};

    let mut ctrl = NftControlPlane::new_cyrene();
    assert_eq!(ctrl.table_count(), 1);

    let mut buf = [0u8; 128];
    let mut reply = [0u8; NLMSG_ERROR_LEN];

    // Atomic batch commit: add table, chain, empty-expr counter rule, then commit.
    let n = encode_batch_msg(NFNL_MSG_BATCH_BEGIN, 1, 99, &mut buf).unwrap();
    assert_eq!(
        ctrl.handle_netlink_msg(&buf[..n], &mut reply),
        Ok(NLMSG_ERROR_LEN)
    );
    assert!(ctrl.is_batch_active());

    let mut b =
        NftMsgBuilder::start(&mut buf, NftMsgType::NewTable, NFPROTO_INET, 0, 2, 99).unwrap();
    b.put_cstr(NFTA_TABLE_NAME, "custom").unwrap();
    let n = b.finish();
    assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());

    let mut b =
        NftMsgBuilder::start(&mut buf, NftMsgType::NewChain, NFPROTO_INET, 0, 3, 99).unwrap();
    b.put_cstr(NFTA_CHAIN_TABLE, "custom").unwrap();
    b.put_cstr(NFTA_CHAIN_NAME, "audit").unwrap();
    let n = b.finish();
    assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());

    // Live table does not see uncommitted chain yet.
    assert_eq!(ctrl.engine.table.find_chain_by_name(b"audit"), None);

    // Malformed non-empty expression payload fails closed with EINVAL.
    let mut b =
        NftMsgBuilder::start(&mut buf, NftMsgType::NewRule, NFPROTO_INET, 0, 4, 99).unwrap();
    b.put_cstr(NFTA_RULE_TABLE, "custom").unwrap();
    b.put_cstr(NFTA_RULE_CHAIN, "audit").unwrap();
    b.put_attr(NFTA_RULE_EXPRESSIONS, &[1, 2, 3, 4]).unwrap();
    let n = b.finish();
    assert_eq!(
        ctrl.handle_netlink_msg(&buf[..n], &mut reply),
        Err(ControlError::Netlink(
            crate::netlink::NetlinkError::InvalidAttrLength
        ))
    );
    let rhdr = NlMsgHdr::parse(&reply).unwrap();
    assert_eq!(rhdr.msg_type, NLMSG_ERROR);
    let rc = i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]);
    assert_eq!(rc, -errno::EINVAL);

    // Empty-expr rule reservation succeeds and records handle 42.
    let mut b =
        NftMsgBuilder::start(&mut buf, NftMsgType::NewRule, NFPROTO_INET, 0, 5, 99).unwrap();
    b.put_cstr(NFTA_RULE_TABLE, "custom").unwrap();
    b.put_cstr(NFTA_RULE_CHAIN, "audit").unwrap();
    b.put_be_u64(NFTA_RULE_HANDLE, 42).unwrap();
    let n = b.finish();
    assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());

    let n = encode_batch_msg(NFNL_MSG_BATCH_END, 6, 99, &mut buf).unwrap();
    assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());
    assert!(!ctrl.is_batch_active());
    assert_eq!(ctrl.table_count(), 2);
    assert!(ctrl.engine.table.find_chain_by_name(b"audit").is_some());
    assert_eq!(ctrl.stats().batches_committed, 1);

    // Batch abort rolls back DELTABLE without touching live policy.
    let n = encode_batch_msg(NFNL_MSG_BATCH_BEGIN, 7, 99, &mut buf).unwrap();
    assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());
    let mut b =
        NftMsgBuilder::start(&mut buf, NftMsgType::DelTable, NFPROTO_INET, 0, 8, 99).unwrap();
    b.put_cstr(NFTA_TABLE_NAME, "cyrene").unwrap();
    let n = b.finish();
    assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());
    ctrl.abort_batch();
    assert_eq!(ctrl.table_count(), 2);
    assert!(ctrl.engine.table.find_chain_by_name(b"input").is_some());
    assert_eq!(ctrl.stats().batches_aborted, 1);

    // DELRULE by handle succeeds once and returns NotFound on repeat.
    let mut b =
        NftMsgBuilder::start(&mut buf, NftMsgType::DelRule, NFPROTO_INET, 0, 9, 99).unwrap();
    b.put_cstr(NFTA_RULE_TABLE, "custom").unwrap();
    b.put_be_u64(NFTA_RULE_HANDLE, 42).unwrap();
    let n = b.finish();
    assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());
    assert_eq!(
        ctrl.handle_netlink_msg(&buf[..n], &mut reply),
        Err(ControlError::NotFound)
    );

    // DELCHAIN refuses deleting a referenced Jump target with Busy.
    ctrl.insert_typed_rule(
        b"custom",
        b"input",
        Some(77),
        Rule::new(Verdict::Jump(
            ctrl.engine.table.find_chain_by_name(b"audit").unwrap(),
        )),
    )
    .unwrap();
    let mut b =
        NftMsgBuilder::start(&mut buf, NftMsgType::DelChain, NFPROTO_INET, 0, 10, 99).unwrap();
    b.put_cstr(NFTA_CHAIN_TABLE, "custom").unwrap();
    b.put_cstr(NFTA_CHAIN_NAME, "audit").unwrap();
    let n = b.finish();
    assert_eq!(
        ctrl.handle_netlink_msg(&buf[..n], &mut reply),
        Err(ControlError::Busy)
    );
}

#[test]
fn batch_predicates_and_length_guard() {
    use crate::control::{
        MAX_NLMSG_BYTES, encode_batch_msg, is_batch_begin, is_batch_end, validate_nlmsg_len,
    };
    use crate::netlink::{NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END};

    assert!(validate_nlmsg_len(0));
    assert!(validate_nlmsg_len(MAX_NLMSG_BYTES));
    assert!(!validate_nlmsg_len(MAX_NLMSG_BYTES + 1));

    let mut buf = [0u8; 20];
    let n = encode_batch_msg(NFNL_MSG_BATCH_BEGIN, 1, 1, &mut buf).unwrap();
    let bh = NlMsgHdr::parse(&buf[..n]).unwrap();
    assert!(is_batch_begin(bh));
    assert!(!is_batch_end(bh));

    let n = encode_batch_msg(NFNL_MSG_BATCH_END, 2, 1, &mut buf).unwrap();
    let eh = NlMsgHdr::parse(&buf[..n]).unwrap();
    assert!(!is_batch_begin(eh));
    assert!(is_batch_end(eh));
}

#[test]
fn socket_batch_processes_multiple_aligned_messages() {
    use crate::control::{LiveFirewall, NLMSG_ERROR, encode_batch_msg};
    use crate::netlink::{NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END};

    let mut fw = LiveFirewall::new_const();
    fw.ensure_init();
    let mut batch = [0u8; 40];
    let n1 = encode_batch_msg(NFNL_MSG_BATCH_BEGIN, 1, 7, &mut batch[..20]).unwrap();
    let n2 = encode_batch_msg(NFNL_MSG_BATCH_END, 2, 7, &mut batch[20..]).unwrap();
    assert_eq!(n1, 20);
    assert_eq!(n2, 20);

    let mut owner = false;
    let mut rcount = 0usize;
    let mut bad_type = false;
    fw.handle_socket_batch(&batch, 8, &mut owner, |r| {
        rcount += 1;
        if NlMsgHdr::parse(r).unwrap().msg_type != NLMSG_ERROR {
            bad_type = true;
        }
    });
    assert_eq!(rcount, 2);
    assert!(!bad_type);
    assert!(!owner);

    // Truncated trailing frame emits one error reply without panicking.
    let mut bad_rcount = 0usize;
    fw.handle_socket_batch(&batch[..24], 8, &mut owner, |_| bad_rcount += 1);
    assert_eq!(bad_rcount, 2);
    assert!(owner);
}

#[test]
fn nft_getgen_dump_and_six_tables() {
    use crate::control::{
        MAX_TABLES, NLM_F_DUMP, NLM_F_MULTI, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR_LEN,
        NftControlPlane,
    };
    use crate::netlink::{NFPROTO_IPV4, NFPROTO_IPV6, NFTA_GEN_ID, NFTA_TABLE_NAME};

    const { assert!(MAX_TABLES >= 6) };
    let mut ctrl = NftControlPlane::new_empty();
    let mut buf = [0u8; 128];
    let mut reply = [0u8; NLMSG_ERROR_LEN];

    // NFT_MSG_GETGEN returns NFT_MSG_NEWGEN with NFTA_GEN_ID.
    let b = NftMsgBuilder::start(&mut buf, NftMsgType::GetGen, 0, NLM_F_REQUEST, 1, 7).unwrap();
    let n = b.finish();
    let rlen = ctrl.handle_netlink_msg(&buf[..n], &mut reply).unwrap();
    let msg = parse_nft_message(&reply[..rlen]).unwrap();
    assert_eq!(msg.msg_type, NftMsgType::NewGen);
    let mut saw_gen_id = false;
    for a in NlAttrIter::new(msg.attrs) {
        let a = a.unwrap();
        if a.attr_type() == NFTA_GEN_ID {
            assert_eq!(a.as_be_u32().unwrap(), 0);
            saw_gen_id = true;
        }
    }
    assert!(saw_gen_id);

    // NLM_F_DUMP on GETTABLE terminates with NLMSG_DONE | NLM_F_MULTI.
    let b = NftMsgBuilder::start(
        &mut buf,
        NftMsgType::GetTable,
        0,
        NLM_F_REQUEST | NLM_F_DUMP,
        2,
        7,
    )
    .unwrap();
    let n = b.finish();
    let rlen = ctrl.handle_netlink_msg(&buf[..n], &mut reply).unwrap();
    let hdr = NlMsgHdr::parse(&reply[..rlen]).unwrap();
    assert_eq!(hdr.msg_type, NLMSG_DONE);
    assert_eq!(hdr.flags & NLM_F_MULTI, NLM_F_MULTI);

    // IPv4 + IPv6 filter, mangle, and nat tables all fit (6 tables).
    for (fam, name) in [
        (NFPROTO_IPV4, b"filter\0".as_slice()),
        (NFPROTO_IPV6, b"filter\0".as_slice()),
        (NFPROTO_IPV4, b"mangle\0".as_slice()),
        (NFPROTO_IPV6, b"mangle\0".as_slice()),
        (NFPROTO_IPV4, b"nat\0".as_slice()),
        (NFPROTO_IPV6, b"nat\0".as_slice()),
    ] {
        let mut b =
            NftMsgBuilder::start(&mut buf, NftMsgType::NewTable, fam, NLM_F_REQUEST, 3, 7).unwrap();
        b.put_attr(NFTA_TABLE_NAME, name).unwrap();
        let n = b.finish();
        assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());
    }
    assert_eq!(ctrl.table_count(), 6);
}

#[test]
fn nft_expr_compiler_and_ip46tables_compat_chains() {
    extern crate std;
    use crate::control::{
        ControlError, LiveFirewall, NLM_F_DUMP, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR_LEN,
        NftControlPlane, errno,
    };
    use crate::expr::{
        CompiledMatch, CompiledVerdict, NF_ACCEPT, NF_DROP, NFT_CMP_EQ, NFT_JUMP, NFT_META_L4PROTO,
        NFT_PAYLOAD_TRANSPORT_HEADER, NFTA_CMP_DATA, NFTA_CMP_OP, NFTA_CMP_SREG, NFTA_DATA_VALUE,
        NFTA_DATA_VERDICT, NFTA_EXPR_DATA, NFTA_EXPR_NAME, NFTA_IMMEDIATE_DATA,
        NFTA_IMMEDIATE_DREG, NFTA_LIST_ELEM, NFTA_MATCH_NAME, NFTA_META_DREG, NFTA_META_KEY,
        NFTA_PAYLOAD_BASE, NFTA_PAYLOAD_DREG, NFTA_PAYLOAD_LEN, NFTA_PAYLOAD_OFFSET,
        NFTA_VERDICT_CHAIN, NFTA_VERDICT_CODE, compile_nft_expressions,
    };
    use crate::netlink::{
        NFPROTO_IPV4, NFPROTO_IPV6, NFTA_CHAIN_NAME, NFTA_CHAIN_TABLE, NFTA_RULE_CHAIN,
        NFTA_RULE_EXPRESSIONS, NFTA_RULE_TABLE, NLA_F_NESTED,
    };
    use crate::packet::L4Proto;
    use crate::rules::{Match, PortRange};

    fn nla(out: &mut std::vec::Vec<u8>, ty: u16, nested: bool, payload: &[u8]) {
        let len = (4 + payload.len()) as u16;
        let raw_ty = if nested { ty | NLA_F_NESTED } else { ty };
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&raw_ty.to_ne_bytes());
        out.extend_from_slice(payload);
        let pad = (4 - (payload.len() & 3)) & 3;
        out.resize(out.len() + pad, 0);
    }

    fn expr_elem(out: &mut std::vec::Vec<u8>, name: &[u8], data: &[u8]) {
        let mut inner = std::vec::Vec::new();
        nla(&mut inner, NFTA_EXPR_NAME, false, name);
        if !data.is_empty() {
            nla(&mut inner, NFTA_EXPR_DATA, true, data);
        }
        nla(out, NFTA_LIST_ELEM, true, &inner);
    }

    // meta l4proto == tcp && th dport == 22 && counter && jump nixos-fw-accept
    let mut exprs = std::vec::Vec::new();
    let mut meta = std::vec::Vec::new();
    nla(&mut meta, NFTA_META_DREG, false, &1u32.to_be_bytes());
    nla(
        &mut meta,
        NFTA_META_KEY,
        false,
        &NFT_META_L4PROTO.to_be_bytes(),
    );
    expr_elem(&mut exprs, b"meta\0", &meta);

    let mut cmp_proto_data = std::vec::Vec::new();
    nla(&mut cmp_proto_data, NFTA_DATA_VALUE, false, &[6u8]);
    let mut cmp_proto = std::vec::Vec::new();
    nla(&mut cmp_proto, NFTA_CMP_SREG, false, &1u32.to_be_bytes());
    nla(
        &mut cmp_proto,
        NFTA_CMP_OP,
        false,
        &NFT_CMP_EQ.to_be_bytes(),
    );
    nla(&mut cmp_proto, NFTA_CMP_DATA, true, &cmp_proto_data);
    expr_elem(&mut exprs, b"cmp\0", &cmp_proto);

    let mut payload = std::vec::Vec::new();
    nla(&mut payload, NFTA_PAYLOAD_DREG, false, &1u32.to_be_bytes());
    nla(
        &mut payload,
        NFTA_PAYLOAD_BASE,
        false,
        &NFT_PAYLOAD_TRANSPORT_HEADER.to_be_bytes(),
    );
    nla(
        &mut payload,
        NFTA_PAYLOAD_OFFSET,
        false,
        &2u32.to_be_bytes(),
    );
    nla(&mut payload, NFTA_PAYLOAD_LEN, false, &2u32.to_be_bytes());
    expr_elem(&mut exprs, b"payload\0", &payload);

    let mut cmp_port_data = std::vec::Vec::new();
    nla(
        &mut cmp_port_data,
        NFTA_DATA_VALUE,
        false,
        &22u16.to_be_bytes(),
    );
    let mut cmp_port = std::vec::Vec::new();
    nla(&mut cmp_port, NFTA_CMP_SREG, false, &1u32.to_be_bytes());
    nla(&mut cmp_port, NFTA_CMP_OP, false, &NFT_CMP_EQ.to_be_bytes());
    nla(&mut cmp_port, NFTA_CMP_DATA, true, &cmp_port_data);
    expr_elem(&mut exprs, b"cmp\0", &cmp_port);

    expr_elem(&mut exprs, b"counter\0", &[]);

    let mut verdict = std::vec::Vec::new();
    nla(
        &mut verdict,
        NFTA_VERDICT_CODE,
        false,
        &NFT_JUMP.to_be_bytes(),
    );
    nla(
        &mut verdict,
        NFTA_VERDICT_CHAIN,
        false,
        b"nixos-fw-accept\0",
    );
    let mut imm_data = std::vec::Vec::new();
    nla(&mut imm_data, NFTA_DATA_VERDICT, true, &verdict);
    let mut imm = std::vec::Vec::new();
    nla(&mut imm, NFTA_IMMEDIATE_DREG, false, &0u32.to_be_bytes());
    nla(&mut imm, NFTA_IMMEDIATE_DATA, true, &imm_data);
    expr_elem(&mut exprs, b"immediate\0", &imm);

    let compiled = compile_nft_expressions(&exprs, NFPROTO_IPV4).unwrap();
    assert!(compiled.has_counter);
    assert_eq!(compiled.match_count, 2);
    assert_eq!(
        compiled.matches[0],
        Some(CompiledMatch::RuleMatch(Match::Proto(L4Proto::Tcp)))
    );
    assert_eq!(
        compiled.matches[1],
        Some(CompiledMatch::RuleMatch(Match::DstPort(PortRange::exact(
            22
        ))))
    );
    match compiled.verdict {
        CompiledVerdict::Jump { name, len } => assert_eq!(&name[..len], b"nixos-fw-accept"),
        other => panic!("unexpected verdict: {other:?}"),
    }

    // Compat rpfilter match + DROP verdict.
    let mut m_exprs = std::vec::Vec::new();
    let mut m_data = std::vec::Vec::new();
    nla(&mut m_data, NFTA_MATCH_NAME, false, b"rpfilter\0");
    expr_elem(&mut m_exprs, b"match\0", &m_data);
    let mut drop_v = std::vec::Vec::new();
    nla(
        &mut drop_v,
        NFTA_VERDICT_CODE,
        false,
        &NF_DROP.to_be_bytes(),
    );
    let mut drop_data = std::vec::Vec::new();
    nla(&mut drop_data, NFTA_DATA_VERDICT, true, &drop_v);
    let mut drop_imm = std::vec::Vec::new();
    nla(
        &mut drop_imm,
        NFTA_IMMEDIATE_DREG,
        false,
        &0u32.to_be_bytes(),
    );
    nla(&mut drop_imm, NFTA_IMMEDIATE_DATA, true, &drop_data);
    expr_elem(&mut m_exprs, b"immediate\0", &drop_imm);
    let mc = compile_nft_expressions(&m_exprs, NFPROTO_IPV4).unwrap();
    assert_eq!(mc.matches[0], Some(CompiledMatch::RpFilter));
    assert_eq!(mc.verdict, CompiledVerdict::Drop);

    // Unknown expression name fails closed with UnsupportedExpression (-EOPNOTSUPP).
    let mut bad = std::vec::Vec::new();
    expr_elem(&mut bad, b"bogus\0", &[]);
    let mut ctrl = NftControlPlane::new_empty();
    let mut buf = [0u8; 512];
    let mut reply = [0u8; NLMSG_ERROR_LEN];
    for fam in [NFPROTO_IPV4, NFPROTO_IPV6] {
        let mut b =
            NftMsgBuilder::start(&mut buf, NftMsgType::NewTable, fam, NLM_F_REQUEST, 1, 7).unwrap();
        b.put_cstr(NFTA_TABLE_NAME, "filter").unwrap();
        let n = b.finish();
        assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());

        let mut b =
            NftMsgBuilder::start(&mut buf, NftMsgType::NewChain, fam, NLM_F_REQUEST, 2, 7).unwrap();
        b.put_cstr(NFTA_CHAIN_TABLE, "filter").unwrap();
        b.put_cstr(NFTA_CHAIN_NAME, "nixos-fw").unwrap();
        let n = b.finish();
        assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());

        let mut b =
            NftMsgBuilder::start(&mut buf, NftMsgType::NewRule, fam, NLM_F_REQUEST, 3, 7).unwrap();
        b.put_cstr(NFTA_RULE_TABLE, "filter").unwrap();
        b.put_cstr(NFTA_RULE_CHAIN, "nixos-fw").unwrap();
        b.put_attr(NFTA_RULE_EXPRESSIONS, &exprs).unwrap();
        let n = b.finish();
        assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());
    }
    assert_eq!(ctrl.compat_chain_count(), 2);
    assert!(
        ctrl.compat_chain_meta(NFPROTO_IPV4, b"filter", b"nixos-fw")
            .is_some()
    );
    assert!(
        ctrl.compat_chain_meta(NFPROTO_IPV6, b"filter", b"nixos-fw")
            .is_some()
    );
    assert!(ctrl.compat_rule(NFPROTO_IPV4, b"filter", 1).is_some());
    assert!(ctrl.compat_rule(NFPROTO_IPV6, b"filter", 2).is_some());
    let mut b = NftMsgBuilder::start(
        &mut buf,
        NftMsgType::NewRule,
        NFPROTO_IPV4,
        NLM_F_REQUEST,
        4,
        7,
    )
    .unwrap();
    b.put_cstr(NFTA_RULE_TABLE, "filter").unwrap();
    b.put_cstr(NFTA_RULE_CHAIN, "nixos-fw").unwrap();
    b.put_attr(NFTA_RULE_EXPRESSIONS, &bad).unwrap();
    let n = b.finish();
    assert_eq!(
        ctrl.handle_netlink_msg(&buf[..n], &mut reply),
        Err(ControlError::UnsupportedExpression)
    );

    // GETTABLE dump / GETCHAIN hit & miss through LiveFirewall::handle_socket_batch.
    let mut live = LiveFirewall::new_const();
    let mut owner = false;
    let mut replies: std::vec::Vec<std::vec::Vec<u8>> = std::vec::Vec::new();
    let mut b = NftMsgBuilder::start(
        &mut buf,
        NftMsgType::NewTable,
        NFPROTO_IPV4,
        NLM_F_REQUEST,
        10,
        7,
    )
    .unwrap();
    b.put_cstr(NFTA_TABLE_NAME, "filter").unwrap();
    let n = b.finish();
    live.handle_socket_batch(&buf[..n], 8, &mut owner, |r| replies.push(r.to_vec()));
    let mut b = NftMsgBuilder::start(
        &mut buf,
        NftMsgType::NewChain,
        NFPROTO_IPV4,
        NLM_F_REQUEST,
        11,
        7,
    )
    .unwrap();
    b.put_cstr(NFTA_CHAIN_TABLE, "filter").unwrap();
    b.put_cstr(NFTA_CHAIN_NAME, "nixos-fw").unwrap();
    let n = b.finish();
    live.handle_socket_batch(&buf[..n], 8, &mut owner, |r| replies.push(r.to_vec()));

    replies.clear();
    let b = NftMsgBuilder::start(
        &mut buf,
        NftMsgType::GetTable,
        NFPROTO_IPV4,
        NLM_F_REQUEST | NLM_F_DUMP,
        12,
        7,
    )
    .unwrap();
    let n = b.finish();
    live.handle_socket_batch(&buf[..n], 8, &mut owner, |r| replies.push(r.to_vec()));
    assert_eq!(replies.len(), 2);
    assert_eq!(
        NlMsgHdr::parse(&replies[0]).unwrap().msg_type,
        NftMsgType::NewTable.nlmsg_type()
    );
    assert_eq!(NlMsgHdr::parse(&replies[1]).unwrap().msg_type, NLMSG_DONE);

    replies.clear();
    let mut b = NftMsgBuilder::start(
        &mut buf,
        NftMsgType::GetChain,
        NFPROTO_IPV4,
        NLM_F_REQUEST,
        13,
        7,
    )
    .unwrap();
    b.put_cstr(NFTA_CHAIN_TABLE, "filter").unwrap();
    b.put_cstr(NFTA_CHAIN_NAME, "nixos-fw").unwrap();
    let n = b.finish();
    live.handle_socket_batch(&buf[..n], 8, &mut owner, |r| replies.push(r.to_vec()));
    assert_eq!(replies.len(), 1);
    assert_eq!(
        NlMsgHdr::parse(&replies[0]).unwrap().msg_type,
        NftMsgType::NewChain.nlmsg_type()
    );

    replies.clear();
    let mut b = NftMsgBuilder::start(
        &mut buf,
        NftMsgType::GetChain,
        NFPROTO_IPV4,
        NLM_F_REQUEST,
        14,
        7,
    )
    .unwrap();
    b.put_cstr(NFTA_CHAIN_TABLE, "filter").unwrap();
    b.put_cstr(NFTA_CHAIN_NAME, "missing").unwrap();
    let n = b.finish();
    live.handle_socket_batch(&buf[..n], 8, &mut owner, |r| replies.push(r.to_vec()));
    assert_eq!(replies.len(), 1);
    assert_eq!(
        i32::from_ne_bytes(replies[0][16..20].try_into().unwrap()),
        -errno::ENOENT
    );

    let _ = NF_ACCEPT;
}

#[test]
fn nft_sec_regressions_fail_closed_and_family_scoped_deltable() {
    extern crate std;
    use crate::conntrack::CtStateMask;
    use crate::control::{ControlError, NLM_F_REQUEST, NLMSG_ERROR_LEN, NftControlPlane};
    use crate::expr::{
        CompiledMatch, CompiledRule, ExprError, NFT_CMP_NEQ, NFT_CT_STATE, NFTA_BITWISE_DREG,
        NFTA_BITWISE_LEN, NFTA_BITWISE_MASK, NFTA_BITWISE_SREG, NFTA_BITWISE_XOR, NFTA_CMP_DATA,
        NFTA_CMP_OP, NFTA_CMP_SREG, NFTA_CT_DREG, NFTA_CT_KEY, NFTA_DATA_VALUE, NFTA_EXPR_DATA,
        NFTA_EXPR_NAME, NFTA_LIST_ELEM, compile_nft_expressions,
    };
    use crate::netlink::{
        NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, NFTA_CHAIN_NAME, NFTA_CHAIN_TABLE,
        NFTA_RULE_CHAIN, NFTA_RULE_TABLE, NLA_F_NESTED,
    };
    use crate::rules::{Chain, Hook, Match, Policy};

    fn nla(out: &mut std::vec::Vec<u8>, ty: u16, nested: bool, payload: &[u8]) {
        let len = (4 + payload.len()) as u16;
        let raw_ty = if nested { ty | NLA_F_NESTED } else { ty };
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&raw_ty.to_ne_bytes());
        out.extend_from_slice(payload);
        let pad = (4 - (payload.len() & 3)) & 3;
        out.resize(out.len() + pad, 0);
    }

    fn expr_elem(out: &mut std::vec::Vec<u8>, name: &[u8], data: &[u8]) {
        let mut inner = std::vec::Vec::new();
        nla(&mut inner, NFTA_EXPR_NAME, false, name);
        if !data.is_empty() {
            nla(&mut inner, NFTA_EXPR_DATA, true, data);
        }
        nla(out, NFTA_LIST_ELEM, true, &inner);
    }

    fn ct_state_expr(mask: u32, xor: Option<u32>, cmp_val: &[u8]) -> std::vec::Vec<u8> {
        let mut exprs = std::vec::Vec::new();
        let mut ct = std::vec::Vec::new();
        nla(&mut ct, NFTA_CT_DREG, false, &1u32.to_be_bytes());
        nla(&mut ct, NFTA_CT_KEY, false, &NFT_CT_STATE.to_be_bytes());
        expr_elem(&mut exprs, b"ct\0", &ct);

        let mut mask_data = std::vec::Vec::new();
        nla(&mut mask_data, NFTA_DATA_VALUE, false, &mask.to_ne_bytes());
        let mut bw = std::vec::Vec::new();
        nla(&mut bw, NFTA_BITWISE_SREG, false, &1u32.to_be_bytes());
        nla(&mut bw, NFTA_BITWISE_DREG, false, &1u32.to_be_bytes());
        nla(&mut bw, NFTA_BITWISE_LEN, false, &4u32.to_be_bytes());
        nla(&mut bw, NFTA_BITWISE_MASK, true, &mask_data);
        if let Some(x) = xor {
            let mut xor_data = std::vec::Vec::new();
            nla(&mut xor_data, NFTA_DATA_VALUE, false, &x.to_ne_bytes());
            nla(&mut bw, NFTA_BITWISE_XOR, true, &xor_data);
        }
        expr_elem(&mut exprs, b"bitwise\0", &bw);

        let mut cmp_data = std::vec::Vec::new();
        nla(&mut cmp_data, NFTA_DATA_VALUE, false, cmp_val);
        let mut cmp = std::vec::Vec::new();
        nla(&mut cmp, NFTA_CMP_SREG, false, &1u32.to_be_bytes());
        nla(&mut cmp, NFTA_CMP_OP, false, &NFT_CMP_NEQ.to_be_bytes());
        nla(&mut cmp, NFTA_CMP_DATA, true, &cmp_data);
        expr_elem(&mut exprs, b"cmp\0", &cmp);
        exprs
    }

    // 1. to_rule4 must fail closed on every non-RuleMatch predicate.
    for pred in [
        CompiledMatch::RpFilter,
        CompiledMatch::PktType {
            pkt_type: 1,
            invert: false,
        },
        CompiledMatch::IcmpType(8),
        CompiledMatch::ValidatedOp,
    ] {
        let mut rule = CompiledRule::new();
        rule.matches[0] = Some(pred);
        rule.match_count = 1;
        assert_eq!(rule.to_rule4(|_| None), Err(ExprError::Unsupported));
    }

    // 2. CtState NEQ accepts exact zero val and u8 mask, rejects nonzero val and wide mask.
    let ok =
        compile_nft_expressions(&ct_state_expr(0x02, None, &[0, 0, 0, 0]), NFPROTO_INET).unwrap();
    assert_eq!(
        ok.matches[0],
        Some(CompiledMatch::RuleMatch(Match::CtState(CtStateMask(0x02))))
    );
    assert_eq!(
        compile_nft_expressions(
            &ct_state_expr(0x02, None, &0x02u32.to_ne_bytes()),
            NFPROTO_INET
        ),
        Err(ExprError::Unsupported)
    );
    assert_eq!(
        compile_nft_expressions(&ct_state_expr(0x100, None, &[0, 0, 0, 0]), NFPROTO_INET),
        Err(ExprError::Unsupported)
    );
    assert_eq!(
        compile_nft_expressions(
            &ct_state_expr(0x02, Some(0x01), &[0, 0, 0, 0]),
            NFPROTO_INET
        ),
        Err(ExprError::Unsupported)
    );

    // 3. Family-scoped DELTABLE deletes only the requested (family, name) table.
    let mut ctrl = NftControlPlane::new_empty();
    let mut buf = [0u8; 256];
    let mut reply = [0u8; NLMSG_ERROR_LEN];
    for fam in [NFPROTO_IPV4, NFPROTO_IPV6] {
        let mut b =
            NftMsgBuilder::start(&mut buf, NftMsgType::NewTable, fam, NLM_F_REQUEST, 1, 7).unwrap();
        b.put_cstr(NFTA_TABLE_NAME, "filter").unwrap();
        let n = b.finish();
        assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());

        let mut b =
            NftMsgBuilder::start(&mut buf, NftMsgType::NewChain, fam, NLM_F_REQUEST, 2, 7).unwrap();
        b.put_cstr(NFTA_CHAIN_TABLE, "filter").unwrap();
        b.put_cstr(NFTA_CHAIN_NAME, "nixos-fw").unwrap();
        let n = b.finish();
        assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());

        let mut b =
            NftMsgBuilder::start(&mut buf, NftMsgType::NewRule, fam, NLM_F_REQUEST, 3, 7).unwrap();
        b.put_cstr(NFTA_RULE_TABLE, "filter").unwrap();
        b.put_cstr(NFTA_RULE_CHAIN, "nixos-fw").unwrap();
        let n = b.finish();
        assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());
    }
    let _ = ctrl
        .engine
        .table
        .add_chain(Chain::new_base("primary", Hook::Input, 0, Policy::Accept));
    assert_eq!(ctrl.engine.table.chain_count(), 1);
    assert_eq!(ctrl.table_count(), 2);

    // Delete (ip6, "filter"): (ip, "filter") in slot 0 and primary Cyrene table must stay intact.
    let mut b = NftMsgBuilder::start(
        &mut buf,
        NftMsgType::DelTable,
        NFPROTO_IPV6,
        NLM_F_REQUEST,
        4,
        7,
    )
    .unwrap();
    b.put_cstr(NFTA_TABLE_NAME, "filter").unwrap();
    let n = b.finish();
    assert!(ctrl.handle_netlink_msg(&buf[..n], &mut reply).is_ok());

    assert_eq!(ctrl.table_count(), 1);
    assert_eq!(ctrl.engine.table.chain_count(), 1);
    assert!(
        ctrl.compat_chain_meta(NFPROTO_IPV4, b"filter", b"nixos-fw")
            .is_some()
    );
    assert!(
        ctrl.compat_chain_meta(NFPROTO_IPV6, b"filter", b"nixos-fw")
            .is_none()
    );
    assert!(ctrl.compat_rule(NFPROTO_IPV4, b"filter", 1).is_some());
    assert!(ctrl.compat_rule(NFPROTO_IPV6, b"filter", 2).is_none());

    // Deleting (ip6, "filter") again fails with NotFound.
    assert_eq!(
        ctrl.handle_netlink_msg(&buf[..n], &mut reply),
        Err(ControlError::NotFound)
    );
}

#[test]
fn nft_compat_get_allowlist_and_fail_closed() {
    extern crate std;
    use crate::control::{LiveFirewall, NLM_F_REQUEST, errno};
    use crate::netlink::{
        NFNL_MSG_COMPAT_GET, NFNL_SUBSYS_NFT_COMPAT, NFPROTO_IPV4, NFTA_COMPAT_NAME,
        NFTA_COMPAT_REV, NFTA_COMPAT_TYPE, NLA_F_NET_BYTEORDER, NfGenMsg, NlAttrIter, NlMsgHdr,
    };

    fn compat_msg(name: &[u8], rev: u32, ty: u32, seq: u32) -> std::vec::Vec<u8> {
        let mut attrs = std::vec::Vec::new();
        let nlen = (4 + name.len()) as u16;
        attrs.extend_from_slice(&nlen.to_ne_bytes());
        attrs.extend_from_slice(&NFTA_COMPAT_NAME.to_ne_bytes());
        attrs.extend_from_slice(name);
        let pad = (4 - (name.len() & 3)) & 3;
        attrs.resize(attrs.len() + pad, 0);
        for (atype, val) in [(NFTA_COMPAT_REV, rev), (NFTA_COMPAT_TYPE, ty)] {
            attrs.extend_from_slice(&8u16.to_ne_bytes());
            attrs.extend_from_slice(&(atype | NLA_F_NET_BYTEORDER).to_ne_bytes());
            attrs.extend_from_slice(&val.to_be_bytes());
        }
        let total = 20 + attrs.len();
        let mut msg = std::vec::Vec::with_capacity(total);
        msg.resize(20, 0);
        let hdr = NlMsgHdr {
            len: total as u32,
            msg_type: ((NFNL_SUBSYS_NFT_COMPAT as u16) << 8) | (NFNL_MSG_COMPAT_GET as u16),
            flags: NLM_F_REQUEST,
            seq,
            pid: 7,
        };
        let _ = hdr.encode(&mut msg);
        let _ = (NfGenMsg {
            family: NFPROTO_IPV4,
            version: 0,
            res_id: 0,
        })
        .encode(&mut msg[16..]);
        msg.extend_from_slice(&attrs);
        msg
    }

    let mut live = LiveFirewall::new_const();
    let mut owner = false;
    let mut replies: std::vec::Vec<std::vec::Vec<u8>> = std::vec::Vec::new();

    // Allowlisted match (conntrack rev 3) returns 0x0b00 echo reply.
    let q = compat_msg(b"conntrack\0", 3, 0, 42);
    live.handle_socket_batch(&q, 4, &mut owner, |r| replies.push(r.to_vec()));
    assert_eq!(replies.len(), 1);
    let rh = NlMsgHdr::parse(&replies[0]).unwrap();
    assert_eq!(rh.subsystem(), NFNL_SUBSYS_NFT_COMPAT);
    assert_eq!(rh.cmd(), NFNL_MSG_COMPAT_GET);
    let mut got_rev = None;
    for a in NlAttrIter::new(&replies[0][20..]) {
        let a = a.unwrap();
        if a.attr_type() == NFTA_COMPAT_REV {
            got_rev = Some(a.as_be_u32().unwrap());
        }
    }
    assert_eq!(got_rev, Some(3));

    // Unknown match fails closed with -ENOENT.
    replies.clear();
    let q = compat_msg(b"evilmod\0", 0, 0, 43);
    live.handle_socket_batch(&q, 4, &mut owner, |r| replies.push(r.to_vec()));
    assert_eq!(replies.len(), 1);
    assert_eq!(
        i32::from_ne_bytes(replies[0][16..20].try_into().unwrap()),
        -errno::ENOENT
    );

    // Out-of-range revision fails closed with -ENOENT.
    replies.clear();
    let q = compat_msg(b"conntrack\0", 99, 0, 44);
    live.handle_socket_batch(&q, 4, &mut owner, |r| replies.push(r.to_vec()));
    assert_eq!(replies.len(), 1);
    assert_eq!(
        i32::from_ne_bytes(replies[0][16..20].try_into().unwrap()),
        -errno::ENOENT
    );
}

fn write_ipv6_header(dst: &mut [u8], next_hdr: u8, payload_len: u16) {
    dst[..40].fill(0);
    dst[0] = 0x60;
    dst[4..6].copy_from_slice(&payload_len.to_be_bytes());
    dst[6] = next_hdr;
    dst[7] = 64;
    dst[23] = 1;
    dst[39] = 2;
}

fn build_tcp_hdr(sport: u16, dport: u16, flags: u8) -> [u8; 20] {
    let mut t = [0u8; 20];
    t[0..2].copy_from_slice(&sport.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[12] = 0x50;
    t[13] = flags;
    t
}

#[test]
fn ipv6_duplicate_fragment_header_rejected_fail_closed() {
    // Initial fragment (MF=1) followed by atomic fragment (offset=0, MF=0).
    // Previously line 609 overwrote is_fragment back to false.
    let mut pkt = [0u8; 40 + 8 + 8 + 20];
    write_ipv6_header(&mut pkt, 44, 8 + 8 + 20);
    pkt[40..48].copy_from_slice(&[44, 0, 0x00, 0x01, 0, 0, 0, 1]);
    pkt[48..56].copy_from_slice(&[6, 0, 0x00, 0x00, 0, 0, 0, 2]);
    pkt[56..76].copy_from_slice(&build_tcp_hdr(12345, 443, TcpFlags::SYN.0));
    assert_eq!(parse_ip_packet(&pkt), Err(PacketError::DuplicateFragHeader));

    // Non-initial fragment chained into a second Fragment header must fail closed.
    let mut pkt2 = [0u8; 40 + 8 + 8];
    write_ipv6_header(&mut pkt2, 44, 8 + 8);
    pkt2[40..48].copy_from_slice(&[44, 0, 0x00, 0x08, 0, 0, 0, 1]);
    pkt2[48..56].copy_from_slice(&[6, 0, 0x00, 0x00, 0, 0, 0, 2]);
    assert_eq!(
        parse_ip_packet(&pkt2),
        Err(PacketError::DuplicateFragHeader)
    );

    // FirewallEngine drops duplicate fragment packets as malformed.
    let mut table: Table<1, 1, 0, 0, 0> = Table::new();
    let mut input = Chain::new_base("in", Hook::Input, 0, Policy::Accept);
    input.add_rule(Rule::new(Verdict::Accept));
    table.add_chain(input);
    let mut fw: FirewallEngine<1, 1, 0, 0, 0, 4, 2, 1> =
        FirewallEngine::new(table, CtQuota::default(), RpFilterMode::Disabled);
    let dec = fw.process_packet_bytes(Hook::Input, IfName::EMPTY, IfName::EMPTY, &pkt, 10);
    assert_eq!(dec.verdict, EvalVerdict::Drop);
    assert!(dec.malformed);
    assert_eq!(dec.parse_error, Some(PacketError::DuplicateFragHeader));
}

#[test]
fn ipv6_non_initial_fragment_zeroes_ports_and_marks_invalid_tcp_ct() {
    let mut pkt = [0u8; 40 + 8 + 20];
    write_ipv6_header(&mut pkt, 44, 8 + 20);
    // frag_offset = 1 (byte 0x0008), MF = 0, next_hdr = TCP (6).
    pkt[40..48].copy_from_slice(&[6, 0, 0x00, 0x08, 0, 0, 0, 7]);
    pkt[48..68].copy_from_slice(&build_tcp_hdr(4444, 22, TcpFlags::SYN.0));

    let parsed = parse_ip_packet(&pkt).unwrap();
    assert!(parsed.is_fragment);
    assert_eq!(parsed.proto, L4Proto::Tcp);
    assert_eq!(parsed.src_port, 0);
    assert_eq!(parsed.dst_port, 0);
    assert_eq!(parsed.tcp_flags, TcpFlags::NONE);

    let mut ct: ConntrackTable<4> = ConntrackTable::new(CtQuota::default());
    assert_eq!(ct.classify(&parsed, 10).state, CtState::Invalid);
}

#[test]
fn live_firewall_egress_55_byte_ipv4_tcp_idle_and_routes() {
    use crate::control::LiveFirewall;

    let mut fw = LiveFirewall::new_const();
    fw.ensure_init();
    assert!(fw.ctrl.engine.routes.add_route(RouteEntry {
        prefix: IpPrefix::v4(10, 0, 2, 0, 24).unwrap(),
        out_if: IfName::from_name("eth0").unwrap(),
        metric: 10,
    }));
    assert!(fw.ctrl.engine.routes.add_route(RouteEntry {
        prefix: IpPrefix::v4(0, 0, 0, 0, 0).unwrap(),
        out_if: IfName::from_name("eth0").unwrap(),
        metric: 100,
    }));

    let mut routes = [None; 4];
    assert_eq!(fw.snapshot_routes(&mut routes), 2);
    assert_eq!(routes[0].unwrap().prefix.prefix_len, 24);
    assert_eq!(routes[1].unwrap().prefix.prefix_len, 0);

    let syn = build_ipv4_tcp_packet([10, 0, 2, 15], [1, 1, 1, 1], 50123, 443, TcpFlags::SYN.0);
    let syn_ack = build_ipv4_tcp_packet(
        [1, 1, 1, 1],
        [10, 0, 2, 15],
        443,
        50123,
        TcpFlags::SYN.0 | TcpFlags::ACK.0,
    );
    let ack = build_ipv4_tcp_packet([10, 0, 2, 15], [1, 1, 1, 1], 50123, 443, TcpFlags::ACK.0);

    assert_eq!(
        fw.filter_egress("eth0", &syn, 10_000).verdict,
        EvalVerdict::Accept
    );
    assert_eq!(
        fw.filter_ingress("eth0", &syn_ack, 10_020).verdict,
        EvalVerdict::Accept
    );
    assert_eq!(
        fw.filter_egress("eth0", &ack, 10_040).verdict,
        EvalVerdict::Accept
    );

    // 41-byte IPv4 packet (55-byte Ethernet frame: 14 Eth + 20 IPv4 + 20 TCP + 1B payload)
    // after 15 minutes idle (900_000 ms) must stay Established and accepted.
    let mut keepalive_55 = [0u8; 41];
    keepalive_55[..40].copy_from_slice(&build_ipv4_tcp_packet(
        [10, 0, 2, 15],
        [1, 1, 1, 1],
        50123,
        443,
        TcpFlags::ACK.0 | TcpFlags::PSH.0,
    ));
    keepalive_55[2..4].copy_from_slice(&41u16.to_be_bytes());
    keepalive_55[40] = 0x00;
    let dec = fw.filter_egress("eth0", &keepalive_55, 910_040);
    assert_eq!(dec.verdict, EvalVerdict::Accept);
    assert_eq!(dec.ct_state, CtState::Established);

    // Orphan 55-byte TCP ACK with no conntrack entry still fails closed on ingress and egress.
    let mut orphan_55 = keepalive_55;
    orphan_55[20..22].copy_from_slice(&50999u16.to_be_bytes());
    let orphan_in = fw.filter_ingress("eth0", &orphan_55, 910_050);
    assert_eq!(orphan_in.verdict, EvalVerdict::Drop);
    assert_eq!(orphan_in.ct_state, CtState::Invalid);
    let orphan_out = fw.filter_egress("eth0", &orphan_55, 910_060);
    assert_eq!(orphan_out.verdict, EvalVerdict::Drop);
    assert_eq!(orphan_out.ct_state, CtState::Invalid);

    // Malformed 55-byte IPv4 TCP frame with data_off=24 > 21 fails closed as malformed.
    let mut bad_55 = keepalive_55;
    bad_55[32] = 6 << 4;
    let bad_dec = fw.filter_egress("eth0", &bad_55, 910_070);
    assert_eq!(bad_dec.verdict, EvalVerdict::Drop);
    assert!(bad_dec.malformed);
    assert_eq!(bad_dec.parse_error, Some(PacketError::InvalidTcpDataOffset));
}

#[test]
fn ipv6_ah_51_extension_header_unwrapped_for_l4_filtering() {
    // RFC 4302 AH: hdr_len = (payload_len_field + 2) * 4.
    // Field = 2 -> (2 + 2) * 4 = 16 bytes.
    let mut pkt = [0u8; 40 + 16 + 20];
    write_ipv6_header(&mut pkt, 51, 16 + 20);
    pkt[40] = 6; // TCP
    pkt[41] = 2; // 16 bytes total
    pkt[56..76].copy_from_slice(&build_tcp_hdr(50000, 443, TcpFlags::SYN.0));

    let parsed = parse_ip_packet(&pkt).unwrap();
    assert_eq!(parsed.proto, L4Proto::Tcp);
    assert_eq!(parsed.src_port, 50000);
    assert_eq!(parsed.dst_port, 443);
    assert_eq!(parsed.l4_offset, 56);
    assert!(!parsed.is_fragment);

    // A DstPort 443 drop rule now catches TCP wrapped in AH(51).
    let mut table: Table<1, 1, 1, 0, 0> = Table::new();
    let mut input = Chain::new_base("in", Hook::Input, 0, Policy::Accept);
    input.add_rule(Rule::new(Verdict::Drop).with_matches(&[Match::DstPort(PortRange::exact(443))]));
    table.add_chain(input);
    let mut fw: FirewallEngine<1, 1, 1, 0, 0, 4, 2, 1> =
        FirewallEngine::new(table, CtQuota::default(), RpFilterMode::Disabled);
    let dec = fw.process_packet_bytes(Hook::Input, IfName::EMPTY, IfName::EMPTY, &pkt, 10);
    assert_eq!(dec.verdict, EvalVerdict::Drop);
    assert!(!dec.malformed);

    // Truncated AH(51) header fails closed.
    let mut trunc = [0u8; 40 + 8];
    write_ipv6_header(&mut trunc, 51, 8);
    trunc[40..48].copy_from_slice(&[6, 2, 0, 0, 0, 0, 0, 0]); // claims 16 bytes, only 8 present
    assert_eq!(parse_ip_packet(&trunc), Err(PacketError::Truncated));

    // > MAX_IPV6_EXT_HDRS AH headers fail closed (valid 12-byte RFC 4302 AH headers).
    let mut many = [0u8; 40 + (MAX_IPV6_EXT_HDRS + 1) * 12];
    write_ipv6_header(&mut many, 51, ((MAX_IPV6_EXT_HDRS + 1) * 12) as u16);
    for i in 0..=MAX_IPV6_EXT_HDRS {
        let nxt = if i == MAX_IPV6_EXT_HDRS { 6 } else { 51 };
        let off = 40 + i * 12;
        many[off] = nxt;
        many[off + 1] = 1; // (1 + 2) * 4 = 12 bytes
    }
    assert_eq!(parse_ip_packet(&many), Err(PacketError::TooManyExtHeaders));
}

#[test]
fn ipv6_ah_zero_length_and_frag_ah_duplicate_frag_rejected() {
    // RFC 4302 AH with payload_len=0 (< 12 bytes) must fail closed.
    let mut ah0 = [0u8; 40 + 12];
    write_ipv6_header(&mut ah0, 51, 12);
    ah0[40] = 6; // TCP
    ah0[41] = 0; // Invalid: only 8 bytes, truncates Seq field
    assert_eq!(parse_ip_packet(&ah0), Err(PacketError::LengthMismatch));

    // Initial fragment (MF=1) -> AH(51, 16B) -> duplicate Fragment(44) must fail closed.
    let mut chained = [0u8; 40 + 8 + 16 + 8];
    write_ipv6_header(&mut chained, 44, 8 + 16 + 8);
    chained[40..48].copy_from_slice(&[51, 0, 0x00, 0x01, 0, 0, 0, 9]);
    chained[48] = 44; // second Fragment header after AH
    chained[49] = 2; // 16-byte AH
    chained[64..72].copy_from_slice(&[6, 0, 0x00, 0x00, 0, 0, 0, 10]);
    assert_eq!(
        parse_ip_packet(&chained),
        Err(PacketError::DuplicateFragHeader)
    );
}

#[test]
fn ipv4_and_ipv6_fragment_offset_overflow_rejected() {
    // IPv6: frag_offset = 8191 (65528 bytes) + 16 bytes payload = 65544 > u16::MAX.
    let mut v6 = [0u8; 40 + 8 + 16];
    write_ipv6_header(&mut v6, 44, 24);
    let off_flags = 8191u16 << 3;
    v6[40] = 17; // UDP
    v6[42..44].copy_from_slice(&off_flags.to_be_bytes());
    assert_eq!(parse_ip_packet(&v6), Err(PacketError::LengthMismatch));

    // IPv4: frag_offset = 8191 (65528 bytes) + 20B hdr + 12B payload > u16::MAX.
    let mut v4 = [0u8; 32];
    v4[0] = 0x45;
    v4[2..4].copy_from_slice(&32u16.to_be_bytes());
    v4[6..8].copy_from_slice(&8191u16.to_be_bytes());
    v4[8] = 64;
    v4[9] = 17;
    assert_eq!(parse_ip_packet(&v4), Err(PacketError::LengthMismatch));
}

#[test]
fn fragmented_udp_icmp_other_rejected_by_conntrack_and_nat() {
    use crate::nat::{NatBinding, NatError};

    let mut table: Table<1, 2, 1, 0, 0> = Table::new();
    let mut input = Chain::new_base("in", Hook::Input, 0, Policy::Drop);
    input.add_rule(
        Rule::new(Verdict::Accept)
            .with_matches(&[Match::CtState(crate::conntrack::CtStateMask::ESTABLISHED)]),
    );
    input.add_rule(Rule::new(Verdict::Accept));
    table.add_chain(input);
    let mut fw: FirewallEngine<1, 2, 1, 0, 0, 4, 2, 1> =
        FirewallEngine::new(table, CtQuota::default(), RpFilterMode::Disabled);

    for next_hdr in [17u8, 58u8, 47u8] {
        let mut pkt = [0u8; 40 + 8 + 16];
        write_ipv6_header(&mut pkt, 44, 24);
        // Non-initial fragment (frag_offset = 1, MF = 0).
        pkt[40..48].copy_from_slice(&[next_hdr, 0, 0x00, 0x08, 0, 0, 0, 1]);
        let parsed = parse_ip_packet(&pkt).unwrap();
        assert!(parsed.is_fragment);
        assert_eq!(parsed.src_port, 0);
        assert_eq!(parsed.dst_port, 0);

        let dec = fw.process_packet_bytes(Hook::Input, IfName::EMPTY, IfName::EMPTY, &pkt, 10);
        assert_eq!(dec.verdict, EvalVerdict::Drop);
        assert_eq!(dec.ct_state, CtState::Invalid);
        assert_eq!(dec.ct_error, Some(CtError::InvalidPacket));
        assert_eq!(fw.conntrack.len(), 0);

        let binding = NatBinding {
            kind: NatKind::Snat,
            orig_ip: parsed.src_ip,
            orig_port: 0,
            trans_ip: parsed.dst_ip,
            trans_port: 1234,
        };
        assert_eq!(
            apply_nat_to_packet(&mut pkt, &parsed, &binding, CtDir::Original),
            Err(NatError::Packet(PacketError::UnsupportedProtocol))
        );
    }
}
