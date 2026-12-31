//! Bounded Kani CBMC verification proofs for `net-fw` (`M6.8b.1`).
//!
//! Zero `kani::assume` calls: every harness constructs total domains directly
//! via masking or bounded symbolic choices so CBMC verifies cleanly and quickly.

use crate::conntrack::{ConntrackTable, CtQuota, CtState};
use crate::firewall::FirewallEngine;
use crate::nat::{CtDir, NatBinding, NatKind, apply_nat_to_packet};
use crate::netlink::{NlAttrIter, parse_nft_message};
use crate::packet::{IfName, IpAddr, IpPrefix, L4Proto, ParsedPacket, TcpFlags, parse_ip_packet};
use crate::rpfilter::{RouteEntry, RouteTable, RpFilterMode, RpFilterResult, check_rpfilter};
use crate::rules::{
    Chain, EvalVerdict, Hook, MAX_EVAL_STEPS, MAX_JUMP_DEPTH, Policy, Rule, Table, Verdict,
};

fn symbolic_verdict() -> Verdict {
    match kani::any::<u8>() & 0x07 {
        0 => Verdict::Accept,
        1 => Verdict::Drop,
        2 => Verdict::Jump((kani::any::<u8>() & 0x03) as usize),
        3 => Verdict::Goto((kani::any::<u8>() & 0x03) as usize),
        4 => Verdict::Return,
        _ => Verdict::Continue,
    }
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(4)]
fn kani_rule_chain_termination_and_loop_fail_closed() {
    let mut table: Table<3, 1, 0, 0, 0> = Table::new();
    let mut c0 = Chain::new_base("c0", Hook::Input, 0, Policy::Drop);
    let mut c1 = Chain::new_regular("c1");
    let mut c2 = Chain::new_regular("c2");

    c0.add_rule(Rule::new(symbolic_verdict()));
    c1.add_rule(Rule::new(symbolic_verdict()));
    c2.add_rule(Rule::new(symbolic_verdict()));
    table.add_chain(c0);
    table.add_chain(c1);
    table.add_chain(c2);

    let pkt = ParsedPacket {
        src_ip: IpAddr::v4(10, 0, 0, 1),
        dst_ip: IpAddr::v4(10, 0, 0, 2),
        proto: L4Proto::Tcp,
        src_port: 12345,
        dst_port: 6768,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::SYN,
        ttl_or_hlim: 64,
        l4_offset: 20,
        total_len: 40,
        is_fragment: false,
    };

    let trace = table.evaluate_hook_with_step_limit(
        Hook::Input,
        &pkt,
        IfName::EMPTY,
        IfName::EMPTY,
        CtState::New,
        3,
    );

    assert!(trace.rules_evaluated <= 3);
    assert!(trace.rules_evaluated <= MAX_EVAL_STEPS);
    assert!(trace.max_depth_reached <= MAX_JUMP_DEPTH);
    if trace.loop_or_depth_exceeded || trace.fail_closed {
        assert!(trace.verdict == EvalVerdict::Drop);
    }
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(3)]
fn kani_conntrack_quota_non_exceedance() {
    let max_entries = (kani::any::<u8>() & 0x03) as usize;
    let max_per_src = (kani::any::<u8>() & 0x03) as usize;
    let max_tcp_syn = (kani::any::<u8>() & 0x03) as usize;
    let evict = kani::any::<bool>();

    let quota = CtQuota {
        max_entries,
        max_per_src_ip: max_per_src,
        max_tcp_syn,
        evict_unassured_first: evict,
        ..CtQuota::default()
    };

    let mut ct: ConntrackTable<2> = ConntrackTable::new(quota);
    let eff_max = ct.effective_max();

    let src_last_1 = kani::any::<u8>() & 0x01;
    let is_tcp_1 = kani::any::<bool>();
    let pkt1 = ParsedPacket {
        src_ip: IpAddr::v4(192, 0, 2, src_last_1),
        dst_ip: IpAddr::v4(198, 51, 100, 1),
        proto: if is_tcp_1 { L4Proto::Tcp } else { L4Proto::Udp },
        src_port: 1000,
        dst_port: 80,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: if is_tcp_1 {
            TcpFlags::SYN
        } else {
            TcpFlags::NONE
        },
        ttl_or_hlim: 64,
        l4_offset: 20,
        total_len: 40,
        is_fragment: false,
    };
    let _ = ct.track_accepted(&pkt1, 10, None, None);
    assert!(ct.len() <= eff_max);
    assert!(ct.len() <= 2);
    assert!(ct.count_by_src(IpAddr::v4(192, 0, 2, src_last_1)) <= max_per_src);
    assert!(ct.count_half_open_syn() <= max_tcp_syn);

    let src_last_2 = kani::any::<u8>() & 0x01;
    let is_tcp_2 = kani::any::<bool>();
    let pkt2 = ParsedPacket {
        src_ip: IpAddr::v4(192, 0, 2, src_last_2),
        dst_ip: IpAddr::v4(198, 51, 100, 1),
        proto: if is_tcp_2 { L4Proto::Tcp } else { L4Proto::Udp },
        src_port: 1001,
        dst_port: 80,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: if is_tcp_2 {
            TcpFlags::SYN
        } else {
            TcpFlags::NONE
        },
        ttl_or_hlim: 64,
        l4_offset: 20,
        total_len: 40,
        is_fragment: false,
    };
    let _ = ct.track_accepted(&pkt2, 20, None, None);
    assert!(ct.len() <= eff_max);
    assert!(ct.len() <= 2);
    assert!(ct.count_by_src(IpAddr::v4(192, 0, 2, src_last_2)) <= max_per_src);
    assert!(ct.count_half_open_syn() <= max_tcp_syn);
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(3)]
fn kani_malformed_packets_fail_closed_drop() {
    let raw: [u8; 20] = kani::any();
    let len = (kani::any::<u8>() as usize) % (raw.len() + 1);
    let slice = &raw[..len];

    let mut table: Table<1, 1, 0, 0, 0> = Table::new();
    let mut input = Chain::new_base("in", Hook::Input, 0, Policy::Accept);
    input.add_rule(Rule::new(Verdict::Accept));
    table.add_chain(input);

    let mut engine: FirewallEngine<1, 1, 0, 0, 0, 1, 1, 1> =
        FirewallEngine::new(table, CtQuota::default(), RpFilterMode::Disabled);

    let decision = engine.process_packet_bytes(Hook::Input, IfName::EMPTY, IfName::EMPTY, slice, 0);

    if parse_ip_packet(slice).is_err() {
        assert!(decision.verdict == EvalVerdict::Drop);
        assert!(decision.malformed);
        assert!(decision.parse_error.is_some());
    }
}

#[kani::proof]
fn kani_ip_prefix_contains_no_overflow() {
    let v4_net: [u8; 4] = kani::any();
    let v4_ip: [u8; 4] = kani::any();
    let plen: u8 = kani::any();
    let p4 = IpPrefix {
        addr: IpAddr::V4(v4_net),
        prefix_len: plen,
    };
    let res4 = p4.contains(IpAddr::V4(v4_ip));
    if plen == 0 {
        assert!(res4);
    } else if plen > 32 {
        assert!(!res4);
    } else if plen == 32 {
        assert!(res4 == (v4_net == v4_ip));
    }

    let v6_net: [u8; 16] = kani::any();
    let v6_ip: [u8; 16] = kani::any();
    let p6 = IpPrefix {
        addr: IpAddr::V6(v6_net),
        prefix_len: plen,
    };
    let res6 = p6.contains(IpAddr::V6(v6_ip));
    if plen == 0 {
        assert!(res6);
    } else if plen > 128 {
        assert!(!res6);
    } else if plen == 128 {
        assert!(res6 == (v6_net == v6_ip));
    }
    // Cross-family always false.
    assert!(!p4.contains(IpAddr::V6(v6_ip)));
    assert!(!p6.contains(IpAddr::V4(v4_ip)));
}

#[kani::proof]
fn kani_rpfilter_strict_and_loose_sound() {
    let mut routes: RouteTable<2> = RouteTable::new();
    let eth0 = IfName::from_name("eth0").unwrap();
    let veth0 = IfName::from_name("veth0").unwrap();
    routes.add_route(RouteEntry {
        prefix: IpPrefix::v4(10, 0, 0, 0, 8).unwrap(),
        out_if: veth0,
        metric: 10,
    });
    let src = IpAddr::V4(kani::any());
    let in_if = if kani::any::<bool>() { eth0 } else { veth0 };

    let matched = routes.lookup(src);
    let loose = check_rpfilter(RpFilterMode::Loose, &routes, src, in_if);
    let strict = check_rpfilter(RpFilterMode::Strict, &routes, src, in_if);

    match matched {
        None => {
            assert!(loose == RpFilterResult::DropNoRoute);
            assert!(strict == RpFilterResult::DropNoRoute);
        }
        Some(best) => {
            assert!(loose == RpFilterResult::Pass);
            if best.out_if == in_if {
                assert!(strict == RpFilterResult::Pass);
            } else {
                assert!(strict == RpFilterResult::DropAsymmetric);
            }
        }
    }
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(2)]
fn kani_nfnl_parser_no_panic_and_terminates() {
    let buf: [u8; 24] = kani::any();
    let len = (kani::any::<u8>() as usize) % (buf.len() + 1);
    let _ = parse_nft_message(&buf[..len]);
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_nlattr_iter_terminates() {
    let attr_buf: [u8; 16] = kani::any();
    let attr_len = (kani::any::<u8>() as usize) % (attr_buf.len() + 1);
    let mut iter = NlAttrIter::new(&attr_buf[..attr_len]);
    let mut steps = 0usize;
    while steps < 5 {
        if iter.next().is_none() {
            break;
        }
        steps += 1;
    }
    assert!(iter.next().is_none());
}

#[kani::proof]
fn kani_control_batch_framing_and_nlmsg_error_roundtrip() {
    use crate::control::{
        ControlError, NLMSG_ERROR, NLMSG_ERROR_LEN, encode_batch_msg, encode_nlmsg_error,
    };
    use crate::netlink::{NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFNL_SUBSYS_NONE, NlMsgHdr};

    let cmd = if kani::any::<bool>() {
        NFNL_MSG_BATCH_BEGIN
    } else {
        NFNL_MSG_BATCH_END
    };
    let seq: u32 = kani::any();
    let pid: u32 = kani::any();
    let mut batch_buf = [0u8; 20];
    let n = encode_batch_msg(cmd, seq, pid, &mut batch_buf).unwrap();
    assert!(n == 20);
    let hdr = NlMsgHdr::parse(&batch_buf[..n]).unwrap();
    assert!(hdr.subsystem() == NFNL_SUBSYS_NONE);
    assert!(u16::from(hdr.cmd()) == cmd);
    assert!(hdr.seq == seq);
    assert!(hdr.pid == pid);

    let err = match kani::any::<u8>() & 0x07 {
        0 => ControlError::NotFound,
        1 => ControlError::AlreadyExists,
        2 => ControlError::Busy,
        3 => ControlError::NoSpace,
        4 => ControlError::InvalidArg,
        _ => ControlError::UnsupportedExpression,
    };
    assert!(err.to_errno() > 0);
    let mut reply = [0u8; NLMSG_ERROR_LEN];
    let rn = encode_nlmsg_error(hdr, -err.to_errno(), &mut reply);
    assert!(rn == NLMSG_ERROR_LEN);
    let rhdr = NlMsgHdr::parse(&reply).unwrap();
    assert!(rhdr.msg_type == NLMSG_ERROR);
    assert!(rhdr.seq == seq);
    assert!(rhdr.pid == pid);
    let code = i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]);
    assert!(code == -err.to_errno() && code < 0);
}

#[kani::proof]
fn kani_batch_predicates_and_len_bounds() {
    use crate::control::{MAX_NLMSG_BYTES, is_batch_begin, is_batch_end, validate_nlmsg_len};
    use crate::netlink::{NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFNL_SUBSYS_NONE, NlMsgHdr};

    let len: usize = kani::any();
    assert!(validate_nlmsg_len(len) == (len <= MAX_NLMSG_BYTES));

    let hdr = NlMsgHdr {
        len: 20,
        msg_type: kani::any(),
        flags: 0,
        seq: 0,
        pid: 0,
    };
    let begin = is_batch_begin(hdr);
    let end = is_batch_end(hdr);
    // BEGIN and END are mutually exclusive.
    assert!(!(begin && end));
    if hdr.subsystem() != NFNL_SUBSYS_NONE {
        assert!(!begin && !end);
    } else if u16::from(hdr.cmd()) == NFNL_MSG_BATCH_BEGIN {
        assert!(begin && !end);
    } else if u16::from(hdr.cmd()) == NFNL_MSG_BATCH_END {
        assert!(!begin && end);
    } else {
        assert!(!begin && !end);
    }
}

#[kani::proof]
#[kani::unwind(24)]
fn kani_nat_rewrite_bounds_safe() {
    let mut buf: [u8; 40] = kani::any();
    let len = (kani::any::<u8>() as usize) % (buf.len() + 1);
    let parsed = ParsedPacket {
        src_ip: IpAddr::v4(10, 0, 0, 1),
        dst_ip: IpAddr::v4(1, 1, 1, 1),
        proto: L4Proto::Udp,
        src_port: 5000,
        dst_port: 53,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
        ttl_or_hlim: 64,
        l4_offset: 20,
        total_len: len,
        is_fragment: false,
    };
    let binding = NatBinding {
        kind: NatKind::Snat,
        orig_ip: IpAddr::v4(10, 0, 0, 1),
        orig_port: 5000,
        trans_ip: IpAddr::v4(203, 0, 113, 5),
        trans_port: 40000,
    };
    let res = apply_nat_to_packet(&mut buf[..len], &parsed, &binding, CtDir::Original);
    if len < 28 {
        assert!(res.is_err());
    }
}

#[kani::proof]
#[kani::solver(cadical)]
fn kani_vnet_tun_tap_flags_and_mtu_bounds() {
    use crate::vnet::{IFF_TAP, IFF_TUN, MAX_MTU, MIN_MTU, validate_mtu, validate_tunsetiff};

    let flags: u16 = kani::any();
    let res = validate_tunsetiff(b"tun0", flags);
    if let Ok(cfg) = res {
        let is_tun = (cfg.flags & IFF_TUN) != 0;
        let is_tap = (cfg.flags & IFF_TAP) != 0;
        assert!(is_tun ^ is_tap);
    }

    let mtu: u32 = kani::any();
    let mtu_res = validate_mtu(mtu);
    assert_eq!(mtu_res.is_ok(), (MIN_MTU..=MAX_MTU).contains(&mtu));
}

#[kani::proof]
#[kani::solver(cadical)]
fn kani_vnet_veth_carrier_and_bridge_isolation() {
    use crate::vnet::{CarrierState, IFF_TUN, VnetTable};

    let mut tbl: VnetTable<4, 2, 2> = VnetTable::new();
    let up_a: bool = kani::any();
    let up_b: bool = kani::any();
    let (a, b) = tbl.create_veth_pair(b"veth0", b"veth1", true).unwrap();
    tbl.set_admin_up(a, up_a, true).unwrap();
    tbl.set_admin_up(b, up_b, true).unwrap();

    let ca = tbl.get(a).unwrap().carrier;
    let cb = tbl.get(b).unwrap().carrier;
    if up_a && up_b {
        assert_eq!(ca, CarrierState::Up);
        assert_eq!(cb, CarrierState::Up);
    } else if up_a {
        assert_eq!(ca, CarrierState::LowerLayerDown);
        assert_eq!(cb, CarrierState::AdminDown);
    } else {
        assert_eq!(ca, CarrierState::AdminDown);
    }

    // L3 TUN device cannot attach to an L2 bridge port.
    let br0 = tbl.create_bridge(b"br0", true).unwrap();
    let tun0 = tbl.open_tun_tap(b"tun0", IFF_TUN, 0, 0, true).unwrap();
    assert!(tbl.bridge_add_port(br0, tun0, true).is_err());
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(3)]
fn kani_conntrack_hint_and_syn_count_sound() {
    let mut ct: ConntrackTable<2> = ConntrackTable::new(CtQuota {
        max_entries: 2,
        max_per_src_ip: 2,
        max_tcp_syn: 2,
        ..CtQuota::default()
    });
    let sport1 = 1000 + (kani::any::<u8>() as u16);
    let sport2 = 2000 + (kani::any::<u8>() as u16);
    let is_tcp1: bool = kani::any();
    let is_tcp2: bool = kani::any();

    let pkt1 = ParsedPacket {
        src_ip: IpAddr::v4(10, 0, 0, 1),
        dst_ip: IpAddr::v4(198, 51, 100, 1),
        proto: if is_tcp1 { L4Proto::Tcp } else { L4Proto::Udp },
        src_port: sport1,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: if is_tcp1 {
            TcpFlags::SYN
        } else {
            TcpFlags::NONE
        },
        ttl_or_hlim: 64,
        l4_offset: 20,
        total_len: 40,
        is_fragment: false,
    };
    let pkt2 = ParsedPacket {
        src_ip: IpAddr::v4(10, 0, 0, 2),
        dst_ip: IpAddr::v4(198, 51, 100, 1),
        proto: if is_tcp2 { L4Proto::Tcp } else { L4Proto::Udp },
        src_port: sport2,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: if is_tcp2 {
            TcpFlags::SYN
        } else {
            TcpFlags::NONE
        },
        ttl_or_hlim: 64,
        l4_offset: 20,
        total_len: 40,
        is_fragment: false,
    };

    let _ = ct.track_accepted(&pkt1, 10, None, None);
    let _ = ct.track_accepted(&pkt2, 10, None, None);
    let expected_syn = (is_tcp1 as usize) + (is_tcp2 as usize);
    assert_eq!(ct.count_half_open_syn(), expected_syn);
    assert!(ct.lookup(pkt1.tuple(), 11).is_some());
    assert!(ct.lookup(pkt1.tuple().reversed(), 11).is_some());
    assert!(ct.lookup(pkt2.tuple(), 11).is_some());
    assert!(ct.lookup(pkt2.tuple().reversed(), 11).is_some());

    ct.flush();
    assert_eq!(ct.len(), 0);
    assert_eq!(ct.count_half_open_syn(), 0);
    assert!(ct.lookup(pkt1.tuple(), 12).is_none());
}

#[kani::proof]
#[kani::solver(cadical)]
fn kani_conntrack_hint_record_bounds_safe() {
    use crate::conntrack::{CT_HINT_BUCKETS, record_slot_hint};

    let mut tbl = [u16::MAX; CT_HINT_BUCKETS];
    let b: usize = (kani::any::<u16>() as usize) & (CT_HINT_BUCKETS - 1);
    let idx1: usize = kani::any::<u16>() as usize;
    let idx2: usize = kani::any::<u16>() as usize;

    let ov1 = record_slot_hint(&mut tbl, b, idx1);
    if idx1 < u16::MAX as usize {
        assert!(!ov1);
        assert_eq!(tbl[b], idx1 as u16);
    } else {
        assert!(ov1);
    }
    let ov2 = record_slot_hint(&mut tbl, b, idx2);
    if idx1 < u16::MAX as usize && idx2 < u16::MAX as usize {
        assert!(!ov2);
        let next = (b + 1) & (CT_HINT_BUCKETS - 1);
        assert!(tbl[b] == idx2 as u16 || tbl[next] == idx2 as u16);
    }
}

#[kani::proof]
#[kani::solver(cadical)]
fn kani_authorize_netfilter_op_exact() {
    use crate::control::authorize_netfilter_op;
    let has_cap: bool = kani::any();
    assert_eq!(authorize_netfilter_op(has_cap), has_cap);
}

#[kani::proof]
#[kani::solver(cadical)]
fn kani_nft_expr_reg_and_cmp_bounds() {
    use crate::expr::{NFT_CMP_GTE, NFT_MAX_REG, is_valid_cmp_op, is_valid_reg};
    let reg: u32 = kani::any();
    assert_eq!(is_valid_reg(reg), reg <= NFT_MAX_REG);
    let op: u32 = kani::any();
    assert_eq!(is_valid_cmp_op(op), op <= NFT_CMP_GTE);
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(4)]
fn kani_ipv6_frag_latch_and_ah_bounds() {
    use crate::packet::PacketError;

    // 40-byte IPv6 header + 2 chained extension headers (16 bytes) = 56 bytes max.
    let mut pkt = [0u8; 56];
    pkt[0] = 0x60;
    let h1_kind = match kani::any::<u8>() & 0x03 {
        0 => 44u8,
        1 => 51u8,
        2 => 0u8,
        _ => 60u8,
    };
    let h2_kind = match kani::any::<u8>() & 0x03 {
        0 => 44u8,
        1 => 51u8,
        2 => 6u8,
        _ => 59u8,
    };
    pkt[4..6].copy_from_slice(&16u16.to_be_bytes());
    pkt[6] = h1_kind;
    pkt[40] = h2_kind;
    pkt[41] = kani::any::<u8>() & 0x03;
    pkt[42] = kani::any::<u8>();
    pkt[43] = kani::any::<u8>();
    pkt[48] = 59; // No Next Header
    pkt[49] = kani::any::<u8>() & 0x03;
    pkt[50] = kani::any::<u8>();
    pkt[51] = kani::any::<u8>();

    let res = parse_ip_packet(&pkt);
    if h1_kind == 44 && h2_kind == 44 {
        assert_eq!(res, Err(PacketError::DuplicateFragHeader));
    }
    if let Ok(parsed) = res
        && h1_kind == 44
    {
        let off1 = u16::from_be_bytes([pkt[42], pkt[43]]) >> 3;
        let mf1 = (pkt[43] & 0x01) != 0;
        if off1 != 0 || mf1 {
            assert!(parsed.is_fragment);
        }
        if off1 != 0 {
            assert_eq!(parsed.src_port, 0);
            assert_eq!(parsed.dst_port, 0);
        }
    }
}

#[kani::proof]
#[kani::solver(cadical)]
fn kani_fragment_conntrack_and_nat_fail_closed() {
    use crate::conntrack::CtError;
    use crate::nat::NatError;
    use crate::packet::PacketError;

    let proto = match kani::any::<u8>() & 0x03 {
        0 => L4Proto::Tcp,
        1 => L4Proto::Udp,
        2 => L4Proto::Icmp,
        _ => L4Proto::Other(kani::any()),
    };
    let pkt = ParsedPacket {
        src_ip: IpAddr::v4(10, 0, 0, 1),
        dst_ip: IpAddr::v4(10, 0, 0, 2),
        proto,
        src_port: kani::any(),
        dst_port: kani::any(),
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags(kani::any()),
        ttl_or_hlim: 64,
        l4_offset: 20,
        total_len: 40,
        is_fragment: true,
    };
    let mut ct: ConntrackTable<2> = ConntrackTable::new(CtQuota::default());
    assert_eq!(ct.classify(&pkt, 10).state, CtState::Invalid);
    assert_eq!(
        ct.track_accepted(&pkt, 10, None, None),
        Err(CtError::InvalidPacket)
    );
    assert_eq!(ct.len(), 0);

    let mut raw = [0u8; 40];
    let binding = NatBinding {
        kind: NatKind::Snat,
        orig_ip: IpAddr::v4(10, 0, 0, 1),
        orig_port: 1000,
        trans_ip: IpAddr::v4(203, 0, 113, 1),
        trans_port: 40000,
    };
    assert_eq!(
        apply_nat_to_packet(&mut raw, &pkt, &binding, CtDir::Original),
        Err(NatError::Packet(PacketError::UnsupportedProtocol))
    );
}

#[kani::proof]
#[kani::solver(cadical)]
fn kani_ipv6_ah_min_and_frag_offset_overflow() {
    use crate::packet::PacketError;

    // AH(51) with ext_len_field == 0 (< 12 bytes) must be rejected.
    let mut ah = [0u8; 40 + 12];
    ah[0] = 0x60;
    ah[4..6].copy_from_slice(&12u16.to_be_bytes());
    ah[6] = 51;
    ah[40] = 59; // No Next Header
    ah[41] = kani::any::<u8>();
    if ah[41] == 0 {
        assert_eq!(parse_ip_packet(&ah), Err(PacketError::LengthMismatch));
    }

    // Fragment(44) reassembled end must never exceed u16::MAX.
    let mut frag = [0u8; 40 + 8 + 16];
    frag[0] = 0x60;
    frag[4..6].copy_from_slice(&24u16.to_be_bytes());
    frag[6] = 44;
    frag[40] = 17; // UDP
    let off_units = kani::any::<u16>() & 0x1FFF;
    let off_flags = off_units << 3;
    frag[42..44].copy_from_slice(&off_flags.to_be_bytes());
    let res = parse_ip_packet(&frag);
    if off_units != 0 && (off_units as usize) * 8 + 16 > u16::MAX as usize {
        assert_eq!(res, Err(PacketError::LengthMismatch));
    }
}
