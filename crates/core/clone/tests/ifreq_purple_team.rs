#![forbid(unsafe_code)]

use clone::ifreq::{
    IFNAMSIZ, IFREQ_SIZE, IfreqError, LO_ISOLATED_FLAGS, PRIMARY_ETH_IFINDEX, PRIMARY_ETH_MTU,
    PrimaryEthInfo, SIOCGIFADDR, SIOCGIFBRDADDR, SIOCGIFDSTADDR, SIOCGIFFLAGS, SIOCGIFHWADDR,
    SIOCGIFINDEX, SIOCGIFMTU, SIOCGIFNAME, SIOCGIFNETMASK, SIOCSIFADDR, SIOCSIFFLAGS, SIOCSIFMTU,
    SIOCSIFNETMASK, extract_ifr_name, handle_ifreq, handle_ifreq_with_primary,
};
use clone::net_ns::{LO_IFINDEX, NetNamespace};

fn make_ifreq(name: &[u8]) -> [u8; IFREQ_SIZE] {
    let mut raw = [0u8; IFREQ_SIZE];
    let n = name.len().min(IFNAMSIZ);
    raw[..n].copy_from_slice(&name[..n]);
    raw
}

fn sample_eth(prefix_len: u8) -> PrimaryEthInfo {
    PrimaryEthInfo {
        ifindex: PRIMARY_ETH_IFINDEX,
        ipv4: [10, 0, 2, 15],
        prefix_len,
        mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        mtu: PRIMARY_ETH_MTU,
    }
}

#[test]
fn isolated_netns_never_leaks_root_eth0_for_any_get_ioctl() {
    let mut iso = NetNamespace::new();
    let get_cmds = [
        SIOCGIFINDEX,
        SIOCGIFFLAGS,
        SIOCGIFADDR,
        SIOCGIFDSTADDR,
        SIOCGIFBRDADDR,
        SIOCGIFNETMASK,
        SIOCGIFMTU,
        SIOCGIFHWADDR,
    ];

    for cmd in get_cmds {
        let mut req = make_ifreq(b"eth0");
        assert_eq!(
            handle_ifreq_with_primary(&mut iso, cmd, &mut req, false, None),
            Err(IfreqError::NotFound),
            "cmd={cmd:#x}"
        );
        assert_eq!(
            handle_ifreq(&mut iso, cmd, &mut req, true),
            Err(IfreqError::NotFound),
            "cmd={cmd:#x}"
        );
    }

    let mut by_idx = [0u8; IFREQ_SIZE];
    by_idx[16..20].copy_from_slice(&(PRIMARY_ETH_IFINDEX as i32).to_le_bytes());
    assert_eq!(
        handle_ifreq_with_primary(&mut iso, SIOCGIFNAME, &mut by_idx, false, None),
        Err(IfreqError::NotFound)
    );
    assert_eq!(iso.lo_flags(), LO_ISOLATED_FLAGS);

    // Loopback (index 1) remains accessible in isolated netns.
    let mut lo_by_idx = [0u8; IFREQ_SIZE];
    lo_by_idx[16..20].copy_from_slice(&(LO_IFINDEX as i32).to_le_bytes());
    assert_eq!(
        handle_ifreq_with_primary(&mut iso, SIOCGIFNAME, &mut lo_by_idx, false, None),
        Ok(true)
    );
    assert_eq!(extract_ifr_name(&lo_by_idx), b"lo");
}

#[test]
fn primary_eth0_rejects_all_mutating_ioctls_for_non_admin_and_admin() {
    let mut root = NetNamespace::new_root();
    let eth = sample_eth(24);
    let orig_lo_flags = root.lo_flags();
    let orig_lo_mtu = root.lo_mtu();
    let orig_lo_ipv4 = root.lo_ipv4();
    let orig_lo_mask = root.lo_netmask();

    for cmd in [SIOCSIFFLAGS, SIOCSIFADDR, SIOCSIFNETMASK, SIOCSIFMTU] {
        let mut req = make_ifreq(b"eth0");
        assert_eq!(
            handle_ifreq_with_primary(&mut root, cmd, &mut req, false, Some(eth)),
            Err(IfreqError::PermissionDenied),
            "non-admin cmd={cmd:#x}"
        );
        assert_eq!(
            handle_ifreq_with_primary(&mut root, cmd, &mut req, true, Some(eth)),
            Err(IfreqError::Unsupported),
            "admin cmd={cmd:#x}"
        );
    }

    // Rejected eth0 mutations must never disturb root loopback state.
    assert_eq!(root.lo_flags(), orig_lo_flags);
    assert_eq!(root.lo_mtu(), orig_lo_mtu);
    assert_eq!(root.lo_ipv4(), orig_lo_ipv4);
    assert_eq!(root.lo_netmask(), orig_lo_mask);
}

#[test]
fn primary_eth0_rejects_near_miss_names_unknown_cmds_and_handles_prefix_bounds() {
    let mut root = NetNamespace::new_root();
    let eth = sample_eth(24);

    // Near-miss, empty, and non-NUL-terminated 16-byte names must not alias "eth0".
    for bad in [
        b"".as_slice(),
        b"eth",
        b"eth00",
        b"ETH0",
        b"eth0 ",
        b"eth0\xff",
        b"eth0123456789abc",
    ] {
        let mut req = make_ifreq(bad);
        assert_eq!(
            handle_ifreq_with_primary(&mut root, SIOCGIFINDEX, &mut req, false, Some(eth)),
            Err(IfreqError::NotFound),
            "name={bad:?}"
        );
    }

    // Trailing garbage after the first NUL byte is ignored per C-string ifr_name rules.
    let mut with_tail = make_ifreq(b"eth0\0junk");
    assert_eq!(
        handle_ifreq_with_primary(&mut root, SIOCGIFINDEX, &mut with_tail, false, Some(eth)),
        Ok(true)
    );
    assert_eq!(
        i32::from_le_bytes([with_tail[16], with_tail[17], with_tail[18], with_tail[19]]),
        PRIMARY_ETH_IFINDEX as i32
    );

    // Unknown ioctl request numbers fail closed.
    for unknown in [0usize, 0x8900, 0x89FF, usize::MAX] {
        let mut req = make_ifreq(b"eth0");
        assert_eq!(
            handle_ifreq_with_primary(&mut root, unknown, &mut req, true, Some(eth)),
            Err(IfreqError::Unsupported),
            "unknown={unknown:#x}"
        );
    }

    // Prefix length extremes (0, 1, 31, 32, >32) must never panic or shift-overflow.
    for (prefix, expected_mask, expected_brd) in [
        (0u8, [0, 0, 0, 0], [255, 255, 255, 255]),
        (1, [128, 0, 0, 0], [127, 255, 255, 255]),
        (31, [255, 255, 255, 254], [10, 0, 2, 15]),
        (32, [255, 255, 255, 255], [10, 0, 2, 15]),
        (u8::MAX, [255, 255, 255, 255], [10, 0, 2, 15]),
    ] {
        let cfg = sample_eth(prefix);
        let mut mask_req = make_ifreq(b"eth0");
        assert_eq!(
            handle_ifreq_with_primary(&mut root, SIOCGIFNETMASK, &mut mask_req, false, Some(cfg)),
            Ok(true)
        );
        assert_eq!(
            &mask_req[20..24],
            &expected_mask,
            "prefix={prefix} mask mismatch"
        );

        let mut brd_req = make_ifreq(b"eth0");
        assert_eq!(
            handle_ifreq_with_primary(&mut root, SIOCGIFBRDADDR, &mut brd_req, false, Some(cfg)),
            Ok(true)
        );
        assert_eq!(
            &brd_req[20..24],
            &expected_brd,
            "prefix={prefix} brd mismatch"
        );
    }
}
