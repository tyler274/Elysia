// SPDX-License-Identifier: MIT
//! Zero-`kani::assume` Kani proofs for `crates/net/rdma/src/discovery.rs`.

use crate::discovery::{
    MAX_RDMA_NAME_LEN, NLA_HDR_LEN, format_gid_hex_bytes, format_lid_bytes, nla_align,
    parse_nl_attrs, validate_rdma_name_bytes,
};

#[kani::proof]
fn kani_nla_align_properties() {
    let len: usize = kani::any();
    if let Some(aligned) = nla_align(len) {
        assert_eq!(aligned & 3, 0);
        assert!(aligned >= len);
        assert!(aligned - len <= 3);
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_parse_nl_attrs_bounds_safe() {
    let buf: [u8; 8] = kani::any();
    let slice_len: usize = kani::any::<u8>() as usize % 9;
    if let Ok(attrs) = parse_nl_attrs(&buf[..slice_len]) {
        for (_ty, val) in &attrs {
            assert!(NLA_HDR_LEN + val.len() <= slice_len);
        }
    }
}

#[kani::proof]
fn kani_validate_rdma_name_rejects_traversal() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let bytes = [b0, b1];
    if validate_rdma_name_bytes(&bytes).is_ok() {
        assert!(bytes.len() <= MAX_RDMA_NAME_LEN);
        assert!(bytes != [b'.', b'.']);
        assert!(b0 >= 0x21 && b0 <= 0x7e && b1 >= 0x21 && b1 <= 0x7e);
        assert!(b0 != b'/' && b1 != b'/');
        assert!(b0 != b'\\' && b1 != b'\\');
    }
}

#[kani::proof]
fn kani_gid_and_lid_format_lengths_exact() {
    let gid: [u8; 16] = kani::any();
    let lid: u16 = kani::any();
    let gid_buf = format_gid_hex_bytes(gid);
    let lid_buf = format_lid_bytes(lid);
    assert_eq!(gid_buf.len(), 40);
    assert_eq!(gid_buf[4], b':');
    assert_eq!(gid_buf[39], b'\n');
    assert!(gid_buf.iter().all(u8::is_ascii));
    assert_eq!(lid_buf.len(), 7);
    assert_eq!(&lid_buf[..2], b"0x");
    assert_eq!(lid_buf[6], b'\n');
    assert!(lid_buf.iter().all(u8::is_ascii));
}
