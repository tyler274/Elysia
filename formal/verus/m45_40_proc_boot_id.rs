use vstd::prelude::*;

verus! {

pub const UIO_MAXIOV: u32 = 1024;
pub const EPOLLET: u32 = 1u32 << 31;
pub const EPOLLONESHOT: u32 = 1u32 << 30;
pub const EPOLL_ALWAYS_MASK: u32 = 0x18;

pub const fn clamp_sendmmsg_vlen(vlen: u32) -> (out: u32)
    ensures
        out <= UIO_MAXIOV,
        vlen <= UIO_MAXIOV ==> out == vlen,
        vlen > UIO_MAXIOV ==> out == UIO_MAXIOV,
{
    if vlen > UIO_MAXIOV {
        UIO_MAXIOV
    } else {
        vlen
    }
}

pub const fn clear_edge_bits(edge_latched: u32, pending_bits: u32) -> (out: u32)
    ensures
        out == (edge_latched & !pending_bits),
        (out & pending_bits) == 0,
        (out & !edge_latched) == 0,
{
    let out = edge_latched & !pending_bits;
    proof {
        assert(((edge_latched & !pending_bits) & pending_bits) == 0u32) by (bit_vector);
        assert(((edge_latched & !pending_bits) & !edge_latched) == 0u32) by (bit_vector);
    }
    out
}

pub const fn boot_id_version_nibble(b6: u8) -> (out: u8)
    ensures
        (out & 0xf0u8) == 0x40u8,
        (out & 0x0fu8) == (b6 & 0x0fu8),
{
    let out = (b6 & 0x0fu8) | 0x40u8;
    proof {
        assert((((b6 & 0x0fu8) | 0x40u8) & 0xf0u8) == 0x40u8) by (bit_vector);
        assert((((b6 & 0x0fu8) | 0x40u8) & 0x0fu8) == (b6 & 0x0fu8)) by (bit_vector);
    }
    out
}

pub const fn boot_id_variant_nibble(b8: u8) -> (out: u8)
    ensures
        (out & 0xc0u8) == 0x80u8,
        (out & 0x3fu8) == (b8 & 0x3fu8),
{
    let out = (b8 & 0x3fu8) | 0x80u8;
    proof {
        assert((((b8 & 0x3fu8) | 0x80u8) & 0xc0u8) == 0x80u8) by (bit_vector);
        assert((((b8 & 0x3fu8) | 0x80u8) & 0x3fu8) == (b8 & 0x3fu8)) by (bit_vector);
    }
    out
}

pub const fn copy_slice_len(data_len: usize, offset: usize, dst_len: usize) -> (n: usize)
    ensures
        offset >= data_len ==> n == 0,
        offset < data_len ==> n <= data_len - offset && n <= dst_len,
{
    if offset >= data_len {
        0
    } else {
        let avail = data_len - offset;
        if avail < dst_len { avail } else { dst_len }
    }
}

pub const fn is_peer_noprotoopt(optname: i32) -> (res: bool)
    ensures
        res == (optname == 31 || optname == 59 || optname == 77),
{
    optname == 31 || optname == 59 || optname == 77
}

fn main() {}

} // verus!
