//! Zero-`kani::assume` Kani verification harnesses for `elysia-mlx5`.

use crate::cmd::{MAX_CMD_PAYLOAD_BYTES, Mlx5CmdQueue, Mlx5Opcode};
use crate::doorbell::{DoorbellMode, DoorbellTarget, Zen5DoorbellCaps};
use crate::gpudirect::{GpudirectRegion, GpudirectState};
use crate::wqe_cqe::{CQE_OWNER_BIT, CqRing, WqeCtrlSeg, WqeDataSeg, WqeOpcode};

#[kani::proof]
fn mlx5_cmd_queue_token_match_and_bounds() {
    let mut q: Mlx5CmdQueue<2> = Mlx5CmdQueue::new();
    let len: usize = kani::any();
    match q.submit(Mlx5Opcode::QueryHcaCap, len) {
        Ok((slot, token)) => {
            assert!(len <= MAX_CMD_PAYLOAD_BYTES);
            let bad = token.wrapping_add(1);
            if bad != token {
                assert!(q.complete(slot, bad).is_err());
            }
            assert_eq!(q.complete(slot, token), Ok(Mlx5Opcode::QueryHcaCap));
            assert!(q.complete(slot, token).is_err());
        }
        Err(_) => {
            assert!(len > MAX_CMD_PAYLOAD_BYTES);
        }
    }
}

#[kani::proof]
fn mlx5_wqe_ctrl_seg_encode_decode_round_trip() {
    let opcode = match kani::any::<u8>() & 3 {
        0 => WqeOpcode::Nop,
        1 => WqeOpcode::RdmaWrite,
        2 => WqeOpcode::Send,
        _ => WqeOpcode::RdmaRead,
    };
    let ctrl = WqeCtrlSeg {
        wqe_index: kani::any(),
        opcode,
        qpn: kani::any(),
        ds: kani::any(),
        signaled: kani::any(),
    };
    if let Some(wire) = ctrl.encode() {
        assert!(ctrl.qpn <= 0x00FF_FFFF);
        assert!(ctrl.ds >= 1 && ctrl.ds <= 63);
        assert_eq!(WqeCtrlSeg::decode(wire), Some(ctrl));
    }
    let data = WqeDataSeg {
        byte_count: kani::any(),
        lkey: 1,
        addr: kani::any(),
    };
    if data.validate() {
        assert!(data.byte_count != 0);
        assert!(data.addr.checked_add(data.byte_count as u64).is_some());
    }
}

#[kani::proof]
fn mlx5_cqe_ownership_bit_epoch_exact() {
    let mut cq: CqRing<2> = CqRing::new();
    let expected = cq.expected_owner_bit();
    assert!(expected == 0);
    assert!(cq.poll_one().is_none());
    assert!(cq.push_hw(0, 64, 1, 0));
    let cqe = cq.poll_one().unwrap();
    assert_eq!(cqe.op_own & CQE_OWNER_BIT, expected);
    assert_eq!(cq.consumer_index(), 1);
}

#[kani::proof]
fn mlx5_doorbell_movdir64b_requires_caps_and_align() {
    let caps = Zen5DoorbellCaps {
        has_movdiri: kani::any(),
        has_movdir64b: kani::any(),
        bar_wc_mapped: kani::any(),
    };
    let uar_base: u64 = kani::any();
    let offset: u64 = kani::any();
    let uar_size: u64 = kani::any();
    if let Some(t) =
        DoorbellTarget::validate(caps, DoorbellMode::MovDir64b, uar_base, offset, uar_size)
    {
        assert!(caps.bar_wc_mapped && caps.has_movdir64b);
        assert_eq!(t.uar_base & 63, 0);
        assert_eq!(t.offset & 63, 0);
        assert!(t.offset.checked_add(64).is_some());
        assert!(t.offset + 64 <= t.uar_size);
    }
}

#[kani::proof]
fn mlx5_gpudirect_revoke_before_free_enforced() {
    let mut reg = GpudirectRegion::new(0x10_0000, 0x20_0000, 4096, 1).unwrap();
    assert!(reg.free_backing().is_err());
    assert!(reg.map_iommu().is_ok());
    assert!(reg.free_backing().is_err());
    let epoch = reg.begin_revoke().unwrap();
    assert!(reg.free_backing().is_err());
    let try_epoch: u64 = kani::any();
    if try_epoch != epoch {
        assert!(reg.complete_iotlb_flush(try_epoch).is_err());
        assert!(reg.free_backing().is_err());
    } else {
        assert!(reg.complete_iotlb_flush(epoch).is_ok());
        assert!(reg.free_backing().is_ok());
        assert_eq!(reg.state, GpudirectState::Freed);
    }
}

#[kani::proof]
fn mlx5_gpudirect_pin_blocks_reclaim_and_overflow() {
    let gpu: u64 = kani::any();
    let iova: u64 = kani::any();
    let size: u64 = kani::any();
    if let Ok(mut reg) = GpudirectRegion::new(gpu, iova, size, 3) {
        assert!(size != 0 && gpu != 0 && iova != 0);
        assert_eq!(gpu & 4095, 0);
        assert_eq!(iova & 4095, 0);
        assert_eq!(size & 4095, 0);
        assert!(gpu.checked_add(size).is_some());
        assert!(iova.checked_add(size).is_some());
        reg.map_iommu().unwrap();
        reg.pin().unwrap();
        let epoch = reg.begin_revoke().unwrap();
        assert!(reg.complete_iotlb_flush(epoch).is_err());
        assert!(reg.free_backing().is_err());
    }
}
