//! `mlx5`-class WQE/CQE wire encoding and bounded ring contracts.

/// Wire size of a `WqeCtrlSeg` or `WqeDataSeg` (16 bytes).
pub const WQE_SEG_BYTES: usize = 16;
/// Wire size of a standard completion queue entry (`Cqe64`, 64 bytes).
pub const CQE64_BYTES: usize = 64;
/// Ownership bit in `Cqe64::op_own`.
pub const CQE_OWNER_BIT: u8 = 0x01;

/// Subset of `mlx5` send WQE opcodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WqeOpcode {
    /// No-op fence.
    Nop = 0x00,
    /// RDMA Write.
    RdmaWrite = 0x08,
    /// Send.
    Send = 0x0A,
    /// RDMA Read.
    RdmaRead = 0x10,
}

impl WqeOpcode {
    /// Decodes a raw opcode byte (returns `None` for unknown codes).
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x00 => Some(Self::Nop),
            0x08 => Some(Self::RdmaWrite),
            0x0A => Some(Self::Send),
            0x10 => Some(Self::RdmaRead),
            _ => None,
        }
    }
}

/// 16-byte WQE control segment (`mlx5_wqe_ctrl_seg`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WqeCtrlSeg {
    /// Producer WQE index (`16-bit`).
    pub wqe_index: u16,
    /// Send opcode.
    pub opcode: WqeOpcode,
    /// Target queue pair number (`24-bit`).
    pub qpn: u32,
    /// Descriptor size in 16-byte octowords (`1..=63`).
    pub ds: u8,
    /// Request completion entry when `true`.
    pub signaled: bool,
}

impl WqeCtrlSeg {
    /// Encodes the control segment into 16 big-endian wire bytes.
    #[must_use]
    pub const fn encode(self) -> Option<[u8; WQE_SEG_BYTES]> {
        if self.qpn > 0x00FF_FFFF || self.ds == 0 || self.ds > 63 {
            return None;
        }
        let opmod_idx_opcode = ((self.wqe_index as u32) << 8) | (self.opcode as u32);
        let qpn_ds = (self.qpn << 8) | (self.ds as u32);
        let fm_ce_se = if self.signaled { 0x08u8 } else { 0x00u8 };
        let w0 = opmod_idx_opcode.to_be_bytes();
        let w1 = qpn_ds.to_be_bytes();
        Some([
            w0[0], w0[1], w0[2], w0[3], w1[0], w1[1], w1[2], w1[3], 0, 0, 0, fm_ce_se, 0, 0, 0, 0,
        ])
    }

    /// Decodes a 16-byte big-endian control segment.
    #[must_use]
    pub const fn decode(bytes: [u8; WQE_SEG_BYTES]) -> Option<Self> {
        let w0 = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let w1 = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let Some(opcode) = WqeOpcode::from_u8((w0 & 0xFF) as u8) else {
            return None;
        };
        let ds = (w1 & 0xFF) as u8;
        if ds == 0 || ds > 63 {
            return None;
        }
        Some(Self {
            wqe_index: ((w0 >> 8) & 0xFFFF) as u16,
            opcode,
            qpn: w1 >> 8,
            ds,
            signaled: (bytes[11] & 0x08) != 0,
        })
    }
}

/// 16-byte WQE data scatter-gather segment (`mlx5_wqe_data_seg`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WqeDataSeg {
    /// Byte length (non-zero).
    pub byte_count: u32,
    /// Local memory key (`L_Key`).
    pub lkey: u32,
    /// Bus/IOVA starting address.
    pub addr: u64,
}

impl WqeDataSeg {
    /// Validates non-zero length and overflow-free `[addr, addr + byte_count)`.
    #[must_use]
    pub const fn validate(self) -> bool {
        self.byte_count != 0 && self.addr.checked_add(self.byte_count as u64).is_some()
    }
}

/// Bounded power-of-two Completion Queue ring enforcing ownership-bit parity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cqe64 {
    /// Completion byte count.
    pub byte_count: u32,
    /// Matching WQE counter.
    pub wqe_counter: u16,
    /// Completion opcode + ownership bit (`op_own & 1`).
    pub op_own: u8,
    /// Error syndrome (`0` = success).
    pub syndrome: u8,
}

/// Bounded CQ ring consumer enforcing hardware ownership-bit wrap parity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CqRing<const N: usize> {
    ci: u32,
    entries: [Cqe64; N],
}

impl<const N: usize> Default for CqRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> CqRing<N> {
    /// Creates an empty CQ ring initialized with `op_own = 1` (software-owned
    /// on epoch 0 where expected hardware ownership is `0`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ci: 0,
            entries: [Cqe64 {
                byte_count: 0,
                wqe_counter: 0,
                op_own: CQE_OWNER_BIT,
                syndrome: 0,
            }; N],
        }
    }

    /// Expected hardware ownership bit at `self.ci` for power-of-two `N`.
    #[must_use]
    pub const fn expected_owner_bit(&self) -> u8 {
        ((self.ci & (N as u32)) != 0) as u8
    }

    /// Writes a completion entry at `slot` with the exact hardware ownership bit.
    pub fn push_hw(
        &mut self,
        slot: usize,
        byte_count: u32,
        wqe_counter: u16,
        syndrome: u8,
    ) -> bool {
        if slot >= N || !N.is_power_of_two() {
            return false;
        }
        let owner = self.expected_owner_bit();
        self.entries[slot] = Cqe64 {
            byte_count,
            wqe_counter,
            op_own: owner,
            syndrome,
        };
        true
    }

    /// Polls the next completion entry if its ownership bit matches the current epoch.
    pub fn poll_one(&mut self) -> Option<Cqe64> {
        if !N.is_power_of_two() || N == 0 {
            return None;
        }
        let idx = (self.ci as usize) & (N - 1);
        let cqe = self.entries[idx];
        if (cqe.op_own & CQE_OWNER_BIT) != self.expected_owner_bit() {
            return None;
        }
        self.ci = self.ci.wrapping_add(1);
        Some(cqe)
    }

    /// Current consumer index.
    #[must_use]
    pub const fn consumer_index(&self) -> u32 {
        self.ci
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn wqe_ctrl_and_data_validation() {
        let ctrl = WqeCtrlSeg {
            wqe_index: 0x1234,
            opcode: WqeOpcode::RdmaWrite,
            qpn: 0x0000_0042,
            ds: 3,
            signaled: true,
        };
        let wire = ctrl.encode().unwrap();
        assert_eq!(WqeCtrlSeg::decode(wire), Some(ctrl));

        let bad_qpn = WqeCtrlSeg {
            qpn: 0x0100_0000,
            ..ctrl
        };
        assert_eq!(bad_qpn.encode(), None);

        assert!(
            (WqeDataSeg {
                byte_count: 4096,
                lkey: 1,
                addr: 0x1000
            })
            .validate()
        );
        assert!(
            !(WqeDataSeg {
                byte_count: 4096,
                lkey: 1,
                addr: u64::MAX - 10
            })
            .validate()
        );
    }

    #[test]
    fn cq_ring_ownership_parity_wraps_cleanly() {
        let mut cq: CqRing<2> = CqRing::new();
        assert_eq!(cq.poll_one(), None);
        assert!(cq.push_hw(0, 128, 10, 0));
        assert_eq!(cq.poll_one().unwrap().wqe_counter, 10);
        assert_eq!(cq.poll_one(), None);
        assert!(cq.push_hw(1, 256, 11, 0));
        assert_eq!(cq.poll_one().unwrap().wqe_counter, 11);
        // Epoch flipped: expected owner bit is now 1.
        assert_eq!(cq.expected_owner_bit(), 1);
        assert_eq!(cq.poll_one(), None);
        assert!(cq.push_hw(0, 512, 12, 0));
        assert_eq!(cq.poll_one().unwrap().wqe_counter, 12);
    }
}
