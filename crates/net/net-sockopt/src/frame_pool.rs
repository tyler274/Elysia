//! Pure-safe, reusable Ethernet RX/TX frame buffer pool eliminating per-packet
//! heap allocation/deallocation during `smoltcp` polling.

extern crate alloc;

use alloc::vec::Vec;

/// Default Ethernet frame buffer pool capacity for RX rings.
pub const MAX_RX_FRAMES_PER_POLL: usize = 64;
/// Default Ethernet frame buffer pool capacity for TX rings.
pub const MAX_TX_FRAMES_PER_POLL: usize = 64;
/// Default maximum Ethernet frame length (MTU 1500 + 14-byte header).
pub const MAX_ETH_FRAME_LEN: usize = 1514;
/// Default RX buffer capacity matching `virtio-net` descriptor size.
pub const DEFAULT_RX_BUF_CAP: usize = 2048;

/// Pre-allocated Ethernet RX/TX frame pool reused across poll rounds.
pub struct NetFramePool {
    rx_bufs: Vec<Vec<u8>>,
    rx_pos: usize,
    rx_len: usize,
    tx_bufs: Vec<Vec<u8>>,
    tx_len: usize,
}

impl Default for NetFramePool {
    fn default() -> Self {
        Self::new(
            MAX_RX_FRAMES_PER_POLL,
            MAX_TX_FRAMES_PER_POLL,
            DEFAULT_RX_BUF_CAP,
            MAX_ETH_FRAME_LEN,
        )
    }
}

impl NetFramePool {
    /// Creates a pre-allocated pool with `rx_slots` RX buffers and `tx_slots` TX buffers.
    #[must_use]
    pub fn new(rx_slots: usize, tx_slots: usize, rx_cap: usize, tx_cap: usize) -> Self {
        let rx_bufs = (0..rx_slots).map(|_| Vec::with_capacity(rx_cap)).collect();
        let tx_bufs = (0..tx_slots).map(|_| Vec::with_capacity(tx_cap)).collect();
        Self {
            rx_bufs,
            rx_pos: 0,
            rx_len: 0,
            tx_bufs,
            tx_len: 0,
        }
    }

    /// Resets cursors and clears previously queued TX lengths while retaining heap capacity.
    pub fn reset_round(&mut self) {
        self.rx_pos = 0;
        self.rx_len = 0;
        for buf in &mut self.tx_bufs[..self.tx_len] {
            buf.clear();
        }
        self.tx_len = 0;
    }

    /// Returns a writable RX slot if the pool has remaining RX capacity.
    pub fn next_rx_fill_slot(&mut self) -> Option<&mut Vec<u8>> {
        self.rx_bufs.get_mut(self.rx_len)
    }

    /// Commits the current RX fill slot after a frame passed validation.
    pub fn commit_rx(&mut self) {
        if self.rx_len < self.rx_bufs.len() {
            self.rx_len += 1;
        }
    }

    /// Returns `true` when at least one validated RX frame is queued.
    #[must_use]
    pub fn has_rx(&self) -> bool {
        self.rx_len > 0
    }

    /// Advances both the RX consumer cursor and a TX reservation slot with disjoint borrows.
    pub fn next_rx_and_tx(&mut self) -> Option<(&[u8], &mut Vec<u8>)> {
        if self.rx_pos >= self.rx_len || self.tx_len >= self.tx_bufs.len() {
            return None;
        }
        let rx = self.rx_bufs[self.rx_pos].as_slice();
        self.rx_pos += 1;
        let tx = &mut self.tx_bufs[self.tx_len];
        self.tx_len += 1;
        Some((rx, tx))
    }

    /// Reserves the next TX buffer slot if available.
    pub fn next_tx(&mut self) -> Option<&mut Vec<u8>> {
        if self.tx_len >= self.tx_bufs.len() {
            return None;
        }
        let tx = &mut self.tx_bufs[self.tx_len];
        self.tx_len += 1;
        Some(tx)
    }

    /// Iterates over committed, non-empty TX frames produced during the current poll round.
    pub fn tx_frames(&self) -> impl Iterator<Item = &[u8]> {
        self.tx_bufs[..self.tx_len]
            .iter()
            .filter(|b| !b.is_empty())
            .map(Vec::as_slice)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn frame_pool_reuses_capacity_and_enforces_bounds() {
        let mut pool = NetFramePool::new(2, 2, 16, 16);
        assert!(!pool.has_rx());

        let slot = pool.next_rx_fill_slot().unwrap();
        slot.extend_from_slice(&[1, 2, 3, 4]);
        let rx_ptr = slot.as_ptr();
        pool.commit_rx();

        let slot = pool.next_rx_fill_slot().unwrap();
        slot.extend_from_slice(&[5, 6]);
        pool.commit_rx();
        assert!(pool.next_rx_fill_slot().is_none());
        assert!(pool.has_rx());

        let (rx, tx) = pool.next_rx_and_tx().unwrap();
        assert_eq!(rx, &[1, 2, 3, 4]);
        tx.resize(4, 0xaa);
        let tx_ptr = tx.as_ptr();

        let (rx2, tx2) = pool.next_rx_and_tx().unwrap();
        assert_eq!(rx2, &[5, 6]);
        tx2.clear();
        assert!(pool.next_rx_and_tx().is_none());
        assert!(pool.next_tx().is_none());

        let tx_out: Vec<&[u8]> = pool.tx_frames().collect();
        assert_eq!(tx_out, vec![&[0xaa, 0xaa, 0xaa, 0xaa][..]]);

        pool.reset_round();
        assert!(!pool.has_rx());
        assert_eq!(pool.tx_frames().count(), 0);
        assert_eq!(pool.next_rx_fill_slot().unwrap().as_ptr(), rx_ptr);
        assert_eq!(pool.next_tx().unwrap().as_ptr(), tx_ptr);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_frame_pool_cursor_bounds() {
        let rx_commit: u8 = kani::any();
        let tx_req: u8 = kani::any();
        let rx_cap = 2usize;
        let tx_cap = 2usize;
        let mut pool = NetFramePool::new(rx_cap, tx_cap, 8, 8);
        for step in 0..4u8 {
            if step < (rx_commit & 3)
                && let Some(slot) = pool.next_rx_fill_slot()
            {
                slot.push(1);
                pool.commit_rx();
            }
        }
        assert!(pool.rx_len <= rx_cap);
        for step in 0..4u8 {
            if step < (tx_req & 3)
                && let Some(tx) = pool.next_tx()
            {
                tx.push(2);
            }
        }
        assert!(pool.tx_len <= tx_cap);
        pool.reset_round();
        assert_eq!(pool.rx_len, 0);
        assert_eq!(pool.tx_len, 0);
    }
}
