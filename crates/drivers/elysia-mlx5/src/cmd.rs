//! Bounded `mlx5`-class firmware command interface (cmdq) contract.

/// Fixed firmware command slot size in bytes.
pub const CMD_SLOT_BYTES: usize = 64;
/// Maximum command payload bytes permitted per submission.
pub const MAX_CMD_PAYLOAD_BYTES: usize = 4096;
/// Maximum concurrent command slots tracked by a queue.
pub const MAX_CMD_SLOTS: usize = 32;

/// Subset of `mlx5`-class hardware management opcodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Mlx5Opcode {
    /// Query HCA capabilities.
    QueryHcaCap = 0x0100,
    /// Enable HCA.
    EnableHca = 0x0104,
    /// Disable HCA.
    DisableHca = 0x0105,
    /// Create Memory Key (`MKEY`).
    CreateMkey = 0x0200,
    /// Destroy Memory Key (`MKEY`).
    DestroyMkey = 0x0202,
    /// Create Event Queue (`EQ`).
    CreateEq = 0x0301,
    /// Destroy Event Queue (`EQ`).
    DestroyEq = 0x0302,
    /// Create Completion Queue (`CQ`).
    CreateCq = 0x0400,
    /// Destroy Completion Queue (`CQ`).
    DestroyCq = 0x0401,
    /// Create Queue Pair (`QP`).
    CreateQp = 0x0500,
    /// Destroy Queue Pair (`QP`).
    DestroyQp = 0x0501,
    /// Transition Queue Pair state.
    ModifyQp = 0x0504,
}

/// Errors produced by [`Mlx5CmdQueue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmdError {
    /// Payload exceeds [`MAX_CMD_PAYLOAD_BYTES`].
    PayloadTooLarge,
    /// Command slot table is full.
    QueueFull,
    /// Slot index is out of range or idle.
    InvalidSlot,
    /// Completion token does not match the in-flight command.
    TokenMismatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CmdSlot {
    opcode: Mlx5Opcode,
    token: u8,
    payload_len: usize,
}

/// Bounded command queue tracking in-flight opcodes and 8-bit tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mlx5CmdQueue<const N: usize> {
    slots: [Option<CmdSlot>; N],
    next_token: u8,
    completed: u64,
}

impl<const N: usize> Default for Mlx5CmdQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Mlx5CmdQueue<N> {
    /// Creates an empty command queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            next_token: 1,
            completed: 0,
        }
    }

    /// Submits a command, returning `(slot_index, token)`.
    pub fn submit(
        &mut self,
        opcode: Mlx5Opcode,
        payload_len: usize,
    ) -> Result<(usize, u8), CmdError> {
        if payload_len > MAX_CMD_PAYLOAD_BYTES || N > MAX_CMD_SLOTS {
            return Err(CmdError::PayloadTooLarge);
        }
        let mut i = 0;
        while i < N {
            if self.slots[i].is_none() {
                let token = self.next_token;
                self.next_token = self.next_token.wrapping_add(1);
                if self.next_token == 0 {
                    self.next_token = 1;
                }
                self.slots[i] = Some(CmdSlot {
                    opcode,
                    token,
                    payload_len,
                });
                return Ok((i, token));
            }
            i += 1;
        }
        Err(CmdError::QueueFull)
    }

    /// Completes an in-flight command slot only when `token` matches exactly.
    pub fn complete(&mut self, slot: usize, token: u8) -> Result<Mlx5Opcode, CmdError> {
        if slot >= N {
            return Err(CmdError::InvalidSlot);
        }
        match self.slots[slot] {
            Some(entry) if entry.token == token => {
                self.slots[slot] = None;
                self.completed = self.completed.saturating_add(1);
                Ok(entry.opcode)
            }
            Some(_) => Err(CmdError::TokenMismatch),
            None => Err(CmdError::InvalidSlot),
        }
    }

    /// Number of in-flight commands.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < N {
            if self.slots[i].is_some() {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Total completed commands.
    #[must_use]
    pub const fn completed_count(&self) -> u64 {
        self.completed
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn cmd_queue_submit_token_match_and_double_complete() {
        let mut q: Mlx5CmdQueue<2> = Mlx5CmdQueue::new();
        assert_eq!(
            q.submit(Mlx5Opcode::QueryHcaCap, MAX_CMD_PAYLOAD_BYTES + 1),
            Err(CmdError::PayloadTooLarge)
        );
        let (s0, t0) = q.submit(Mlx5Opcode::QueryHcaCap, 64).unwrap();
        let (s1, t1) = q.submit(Mlx5Opcode::CreateCq, 128).unwrap();
        assert_eq!(q.submit(Mlx5Opcode::CreateQp, 64), Err(CmdError::QueueFull));
        assert_eq!(
            q.complete(s0, t0.wrapping_add(1)),
            Err(CmdError::TokenMismatch)
        );
        assert_eq!(q.complete(s0, t0), Ok(Mlx5Opcode::QueryHcaCap));
        assert_eq!(q.complete(s0, t0), Err(CmdError::InvalidSlot));
        assert_eq!(q.complete(s1, t1), Ok(Mlx5Opcode::CreateCq));
        assert_eq!(q.in_flight(), 0);
        assert_eq!(q.completed_count(), 2);
    }
}
