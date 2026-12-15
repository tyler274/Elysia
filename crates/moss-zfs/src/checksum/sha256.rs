//! Pure-Rust `no_std` FIPS 180-4 SHA-256 and OpenZFS `zio_checksum_sha256`.
//!
//! Matches OpenZFS `module/zfs/sha2_zfs.c`: `abd_checksum_sha256` computes the
//! standard 32-byte SHA-256 digest and packs it as four big-endian `u64` words
//! into `zio_cksum_t::zc_word[0..4]`.

use crate::checksum::ZioCksum;

const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming SHA-256 hasher (FIPS 180-4).
#[derive(Debug, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Initialize a new SHA-256 context.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: H0,
            buffer: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    /// Feed bytes into the SHA-256 hasher.
    pub fn update(&mut self, mut input: &[u8]) {
        self.total_bits = self
            .total_bits
            .wrapping_add((input.len() as u64).wrapping_mul(8));

        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if input.len() < need {
                self.buffer[self.buf_len..self.buf_len + input.len()].copy_from_slice(input);
                self.buf_len += input.len();
                return;
            }
            self.buffer[self.buf_len..64].copy_from_slice(&input[..need]);
            let block = self.buffer;
            compress(&mut self.state, &block);
            self.buf_len = 0;
            input = &input[need..];
        }

        let (chunks, rem) = input.as_chunks::<64>();
        for block in chunks {
            compress(&mut self.state, block);
        }

        if !rem.is_empty() {
            self.buffer[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    /// Finalize and return the 32-byte big-endian SHA-256 digest.
    #[must_use]
    pub fn finalize(mut self) -> [u8; 32] {
        let mut pad = [0u8; 64];
        pad[..self.buf_len].copy_from_slice(&self.buffer[..self.buf_len]);
        pad[self.buf_len] = 0x80;

        if self.buf_len >= 56 {
            compress(&mut self.state, &pad);
            pad = [0u8; 64];
        }

        pad[56..64].copy_from_slice(&self.total_bits.to_be_bytes());
        compress(&mut self.state, &pad);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Finalize and pack into an OpenZFS `ZioCksum` matching `abd_checksum_sha256`.
    #[must_use]
    pub fn finalize_zio_cksum(self) -> ZioCksum {
        digest_to_zio_cksum(&self.finalize())
    }
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    let (words, _) = block.as_chunks::<4>();
    for (slot, word) in w.iter_mut().take(16).zip(words.iter()) {
        *slot = u32::from_be_bytes(*word);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Convert a 32-byte SHA-256 digest to OpenZFS `zio_cksum_t` words (`BE_64` per word).
#[must_use]
pub fn digest_to_zio_cksum(digest: &[u8; 32]) -> ZioCksum {
    ZioCksum::new([
        u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]),
        u64::from_be_bytes([
            digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14],
            digest[15],
        ]),
        u64::from_be_bytes([
            digest[16], digest[17], digest[18], digest[19], digest[20], digest[21], digest[22],
            digest[23],
        ]),
        u64::from_be_bytes([
            digest[24], digest[25], digest[26], digest[27], digest[28], digest[29], digest[30],
            digest[31],
        ]),
    ])
}

/// Compute a 32-byte FIPS 180-4 SHA-256 digest over `data`.
#[must_use]
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Compute OpenZFS `ZIO_CHECKSUM_SHA256` (`abd_checksum_sha256`) over `data`.
#[must_use]
pub fn zio_checksum_sha256(data: &[u8]) -> ZioCksum {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize_zio_cksum()
}
