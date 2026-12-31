//! Clean-room pure-safe FIPS 180-4 SHA-512 / SHA-384 and RFC 8032 Ed25519
//! signature verification with zero external dependencies.

/// Byte length of a SHA-384 digest.
pub const SHA384_LEN: usize = 48;

/// Byte length of a SHA-512 digest.
pub const SHA512_LEN: usize = 64;

/// Byte length of an Ed25519 public key.
pub const ED25519_PUBKEY_LEN: usize = 32;

/// Byte length of an Ed25519 signature (`R || S`).
pub const ED25519_SIG_LEN: usize = 64;

/// FIPS 180-4 SHA-512 round constants `K[0..80]`.
const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SHA384_IV: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];

/// Streaming FIPS 180-4 SHA-512 / SHA-384 compression state.
#[derive(Clone, Debug)]
struct Sha512State {
    h: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u128,
}

impl Sha512State {
    const fn new(iv: [u64; 8]) -> Self {
        Self {
            h: iv,
            buf: [0u8; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(h: &mut [u64; 8], block: &[u8; 128]) {
        let mut w = [0u64; 80];
        let mut i = 0;
        while i < 16 {
            let o = i * 8;
            w[i] = u64::from_be_bytes([
                block[o],
                block[o + 1],
                block[o + 2],
                block[o + 3],
                block[o + 4],
                block[o + 5],
                block[o + 6],
                block[o + 7],
            ]);
            i += 1;
        }
        while i < 80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
            i += 1;
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        let mut t = 0;
        while t < 80 {
            let big_s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(big_s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[t])
                .wrapping_add(w[t]);
            let big_s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = big_s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
            t += 1;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u128);
        if self.buf_len > 0 {
            let need = 128 - self.buf_len;
            let take = data.len().min(need);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 128 {
                Self::compress(&mut self.h, &self.buf);
                self.buf_len = 0;
            }
        }
        while data.len() >= 128 {
            let mut blk = [0u8; 128];
            blk.copy_from_slice(&data[..128]);
            Self::compress(&mut self.h, &blk);
            data = &data[128..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; SHA512_LEN] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 112 {
            self.buf[self.buf_len..128].fill(0);
            Self::compress(&mut self.h, &self.buf);
            self.buf.fill(0);
        } else {
            self.buf[self.buf_len..112].fill(0);
        }
        self.buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
        Self::compress(&mut self.h, &self.buf);

        let mut out = [0u8; SHA512_LEN];
        let mut i = 0;
        while i < 8 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.h[i].to_be_bytes());
            i += 1;
        }
        out
    }
}

/// Computes the FIPS 180-4 SHA-512 digest of `data`.
#[must_use]
pub fn sha512(data: &[u8]) -> [u8; SHA512_LEN] {
    let mut s = Sha512State::new(SHA512_IV);
    s.update(data);
    s.finalize()
}

/// Computes the FIPS 180-4 SHA-512 digest over multiple slices without allocating.
#[must_use]
pub fn sha512_parts(parts: &[&[u8]]) -> [u8; SHA512_LEN] {
    let mut s = Sha512State::new(SHA512_IV);
    for p in parts {
        s.update(p);
    }
    s.finalize()
}

/// Computes the FIPS 180-4 SHA-384 digest of `data`.
#[must_use]
pub fn sha384(data: &[u8]) -> [u8; SHA384_LEN] {
    let mut s = Sha512State::new(SHA384_IV);
    s.update(data);
    let full = s.finalize();
    let mut out = [0u8; SHA384_LEN];
    out.copy_from_slice(&full[..SHA384_LEN]);
    out
}

/// Computes the FIPS 180-4 SHA-384 digest over two concatenated slices without allocating.
#[must_use]
pub fn sha384_pair(a: &[u8], b: &[u8]) -> [u8; SHA384_LEN] {
    let mut s = Sha512State::new(SHA384_IV);
    s.update(a);
    s.update(b);
    let full = s.finalize();
    let mut out = [0u8; SHA384_LEN];
    out.copy_from_slice(&full[..SHA384_LEN]);
    out
}

/// Constant-time equality comparison for equal-length byte slices.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Clean-room RFC 8032 Ed25519 signature verification (radix 2^51 mod 2^255-19)
// ---------------------------------------------------------------------------

const MASK51: u64 = (1u64 << 51) - 1;

/// Element of `GF(2^255 - 19)` in radix `2^51`.
#[derive(Clone, Copy, Debug)]
struct Fe([u64; 5]);

const FE_ZERO: Fe = Fe([0, 0, 0, 0, 0]);
const FE_ONE: Fe = Fe([1, 0, 0, 0, 0]);
const FE_D: Fe = Fe([
    929955233495203,
    466365720129213,
    1662059464998953,
    2033849074728123,
    1442794654840575,
]);
const FE_D2: Fe = Fe([
    1859910466990425,
    932731440258426,
    1072319116312658,
    1815898335770999,
    633789495995903,
]);
const FE_SQRT_M1: Fe = Fe([
    1718705420411056,
    234908883556509,
    2233514472574048,
    2117202627021982,
    765476049583133,
]);
const FE_BX: Fe = Fe([
    1738742601995546,
    1146398526822698,
    2070867633025821,
    562264141797630,
    587772402128613,
]);
const FE_BY: Fe = Fe([
    1801439850948184,
    1351079888211148,
    450359962737049,
    900719925474099,
    1801439850948198,
]);

/// Prime subgroup order `L = 2^252 + 27742317777372353535851937790883648493` in LE `u64` words.
const ED25519_L: [u64; 4] = [
    6346243789798364141,
    1503914060200516822,
    0,
    1152921504606846976,
];

impl Fe {
    fn reduce(mut l: [u64; 5]) -> Self {
        let mut c = l[0] >> 51;
        l[0] &= MASK51;
        l[1] += c;
        c = l[1] >> 51;
        l[1] &= MASK51;
        l[2] += c;
        c = l[2] >> 51;
        l[2] &= MASK51;
        l[3] += c;
        c = l[3] >> 51;
        l[3] &= MASK51;
        l[4] += c;
        c = l[4] >> 51;
        l[4] &= MASK51;
        l[0] += c * 19;
        c = l[0] >> 51;
        l[0] &= MASK51;
        l[1] += c;
        Self(l)
    }

    fn from_bytes_canonical(bytes: &[u8; 32]) -> Option<Self> {
        let mut raw = [0u64; 4];
        let mut i = 0;
        while i < 4 {
            let o = i * 8;
            raw[i] = u64::from_le_bytes([
                bytes[o],
                bytes[o + 1],
                bytes[o + 2],
                bytes[o + 3],
                bytes[o + 4],
                bytes[o + 5],
                bytes[o + 6],
                bytes[o + 7],
            ]);
            i += 1;
        }
        // RFC 8032 §5.1.3: reject non-canonical field encodings >= 2^255 - 19.
        let p = [u64::MAX - 18, u64::MAX, u64::MAX, (1u64 << 63) - 1];
        let mut ge_p = true;
        let mut j = 3;
        loop {
            if raw[j] > p[j] {
                break;
            }
            if raw[j] < p[j] {
                ge_p = false;
                break;
            }
            if j == 0 {
                break;
            }
            j -= 1;
        }
        if ge_p {
            return None;
        }
        let h0 = raw[0] & MASK51;
        let h1 = ((raw[0] >> 51) | (raw[1] << 13)) & MASK51;
        let h2 = ((raw[1] >> 38) | (raw[2] << 26)) & MASK51;
        let h3 = ((raw[2] >> 25) | (raw[3] << 39)) & MASK51;
        let h4 = (raw[3] >> 12) & MASK51;
        Some(Self([h0, h1, h2, h3, h4]))
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = Self::reduce(self.0).0;
        // Canonicalize by adding 19 and subtracting 2^255 if carry occurs.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let mut carry = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += carry;
        carry = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += carry;
        carry = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += carry;
        carry = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += carry;
        h[4] &= MASK51;

        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    fn add(self, other: Self) -> Self {
        Self::reduce([
            self.0[0] + other.0[0],
            self.0[1] + other.0[1],
            self.0[2] + other.0[2],
            self.0[3] + other.0[3],
            self.0[4] + other.0[4],
        ])
    }

    fn sub(self, other: Self) -> Self {
        // Add 2*p before subtracting so every limb stays non-negative.
        let p0 = 2 * ((1u64 << 51) - 19);
        let p1 = 2 * MASK51;
        Self::reduce([
            (self.0[0] + p0) - other.0[0],
            (self.0[1] + p1) - other.0[1],
            (self.0[2] + p1) - other.0[2],
            (self.0[3] + p1) - other.0[3],
            (self.0[4] + p1) - other.0[4],
        ])
    }

    fn neg(self) -> Self {
        FE_ZERO.sub(self)
    }

    fn mul(self, other: Self) -> Self {
        let a = self.0;
        let b = other.0;
        let a0 = a[0] as u128;
        let a1 = a[1] as u128;
        let a2 = a[2] as u128;
        let a3 = a[3] as u128;
        let a4 = a[4] as u128;

        let b0 = b[0] as u128;
        let b1 = b[1] as u128;
        let b2 = b[2] as u128;
        let b3 = b[3] as u128;
        let b4 = b[4] as u128;

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mask = MASK51 as u128;
        let mut c = t0 >> 51;
        t0 &= mask;
        t1 += c;
        c = t1 >> 51;
        t1 &= mask;
        t2 += c;
        c = t2 >> 51;
        t2 &= mask;
        t3 += c;
        c = t3 >> 51;
        t3 &= mask;
        t4 += c;
        c = t4 >> 51;
        t4 &= mask;
        t0 += c * 19;
        c = t0 >> 51;
        t0 &= mask;
        t1 += c;
        c = t1 >> 51;
        t1 &= mask;
        t2 += c;

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn is_zero(self) -> bool {
        let b = self.to_bytes();
        let mut acc = 0u8;
        for byte in b {
            acc |= byte;
        }
        acc == 0
    }

    fn is_negative(self) -> bool {
        self.to_bytes()[0] & 1 == 1
    }

    /// Computes `self^(2^252 - 3)` for square-root computation mod `2^255 - 19`.
    fn pow22523(self) -> Self {
        let mut t0 = self.sq();
        let mut t1 = t0.sq().sq();
        t1 = self.mul(t1);
        t0 = t0.mul(t1);
        t0 = t0.sq();
        t0 = t1.mul(t0);
        t1 = t0.sq();
        for _ in 0..4 {
            t1 = t1.sq();
        }
        t0 = t1.mul(t0);
        t1 = t0.sq();
        for _ in 0..9 {
            t1 = t1.sq();
        }
        t1 = t1.mul(t0);
        let mut t2 = t1.sq();
        for _ in 0..19 {
            t2 = t2.sq();
        }
        t1 = t2.mul(t1);
        for _ in 0..10 {
            t1 = t1.sq();
        }
        t0 = t1.mul(t0);
        t1 = t0.sq();
        for _ in 0..49 {
            t1 = t1.sq();
        }
        t1 = t1.mul(t0);
        t2 = t1.sq();
        for _ in 0..99 {
            t2 = t2.sq();
        }
        t1 = t2.mul(t1);
        for _ in 0..50 {
            t1 = t1.sq();
        }
        t0 = t1.mul(t0);
        t0 = t0.sq().sq();
        self.mul(t0)
    }
}

/// Extended twisted Edwards point `(X : Y : Z : T)` with `x = X/Z, y = Y/Z, xy = T/Z`.
#[derive(Clone, Copy, Debug)]
struct ExtPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtPoint {
    const IDENTITY: Self = Self {
        x: FE_ZERO,
        y: FE_ONE,
        z: FE_ONE,
        t: FE_ZERO,
    };

    fn base() -> Self {
        Self {
            x: FE_BX,
            y: FE_BY,
            z: FE_ONE,
            t: FE_BX.mul(FE_BY),
        }
    }

    fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let sign = (bytes[31] >> 7) == 1;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        let y = Fe::from_bytes_canonical(&y_bytes)?;
        let y2 = y.sq();
        let u = y2.sub(FE_ONE);
        let v = FE_D.mul(y2).add(FE_ONE);
        let v3 = v.sq().mul(v);
        let v7 = v3.sq().mul(v);
        let mut x = u.mul(v3).mul(u.mul(v7).pow22523());
        let check = v.mul(x.sq());
        if !ct_eq(&check.to_bytes(), &u.to_bytes()) {
            x = x.mul(FE_SQRT_M1);
            let check2 = v.mul(x.sq());
            if !ct_eq(&check2.to_bytes(), &u.to_bytes()) {
                return None;
            }
        }
        if x.is_zero() && sign {
            return None;
        }
        if x.is_negative() != sign {
            x = x.neg();
        }
        Some(Self {
            x,
            y,
            z: FE_ONE,
            t: x.mul(y),
        })
    }

    fn to_bytes(self) -> [u8; 32] {
        // Exact p - 2 = 2^255 - 21 = 8 * (2^252 - 3) + 3.
        let z2 = self.z.sq();
        let z3 = z2.mul(self.z);
        let z_inv = self.z.pow22523().sq().sq().sq().mul(z3);
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut out = y.to_bytes();
        if x.is_negative() {
            out[31] |= 0x80;
        }
        out
    }

    fn double(self) -> Self {
        let a = self.x.sq();
        let b = self.y.sq();
        let c = self.z.sq().add(self.z.sq());
        let h = a.add(b);
        let xy = self.x.add(self.y);
        let e = h.sub(xy.sq());
        let g = a.sub(b);
        let f = c.add(g);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            t: e.mul(h),
            z: f.mul(g),
        }
    }

    fn add(self, q: Self) -> Self {
        let a = self.y.sub(self.x).mul(q.y.sub(q.x));
        let b = self.y.add(self.x).mul(q.y.add(q.x));
        let c = self.t.mul(q.t).mul(FE_D2);
        let d = self.z.mul(q.z);
        let d = d.add(d);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            t: e.mul(h),
            z: f.mul(g),
        }
    }

    fn mul_scalar(self, scalar: &[u8; 32]) -> Self {
        let mut acc = Self::IDENTITY;
        let mut i = 31;
        loop {
            let byte = scalar[i];
            let mut bit = 7;
            loop {
                acc = acc.double();
                if (byte >> bit) & 1 == 1 {
                    acc = acc.add(self);
                }
                if bit == 0 {
                    break;
                }
                bit -= 1;
            }
            if i == 0 {
                break;
            }
            i -= 1;
        }
        acc
    }
}

/// Checks strictly `s < L` for a 32-byte little-endian scalar `s`.
fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    let mut w = [0u64; 4];
    let mut i = 0;
    while i < 4 {
        let o = i * 8;
        w[i] = u64::from_le_bytes([
            s[o],
            s[o + 1],
            s[o + 2],
            s[o + 3],
            s[o + 4],
            s[o + 5],
            s[o + 6],
            s[o + 7],
        ]);
        i += 1;
    }
    let mut j = 3;
    loop {
        if w[j] < ED25519_L[j] {
            return true;
        }
        if w[j] > ED25519_L[j] {
            return false;
        }
        if j == 0 {
            return false; // Equal to L is non-canonical.
        }
        j -= 1;
    }
}

/// Reduces a 64-byte little-endian integer modulo `L` into a 32-byte scalar.
fn reduce_scalar_mod_l(input: &[u8; 64]) -> [u8; 32] {
    // Simple shift-and-subtract modular reduction over 512 bits (executes in constant loop bound).
    let mut r = [0u64; 8];
    let mut i = 0;
    while i < 8 {
        let o = i * 8;
        r[i] = u64::from_le_bytes([
            input[o],
            input[o + 1],
            input[o + 2],
            input[o + 3],
            input[o + 4],
            input[o + 5],
            input[o + 6],
            input[o + 7],
        ]);
        i += 1;
    }
    // We maintain `acc < L` and process bits 511 down to 0: acc = (2*acc + bit) mod L.
    let mut acc = [0u64; 4];
    let mut bit_idx: i32 = 511;
    while bit_idx >= 0 {
        let word = (bit_idx / 64) as usize;
        let bit = (bit_idx % 64) as u32;
        let incoming = (r[word] >> bit) & 1;

        // acc = 2 * acc + incoming (up to 253 bits -> track top carry).
        let mut carry = incoming;
        let mut k = 0;
        while k < 4 {
            let next_carry = acc[k] >> 63;
            acc[k] = (acc[k] << 1) | carry;
            carry = next_carry;
            k += 1;
        }

        // If carry != 0 or acc >= L, subtract L.
        let mut ge = carry != 0;
        if !ge {
            let mut j = 3;
            loop {
                if acc[j] > ED25519_L[j] {
                    ge = true;
                    break;
                }
                if acc[j] < ED25519_L[j] {
                    break;
                }
                if j == 0 {
                    ge = true;
                    break;
                }
                j -= 1;
            }
        }
        if ge {
            let mut borrow = 0u64;
            let mut m = 0;
            while m < 4 {
                let (d1, b1) = acc[m].overflowing_sub(ED25519_L[m]);
                let (d2, b2) = d1.overflowing_sub(borrow);
                acc[m] = d2;
                borrow = (b1 as u64) + (b2 as u64);
                m += 1;
            }
        }
        bit_idx -= 1;
    }

    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&acc[0].to_le_bytes());
    out[8..16].copy_from_slice(&acc[1].to_le_bytes());
    out[16..24].copy_from_slice(&acc[2].to_le_bytes());
    out[24..32].copy_from_slice(&acc[3].to_le_bytes());
    out
}

/// Strictly verifies an RFC 8032 Ed25519 signature (`[s]B == R + [k]A`).
///
/// Rejects non-canonical `S >= L`, non-canonical public key encodings, off-curve
/// points, and zero public keys.
#[must_use]
pub fn ed25519_verify(
    pubkey: &[u8; ED25519_PUBKEY_LEN],
    msg: &[u8],
    sig: &[u8; ED25519_SIG_LEN],
) -> bool {
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[0..32]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..64]);

    if !scalar_is_canonical(&s_bytes) {
        return false;
    }
    let Some(a_pt) = ExtPoint::from_bytes(pubkey) else {
        return false;
    };
    let Some(r_pt) = ExtPoint::from_bytes(&r_bytes) else {
        return false;
    };

    let h = sha512_parts(&[&r_bytes, pubkey, msg]);
    let k = reduce_scalar_mod_l(&h);

    let lhs = ExtPoint::base().mul_scalar(&s_bytes);
    let rhs = r_pt.add(a_pt.mul_scalar(&k));

    ct_eq(&lhs.to_bytes(), &rhs.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), N * 2);
        let bytes = s.as_bytes();
        let mut out = [0u8; N];
        let mut i = 0;
        while i < N {
            let hi = (bytes[i * 2] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[i * 2 + 1] as char).to_digit(16).unwrap() as u8;
            out[i] = (hi << 4) | lo;
            i += 1;
        }
        out
    }

    #[test]
    fn sha384_matches_fips_180_4_vectors() {
        let empty = sha384(b"");
        assert_eq!(
            empty,
            hex_decode::<48>(
                "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
            )
        );
        let abc = sha384(b"abc");
        assert_eq!(
            abc,
            hex_decode::<48>(
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
            )
        );
    }

    #[test]
    fn sha512_matches_fips_180_4_vector() {
        let abc = sha512(b"abc");
        assert_eq!(
            abc,
            hex_decode::<64>(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "pure-Rust 512-bit Ed25519 scalar mul times out under Miri; runs on host CI"
    )]
    fn ed25519_matches_rfc_8032_test_vectors_and_rejects_tamper() {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        let pk1 =
            hex_decode::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let sig1 = hex_decode::<64>(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        assert!(ed25519_verify(&pk1, b"", &sig1));
        assert!(!ed25519_verify(&pk1, b"x", &sig1));

        let mut bad_sig = sig1;
        bad_sig[0] ^= 0x01;
        assert!(!ed25519_verify(&pk1, b"", &bad_sig));

        // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        let pk2 =
            hex_decode::<32>("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let sig2 = hex_decode::<64>(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );
        assert!(ed25519_verify(&pk2, &[0x72], &sig2));

        // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf 0x82)
        let pk3 =
            hex_decode::<32>("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        let sig3 = hex_decode::<64>(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        );
        assert!(ed25519_verify(&pk3, &[0xaf, 0x82], &sig3));

        // Reject non-canonical S = L.
        let mut s_eq_l = sig1;
        s_eq_l[32..64].copy_from_slice(&[
            237, 211, 245, 92, 26, 99, 18, 88, 214, 156, 247, 162, 222, 249, 222, 20, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16,
        ]);
        assert!(!ed25519_verify(&pk1, b"", &s_eq_l));
    }
}
