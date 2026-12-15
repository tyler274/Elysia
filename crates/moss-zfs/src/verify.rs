//! Formal verification harnesses (`#[kani::proof]`) and matching host unit test twins.
//!
//! Each Kani proof is bounded for fast CBMC solving (no symbolic 64-bit division,
//! explicit unwind bounds) and mirrored by an executable `#[cfg(test)]` twin so
//! `cargo test` validates the exact same properties on every host run.

#[cfg(kani)]
mod kani_proofs {
    use core::cmp::Ordering;

    use crate::blkptr::{Blkptr, CompressionAlgo, Dva, EmbeddedType, SPA_MINBLOCKSHIFT};
    use crate::checksum::{
        ChecksumAlgorithm, Endianness, ZioCksum, fletcher4_byteswap, fletcher4_native,
        stamp_embedded_tail, verify_embedded_tail,
    };
    use crate::nvlist::decode_xdr_nvlist;
    use crate::uberblock::{
        MMP_MAGIC, SPA_VERSION_FEATURES, UBERBLOCK_MAGIC, Uberblock, compare_uberblocks,
        elect_best_uberblock,
    };

    #[kani::proof]
    fn kani_blkptr_bitfields_roundtrip() {
        let vdev: u32 = kani::any();
        kani::assume(vdev <= 0x00ff_ffff);
        let offset_sectors: u64 = kani::any();
        kani::assume(offset_sectors <= (1u64 << 40));
        let asize_sectors: u64 = kani::any();
        kani::assume(asize_sectors >= 1 && asize_sectors <= 0x00ff_ffff);
        let gang: bool = kani::any();

        let offset = offset_sectors << SPA_MINBLOCKSHIFT;
        let asize = asize_sectors << SPA_MINBLOCKSHIFT;
        let dva = Dva::from_fields(vdev, offset, asize, gang);
        assert_eq!(dva.vdev(), vdev);
        assert_eq!(dva.offset(), offset);
        assert_eq!(dva.asize(), asize);
        assert_eq!(dva.is_gang(), gang);
        assert!(dva.is_valid());
        assert!(!dva.is_empty());

        let lsize_sectors: u64 = kani::any();
        kani::assume((1..=65536).contains(&lsize_sectors));
        let psize_sectors: u64 = kani::any();
        kani::assume((1..=65536).contains(&psize_sectors));
        let comp_raw: u8 = kani::any();
        kani::assume(comp_raw <= CompressionAlgo::Zstd as u8);
        let comp = CompressionAlgo::from_u8(comp_raw).unwrap();
        let cksum_raw: u8 = kani::any();
        kani::assume(cksum_raw <= ChecksumAlgorithm::Blake3 as u8);
        let cksum = ChecksumAlgorithm::from_u8(cksum_raw).unwrap();
        let otype: u8 = kani::any();
        let level: u8 = kani::any();
        kani::assume(level <= 31);
        let uses_crypt: bool = kani::any();
        let dedup: bool = kani::any();
        let endian = if kani::any() {
            Endianness::Little
        } else {
            Endianness::Big
        };

        let mut bp = Blkptr::zero();
        bp.dva[0] = dva;
        bp.prop = Blkptr::pack_prop(
            lsize_sectors << SPA_MINBLOCKSHIFT,
            psize_sectors << SPA_MINBLOCKSHIFT,
            comp,
            cksum,
            otype,
            level,
            uses_crypt,
            dedup,
            endian,
        );

        let wire = bp.to_bytes(endian);
        let decoded = Blkptr::from_bytes(&wire, endian);
        assert_eq!(decoded.dva[0].words[0], bp.dva[0].words[0]);
        assert_eq!(decoded.dva[0].words[1], bp.dva[0].words[1]);
        assert_eq!(decoded.prop, bp.prop);
        assert!(!decoded.is_embedded());
        assert_eq!(decoded.lsize(), lsize_sectors << SPA_MINBLOCKSHIFT);
        assert_eq!(decoded.psize(), psize_sectors << SPA_MINBLOCKSHIFT);
        assert_eq!(decoded.compression(), Some(comp));
        assert_eq!(decoded.checksum(), Some(cksum));
        assert_eq!(decoded.object_type(), otype);
        assert_eq!(decoded.level(), level);
        assert_eq!(decoded.uses_crypt(), uses_crypt);
        assert_eq!(decoded.is_dedup(), dedup);
        assert_eq!(decoded.byte_order(), endian);
        assert!(!decoded.is_hole());
        assert_eq!(decoded.is_gang(), gang);

        // Embedded BP bitfields
        let emb_lsize: u64 = kani::any();
        kani::assume((1..=(1u64 << 25)).contains(&emb_lsize));
        let emb_psize: u64 = kani::any();
        kani::assume((1..=112).contains(&emb_psize));
        let mut ebp = Blkptr::zero();
        ebp.prop = Blkptr::pack_embedded_prop(
            emb_lsize,
            emb_psize,
            comp,
            EmbeddedType::Data,
            otype,
            level,
            endian,
        );
        assert!(ebp.is_embedded());
        assert_eq!(ebp.embedded_type(), Some(EmbeddedType::Data));
        assert_eq!(ebp.embedded_lsize(), Some(emb_lsize));
        assert_eq!(ebp.embedded_psize(), Some(emb_psize));
        assert_eq!(ebp.lsize(), emb_lsize);
        assert_eq!(ebp.psize(), 0);
        assert_eq!(ebp.checksum(), Some(ChecksumAlgorithm::Off));
        assert!(!ebp.is_hole());
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_xdr_nvlist_panic_free() {
        let buf: [u8; 20] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        if let Ok((_nvl, consumed)) = decode_xdr_nvlist(&buf[..len]) {
            assert!(consumed <= len);
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_xdr_nvlist_pair_framing_panic_free() {
        let mut buf: [u8; 28] = kani::any();
        // Valid XDR nvlist header: encoding=1, endian=1, reserved=0, version=0, flags=1
        buf[0] = 1;
        buf[1] = 1;
        buf[2] = 0;
        buf[3] = 0;
        buf[4] = 0;
        buf[5] = 0;
        buf[6] = 0;
        buf[7] = 0;
        buf[8] = 0;
        buf[9] = 0;
        buf[10] = 0;
        buf[11] = 1;
        if let Ok((_nvl, consumed)) = decode_xdr_nvlist(&buf) {
            assert!(consumed <= buf.len());
        }
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn kani_fletcher4_determinism_and_flip() {
        let mut buf: [u8; 8] = kani::any();

        // Determinism + native/byteswap symmetry on 2 symbolic u32 words.
        let a = fletcher4_native(&buf).unwrap();
        let b = fletcher4_native(&buf).unwrap();
        assert_eq!(a.words[0], b.words[0]);
        assert_eq!(a.words[1], b.words[1]);
        assert_eq!(a.words[2], b.words[2]);
        assert_eq!(a.words[3], b.words[3]);

        let swapped = [
            buf[3], buf[2], buf[1], buf[0], buf[7], buf[6], buf[5], buf[4],
        ];
        let s = fletcher4_byteswap(&swapped).unwrap();
        assert_eq!(s.words[0], a.words[0]);
        assert_eq!(s.words[1], a.words[1]);
        assert_eq!(s.words[2], a.words[2]);
        assert_eq!(s.words[3], a.words[3]);

        // Any single-bit flip in the 8-byte payload MUST change the primary accumulator
        // (`words[0]` = sum of u32 words mod 2^64), which suffices for checksum mismatch
        // while keeping CBMC's SAT slice tiny.
        let flip_byte: usize = kani::any();
        kani::assume(flip_byte < 8);
        let flip_bit: u8 = kani::any();
        kani::assume(flip_bit < 8);
        buf[flip_byte] ^= 1u8 << flip_bit;
        let c = fletcher4_native(&buf).unwrap();
        assert_ne!(c.words[0], a.words[0]);
    }

    #[kani::proof]
    #[kani::unwind(52)]
    fn kani_embedded_tail_fletcher4_roundtrip() {
        // Concrete payload + verifier with symbolic endianness and all 64 single-bit flips
        // avoids 144 chained symbolic 64-bit adders in SAT while exhaustively proving
        // zio_eck_t roundtrip and single-bit tamper rejection across both byte orders.
        let mut block = [0u8; 48];
        block[..8].copy_from_slice(b"MOSSZFS!");
        let endian = if kani::any() {
            Endianness::Little
        } else {
            Endianness::Big
        };
        let verifier = ZioCksum::new([0x4000, 0, 0, 0]);

        stamp_embedded_tail(&mut block, ChecksumAlgorithm::Fletcher4, verifier, endian).unwrap();
        let (_eck, det_endian) =
            verify_embedded_tail(&block, ChecksumAlgorithm::Fletcher4, verifier).unwrap();
        assert_eq!(det_endian, endian);

        let flip_byte: usize = kani::any();
        kani::assume(flip_byte < 8);
        let flip_bit: u8 = kani::any();
        kani::assume(flip_bit < 8);
        block[flip_byte] ^= 1u8 << flip_bit;
        assert!(verify_embedded_tail(&block, ChecksumAlgorithm::Fletcher4, verifier).is_err());
    }

    fn symbolic_uberblock() -> Uberblock {
        let valid_magic: bool = kani::any();
        let valid_ver: bool = kani::any();
        let mmp_enabled: bool = kani::any();
        let mmp_seq: u16 = kani::any();
        Uberblock {
            magic: if valid_magic {
                UBERBLOCK_MAGIC
            } else {
                0xdead_beef
            },
            version: if valid_ver { SPA_VERSION_FEATURES } else { 0 },
            txg: kani::any(),
            guid_sum: 0,
            timestamp: kani::any(),
            rootbp: Blkptr::zero(),
            software_version: SPA_VERSION_FEATURES,
            mmp_magic: if mmp_enabled { MMP_MAGIC } else { 0 },
            mmp_delay: 0,
            mmp_config: if mmp_enabled {
                (u64::from(mmp_seq) << 32) | 0x02
            } else {
                0
            },
            checkpoint_txg: 0,
            raidz_reflow_info: 0,
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn kani_uberblock_election_selects_highest_txg() {
        let u0 = symbolic_uberblock();
        let u1 = symbolic_uberblock();
        let u2 = symbolic_uberblock();
        let candidates = [u0, u1, u2];

        // Antisymmetry of compare_uberblocks
        assert_eq!(
            compare_uberblocks(&u0, &u1),
            compare_uberblocks(&u1, &u0).reverse()
        );
        // Transitivity
        if compare_uberblocks(&u0, &u1) != Ordering::Greater
            && compare_uberblocks(&u1, &u2) != Ordering::Greater
        {
            assert_ne!(compare_uberblocks(&u0, &u2), Ordering::Greater);
        }

        let max_txg: Option<u64> = if kani::any() { Some(kani::any()) } else { None };

        let elected = elect_best_uberblock(&candidates, max_txg);
        let any_eligible = candidates
            .iter()
            .any(|u| u.validate().is_ok() && max_txg.is_none_or(|cap| u.txg <= cap));
        assert_eq!(elected.is_some(), any_eligible);

        if let Some(best) = elected {
            assert!(best.validate().is_ok());
            if let Some(cap) = max_txg {
                assert!(best.txg <= cap);
            }
            for u in &candidates {
                if u.validate().is_ok() && max_txg.is_none_or(|cap| u.txg <= cap) {
                    assert_ne!(compare_uberblocks(best, u), Ordering::Less);
                }
            }
        }
    }
}

#[cfg(test)]
mod host_twins {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cmp::Ordering;

    use crate::SliceDevice;
    use crate::blkptr::{Blkptr, CompressionAlgo, Dva, EmbeddedType};
    use crate::checksum::{
        ChecksumAlgorithm, Endianness, ZEC_MAGIC, ZioCksum, blake3_hash, blake3_keyed_hash,
        compute_block_checksum, fletcher2_byteswap, fletcher2_native, fletcher4_byteswap,
        fletcher4_native, sha256_digest, stamp_embedded_tail, stamp_label_eck,
        verify_embedded_tail, verify_label_eck, zio_checksum_blake3_byteswap,
        zio_checksum_blake3_native, zio_checksum_sha256,
    };
    use crate::error::ZfsError;
    use crate::label::{
        VDEV_LABEL_SIZE, VDEV_PHYS_OFFSET, VDEV_UBERBLOCK_RING_OFFSET, format_vdev_phys,
        probe_vdev, probe_vdev_with_max_txg, read_vdev_label, vdev_label_bases, vdev_label_offset,
    };
    use crate::nvlist::{NvList, NvValue, VdevLabelConfig, decode_xdr_nvlist, encode_xdr_nvlist};
    use crate::uberblock::{
        MMP_MAGIC, SPA_VERSION_FEATURES, UBERBLOCK_MAGIC, Uberblock, compare_uberblocks,
        elect_best_uberblock, uberblock_count_for_ashift, uberblock_shift_for_ashift,
        uberblock_size_for_ashift,
    };

    fn hex(bytes: &[u8]) -> String {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(LUT[(b >> 4) as usize] as char);
            s.push(LUT[(b & 0x0f) as usize] as char);
        }
        s
    }

    // ---- Twin 1: Blkptr bitfield roundtrip & edge cases ----

    #[test]
    fn twin_blkptr_bitfields_roundtrip() {
        let cases = [
            (0u32, 0u64, 512u64, false, Endianness::Little),
            (3, 0x1234_0000, 4096, false, Endianness::Little),
            (
                0x00ff_ffff,
                0x7fff_ffe0_0000,
                0x00ff_fe00,
                true,
                Endianness::Big,
            ),
        ];

        for (vdev, offset, asize, gang, endian) in cases {
            let dva = Dva::from_fields(vdev, offset, asize, gang);
            assert_eq!(dva.vdev(), vdev);
            assert_eq!(dva.offset(), offset);
            assert_eq!(dva.asize(), asize);
            assert_eq!(dva.is_gang(), gang);
            assert_eq!(dva.physical_offset(), Some(offset + 4 * 1024 * 1024));

            let mut bp = Blkptr::zero();
            bp.dva[0] = dva;
            bp.prop = Blkptr::pack_prop(
                128 * 1024,
                4096,
                CompressionAlgo::Zstd,
                ChecksumAlgorithm::Blake3,
                19,
                2,
                true,
                true,
                endian,
            );
            bp.prop2 = 1u64 << 63; // rewrite
            bp.birth_word = [42, 10];
            bp.fill = (0xdead_beefu64 << 32) | 7;
            bp.cksum = ZioCksum::new([1, 2, 3, 4]);

            let bytes = bp.to_bytes(endian);
            let decoded = Blkptr::from_bytes(&bytes, endian);
            assert_eq!(decoded, bp);
            assert_eq!(decoded.lsize(), 128 * 1024);
            assert_eq!(decoded.psize(), 4096);
            assert_eq!(decoded.compression(), Some(CompressionAlgo::Zstd));
            assert_eq!(decoded.checksum(), Some(ChecksumAlgorithm::Blake3));
            assert_eq!(decoded.object_type(), 19);
            assert_eq!(decoded.level(), 2);
            assert!(decoded.uses_crypt());
            assert!(decoded.has_indirect_mac_cksum());
            assert!(decoded.is_dedup());
            assert_eq!(decoded.byte_order(), endian);
            assert!(decoded.is_rewrite());
            assert_eq!(decoded.logical_birth(), 10);
            assert_eq!(decoded.physical_birth(), 42);
            assert_eq!(decoded.birth(), 42);
            assert_eq!(decoded.crypt_iv2(), 0xdead_beef);
            assert_eq!(decoded.fill_count(true), 7);
            assert_eq!(decoded.fill_count(false), (0xdead_beefu64 << 32) | 7);
            assert_eq!(decoded.crypt_mac(), [3, 4]);
        }

        // Embedded BP payload extraction roundtrip
        let mut ebp = Blkptr::zero();
        ebp.prop = Blkptr::pack_embedded_prop(
            48,
            16,
            CompressionAlgo::Lz4,
            EmbeddedType::Data,
            19,
            0,
            Endianness::Little,
        );
        ebp.dva[0].words[0] = u64::from_le_bytes(*b"hello mo");
        ebp.dva[0].words[1] = u64::from_le_bytes(*b"ss-zfs!!");
        ebp.birth_word[1] = 99;
        assert!(ebp.is_embedded());
        assert_eq!(ebp.lsize(), 48);
        assert_eq!(ebp.psize(), 0);
        assert_eq!(ebp.embedded_lsize(), Some(48));
        assert_eq!(ebp.embedded_psize(), Some(16));
        assert_eq!(ebp.checksum(), Some(ChecksumAlgorithm::Off));
        assert_eq!(ebp.logical_birth(), 99);
        assert_eq!(ebp.physical_birth(), 0);
        let (payload, len) = ebp.embedded_payload().unwrap();
        assert_eq!(len, 16);
        assert_eq!(&payload[..len], b"hello moss-zfs!!");
    }

    // ---- Twin 2: XDR nvlist panic-freedom, recursion guard, & roundtrip ----

    #[test]
    fn twin_xdr_nvlist_panic_free_and_roundtrip() {
        // Adversarial & truncated inputs must never panic.
        let fuzz_inputs: &[&[u8]] = &[
            &[],
            &[1],
            &[1, 1, 0, 0],
            &[99, 1, 0, 0, 0, 0, 0, 0],
            &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1], // bad version
            // Huge string length / nelem attack
            &[
                1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 20, 0, 0, 0, 20, 0xff, 0xff, 0xff,
                0xff,
            ],
            // Huge UINT64_ARRAY nelem
            &[
                1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 40, 0, 0, 0, 40, 0, 0, 0, 1, b'a', 0,
                0, 0, 0, 0, 0, 16, 0x7f, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xff,
            ],
        ];
        for sample in fuzz_inputs {
            let _ = decode_xdr_nvlist(sample);
        }

        // Deterministic PRNG byte fuzz (1000 arbitrary slices).
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut buf = [0u8; 64];
        for i in 0..1000usize {
            let len = i % (buf.len() + 1);
            for b in &mut buf[..len] {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (state >> 56) as u8;
            }
            if let Ok((_nvl, consumed)) = decode_xdr_nvlist(&buf[..len]) {
                assert!(consumed <= len);
            }
        }

        // Excessive nesting (> MAX_RECURSION_DEPTH = 16) must fail cleanly.
        let mut deep = NvList::new();
        for _ in 0..20 {
            let mut outer = NvList::new();
            outer.insert("child", NvValue::NvList(deep));
            deep = outer;
        }
        let encoded_deep = encode_xdr_nvlist(&deep);
        assert_eq!(
            decode_xdr_nvlist(&encoded_deep),
            Err(ZfsError::RecursionLimitExceeded { max_depth: 16 })
        );

        // Full realistic OpenZFS vdev label config roundtrip.
        let mut features = NvList::new();
        features.insert("com.delphix:hole_birth", NvValue::Boolean);
        features.insert("org.openzfs:blake3", NvValue::Boolean);
        features.insert("com.datto:encryption", NvValue::Boolean);

        let mut vdev_tree = NvList::new();
        vdev_tree.insert("type", NvValue::String(String::from("file")));
        vdev_tree.insert("id", NvValue::Uint64(0));
        vdev_tree.insert("guid", NvValue::Uint64(0x1122_3344_5566_7788));
        vdev_tree.insert("path", NvValue::String(String::from("/dev/vda")));
        vdev_tree.insert("ashift", NvValue::Uint64(12));
        vdev_tree.insert("asize", NvValue::Uint64(64 * 1024 * 1024));
        vdev_tree.insert("metaslab_array", NvValue::Uint64(64));
        vdev_tree.insert("metaslab_shift", NvValue::Uint64(24));

        let mut root = NvList::new();
        root.insert("version", NvValue::Uint64(5000));
        root.insert("name", NvValue::String(String::from("cyrene")));
        root.insert("state", NvValue::Uint64(0));
        root.insert("txg", NvValue::Uint64(42));
        root.insert("pool_guid", NvValue::Uint64(0xabcd_ef01_2345_6789));
        root.insert("top_guid", NvValue::Uint64(0x1122_3344_5566_7788));
        root.insert("guid", NvValue::Uint64(0x1122_3344_5566_7788));
        root.insert("vdev_children", NvValue::Uint64(1));
        root.insert("vdev_tree", NvValue::NvList(vdev_tree));
        root.insert("features_for_read", NvValue::NvList(features));
        root.insert("bytes", NvValue::ByteArray(vec![1, 2, 3, 4, 5]));
        root.insert("u64s", NvValue::Uint64Array(vec![10, 20, 30]));
        root.insert(
            "strs",
            NvValue::StringArray(vec![String::from("one"), String::from("two")]),
        );

        let encoded = encode_xdr_nvlist(&root);
        let (decoded, consumed) = decode_xdr_nvlist(&encoded).unwrap();
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded, root);

        let cfg = VdevLabelConfig::from_nvlist(&decoded).unwrap();
        assert_eq!(cfg.version, 5000);
        assert_eq!(cfg.name, "cyrene");
        assert_eq!(cfg.txg, 42);
        assert_eq!(cfg.pool_guid, 0xabcd_ef01_2345_6789);
        assert_eq!(cfg.ashift(), Some(12));
        assert_eq!(cfg.features_for_read.len(), 3);
        assert!(
            cfg.features_for_read
                .iter()
                .any(|f| f == "org.openzfs:blake3")
        );
    }

    // ---- Twin 3: Checksums (Fletcher2/4, SHA-256, BLAKE3) & zio_eck_t tail ----

    #[test]
    fn twin_checksums_and_tail_verification() {
        // NIST FIPS 180-4 SHA-256 test vectors
        assert_eq!(
            hex(&sha256_digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256_digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256_digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // OpenZFS SHA-256 packs digest as four big-endian u64 words
        let zsha = zio_checksum_sha256(b"abc");
        assert_eq!(
            zsha.words,
            [
                0xba78_16bf_8f01_cfea,
                0x4141_40de_5dae_2223,
                0xb003_61a3_9617_7a9c,
                0xb410_ff61_f200_15ad,
            ]
        );

        // Official BLAKE3 test vectors (unkeyed & multi-chunk Merkle tree)
        // Input pattern: byte i = (i % 251) as u8
        let pattern = |len: usize| -> Vec<u8> { (0..len).map(|i| (i % 251) as u8).collect() };
        assert_eq!(
            hex(&blake3_hash(&pattern(0))),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            hex(&blake3_hash(&pattern(1))),
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"
        );
        assert_eq!(
            hex(&blake3_hash(&pattern(64))),
            "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"
        );
        assert_eq!(
            hex(&blake3_hash(&pattern(1024))),
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
        );
        assert_eq!(
            hex(&blake3_hash(&pattern(1025))),
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
        );
        assert_eq!(
            hex(&blake3_hash(&pattern(2048))),
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
        );
        assert_eq!(
            hex(&blake3_hash(&pattern(2049))),
            "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"
        );

        // Official BLAKE3 keyed test vectors ("whats the Elvish word for friend")
        let key = *b"whats the Elvish word for friend";
        assert_eq!(
            hex(&blake3_keyed_hash(&key, &pattern(0))),
            "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26"
        );
        assert_eq!(
            hex(&blake3_keyed_hash(&key, &pattern(1025))),
            "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69"
        );
        assert_eq!(
            hex(&blake3_keyed_hash(&key, &pattern(2048))),
            "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd1"
        );
        assert_eq!(
            hex(&blake3_keyed_hash(&key, &pattern(2049))),
            "9f29700902f7c86e514ddc4df1e3049f258b2472b6dd5267f61bf13983b78dd5"
        );
        let b3_nat = zio_checksum_blake3_native(&key, &pattern(64));
        let b3_swap = zio_checksum_blake3_byteswap(&key, &pattern(64));
        assert_eq!(b3_nat.swap_bytes(), b3_swap);
        assert_eq!(
            compute_block_checksum(
                ChecksumAlgorithm::Blake3,
                Endianness::host(),
                &pattern(64),
                Some(&key)
            ),
            Ok(b3_nat)
        );
        assert_eq!(
            compute_block_checksum(
                ChecksumAlgorithm::Blake3,
                Endianness::host(),
                &pattern(64),
                None
            ),
            Err(ZfsError::MissingChecksumSalt)
        );

        // Fletcher-2 & Fletcher-4 exact recurrence + native/byteswap symmetry
        let mut f4_in = [0u8; 16];
        for i in 0..4u32 {
            f4_in[i as usize * 4..i as usize * 4 + 4].copy_from_slice(&(i + 1).to_ne_bytes());
        }
        // f = [1, 2, 3, 4] => a=10, b=1+3+6+10=20, c=1+4+10+20=35, d=1+5+15+35=56
        assert_eq!(fletcher4_native(&f4_in).unwrap().words, [10, 20, 35, 56]);
        let mut f4_swapped = [0u8; 16];
        for i in 0..4u32 {
            f4_swapped[i as usize * 4..i as usize * 4 + 4]
                .copy_from_slice(&(i + 1).swap_bytes().to_ne_bytes());
        }
        assert_eq!(
            fletcher4_byteswap(&f4_swapped).unwrap().words,
            [10, 20, 35, 56]
        );

        let mut f2_in = [0u8; 32];
        f2_in[0..8].copy_from_slice(&1u64.to_ne_bytes());
        f2_in[8..16].copy_from_slice(&2u64.to_ne_bytes());
        f2_in[16..24].copy_from_slice(&3u64.to_ne_bytes());
        f2_in[24..32].copy_from_slice(&4u64.to_ne_bytes());
        // pair0=(1,2) => a0=1,a1=2,b0=1,b1=2; pair1=(3,4) => a0=4,a1=6,b0=5,b1=8
        assert_eq!(fletcher2_native(&f2_in).unwrap().words, [4, 6, 5, 8]);
        let mut f2_swapped = [0u8; 32];
        f2_swapped[0..8].copy_from_slice(&1u64.swap_bytes().to_ne_bytes());
        f2_swapped[8..16].copy_from_slice(&2u64.swap_bytes().to_ne_bytes());
        f2_swapped[16..24].copy_from_slice(&3u64.swap_bytes().to_ne_bytes());
        f2_swapped[24..32].copy_from_slice(&4u64.swap_bytes().to_ne_bytes());
        assert_eq!(fletcher2_byteswap(&f2_swapped).unwrap().words, [4, 6, 5, 8]);

        // Embedded tail checksums (SHA-256 label & Fletcher-4) in both LE and BE + bitflip detection
        for endian in [Endianness::Little, Endianness::Big] {
            let mut blk = [0x5au8; 1024];
            let offset = 0x4000u64;
            let eck = stamp_label_eck(&mut blk, offset, endian).unwrap();
            assert_eq!(eck.magic, ZEC_MAGIC);
            let (verified, det) = verify_label_eck(&blk, offset).unwrap();
            assert_eq!(verified, eck);
            assert_eq!(det, endian);
            // Wrong offset must fail!
            assert!(verify_label_eck(&blk, offset + 4096).is_err());
            // Flip 1 bit in payload -> must fail!
            blk[17] ^= 0x04;
            assert!(matches!(
                verify_label_eck(&blk, offset),
                Err(ZfsError::ChecksumMismatch { .. })
            ));

            let mut f4_blk = [0xa5u8; 128];
            let ver = ZioCksum::new([0x1234, 0, 0, 0]);
            stamp_embedded_tail(&mut f4_blk, ChecksumAlgorithm::Fletcher4, ver, endian).unwrap();
            assert!(verify_embedded_tail(&f4_blk, ChecksumAlgorithm::Fletcher4, ver).is_ok());
            f4_blk[3] ^= 1;
            assert!(verify_embedded_tail(&f4_blk, ChecksumAlgorithm::Fletcher4, ver).is_err());
        }
    }

    // ---- Twin 4: Uberblock election & synthetic 4-label vdev probe ----

    #[test]
    fn twin_uberblock_election_and_synthetic_vdev_probe() {
        assert_eq!(uberblock_shift_for_ashift(9), 10);
        assert_eq!(uberblock_shift_for_ashift(10), 10);
        assert_eq!(uberblock_shift_for_ashift(12), 12);
        assert_eq!(uberblock_shift_for_ashift(16), 13);
        assert_eq!(uberblock_size_for_ashift(12), 4096);
        assert_eq!(uberblock_count_for_ashift(12), 32);
        assert_eq!(uberblock_size_for_ashift(9), 1024);
        assert_eq!(uberblock_count_for_ashift(9), 128);

        let make_ub = |txg: u64, ts: u64, mmp_seq: Option<u16>| Uberblock {
            magic: UBERBLOCK_MAGIC,
            version: SPA_VERSION_FEATURES,
            txg,
            guid_sum: 0xdead_beef,
            timestamp: ts,
            rootbp: Blkptr::zero(),
            software_version: SPA_VERSION_FEATURES,
            mmp_magic: if mmp_seq.is_some() { MMP_MAGIC } else { 0 },
            mmp_delay: 0,
            mmp_config: mmp_seq.map_or(0, |s| (u64::from(s) << 32) | 0x02),
            checkpoint_txg: 0,
            raidz_reflow_info: 0,
        };

        let u1 = make_ub(10, 1000, None);
        let u2 = make_ub(10, 1001, Some(1));
        let u3 = make_ub(10, 1001, Some(5));
        let u4 = make_ub(15, 900, None);
        let mut invalid = make_ub(99, 9999, None);
        invalid.magic = 0;

        assert_eq!(compare_uberblocks(&u1, &u2), Ordering::Less);
        assert_eq!(compare_uberblocks(&u2, &u3), Ordering::Less);
        assert_eq!(compare_uberblocks(&u3, &u4), Ordering::Less);
        assert_eq!(
            elect_best_uberblock(&[u1, u2, u3, u4, invalid], None),
            Some(&u4)
        );
        assert_eq!(
            elect_best_uberblock(&[u1, u2, u3, u4, invalid], Some(10)),
            Some(&u3)
        );

        // Build a minimal 2 MiB synthetic vdev image with all 4 labels (L0..L3) and ashift=12.
        let dev_size = 2 * 1024 * 1024usize;
        let mut img = vec![0u8; dev_size];
        let bases = vdev_label_bases(dev_size as u64).unwrap();
        assert_eq!(bases, [0, 0x4_0000, 0x18_0000, 0x1c_0000]);

        let mut vdev_tree = NvList::new();
        vdev_tree.insert("type", NvValue::String(String::from("file")));
        vdev_tree.insert("id", NvValue::Uint64(0));
        vdev_tree.insert("guid", NvValue::Uint64(12345));
        vdev_tree.insert("ashift", NvValue::Uint64(12));

        let mut cfg_nvl = NvList::new();
        cfg_nvl.insert("version", NvValue::Uint64(5000));
        cfg_nvl.insert("name", NvValue::String(String::from("synth")));
        cfg_nvl.insert("state", NvValue::Uint64(0));
        cfg_nvl.insert("txg", NvValue::Uint64(4));
        cfg_nvl.insert("pool_guid", NvValue::Uint64(99999));
        cfg_nvl.insert("top_guid", NvValue::Uint64(12345));
        cfg_nvl.insert("guid", NvValue::Uint64(12345));
        cfg_nvl.insert("vdev_tree", NvValue::NvList(vdev_tree));

        let ub_old = make_ub(12, 1_700_000_012, None);
        let ub_best = make_ub(19, 1_700_000_019, None);

        for l in 0..4 {
            let phys_off = vdev_label_offset(dev_size as u64, l, VDEV_PHYS_OFFSET as u64).unwrap();
            let phys = format_vdev_phys(&cfg_nvl, phys_off, Endianness::Little).unwrap();
            img[phys_off as usize..phys_off as usize + phys.len()].copy_from_slice(&phys);

            let slot12_off = vdev_label_offset(
                dev_size as u64,
                l,
                (VDEV_UBERBLOCK_RING_OFFSET + 12 * 4096) as u64,
            )
            .unwrap();
            let mut slot_buf = vec![0u8; 4096];
            ub_old
                .write_slot(&mut slot_buf, slot12_off, Endianness::Little)
                .unwrap();
            img[slot12_off as usize..slot12_off as usize + 4096].copy_from_slice(&slot_buf);

            let slot19_off = vdev_label_offset(
                dev_size as u64,
                l,
                (VDEV_UBERBLOCK_RING_OFFSET + 19 * 4096) as u64,
            )
            .unwrap();
            ub_best
                .write_slot(&mut slot_buf, slot19_off, Endianness::Little)
                .unwrap();
            img[slot19_off as usize..slot19_off as usize + 4096].copy_from_slice(&slot_buf);
        }

        let dev = SliceDevice::new(&img);
        let probe = probe_vdev(&dev).unwrap();
        assert_eq!(probe.valid_label_count(), 4);
        assert_eq!(probe.ashift, 12);
        assert_eq!(probe.best_label().config.name, "synth");
        assert_eq!(probe.best_label().config.pool_guid, 99999);
        assert_eq!(probe.active_uberblock.uberblock.txg, 19);
        assert_eq!(probe.active_uberblock.slot_index, 19);
        assert_eq!(probe.scan_stats.valid_uberblocks, 8);
        assert_eq!(probe.scan_stats.corrupted_slots, 0);

        // Capped election selects TXG 12
        let capped = probe_vdev_with_max_txg(&dev, Some(15)).unwrap();
        assert_eq!(capped.active_uberblock.uberblock.txg, 12);

        // Corrupt L0 nvlist -> L0 rejected, probe still succeeds with 3 valid labels!
        img[VDEV_PHYS_OFFSET + 32] ^= 0x80;
        let dev_l0_bad = SliceDevice::new(&img);
        assert!(matches!(
            read_vdev_label(&dev_l0_bad, 0),
            Err(ZfsError::ChecksumMismatch { .. })
        ));
        let probe_l0_bad = probe_vdev(&dev_l0_bad).unwrap();
        assert_eq!(probe_l0_bad.valid_label_count(), 3);
        assert_eq!(probe_l0_bad.active_uberblock.uberblock.txg, 19);

        // Corrupt slot 19 across all 4 labels -> falls back cleanly to TXG 12!
        for l in 0..4 {
            let slot19_off = vdev_label_offset(
                dev_size as u64,
                l,
                (VDEV_UBERBLOCK_RING_OFFSET + 19 * 4096) as u64,
            )
            .unwrap() as usize;
            img[slot19_off + 24] ^= 0x01;
        }
        let dev_ub_bad = SliceDevice::new(&img);
        let probe_ub_bad = probe_vdev(&dev_ub_bad).unwrap();
        assert_eq!(probe_ub_bad.active_uberblock.uberblock.txg, 12);
        assert_eq!(probe_ub_bad.scan_stats.corrupted_slots, 4);

        // Corrupt all remaining labels L1..L3 -> probe fails with NoValidLabel!
        for l in 1..4 {
            let phys_off =
                vdev_label_offset(dev_size as u64, l, VDEV_PHYS_OFFSET as u64).unwrap() as usize;
            img[phys_off + 32] ^= 0x80;
        }
        assert_eq!(
            probe_vdev(&SliceDevice::new(&img)),
            Err(ZfsError::NoValidLabel)
        );

        let _ = VDEV_LABEL_SIZE;
    }
}
