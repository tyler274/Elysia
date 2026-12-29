//! Pure-safe `#![no_std]` ELF64 exec bounds validation, load-bias arithmetic,
//! and zero-copy single-pass System V user-stack page writer.
//!
//! Eliminates the intermediate contiguous `stack_image` heap buffer and second
//! copy during `execve`, writing `AT_RANDOM`, `envp`/`argv` strings, and the
//! `argc`/`argv`/`envp`/`auxv` info block directly into descending `PAGE_SIZE`
//! pages in one `O(total_stack_size)` pass with zero `unsafe`.

use core::mem;

/// Maximum ELF program-header table buffer size accepted during `execve` (`CWE-400`).
pub const MAX_EXEC_PH_TABLE_BYTES: usize = 64 * 1024;
/// Inline stack buffer size for small ELF64 header + program-header tables
/// (64-byte header + up to 8 56-byte program headers = 512 bytes, zero heap alloc).
pub const INLINE_PHDR_BUF_BYTES: usize = 512;
/// Maximum `PT_INTERP` path buffer size accepted during `execve` (`CWE-400`).
pub const MAX_EXEC_INTERP_BYTES: usize = 4096;
/// Maximum number of `argv` strings copied from userspace in `execve` (`CWE-400`).
pub const MAX_EXEC_ARGS: usize = 4096;
/// Maximum number of `envp` strings copied from userspace in `execve` (`CWE-400`).
pub const MAX_EXEC_ENVP: usize = 4096;
/// Maximum cumulative `argv` + `envp` bytes copied from userspace in `execve`.
pub const MAX_EXEC_TOTAL_BYTES: usize = 1024 * 1024;
/// Size in bytes of the dedicated `AT_RANDOM` block at the top of the user stack.
pub const AT_RANDOM_SIZE: usize = 16;

/// Computes `phoff + phnum * phentsize` with overflow and upper-bound checks (`CWE-190`, `CWE-400`).
#[must_use]
pub const fn checked_ph_table_size(phoff: u64, phnum: u16, phentsize: u16) -> Option<usize> {
    if phnum == 0 || phentsize == 0 || phoff > usize::MAX as u64 {
        return None;
    }
    let Some(entries) = (phnum as usize).checked_mul(phentsize as usize) else {
        return None;
    };
    let Some(total) = (phoff as usize).checked_add(entries) else {
        return None;
    };
    if total > MAX_EXEC_PH_TABLE_BYTES {
        return None;
    }
    Some(total)
}

/// Applies an optional load bias to an ELF virtual address with overflow and
/// canonical user-space upper-bound checks (`CWE-190`).
#[must_use]
pub const fn checked_exec_bias_va(
    vaddr: u64,
    bias: Option<usize>,
    user_va_max: u64,
) -> Option<usize> {
    if vaddr > usize::MAX as u64 {
        return None;
    }
    let base = vaddr as usize;
    let addr = match bias {
        Some(b) => match base.checked_add(b) {
            Some(v) => v,
            None => return None,
        },
        None => base,
    };
    if (addr as u64) >= user_va_max {
        return None;
    }
    Some(addr)
}

/// Populates the 16-byte `AT_RANDOM` block with non-zero xorshift64 output.
#[must_use]
pub fn fill_at_random(uptime_ns: u64, sp_val: u64) -> [u8; AT_RANDOM_SIZE] {
    let mut seed = uptime_ns ^ sp_val;
    if seed == 0 {
        seed = 0x9e37_79b9_7f4a_7c15;
    }
    let mut rand_bytes = [0u8; AT_RANDOM_SIZE];
    for chunk in rand_bytes.as_chunks_mut::<8>().0 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        *chunk = seed.to_le_bytes();
    }
    rand_bytes
}

/// Validated descending System V user-stack layout geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackPlan {
    /// Virtual address of the `AT_RANDOM` 16-byte block (`stack_end - 16`).
    pub random_va: usize,
    /// Lowest virtual address occupied by `envp`/`argv` strings.
    pub strings_base_va: usize,
    /// Byte length of the `argc`/`argv`/`envp`/`auxv` `u64` info block.
    pub info_block_size: usize,
    /// Final 16-byte-aligned initial stack pointer (`argc`).
    pub final_sp: usize,
    /// Total bytes from `final_sp` up to `stack_end`.
    pub total_stack_size: usize,
    /// Number of `page_size` pages required to cover `total_stack_size`.
    pub num_pages: usize,
}

/// Computes and bounds-checks a descending System V user-stack layout.
#[must_use]
pub fn compute_stack_plan(
    stack_end: usize,
    stack_sz: usize,
    page_size: usize,
    total_string_size: usize,
    info_block_u64_len: usize,
) -> Option<StackPlan> {
    if page_size == 0 || stack_sz < AT_RANDOM_SIZE || total_string_size > stack_sz {
        return None;
    }
    let random_va = stack_end.checked_sub(AT_RANDOM_SIZE)?;
    let info_block_size = info_block_u64_len.checked_mul(mem::size_of::<u64>())?;
    let strings_base_va = random_va.checked_sub(total_string_size)?;
    let final_sp_unaligned = strings_base_va.checked_sub(info_block_size)?;
    let final_sp = final_sp_unaligned & !0xF;
    let total_stack_size = stack_end.checked_sub(final_sp)?;
    if total_stack_size > stack_sz {
        return None;
    }
    let num_pages = total_stack_size.div_ceil(page_size);
    Some(StackPlan {
        random_va,
        strings_base_va,
        info_block_size,
        final_sp,
        total_stack_size,
        num_pages,
    })
}

/// Bundles the borrowed stack inputs for [`stream_stack_pages`].
pub struct StackWriteInputs<'a, S: AsRef<str>> {
    /// Descending stack layout returned by [`compute_stack_plan`].
    pub plan: &'a StackPlan,
    /// Exclusive upper virtual address of the user stack.
    pub stack_end: usize,
    /// Hardware page size in bytes.
    pub page_size: usize,
    /// Process `argv` strings.
    pub argv: &'a [S],
    /// Process `envp` strings.
    pub envp: &'a [S],
    /// Finalized `argc`/`argv`/`envp`/`auxv` `u64` words.
    pub info_block: &'a [u64],
    /// 16-byte `AT_RANDOM` block placed at `stack_end - 16`.
    pub random_bytes: &'a [u8; AT_RANDOM_SIZE],
}

/// Streams a descending System V user stack directly into `page_size` pages
/// without allocating a contiguous intermediate `stack_image` buffer.
///
/// Calls `alloc_page(page_idx)` once per page in ascending `page_idx` order
/// (`0` = highest page `[stack_end - page_size .. stack_end)`) and
/// `finish_page(page_idx, page)` once every byte belonging to that page has
/// been written. Each page passed to `alloc_page` must be zero-initialized.
#[inline]
pub fn stream_stack_pages<S: AsRef<str>, P, E>(
    inputs: StackWriteInputs<'_, S>,
    alloc_page: impl FnMut(usize) -> Result<P, E>,
    page_slice: impl FnMut(&mut P) -> &mut [u8],
    finish_page: impl FnMut(usize, P) -> Result<(), E>,
) -> Result<(), E> {
    let StackWriteInputs {
        plan,
        stack_end,
        page_size,
        argv,
        envp,
        info_block,
        random_bytes,
    } = inputs;
    if plan.num_pages == 0 {
        return Ok(());
    }

    struct PageCursor<P, A, Sl, F> {
        cur_page_idx: usize,
        cur_page: Option<P>,
        cur_page_base: usize,
        cursor: usize,
        page_size: usize,
        alloc_page: A,
        page_slice: Sl,
        finish_page: F,
    }

    impl<P, E, A, Sl, F> PageCursor<P, A, Sl, F>
    where
        A: FnMut(usize) -> Result<P, E>,
        Sl: FnMut(&mut P) -> &mut [u8],
        F: FnMut(usize, P) -> Result<(), E>,
    {
        fn advance_page(&mut self) -> Result<(), E> {
            if let Some(done) = self.cur_page.take() {
                (self.finish_page)(self.cur_page_idx, done)?;
            }
            self.cur_page_idx += 1;
            self.cur_page = Some((self.alloc_page)(self.cur_page_idx)?);
            self.cur_page_base -= self.page_size;
            Ok(())
        }

        #[inline(always)]
        fn write_down(&mut self, src: &[u8]) -> Result<(), E> {
            let mut remaining = src.len();
            if remaining == 0 {
                return Ok(());
            }
            let avail = self.cursor - self.cur_page_base;
            if remaining <= avail {
                let dst_start = avail - remaining;
                if let Some(page) = self.cur_page.as_mut() {
                    let buf = (self.page_slice)(page);
                    buf[dst_start..avail].copy_from_slice(src);
                }
                self.cursor -= remaining;
                return Ok(());
            }
            while remaining > 0 {
                if self.cursor == self.cur_page_base {
                    self.advance_page()?;
                }
                let avail = self.cursor - self.cur_page_base;
                let take = remaining.min(avail);
                let dst_end = avail;
                let dst_start = dst_end - take;
                let src_start = remaining - take;
                if let Some(page) = self.cur_page.as_mut() {
                    let buf = (self.page_slice)(page);
                    buf[dst_start..dst_end].copy_from_slice(&src[src_start..remaining]);
                }
                self.cursor -= take;
                remaining -= take;
            }
            Ok(())
        }

        #[inline(always)]
        fn skip_one_zero(&mut self) -> Result<(), E> {
            if self.cursor == self.cur_page_base {
                self.advance_page()?;
            }
            self.cursor -= 1;
            Ok(())
        }

        #[inline]
        fn skip_down(&mut self, mut count: usize) -> Result<(), E> {
            while count > 0 {
                if self.cursor == self.cur_page_base {
                    self.advance_page()?;
                }
                let take = count.min(self.cursor - self.cur_page_base);
                self.cursor -= take;
                count -= take;
            }
            Ok(())
        }

        fn flush(mut self) -> Result<(), E> {
            if let Some(done) = self.cur_page.take() {
                (self.finish_page)(self.cur_page_idx, done)?;
            }
            Ok(())
        }
    }

    let mut alloc_page = alloc_page;
    let first = alloc_page(0)?;
    let mut w = PageCursor {
        cur_page_idx: 0,
        cur_page: Some(first),
        cur_page_base: stack_end - page_size,
        cursor: stack_end,
        page_size,
        alloc_page,
        page_slice,
        finish_page,
    };

    // 1. Dedicated `AT_RANDOM` 16-byte block at the top of the stack.
    w.write_down(random_bytes)?;

    // 2. NUL-terminated `envp` strings followed by `argv` strings (high-to-low).
    // Pages arrive zero-initialized, so the NUL terminator only advances the cursor.
    for s in envp.iter().chain(argv.iter()).rev() {
        w.skip_one_zero()?;
        w.write_down(s.as_ref().as_bytes())?;
    }

    // 3. Alignment padding gap between `strings_base_va` and `info_block` end (already zeroed).
    let info_end = plan.final_sp + plan.info_block_size;
    if info_end < w.cursor {
        w.skip_down(w.cursor - info_end)?;
    }

    // 4. `argc`/`argv`/`envp`/`auxv` info block (high-to-low, zero `unsafe`).
    for &word in info_block.iter().rev() {
        w.write_down(&word.to_ne_bytes())?;
    }

    w.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{string::String, vec, vec::Vec};

    #[test]
    fn ph_table_and_bias_va_reject_overflow() {
        assert_eq!(checked_ph_table_size(64, 4, 56), Some(288));
        assert_eq!(checked_ph_table_size(64, 0, 56), None);
        assert_eq!(checked_ph_table_size(64, 4, 0), None);
        assert_eq!(checked_ph_table_size(u64::MAX, 1, 56), None);
        assert_eq!(checked_ph_table_size(0, u16::MAX, u16::MAX), None);
        let bias = 0x0000_5000_0000_0000usize;
        let user_max = 0x0000_7FFF_FFFF_F000u64;
        assert_eq!(
            checked_exec_bias_va(0x1000, Some(bias), user_max),
            Some(bias + 0x1000)
        );
        assert_eq!(checked_exec_bias_va(u64::MAX, Some(bias), user_max), None);
        assert_eq!(checked_exec_bias_va(user_max, None, user_max), None);
    }

    #[test]
    fn stream_stack_pages_matches_contiguous_reference_across_pages() {
        let stack_end = 0x0000_7800_0000_0000usize;
        let stack_sz = 0x80_0000usize;
        let page_size = 4096usize;
        let argv = vec![
            String::from("/bin/sh"),
            String::from("-c"),
            "a".repeat(2500),
        ];
        let envp = vec![
            format!("PATH={}", "/nix/store/bin:".repeat(150)),
            String::from("HOME=/root"),
        ];

        let mut string_addrs = Vec::with_capacity(argv.len() + envp.len());
        let mut total_string_size = 0usize;
        for s in envp.iter().chain(argv.iter()) {
            let len = s.len() + 1;
            total_string_size += len;
            string_addrs.push(len);
        }
        let mut cur_va = stack_end - AT_RANDOM_SIZE;
        for len in string_addrs.iter_mut().rev() {
            cur_va -= *len;
            *len = cur_va;
        }
        let (envp_addrs, argv_addrs) = string_addrs.split_at(envp.len());
        let mut info = Vec::new();
        info.push(argv.len() as u64);
        info.extend(argv_addrs.iter().map(|&a| a as u64));
        info.push(0);
        info.extend(envp_addrs.iter().map(|&a| a as u64));
        info.push(0);
        info.extend_from_slice(&[
            6,
            page_size as u64,
            25,
            (stack_end - AT_RANDOM_SIZE) as u64,
            0,
            0,
        ]);

        let plan = compute_stack_plan(
            stack_end,
            stack_sz,
            page_size,
            total_string_size,
            info.len(),
        )
        .expect("valid plan");
        assert!(plan.num_pages >= 2, "test must span multiple pages");
        assert_eq!(plan.final_sp & 0xF, 0);
        let rand = fill_at_random(123_456, plan.final_sp as u64);

        // Stream directly into pages.
        let mut pages = vec![vec![0u8; page_size]; plan.num_pages];
        let mut slots = Vec::<(usize, Vec<u8>)>::new();
        stream_stack_pages::<String, Vec<u8>, ()>(
            StackWriteInputs {
                plan: &plan,
                stack_end,
                page_size,
                argv: &argv,
                envp: &envp,
                info_block: &info,
                random_bytes: &rand,
            },
            |_| Ok(vec![0u8; page_size]),
            |p| p.as_mut_slice(),
            |idx, p| {
                slots.push((idx, p));
                Ok(())
            },
        )
        .unwrap();
        for (idx, p) in slots {
            pages[idx] = p;
        }

        // Build contiguous reference image and compare byte-for-byte.
        let mut ref_img = vec![0u8; plan.total_stack_size];
        ref_img[plan.total_stack_size - AT_RANDOM_SIZE..].copy_from_slice(&rand);
        let mut sc = plan.random_va;
        for s in envp.iter().chain(argv.iter()).rev() {
            sc -= s.len() + 1;
            let off = plan.total_stack_size - (stack_end - sc);
            ref_img[off..off + s.len()].copy_from_slice(s.as_bytes());
        }
        let info_off = plan.total_stack_size - (stack_end - plan.final_sp);
        for (i, &w) in info.iter().enumerate() {
            ref_img[info_off + i * 8..info_off + (i + 1) * 8].copy_from_slice(&w.to_ne_bytes());
        }

        for i in 0..plan.num_pages {
            let end = plan.total_stack_size - i * page_size;
            let start = end.saturating_sub(page_size);
            let slice = &ref_img[start..end];
            assert_eq!(
                &pages[i][page_size - slice.len()..],
                slice,
                "page {i} mismatch"
            );
        }
    }

    #[test]
    fn fill_at_random_nonzero_even_for_zero_seed() {
        let r = fill_at_random(0, 0);
        assert_ne!(r, [0u8; AT_RANDOM_SIZE]);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_checked_ph_table_size_bounded() {
        let phoff: u64 = kani::any();
        let phnum: u16 = kani::any();
        let phentsize: u16 = kani::any();
        if let Some(total) = checked_ph_table_size(phoff, phnum, phentsize) {
            assert!(phnum > 0 && phentsize > 0);
            assert!(total <= MAX_EXEC_PH_TABLE_BYTES);
            assert!(total >= phoff as usize);
        }
    }

    #[kani::proof]
    fn kani_compute_stack_plan_aligned_and_bounded() {
        let stack_end: usize = 0x0000_7800_0000_0000;
        let stack_sz: usize = 0x0080_0000;
        let total_str: usize = kani::any();
        let info_len: usize = kani::any();
        if let Some(plan) = compute_stack_plan(stack_end, stack_sz, 4096, total_str, info_len) {
            assert_eq!(plan.final_sp & 0xF, 0);
            assert!(plan.total_stack_size <= stack_sz);
            assert!(plan.final_sp <= plan.strings_base_va);
            assert!(plan.strings_base_va <= plan.random_va);
            assert_eq!(plan.random_va, stack_end - AT_RANDOM_SIZE);
            assert!(plan.num_pages >= 1);
        }
    }
}
