//! Shared architecture-independent page-table manipulation helpers.
//!
//! Centralizes the low-level `unsafe` `PageTableMapper` access windows and
//! `PgTable` volatile read/update logic shared between `x86_64` and `arm64`,
//! while delegating address-width, canonicality, and alignment validation to
//! the pure-safe [`crate::paging_arch`] contract.

#![deny(clippy::undocumented_unsafe_blocks)]

use crate::paging_arch::{PageLevel, PagingArch, is_aligned_to_shift, pa_in_range};
use elysia_core::error::{KernelError, MapError, Result};
use memory::{
    PAGE_SIZE,
    address::{Address, MemKind, TPA, VA},
    paging::{
        NullTlbInvalidator, PaMapper, PageAllocator, PageTableEntry, PageTableMapper,
        PagingContext, PgTable, PgTableArray, TLBInvalidator, TableMapper, TableMapperTable,
        permissions::PtePermissions,
        tear_down::{EntryKind, RecursiveTeardownWalker, TeardownAction, TeardownEntry},
        walk::{Translatable, WalkContext, WalkOperation},
    },
    region::{MemoryRegion, PhysMemoryRegion, VirtMemoryRegion},
};

/// Generates a concrete 4 KiB page-table handle type implementing [`PgTable`]
/// over a raw `u64` descriptor array.
macro_rules! define_pgtable {
    ($(#[$outer:meta])* $table:ident, desc: $desc_type:ident) => {
        #[derive(Clone, Copy)]
        $(#[$outer])*
        pub struct $table {
            base: *mut u64,
        }

        impl ::memory::paging::PgTable for $table {
            type Descriptor = $desc_type;

            fn from_ptr(ptr: *mut ::memory::paging::PgTableArray<Self>) -> Self {
                Self { base: ptr.cast() }
            }

            fn to_raw_ptr(self) -> *mut u64 {
                self.base
            }

            fn get_idx(self, idx: usize) -> Self::Descriptor {
                debug_assert!(idx < Self::DESCRIPTORS_PER_PAGE);
                // SAFETY: `self.base` points to a mapped 4 KiB page table of
                // `DESCRIPTORS_PER_PAGE` `u64` entries and `idx` is in bounds.
                let raw = unsafe { self.base.add(idx).read_volatile() };
                <Self::Descriptor as ::memory::paging::PageTableEntry>::from_raw(raw)
            }

            fn get_desc(self, va: ::memory::address::VA) -> Self::Descriptor {
                self.get_idx(Self::pg_index(va))
            }

            fn set_desc(
                self,
                va: ::memory::address::VA,
                desc: Self::Descriptor,
                invalidator: &impl ::memory::paging::TLBInvalidator,
            ) {
                // SAFETY: `self.base` points to a mapped 4 KiB page table and
                // `Self::pg_index(va)` is strictly less than `DESCRIPTORS_PER_PAGE`.
                unsafe {
                    ::memory::paging::update_descriptor(
                        self.base.add(Self::pg_index(va)),
                        va,
                        desc,
                        invalidator,
                    );
                }
            }
        }
    };
}

pub(crate) use define_pgtable;

/// Validates range size equality, non-emptiness, base-page alignment, physical
/// address width, and (when requested) canonical virtual address bounds using
/// [`PagingArch`].
pub(crate) fn validate_map_range<A: PagingArch, S: MemKind>(
    phys: PhysMemoryRegion,
    virt: MemoryRegion<S>,
    require_canonical: bool,
) -> Result<()> {
    if phys.size() != virt.size() {
        return Err(MapError::SizeMismatch.into());
    }
    if phys.size() < PAGE_SIZE {
        return Err(MapError::TooSmall.into());
    }

    let phys_start = phys.start_address().value() as u64;
    let virt_start = virt.start_address().value() as u64;
    let size = phys.size() as u64;

    if !is_aligned_to_shift(phys_start, PageLevel::L3.shift()) {
        return Err(MapError::PhysNotAligned.into());
    }
    if !is_aligned_to_shift(virt_start, PageLevel::L3.shift()) {
        return Err(MapError::VirtNotAligned.into());
    }
    let Some(phys_end_incl) = phys_start.checked_add(size - 1) else {
        return Err(KernelError::InvalidValue);
    };
    if !pa_in_range(phys_start, A::PA_BITS) || !pa_in_range(phys_end_incl, A::PA_BITS) {
        return Err(KernelError::InvalidValue);
    }
    if require_canonical && !is_canonical_va_range_for::<A>(virt_start, size) {
        return Err(MapError::NonCanonicalAddress.into());
    }

    Ok(())
}

/// Checks whether `[start, start + size)` stays within one canonical half of
/// `A`'s virtual address space without wrapping `u64` or crossing the hole.
#[inline]
pub(crate) fn is_canonical_va_range_for<A: PagingArch>(start: u64, size: u64) -> bool {
    if size == 0 {
        return A::is_canonical_va(start);
    }
    let Some(end_inclusive) = start.checked_add(size - 1) else {
        return false;
    };
    if !A::is_canonical_va(start) || !A::is_canonical_va(end_inclusive) {
        return false;
    }
    // Start and end must share the sign bit so the range never bridges the hole.
    let sign_bit = 1u64 << (A::VA_BITS - 1);
    ((start ^ end_inclusive) & sign_bit) == 0
}

/// Attempts to install a leaf (block or page) mapping at `table` for `va`.
///
/// Returns `Ok(Some(num_4k_pages))` if `L`'s descriptor size/alignment matches
/// `phys_region` and `va`, `Ok(None)` if a smaller level must be used, or
/// `Err(MapError::AlreadyMapped)` if the slot is already valid.
pub(crate) fn try_map_pa<L, M, PA, PM, I>(
    table: TPA<PgTableArray<L>>,
    va: VA,
    phys_region: PhysMemoryRegion,
    mem_type: M,
    perms: PtePermissions,
    ctx: &mut PagingContext<'_, PA, PM, I>,
) -> Result<Option<usize>>
where
    L: PgTable<Descriptor: PaMapper<MemoryType = M>>,
    M: Copy,
    PA: PageAllocator,
    PM: PageTableMapper,
    I: TLBInvalidator,
{
    if !L::Descriptor::could_map(phys_region, va) {
        return Ok(None);
    }

    // SAFETY: `table` is a valid page table PA mapped via `ctx.mapper` for
    // exclusive update.
    unsafe {
        if ctx
            .mapper
            .with_page_table(table, |tbl| L::from_ptr(tbl).get_desc(va))?
            .is_valid()
        {
            return Err(MapError::AlreadyMapped.into());
        }

        ctx.mapper.with_page_table(table, |tbl| {
            L::from_ptr(tbl).set_desc(
                va,
                L::Descriptor::new_map_pa(phys_region.start_address(), mem_type, perms),
                // The slot is verified empty and the descriptor store is
                // single-copy atomic, so no stale translation exists to
                // invalidate.
                &NullTlbInvalidator {},
            );
        })?;
    }

    Ok(Some(
        1 << (L::Descriptor::MAP_SHIFT - PageLevel::L3.shift()),
    ))
}

/// Follows an existing next-level table descriptor at `table[va]`, or allocates,
/// zeroes, and links a new next-level table if the slot is invalid.
pub(crate) fn map_at_level<L, PA, PM, I>(
    table: TPA<PgTableArray<L>>,
    va: VA,
    ctx: &mut PagingContext<'_, PA, PM, I>,
) -> Result<TPA<PgTableArray<<L::Descriptor as TableMapper>::NextLevel>>>
where
    L: TableMapperTable,
    PA: PageAllocator,
    PM: PageTableMapper,
    I: TLBInvalidator,
{
    // SAFETY: `table` is a valid page table PA mapped via `ctx.mapper`.
    unsafe {
        let desc = ctx
            .mapper
            .with_page_table(table, |pgtable| L::from_ptr(pgtable).get_desc(va))?;

        if let Some(pa) = desc.next_table_address() {
            return Ok(TPA::from_value(pa.value()));
        }
        if desc.is_valid() {
            return Err(MapError::AlreadyMapped.into());
        }

        let new_pa = ctx
            .allocator
            .allocate_page_table::<<L::Descriptor as TableMapper>::NextLevel>()?;

        // Zero the newly allocated table before publishing the link.
        ctx.mapper.with_page_table(new_pa, |new_pgtable| {
            core::ptr::write_bytes(new_pgtable.cast::<u8>(), 0, PAGE_SIZE);
        })?;

        ctx.mapper.with_page_table(table, |pgtable| {
            L::from_ptr(pgtable).set_desc(
                va,
                L::Descriptor::new_next_table(new_pa),
                // Order the zero-fill above ahead of publishing the link so a
                // concurrent walker cannot observe uninitialized table bytes.
                ctx.invalidator,
            );
        })?;

        Ok(new_pa)
    }
}

/// Reads the descriptor at `va` from a mapped page table.
pub(crate) fn read_desc_at<T, M, PM, I>(
    table_pa: Address<M::TransTyp, PgTableArray<T>>,
    va: Address<M, ()>,
    ctx: &mut WalkContext<PM, I>,
) -> Result<T::Descriptor>
where
    T: PgTable,
    M: Translatable,
    PM: PageTableMapper<M::TransTyp>,
    I: TLBInvalidator,
{
    // SAFETY: `table_pa` is a valid page table PA mapped via `ctx.mapper`.
    unsafe {
        ctx.mapper.with_page_table(table_pa, |pgtable| {
            T::from_ptr(pgtable).get_desc(VA::from_value(va.value()))
        })
    }
}

fn apply_leaf_entries<T, F, I>(
    table: T,
    region: VirtMemoryRegion,
    invalidator: &I,
    operation: &mut WalkOperation<F>,
) where
    T: PgTable,
    T::Descriptor: PageTableEntry<RawDescriptor: PartialEq>,
    I: TLBInvalidator,
    F: FnMut(VA, T::Descriptor) -> T::Descriptor,
{
    let include_invalid = matches!(operation, WalkOperation::ModifyRaw(_));
    for va in region.iter_pages() {
        let desc = table.get_desc(va);
        if desc.is_valid() || include_invalid {
            let next = operation.apply(va, desc);
            if next.as_raw() != desc.as_raw() {
                table.set_desc(va, next, invalidator);
            }
        }
    }
}

/// Walks every valid leaf descriptor in `region` within a leaf table `T` and
/// updates each entry via `operation`.
pub(crate) fn walk_leaf_table<T, F, PM, I>(
    table_pa: TPA<PgTableArray<T>>,
    region: VirtMemoryRegion,
    ctx: &mut WalkContext<PM, I>,
    operation: &mut WalkOperation<F>,
) -> Result<()>
where
    T: PgTable,
    T::Descriptor: PageTableEntry<RawDescriptor: PartialEq>,
    PM: PageTableMapper,
    I: TLBInvalidator,
    F: FnMut(VA, T::Descriptor) -> T::Descriptor,
{
    let inv = ctx.invalidator;
    // SAFETY: `table_pa` is a valid leaf page table PA mapped via `ctx.mapper`.
    unsafe {
        ctx.mapper.with_page_table(table_pa, |p| {
            apply_leaf_entries(T::from_ptr(p), region, inv, operation);
        })
    }
}

enum LeafScan {
    Mapped(usize, memory::address::PA),
    Swap(usize, u64),
}

fn find_next_leaf_or_swap<T: PgTable<Descriptor: PaMapper<RawDescriptor = u64>>>(
    table: T,
    cursor: usize,
) -> Option<LeafScan> {
    for i in cursor..T::DESCRIPTORS_PER_PAGE {
        let desc = table.get_idx(i);
        if let Some(addr) = desc.mapped_address() {
            return Some(LeafScan::Mapped(i, addr));
        }
        let raw = desc.as_raw();
        if raw != 0 {
            return Some(LeafScan::Swap(i, raw));
        }
    }
    None
}

/// Tears down a leaf page table `T`, clearing slots before freeing data frames
/// when `control` returns [`TeardownAction::FreeAndClear`], and invoking `on_swap`
/// for any non-zero hardware-invalid leaf descriptor.
pub(crate) fn tear_down_leaf_table_with_swap<T, Control, Dealloc, PM, I>(
    table_pa: TPA<PgTableArray<T>>,
    ctx: &mut WalkContext<PM, I>,
    base_va: VA,
    depth: u8,
    control: &mut Control,
    deallocator: &mut Dealloc,
    on_swap: &mut dyn FnMut(u64),
) -> Result<()>
where
    T: PgTable<Descriptor: PaMapper<RawDescriptor = u64>>,
    PM: PageTableMapper,
    I: TLBInvalidator,
    Control: FnMut(&TeardownEntry) -> TeardownAction,
    Dealloc: FnMut(PhysMemoryRegion),
{
    let mut cursor = 0;

    loop {
        // SAFETY: `table_pa` is a valid leaf page table PA mapped via `ctx.mapper`.
        let next_item = unsafe {
            ctx.mapper
                .with_page_table(table_pa, |p| find_next_leaf_or_swap(T::from_ptr(p), cursor))?
        };

        let (found_idx, addr) = match next_item {
            None => break,
            Some(LeafScan::Swap(idx, raw)) => {
                on_swap(raw);
                cursor = idx + 1;
                continue;
            }
            Some(LeafScan::Mapped(idx, addr)) => (idx, addr),
        };

        let entry_va = base_va.add_bytes(found_idx << T::Descriptor::MAP_SHIFT);
        let entry = TeardownEntry {
            kind: EntryKind::Mapping(VirtMemoryRegion::new(entry_va, PAGE_SIZE)),
            depth,
            region: PhysMemoryRegion::new(addr, PAGE_SIZE),
        };
        let action = control(&entry);

        if !matches!(action, TeardownAction::Skip) {
            if matches!(action, TeardownAction::FreeAndClear) {
                // SAFETY: `table_pa` is a valid leaf page table PA mapped via
                // `ctx.mapper`; clearing precedes frame release.
                unsafe {
                    ctx.mapper.with_page_table(table_pa, |pgtable| {
                        T::from_ptr(pgtable).set_desc(
                            entry_va,
                            T::Descriptor::invalid(),
                            ctx.invalidator,
                        );
                    })?;
                }
            }
            deallocator(entry.region);
        }

        cursor = found_idx + 1;
    }

    Ok(())
}

/// Tears down a table-only root page table (`PML4Table` / `L0Table`), applying
/// `canonicalize` to each root slot's virtual base address before recursing and
/// forwarding `on_swap` to leaf tables.
pub(crate) fn tear_down_root_table_with_swap<R, Control, Dealloc, PM, I, C>(
    root_table: TPA<PgTableArray<R>>,
    ctx: &mut WalkContext<PM, I>,
    canonicalize: C,
    mut control: Control,
    mut deallocator: Dealloc,
    on_swap: &mut dyn FnMut(u64),
) -> Result<()>
where
    R: TableMapperTable,
    <R::Descriptor as TableMapper>::NextLevel: RecursiveTeardownWalker,
    PM: PageTableMapper,
    I: TLBInvalidator,
    Control: FnMut(&TeardownEntry) -> TeardownAction,
    Dealloc: FnMut(PhysMemoryRegion),
    C: Fn(usize) -> usize,
{
    let mut cursor = 0;

    loop {
        // SAFETY: `root_table` is a valid root page table PA mapped via `ctx.mapper`.
        let next_item = unsafe {
            ctx.mapper.with_page_table(root_table, |tbl| {
                let table = R::from_ptr(tbl);
                for i in cursor..R::DESCRIPTORS_PER_PAGE {
                    if let Some(addr) = table.get_idx(i).next_table_address() {
                        return Some((i, addr));
                    }
                }
                None
            })?
        };

        let Some((idx, next_addr)) = next_item else {
            break;
        };

        let entry_va = VA::from_value(canonicalize(idx << R::Descriptor::MAP_SHIFT));
        let entry = TeardownEntry {
            kind: EntryKind::IntermediateTable,
            depth: 1,
            region: PhysMemoryRegion::new(next_addr.to_untyped(), PAGE_SIZE),
        };
        let action = control(&entry);

        if !matches!(action, TeardownAction::Skip) {
            <R::Descriptor as TableMapper>::NextLevel::tear_down_with_swap(
                next_addr,
                ctx,
                entry_va,
                1,
                &mut control,
                &mut deallocator,
                on_swap,
            )?;

            if matches!(action, TeardownAction::FreeAndClear) {
                // SAFETY: `root_table` is a valid root page table PA mapped via
                // `ctx.mapper`; clearing precedes child-table release.
                unsafe {
                    ctx.mapper.with_page_table(root_table, |tbl| {
                        R::from_ptr(tbl).set_desc(
                            entry_va,
                            R::Descriptor::invalid(),
                            ctx.invalidator,
                        );
                    })?;
                }
            }

            deallocator(entry.region);
        }

        cursor = idx + 1;
    }

    let root_entry = TeardownEntry {
        kind: EntryKind::RootTable,
        depth: 0,
        region: PhysMemoryRegion::new(root_table.to_untyped(), PAGE_SIZE),
    };
    if !matches!(control(&root_entry), TeardownAction::Skip) {
        deallocator(root_entry.region);
    }

    Ok(())
}
