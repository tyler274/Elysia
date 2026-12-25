//! Clean-room LinuxKPI module and exported symbol ABI table.
//!
//! Models kernel-to-module symbol export/import resolution and module
//! lifecycle state transitions for relocatable driver shims without relying
//! on any proprietary headers or unsafe symbol casting.

use crate::errno::{EBUSY, EEXIST, EINVAL, ENOSPC, ENOSYS, LinuxErrno};

/// Magic identifying a validated Elysia LinuxKPI module ABI header (`"EKPI"`).
pub const MODULE_ABI_MAGIC: u32 = 0x454B_5049;
/// Current LinuxKPI module ABI contract version.
pub const MODULE_ABI_VERSION: u32 = 1;
/// Maximum symbol name byte length stored inline in a table entry.
pub const MAX_SYMBOL_NAME_LEN: usize = 48;

/// Functional category of an exported LinuxKPI symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolCategory {
    /// Page/slab allocation (`kmalloc`, `kfree`, `vmalloc`).
    Memory,
    /// DMA coherent/SG mapping (`dma_alloc_coherent`, `dma_map_sgtable`).
    Dma,
    /// Interrupt registration and masking (`request_irq`, `free_irq`).
    Irq,
    /// Deferred work queues (`queue_work`, `cancel_work_sync`).
    Workqueue,
    /// Locks and completions (`spin_lock_irqsave`, `mutex_lock`, `complete`).
    Sync,
    /// MMIO aperture mapping (`ioremap`, `iounmap`, `io_remap_pfn_range`).
    Mmio,
    /// Character device registration (`register_chrdev_region`, `misc_register`).
    Chrdev,
    /// PCI config-space and BAR helpers (`pci_read_config_dword`).
    Pci,
    /// Monotonic time and bounded delay helpers (`ktime_get_ns`, `udelay`).
    Time,
}

/// Calling-context constraint for a symbol export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContextRule {
    /// Safe in both process and atomic/IRQ contexts.
    AnyContext,
    /// May sleep; forbidden while holding spinlocks or inside hard IRQ handlers.
    MaySleep,
}

/// One clean-room exported symbol descriptor in the LinuxKPI ABI table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxKpiSymbol {
    /// Stable non-zero symbol identifier (hash or ordinal).
    pub id: u32,
    /// ABI version required to bind against this export.
    pub abi_version: u32,
    /// Functional subsystem category.
    pub category: SymbolCategory,
    /// Allowed calling context.
    pub context_rule: ContextRule,
    /// ASCII symbol name bytes (truncated/padded within `MAX_SYMBOL_NAME_LEN`).
    name: [u8; MAX_SYMBOL_NAME_LEN],
    name_len: u8,
}

impl LinuxKpiSymbol {
    /// Validates and constructs an exported symbol descriptor.
    pub const fn new(
        id: u32,
        abi_version: u32,
        category: SymbolCategory,
        context_rule: ContextRule,
        raw_name: &[u8],
    ) -> Result<Self, LinuxErrno> {
        if id == 0
            || abi_version == 0
            || raw_name.is_empty()
            || raw_name.len() > MAX_SYMBOL_NAME_LEN
        {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        let mut name = [0u8; MAX_SYMBOL_NAME_LEN];
        let mut i = 0;
        while i < raw_name.len() {
            let b = raw_name[i];
            if !b.is_ascii_graphic() && b != b'_' {
                return Err(LinuxErrno::new(EINVAL).unwrap());
            }
            name[i] = b;
            i += 1;
        }
        Ok(Self {
            id,
            abi_version,
            category,
            context_rule,
            name,
            name_len: raw_name.len() as u8,
        })
    }

    /// Returns the symbol name bytes without trailing padding.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
}

/// Module import request verified against [`ModuleExportTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleImportRequest {
    /// Expected header magic (`MODULE_ABI_MAGIC`).
    pub magic: u32,
    /// Required ABI version.
    pub required_abi_version: u32,
    /// Symbol ID requested from the export table.
    pub symbol_id: u32,
    /// Required category matching the export.
    pub expected_category: SymbolCategory,
    /// Whether the caller may invoke the symbol from atomic/IRQ context.
    pub caller_is_atomic: bool,
}

/// Bounded zero-allocation LinuxKPI symbol export table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleExportTable<const N: usize> {
    entries: [Option<LinuxKpiSymbol>; N],
    len: usize,
}

impl<const N: usize> Default for ModuleExportTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ModuleExportTable<N> {
    /// Creates an empty symbol export table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; N],
            len: 0,
        }
    }

    /// Number of registered symbols.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when the table holds no symbols.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Registers a unique symbol descriptor.
    pub fn register(&mut self, sym: LinuxKpiSymbol) -> Result<(), LinuxErrno> {
        let mut i = 0;
        while i < self.len {
            if let Some(existing) = self.entries[i]
                && (existing.id == sym.id || existing.name() == sym.name())
            {
                return Err(LinuxErrno::new(EEXIST).unwrap());
            }
            i += 1;
        }
        if self.len >= N {
            return Err(LinuxErrno::new(ENOSPC).unwrap());
        }
        self.entries[self.len] = Some(sym);
        self.len += 1;
        Ok(())
    }

    /// Looks up a registered symbol by ID.
    #[must_use]
    pub fn lookup_by_id(&self, id: u32) -> Option<LinuxKpiSymbol> {
        let mut i = 0;
        while i < self.len {
            if let Some(sym) = self.entries[i]
                && sym.id == id
            {
                return Some(sym);
            }
            i += 1;
        }
        None
    }

    /// Looks up a registered symbol by ASCII name bytes.
    #[must_use]
    pub fn lookup_by_name(&self, name: &[u8]) -> Option<LinuxKpiSymbol> {
        let mut i = 0;
        while i < self.len {
            if let Some(sym) = self.entries[i]
                && sym.name() == name
            {
                return Some(sym);
            }
            i += 1;
        }
        None
    }

    /// Strictly resolves a module import request, enforcing magic, ABI version,
    /// category match, and calling-context safety.
    pub fn resolve_import(&self, req: ModuleImportRequest) -> Result<LinuxKpiSymbol, LinuxErrno> {
        if req.magic != MODULE_ABI_MAGIC || req.required_abi_version != MODULE_ABI_VERSION {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        let sym = self
            .lookup_by_id(req.symbol_id)
            .ok_or_else(|| LinuxErrno::new(ENOSYS).unwrap())?;
        if sym.abi_version != req.required_abi_version || sym.category != req.expected_category {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        if req.caller_is_atomic && matches!(sym.context_rule, ContextRule::MaySleep) {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        Ok(sym)
    }
}

/// Lifecycle state of a dynamically loaded LinuxKPI module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleLifecycle {
    /// Not loaded into kernel address space.
    Unloaded,
    /// Relocations verified and sections being finalized.
    Loading,
    /// Active and serving driver callbacks.
    Live,
    /// Teardown requested; draining IRQ handlers, timers, and workqueues.
    Stopping,
}

/// Strict state machine guarding module load, activation, and unload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleState {
    phase: ModuleLifecycle,
    active_refs: u32,
}

impl Default for ModuleState {
    fn default() -> Self {
        Self::new()
    }
}

impl ModuleState {
    /// Starts in the [`ModuleLifecycle::Unloaded`] state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: ModuleLifecycle::Unloaded,
            active_refs: 0,
        }
    }

    /// Returns the current lifecycle phase.
    #[must_use]
    pub const fn phase(self) -> ModuleLifecycle {
        self.phase
    }

    /// Returns the count of live references blocking unload.
    #[must_use]
    pub const fn active_refs(self) -> u32 {
        self.active_refs
    }

    /// Begins loading (`Unloaded -> Loading`).
    pub fn begin_load(&mut self) -> Result<(), LinuxErrno> {
        if self.phase != ModuleLifecycle::Unloaded {
            return Err(LinuxErrno::new(EBUSY).unwrap());
        }
        self.phase = ModuleLifecycle::Loading;
        Ok(())
    }

    /// Publishes module exports (`Loading -> Live`).
    pub fn activate(&mut self) -> Result<(), LinuxErrno> {
        if self.phase != ModuleLifecycle::Loading {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        self.phase = ModuleLifecycle::Live;
        Ok(())
    }

    /// Takes a live reference while the module is [`ModuleLifecycle::Live`].
    pub fn try_get(&mut self) -> Result<(), LinuxErrno> {
        if self.phase != ModuleLifecycle::Live {
            return Err(LinuxErrno::new(EBUSY).unwrap());
        }
        self.active_refs = self
            .active_refs
            .checked_add(1)
            .ok_or_else(|| LinuxErrno::new(ENOSPC).unwrap())?;
        Ok(())
    }

    /// Releases a previously acquired live reference.
    pub fn put(&mut self) -> Result<(), LinuxErrno> {
        if self.active_refs == 0 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        self.active_refs -= 1;
        Ok(())
    }

    /// Begins unloading when no live references remain (`Live -> Stopping`).
    pub fn begin_unload(&mut self) -> Result<(), LinuxErrno> {
        if self.phase != ModuleLifecycle::Live || self.active_refs != 0 {
            return Err(LinuxErrno::new(EBUSY).unwrap());
        }
        self.phase = ModuleLifecycle::Stopping;
        Ok(())
    }

    /// Completes teardown (`Stopping -> Unloaded`).
    pub fn finish_unload(&mut self) -> Result<(), LinuxErrno> {
        if self.phase != ModuleLifecycle::Stopping || self.active_refs != 0 {
            return Err(LinuxErrno::new(EBUSY).unwrap());
        }
        self.phase = ModuleLifecycle::Unloaded;
        Ok(())
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn symbol_table_register_lookup_and_context_guard() {
        let mut table: ModuleExportTable<4> = ModuleExportTable::new();
        let sym_sleep = LinuxKpiSymbol::new(
            1,
            MODULE_ABI_VERSION,
            SymbolCategory::Memory,
            ContextRule::MaySleep,
            b"vmalloc",
        )
        .unwrap();
        let sym_irq = LinuxKpiSymbol::new(
            2,
            MODULE_ABI_VERSION,
            SymbolCategory::Irq,
            ContextRule::AnyContext,
            b"disable_irq_nosync",
        )
        .unwrap();

        table.register(sym_sleep).unwrap();
        table.register(sym_irq).unwrap();
        assert_eq!(
            table.register(sym_sleep),
            Err(LinuxErrno::new(EEXIST).unwrap())
        );
        assert_eq!(table.lookup_by_name(b"vmalloc"), Some(sym_sleep));

        let bad_ctx = ModuleImportRequest {
            magic: MODULE_ABI_MAGIC,
            required_abi_version: MODULE_ABI_VERSION,
            symbol_id: 1,
            expected_category: SymbolCategory::Memory,
            caller_is_atomic: true,
        };
        assert_eq!(
            table.resolve_import(bad_ctx),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );

        let missing = ModuleImportRequest {
            magic: MODULE_ABI_MAGIC,
            required_abi_version: MODULE_ABI_VERSION,
            symbol_id: 99,
            expected_category: SymbolCategory::Memory,
            caller_is_atomic: false,
        };
        assert_eq!(
            table.resolve_import(missing),
            Err(LinuxErrno::new(ENOSYS).unwrap())
        );

        let ok = ModuleImportRequest {
            magic: MODULE_ABI_MAGIC,
            required_abi_version: MODULE_ABI_VERSION,
            symbol_id: 2,
            expected_category: SymbolCategory::Irq,
            caller_is_atomic: true,
        };
        assert_eq!(table.resolve_import(ok), Ok(sym_irq));
    }

    #[test]
    fn module_lifecycle_blocks_unload_with_live_refs() {
        let mut st = ModuleState::new();
        assert_eq!(st.begin_unload(), Err(LinuxErrno::new(EBUSY).unwrap()));
        st.begin_load().unwrap();
        st.activate().unwrap();
        st.try_get().unwrap();
        assert_eq!(st.begin_unload(), Err(LinuxErrno::new(EBUSY).unwrap()));
        st.put().unwrap();
        st.begin_unload().unwrap();
        assert_eq!(st.try_get(), Err(LinuxErrno::new(EBUSY).unwrap()));
        st.finish_unload().unwrap();
        assert_eq!(st.phase(), ModuleLifecycle::Unloaded);
    }
}
