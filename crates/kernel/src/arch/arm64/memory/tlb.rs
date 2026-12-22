//! ARM64 TLB invalidation and page-table barrier primitives.

#![deny(clippy::undocumented_unsafe_blocks)]

use core::arch::asm;

use elysia_lib::memory::paging::{TLBInvalidator, TranslationChange};

pub struct AllEl1TlbInvalidator;

impl AllEl1TlbInvalidator {
    pub fn new() -> Self {
        Self
    }
}

impl Drop for AllEl1TlbInvalidator {
    fn drop(&mut self) {
        invalidate_all();
    }
}

impl TLBInvalidator for AllEl1TlbInvalidator {
    fn prepare(&self, _change: &TranslationChange) {
        order_table_stores();
    }

    fn invalidate(&self, _change: &TranslationChange) {
        invalidate_all();
    }

    fn publish(&self, _change: &TranslationChange) {
        publish_tables();
    }
}

pub struct AllEl0TlbInvalidator;

impl AllEl0TlbInvalidator {
    pub fn new() -> Self {
        Self
    }
}

impl Drop for AllEl0TlbInvalidator {
    fn drop(&mut self) {
        invalidate_all();
    }
}

impl TLBInvalidator for AllEl0TlbInvalidator {
    fn prepare(&self, _change: &TranslationChange) {
        order_table_stores();
    }

    fn invalidate(&self, _change: &TranslationChange) {
        invalidate_all();
    }

    fn publish(&self, _change: &TranslationChange) {
        publish_tables();
    }
}

fn invalidate_all() {
    // Conservatively invalidate all levels and ASIDs, including cached blocks
    // and table walks. Range-aware implementations can use TranslationChange.
    // SAFETY: EL1 kernel context; `dsb ishst; tlbi vmalle1is; dsb ish; isb`
    // orders prior table writes and flushes all cached EL1/EL0 translations.
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack, preserves_flags)
        );
    }
}

fn publish_tables() {
    // SAFETY: EL1 barrier instructions enforce memory ordering and context sync
    // without touching stack or flags.
    unsafe {
        asm!("dsb ishst", "isb", options(nostack, preserves_flags));
    }
}

fn order_table_stores() {
    // SAFETY: `dsb ishst` orders prior page-table stores across the inner
    // shareable domain without modifying memory, stack, or flags.
    unsafe {
        asm!("dsb ishst", options(nostack, preserves_flags));
    }
}
