# elysia-hotplug-bus

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` bus hotplug and
strict IOMMU revocation state machines (`DAB-1429`, `M23.2`).

## Modules

- `pcie_slot`: PCIe Express Native Hotplug (`SlotCap`/`SlotCtl`/`SlotSta`) and
  SHPC event decoding, `0xFFFF_FFFF` / `0xFFFF` surprise-removal detection, and
  fail-closed slot lifecycle transitions requiring IOMMU revocation before
  buffer reclaim.
- `tbt_usb4`: Thunderbolt / USB4 tunnel teardown ordering (PCIe, DisplayPort,
  and USB3 tunnels tear down before the host interface router is released) and
  MMIO poison handling.
- `nvme_abort`: NVMe surprise-pull queue abort tracker ensuring submissions halt
  on poison/disconnect, all in-flight commands are accounted as aborted, and DMA
  buffers cannot be reclaimed before IOMMU fence acknowledgement.
- `cxl_swap`: CXL memory hot-swap coordinator composing directly with
  `iommu::quarantine::{PhysRange, ProtectedRegions, QuarantineDomain}` to enforce
  `INVALIDATE_DEVTAB_ENTRY` + `INVALIDATE_IOMMU_PAGES` completion-wait fence
  acknowledgement before page reuse or hot-remove completion.
- `latch`: lock-free single-word epoch-tagged `AtomicBusHotplugLatch` with
  absorbing `SurpriseLost` gating (verified with Loom, Kani, Miri, and Verus).

## Verification

- Host tests: `cargo test -p elysia-hotplug-bus`
- Miri (Tree Borrows, leak-ON): `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysia-hotplug-bus --lib`
- Loom DPOR: `RUSTFLAGS="--cfg loom" cargo test -p elysia-hotplug-bus --lib loom_tests`
- Kani: `cargo kani -p elysia-hotplug-bus --solver cadical`
- Verus: `formal/verus/w83b_bus_hotplug_iommu.rs` (manifest: `formal/proof-manifest.d/w83b-bus-hotplug.toml`)
