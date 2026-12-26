# elysia-fpga-transport

Pure-safe `#![no_std]` (`+ alloc`) discrete FPGA transport layer and PR/DFX slot
coordinator for Elysia (`DAB-1434`, Milestone M24.3).

## Scope

- Transport descriptors and strict boundary validators for PCIe BAR, CXL FlexBus
  (`io`/`cache`/`mem`), and USB-JTAG programming endpoints.
- Composes directly with `elysia-fpga-mgr` (`IommuPrRegion`, `FpgaManager`,
  `Tpm2MeasurementSink`) and `elysia-hotplug-bus` (`AtomicBusHotplugLatch`,
  `HotplugLatchState`).
- PR/DFX slot reservation, priority preemption, decouple/quiesce/IOTLB-flush
  ordering, watchdog-triggered rollback, and a lock-free single-word
  `AtomicTransportLatch`.
- Deterministic `MockFpgaFabric` harness for host, Kani, Loom, and Miri tests.
- Honest `[hardware-blocked]` bring-up gates for absent discrete FPGA silicon.

## License

Dual-licensed under `MIT OR Apache-2.0`.
