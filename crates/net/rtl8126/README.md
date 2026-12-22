# rtl8126

Pure-safe `#![no_std]` `#![forbid(unsafe_code)]` Realtek RTL8126 5GbE (`10ec:8126`) driver core for Elysia.

## Features

- **PCIe BAR MMIO abstraction (`mmio`)**: checked `BarAperture` (alignment and bounds), isolated safe `MmioBus` trait, `Rtl8126Mmio` register helpers (`CR_RST`, `TNPDS`/`RDSAR`, `TP_POLL_8125`, `IMR0_8125`/`ISR0_8125`, `PHYAR`, `PHY_STATUS`, `CFG9346`), and deterministic `FakeMmioBus` for host, Miri, and Kani testing.
- **MSI-X IRQ-to-waker ring bridge (`msix_bridge`)**: lock-free atomic `MsixIrqBridge<Q>` with per-vector mask/pending/event/drained counters and monotonic `wake_epoch` to prevent lost wakeups.
- **TX/RX DMA descriptor rings**: `TxRing<N>` and `RxRing<N>` with checksum/VLAN/TSO offload encoding, RSS hash decoding, and wrap-around conservation.
- **PHY firmware load/verify state machine (`phy_fw`)**: monotonic `Idle -> Resetting -> Validating -> Uploading -> Verifying -> Ready` loader using `validate_firmware` and IEEE CRC-32 verification (zero embedded vendor firmware blobs).

## Safety & Verification

- `#![no_std]` and `#![forbid(unsafe_code)]` with zero external dependencies.
- Host unit tests, Miri (Tree Borrows with leak detection), and zero-`kani::assume` Kani formal proofs cover BAR aperture bounds, TX/RX ring wrap-around conservation, MSI-X vector bounds, and fail-closed PHY firmware verification.

## Quick Example

```rust
use rtl8126::mmio::{FakeMmioBus, RTL8126_BAR_SIZE, Rtl8126Mmio};
use rtl8126::msix_bridge::MsixIrqBridge;
use rtl8126::MsixVector;

let mut bus: FakeMmioBus<RTL8126_BAR_SIZE> = FakeMmioBus::new();
let _polls = Rtl8126Mmio::soft_reset(&mut bus).unwrap();

let irq: MsixIrqBridge<4> = MsixIrqBridge::new();
irq.set_masked(MsixVector::RxQueue(0), false).unwrap();
assert!(irq.raise(MsixVector::RxQueue(0)).unwrap());
assert_eq!(irq.drain(MsixVector::RxQueue(0)).unwrap(), 1);
```

## Links & License

- Repository: <https://github.com/tyler274/Elysia>
- Documentation: <https://github.com/tyler274/elysian-realm/tree/main/docs/book>
- License: MIT
