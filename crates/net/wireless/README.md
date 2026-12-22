# wireless

Pure-safe `#![no_std]` `#![forbid(unsafe_code)]` wireless core primitives for Elysia targeting the Cyrene MediaTek `MT7925` Wi-Fi 7 (`14c3:7925` / `14c3:0717`) and `btmtk` (`0e8d:0717`) combo adapter.

## Features

- `mt7925`: MCU command/event framing, 16-byte WFDMA TX/RX descriptors, firmware-header validator, and IEEE 802.11be station state machine (zero embedded vendor firmware blobs).
- `btmtk`: HCI command/event framing, WMT-over-HCI vendor packet helpers, and patch-download state machine.
- `ring_bounds`: bounded `WfdmaRingQueue<N>`, `McuCmdQuota` sequence tracking, and fail-closed `BtPatchChunkGuard`.
- `rfkill` and `nl80211`: blocked-by-default kill-switch lattice and `cfg80211` scan/connect state machine.

## Verification

- `#![no_std]` and `#![forbid(unsafe_code)]` with zero external dependencies.
- Covered by host tests, Miri (Tree Borrows with leak detection), and zero-`kani::assume` Kani proofs.

## Links & License

- Repository: <https://github.com/tyler274/Elysia>
- License: MIT
