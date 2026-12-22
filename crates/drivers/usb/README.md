# usb

Pure-safe `#![no_std]` `#![forbid(unsafe_code)]` USB / xHCI, USB4 tunnel, HID, and UAC2 audio primitives for Elysia.

## Features

- `xhci`, `enum_sm`, `desc`: 16-byte TRB encode/decode, producer/event rings, slot/endpoint context builders, and root-port enumeration state machine.
- `quirks`: Cyrene xHCI controller quirk table and `ASM4242` USB4 host router marker.
- `usb4_uac2`: `Usb4TunnelBandwidth` conservation allocator, `lookup_cyrene_uac2` (Focusrite Scarlett 4i4 and Realtek `ALC4080`/`ALC4082`), `Uac2ClockDomain`, and bounded `Uac2IsoRing<N>`.
- `hid`, `hidraw`, `gamepad`: boot-protocol keyboard/mouse and gamepad report decoders.

## Verification

- `#![no_std]` and `#![forbid(unsafe_code)]` with zero external dependencies.
- Covered by host tests, Miri (Tree Borrows with leak detection), and zero-`kani::assume` Kani proofs.

## Links & License

- Repository: <https://github.com/tyler274/Elysia>
- License: MIT
