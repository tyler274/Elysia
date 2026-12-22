# drm-amd

Pure-safe `#![no_std]` `#![forbid(unsafe_code)]` AMDGPU DRM driver model for Elysia targeting the Cyrene Radeon 610M (`1002:13c0`, `GC 10.3.6` / RDNA 2) and RDNA 3/4 IP profiles.

## Features

- `AmdGpuDevice` wrapping `drm` GEM, GPU VM, and scheduler primitives with atomic rollback on bad VA mapping.
- `rings`: PM4 Type-3 packet header codec, bounded power-of-two `AmdRingBuffer<N>` with wrap-around conservation, SDMA 5.2.6 linear copy packet validator, and DCN 3.1.5 plane viewport checks (`XRGB8888`, `ARGB8888`, `ABGR2101010`, `NV12`).
- `AmdIhRing` interrupt-handler ring accounting, `DcnScanoutState`, and fail-closed `VcnCodecStub`.

## Verification

- `#![no_std]` and `#![forbid(unsafe_code)]` with zero raw pointers or vendor firmware blobs.
- Covered by host tests, Miri (Tree Borrows with leak detection), and zero-`kani::assume` Kani proofs.

## Links & License

- Repository: <https://github.com/tyler274/Elysia>
- License: MIT
