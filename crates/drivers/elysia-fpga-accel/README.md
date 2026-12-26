# `elysia-fpga-accel`

Pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]` (`+ alloc`), zero-runtime-dep
FPGA accelerator core descriptor protocols, bounded submission rings, clean-room
synthesizable SystemVerilog templates (`rtl/*.sv`, `MIT OR Apache-2.0`), and
fail-closed graceful CPU/GPU fallback runtime for Elysia (`DAB-1435`, `[M24.4]`).

## Pipelines

- **Video codecs (`src/video.rs`)**: `AV1` / `HEVC` 64-byte LE frame descriptor
  and ring protocol (`NV12`, `P010`, `YUV444P10`, `16..=8192` even dimensions).
- **AI vision / ISP (`src/vision_isp.rs`)**: Bayer raw-to-RGB/tensor ISP stage
  descriptor (`BLACK_LEVEL`, `DEMOSAIC`, `AWB`, `DENOISE`, `TONEMAP`, `RESIZE`,
  `TENSOR_NORM`).
- **AI audio / Voicebox DSP (`src/audio_dsp.rs`)**: Streaming PCM denoise, echo
  cancellation, VAD, mel-spectrogram, and resampling descriptor.
- **Wire-rate net / firewall (`src/net_fw.rs`)**: IPv4 5-tuple rule descriptor
  plus exact software fallback packet classifier.
- **ZFS / crypto (`src/zfs_crypto.rs`)**: Handle-only `key_slot` (`< 64`, never
  raw key bytes) `BLAKE3`, `AES-256-GCM`, and `LZ4` offload descriptors.
- **Fallback runtime (`src/pipeline.rs`)**: Lock-free `AtomicAccelGate`
  auto-latching `Poisoned` on `0xFFFF_FFFF` completion status and routing
  requests cleanly to `GpuFallback` or `CpuFallback`.

## Clean-Room RTL Templates (`rtl/*.sv`)

Synthesizable `MIT OR Apache-2.0` SystemVerilog shells matching the 64-byte
descriptor wire layout (`elysia_accel_ring_if.sv`, `elysia_av1_hevc_core.sv`,
`elysia_vision_isp_core.sv`, `elysia_audio_dsp_core.sv`,
`elysia_net_fw_core.sv`, `elysia_zfs_crypto_core.sv`).

Physical FPGA bitstream execution is `[hardware-blocked]` in host-only CI.

## Verification

- Standalone Verus proof: `formal/verus/w84b_fpga_accel.rs`
- Proof manifest drop-in: `formal/proof-manifest.d/w84b-fpga-accel.toml`
- Kani harnesses: `src/kani_proofs.rs` (zero `kani::assume`)
- Loom DPOR models: `src/loom_tests.rs`
- Host & Miri tests: `tests/accel_tests.rs`
