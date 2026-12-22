# drm

Pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]` Elysia DRM core library
aligned with Linux `v7.4` DRM UAPI.

## Modules

- `gem`: GEM handle table, flink naming, `mmap` offsets, and refcounted backing
  lifetime.
- `dma_buf`: `dma-buf` exporter/importer, attachment tracking, `move_notify`,
  and buffer naming.
- `gpuvm`: disjoint GPU virtual address mappings with checked split and merge.
- `exec`: `drm_exec` wound-wait (`WW-mutex`) deadlock-free lock acquisition
  context.
- `sched`: multi-priority GPU job scheduler with fence dependencies and
  monotonic TDR.
- `syncobj`: binary and timeline `drm_syncobj` UAPI structs, `TRANSFER`,
  `EVENTFD`, and waits.
- `kms`: multi-CRTC Atomic KMS state machine with hotplug, mixed scaling, and
  `TEST_ONLY`.
- `hdcp`: HDMI DDC / DP AUX HDCP 1.4/2.2/2.3 state machine, SRM, and `CP_IRQ`
  teardown.

## Verification

Includes unit tests, Loom concurrency tests (`cfg(loom)`), and bounded Kani
harnesses (`cfg(kani)`).

## License

Licensed under `MIT`.
