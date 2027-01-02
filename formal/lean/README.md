# Lean 4 Certificates & Verus Refinement Links (`DAB-585`, `DAB-694`)

All certificates under `formal/lean/` are **core Lean 4** (zero Mathlib, zero
`sorry`, zero `admit`, zero custom `axiom`). CI (`.github/workflows/lean4.yml`)
installs Lean `4.35.0` (SHA-256 verified), compiles every `.lean` file with
`--require-lean`, verifies `#print axioms` stays inside standard core axioms
(`propext`, `Classical.choice`, `Quot.sound`), and checks every refinement link
below against real files and symbols in `crates/` (colocated under `crates/**/proofs/verus/`).

## Verus & Rust Refinement Cross-Reference

| Lean File | Lean Theorem | Verus/Rust File | Symbol |
| --- | --- | --- | --- |
| `crates/sched/elysia-atg-cyrene-sim/proofs/lean/AtgCyreneCertificate.lean` | `cutRank_submodular_general` | `crates/sched/elysia-atg-cyrene-sim/src/raidz_cut_rank.rs` | `mds_cut_rank_formula` |
| `crates/sched/elysia-atg-cyrene-sim/proofs/lean/AtgCyreneCertificate.lean` | `cutRank_eq_min4` | `crates/sched/elysia-atg-cyrene-sim/src/raidz_cut_rank.rs` | `verify_generator_cut_rank` |
| `crates/sched/elysia-atg-cyrene-sim/proofs/lean/AtgCyreneCertificate.lean` | `checkVramBudget_iff` | `crates/sched/elysia-atg-cyrene-sim/src/cert.rs` | `check_vram_budget` |
| `crates/sched/elysia-atg-cyrene-sim/proofs/lean/AtgCyreneCertificate.lean` | `valid_cert_vram_bounded` | `crates/sched/elysia-atg-cyrene-sim/src/cert.rs` | `AtgCyreneCertificate` |
| `crates/sched/elysia-atg-cyrene-sim/proofs/lean/AtgCyreneCertificate.lean` | `cyrene_mirror_cut_rank_table` | `crates/sched/elysia-atg-cyrene-sim/src/cyrene.rs` | `TreeEdge` |
| `crates/sched/atg/proofs/lean/AtgSchedulerCertificate.lean` | `parError_le_seqError` | `crates/sched/atg/proofs/verus/atg_geometry_invariants.rs` | `lemma_two_error_bound_parallel_le_sequential` |
| `crates/sched/atg/proofs/lean/AtgSchedulerCertificate.lean` | `parError_mono` | `crates/sched/atg/proofs/verus/atg_geometry_invariants.rs` | `lemma_two_error_bound_monotone_comm_assoc` |
| `crates/sched/atg/proofs/lean/AtgSchedulerCertificate.lean` | `orient2d_antisymm` | `crates/sched/atg/proofs/verus/atg_geometry_invariants.rs` | `lemma_orient_antisymmetric_and_self_zero` |
| `crates/sched/atg/proofs/lean/AtgSchedulerCertificate.lean` | `orient2d_translation_invariant` | `crates/sched/atg/proofs/verus/atg_geometry_invariants.rs` | `lemma_orient_translation_invariant` |
| `crates/sched/atg/proofs/lean/AtgSchedulerCertificate.lean` | `cutRank_budget_monotone` | `crates/sched/atg/proofs/verus/atg_geometry_invariants.rs` | `lemma_cut_rank_budget_monotone` |
| `crates/sched/atg/proofs/lean/AtgSchedulerCertificate.lean` | `ceilDiv_round_up_bounds` | `crates/zfs/elysia-zfs/proofs/verus/zfs_raidz_invariants.rs` | `lemma_div_mod_round_up` |
| `crates/sched/atg/proofs/lean/AtgSchedulerCertificate.lean` | `erasure_threshold_monotone` | `crates/zfs/elysia-zfs/proofs/verus/zfs_raidz_invariants.rs` | `lemma_erasure_threshold_monotonic` |
| `crates/sched/atg/proofs/lean/KernelInvariantsNonVacuous.lean` | `twoErrSeq_dominates_par` | `crates/sched/atg/src/error_bound.rs` | `TwoErrorBound` |
| `crates/sched/atg/proofs/lean/KernelInvariantsNonVacuous.lean` | `witness_twoErrPar_strictly_tighter` | `crates/sched/atg/src/error_bound.rs` | `TwoErrorBound` |
| `crates/sched/atg/proofs/lean/KernelInvariantsNonVacuous.lean` | `cbs_debit_preserves_and_flags` | `crates/sched/rt/proofs/verus/cbs_admission.rs` | `CbsTask` |
| `crates/sched/atg/proofs/lean/KernelInvariantsNonVacuous.lean` | `buddy_split_conserves_pages` | `crates/core/fd-table/proofs/verus/buddy_slab_invariants.rs` | `lemma_split_step_conserves_pages` |
| `crates/sched/atg/proofs/lean/KernelInvariantsNonVacuous.lean` | `buddy_coalesce_conserves_pages` | `crates/core/fd-table/proofs/verus/buddy_slab_invariants.rs` | `lemma_coalesce_step_conserves_pages` |
| `crates/sched/atg/proofs/lean/KernelInvariantsNonVacuous.lean` | `rt_domains_strictly_disjoint` | `crates/sched/rt/proofs/verus/asym_sched_rt_invariants.rs` | `lemma_gp_and_rt_domains_strictly_disjoint` |
| `crates/sched/atg/proofs/lean/KernelInvariantsNonVacuous.lean` | `spsc_push_preserves_inv` | `crates/drivers/media/proofs/verus/media_iso_ring_invariants.rs` | `inv_frame_conservation` |
| `crates/sched/atg/proofs/lean/KernelInvariantsNonVacuous.lean` | `witness_spsc_push_then_pop_drains` | `crates/drivers/media/proofs/verus/media_iso_ring_invariants.rs` | `lemma_empty_reset_reclaims_all` |
| `crates/net/net-sockopt/proofs/lean/TcpHandleReapLiveness.lean` | `trace_preserves_valid` | `crates/net/net-sockopt/proofs/verus/tcp_handle_liveness_and_virtio_net.rs` | `lemma_handle_trace_monotonic` |
| `crates/net/net-sockopt/proofs/lean/TcpHandleReapLiveness.lean` | `dead_rejects_aba_poll` | `crates/net/net-sockopt/src/tcp_liveness.rs` | `can_poll_tcp_slot` |
| `crates/net/net-sockopt/proofs/lean/TcpHandleReapLiveness.lean` | `eth0_firewall_only_ssh` | `crates/net/net-sockopt/src/tcp_liveness.rs` | `is_default_eth0_input_allowed` |
| `crates/drivers/nvme-core/proofs/lean/Fat16MbrSeedBounds.lean` | `mbr_valid_within_disk` | `crates/drivers/nvme-core/src/gpt.rs` | `parse_mbr_partitions` |
| `crates/drivers/nvme-core/proofs/lean/Fat16MbrSeedBounds.lean` | `fat16_next_range_valid` | `crates/fs/fs-fat32/src/fat.rs` | `FatEntry` |
| `crates/drivers/nvme-core/proofs/lean/Fat16MbrSeedBounds.lean` | `fat16_root_precedes_data` | `crates/fs/fs-fat32/src/bpb.rs` | `BiosParameterBlock` |
| `crates/core/sync/proofs/lean/M45_20WakerOomNvmeTimeout.lean` | `register_preserves_inv` | `crates/core/sync/proofs/verus/m45_20_waker_oom_nvme_timeout.rs` | `lemma_register_preserves_inv_and_dedup` |
| `crates/core/sync/proofs/lean/M45_20WakerOomNvmeTimeout.lean` | `wake_one_after_overflow_drains` | `crates/core/sync/proofs/verus/m45_20_waker_oom_nvme_timeout.rs` | `lemma_wake_one_after_overflow_drains_and_clears` |
| `crates/core/sync/proofs/lean/M45_20WakerOomNvmeTimeout.lean` | `nvme_retry_rounds_total` | `crates/drivers/nvme/src/lib.rs` | `NVME_TIMEOUT_RETRY_ROUNDS` |
| `crates/net/net-msg/proofs/lean/M45_21SdNotifyCredsInotify.lean` | `unprivileged_cannot_spoof` | `crates/net/net-msg/proofs/verus/m45_21_sd_notify_creds_inotify.rs` | `lemma_unprivileged_cannot_spoof_ucred` |
| `crates/net/net-msg/proofs/lean/M45_21SdNotifyCredsInotify.lean` | `max_scm_rights_bytes_bounded` | `crates/net/net-msg/src/lib.rs` | `MAX_SCM_RIGHTS` |
| `crates/fs/mount/proofs/lean/PseudofsMountParity.lean` | `remount_suid_requires_cap` | `crates/fs/mount/src/lib.rs` | `allows_suid_mount` |
| `crates/fs/mount/proofs/lean/PseudofsMountParity.lean` | `clearing_nosuid_requires_unlocked_and_init_cap` | `crates/fs/mount/src/lib.rs` | `validate_suid_remount` |
| `crates/fs/mount/proofs/lean/PseudofsMountParity.lean` | `ramfs_quota_bounded` | `crates/fs/mount/src/lib.rs` | `RamfsQuota` |
| `crates/fs/mount/proofs/lean/PseudofsMountParity.lean` | `pids_max_admission_sound` | `crates/fs/fs-cgroup/src/lib.rs` | `pids_admission_allowed` |
| `crates/fs/mount/proofs/lean/PseudofsMountParity.lean` | `devpts_alloc_below_cap` | `crates/fs/fs-dev/src/devpts.rs` | `DEVPTS_MAX_PTYS` |
| `crates/fs/pipe/proofs/lean/M45_22Stage2VfsNewMountApi.lean` | `fifo_table_bounded` | `crates/fs/pipe/proofs/verus/m45_22_stage2_vfs_new_mount_api.rs` | `lemma_named_fifo_table_bounded` |
| `crates/fs/pipe/proofs/lean/M45_22Stage2VfsNewMountApi.lean` | `fsconfig_entries_bounded` | `crates/fs/pipe/proofs/verus/m45_22_stage2_vfs_new_mount_api.rs` | `lemma_fscontext_entries_bounded` |
| `crates/fs/pipe/proofs/lean/M45_22Stage2VfsNewMountApi.lean` | `latch_fault_absorbing` | `crates/fs/mount/src/new_mount.rs` | `AtomicNewMountLatch` |
| `crates/fs/pipe/proofs/lean/M45_23ProcFdMagicLink.lean` | `o_path_always_path_only` | `crates/fs/pipe/proofs/verus/m45_23_proc_fd_magic_link.rs` | `lemma_o_path_always_path_only` |
| `crates/fs/pipe/proofs/lean/M45_23ProcFdMagicLink.lean` | `socket_rejects_enxio` | `crates/fs/pipe/src/lib.rs` | `decide_magic_link_open` |
| `crates/fs/pipe/proofs/lean/M45_23ProcFdMagicLink.lean` | `pipe_reopens_existing_channel` | `crates/fs/pipe/src/lib.rs` | `MagicLinkOpenAction` |

## Checking Locally

```sh
./scripts/check-lean.sh                                # static scan + lean if installed
./scripts/check-lean.sh --require-lean --check-links   # full CI gate (fails if lean absent)
./scripts/check-lean.sh --require-lean --check-links --json
./scripts/check-lean.sh --require-lean --export-ndjson /tmp/lean-ndjson --json
./scripts/check-lean.sh --self-test                    # positive & negative scanner/axiom/export tests
```

## NDJSON 3.1.0 Proof Referee Integration (`DAB-752`)

`scripts/check-lean.sh --export-ndjson DIR` compiles each certificate to a
temporary `.olean` and invokes targeted `leanexport <Module> -- <theorems...>`
(bundled with `lean4 >= 4.35.0`) to emit `lean4export` format `3.1.0` NDJSON
files ready for `elysian-realm`'s independent proof referee
(`crates/elysian-proof-referee`, Wave `41K.1`):

- Do not pass `--version` to `leanexport`; `leanexport` ignores the flag and
  attempts to export the empty environment / stdin.
- The pinned `Elysia` `flake.lock` currently resolves `lean4` to `4.28.0`,
  where `leanexport` is absent (and `lake` SIGFPEs on Cyrene). When
  `leanexport` is absent, `--export-ndjson` reports `"export_status": "unavailable"`
  without failing closed on older lockfiles. Bump `flake.lock` to
  `lean4 >= 4.35.0` to enable `leanexport` in default `nix develop` shells.

With Nix:

```sh
nix shell nixpkgs#lean4 -c bash scripts/check-lean.sh --require-lean --check-links --json
```
