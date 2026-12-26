/*
 * Elysia-RT RT-M6 SEGV Recovery SDK C ABI Header (<elysia/recover.h>).
 *
 * Mirrors crates/elysia-recover/src/abi.rs byte-for-byte.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef ELYSIA_RECOVER_H
#define ELYSIA_RECOVER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Elysia prctl(2) fault-recovery operations (matches crates/core/prctl). */
#define PR_ELYSIA_SET_FAULT_POLICY 0x4D4F5353UL
#define PR_ELYSIA_GET_FAULT_POLICY 0x4D4F5354UL
#define PR_ELYSIA_SET_CHECKPOINT   0x4D4F5355UL
/* Next free slot after PR_ELYSIA_SET_MEMGUARD (0x4D4F5365UL). */
#define PR_ELYSIA_CHECKPOINT_COW   0x4D4F5366UL

/* Opt-in fault recovery policies (default is strictly FAIL_CLOSED). */
#define ELYSIA_FAULT_POLICY_FAIL_CLOSED             0U
#define ELYSIA_FAULT_POLICY_POSIX_SIGSEGV           1U
#define ELYSIA_FAULT_POLICY_USERFAULTFD             2U
#define ELYSIA_FAULT_POLICY_SAFE_RESUME_CHECKPOINT  3U
#define ELYSIA_FAULT_POLICY_RESTART_PARTITION       4U

/* Return codes observed at the PR_ELYSIA_SET_FAULT_POLICY resume boundary. */
#define ELYSIA_RECOVER_ARMED         0
#define ELYSIA_RECOVER_CHECKPOINT    1
#define ELYSIA_RECOVER_RESTART_WARM  2
#define ELYSIA_RECOVER_RESTART_COLD  3

/* VMA_CHECKPOINT_COW scoped dirty-page tracking flags. */
#define VMA_CHECKPOINT_COW       (1UL << 20)
#define VMA_CHECKPOINT_ACTIVE    (1UL << 21)
#define VMA_CHECKPOINT_COMMITTED (1UL << 22)

/* Pinned struct elysia_fault_info schema version and exact size (bytes). */
#define ELYSIA_FAULT_INFO_VERSION 1U
#define ELYSIA_FAULT_INFO_SIZE    64U

/* Fault classification discriminants. */
#define ELYSIA_FAULT_KIND_UNKNOWN        0U
#define ELYSIA_FAULT_KIND_SEGV_MAPERR    1U
#define ELYSIA_FAULT_KIND_SEGV_ACCERR    2U
#define ELYSIA_FAULT_KIND_GUARD_PAGE     3U
#define ELYSIA_FAULT_KIND_NULL_DEREF     4U
#define ELYSIA_FAULT_KIND_STACK_OVERFLOW 5U
#define ELYSIA_FAULT_KIND_ILLEGAL_INSN   6U
#define ELYSIA_FAULT_KIND_DIV_ZERO       7U
#define ELYSIA_FAULT_KIND_BUS_ERROR      8U

/* Access flag bitmask. */
#define ELYSIA_FAULT_ACCESS_READ  (1U << 0)
#define ELYSIA_FAULT_ACCESS_WRITE (1U << 1)
#define ELYSIA_FAULT_ACCESS_EXEC  (1U << 2)
#define ELYSIA_FAULT_ACCESS_USER  (1U << 3)
#define ELYSIA_FAULT_ACCESS_MASK  0x0FU

/*
 * Pinned 64-byte ABI matching Rust #[repr(C)] FaultReport in
 * crates/elysia-recover/src/abi.rs. All reserved fields must be zero.
 */
struct elysia_fault_info {
    uint32_t version;
    uint32_t struct_size;
    uint32_t fault_kind;
    uint32_t policy;
    uint64_t fault_addr;
    uint64_t fault_ip;
    uint64_t fault_sp;
    uint32_t access_flags;
    uint32_t attempt;
    uint64_t timestamp_ns;
    uint64_t reserved;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct elysia_fault_info) == 64U,
               "struct elysia_fault_info must be exactly 64 bytes");
_Static_assert(offsetof(struct elysia_fault_info, version) == 0x00U, "version offset");
_Static_assert(offsetof(struct elysia_fault_info, struct_size) == 0x04U, "struct_size offset");
_Static_assert(offsetof(struct elysia_fault_info, fault_kind) == 0x08U, "fault_kind offset");
_Static_assert(offsetof(struct elysia_fault_info, policy) == 0x0CU, "policy offset");
_Static_assert(offsetof(struct elysia_fault_info, fault_addr) == 0x10U, "fault_addr offset");
_Static_assert(offsetof(struct elysia_fault_info, fault_ip) == 0x18U, "fault_ip offset");
_Static_assert(offsetof(struct elysia_fault_info, fault_sp) == 0x20U, "fault_sp offset");
_Static_assert(offsetof(struct elysia_fault_info, access_flags) == 0x28U, "access_flags offset");
_Static_assert(offsetof(struct elysia_fault_info, attempt) == 0x2CU, "attempt offset");
_Static_assert(offsetof(struct elysia_fault_info, timestamp_ns) == 0x30U, "timestamp_ns offset");
_Static_assert(offsetof(struct elysia_fault_info, reserved) == 0x38U, "reserved offset");
#elif defined(__cplusplus) && __cplusplus >= 201103L
static_assert(sizeof(struct elysia_fault_info) == 64U,
              "struct elysia_fault_info must be exactly 64 bytes");
static_assert(offsetof(struct elysia_fault_info, version) == 0x00U, "version offset");
static_assert(offsetof(struct elysia_fault_info, struct_size) == 0x04U, "struct_size offset");
static_assert(offsetof(struct elysia_fault_info, fault_kind) == 0x08U, "fault_kind offset");
static_assert(offsetof(struct elysia_fault_info, policy) == 0x0CU, "policy offset");
static_assert(offsetof(struct elysia_fault_info, fault_addr) == 0x10U, "fault_addr offset");
static_assert(offsetof(struct elysia_fault_info, fault_ip) == 0x18U, "fault_ip offset");
static_assert(offsetof(struct elysia_fault_info, fault_sp) == 0x20U, "fault_sp offset");
static_assert(offsetof(struct elysia_fault_info, access_flags) == 0x28U, "access_flags offset");
static_assert(offsetof(struct elysia_fault_info, attempt) == 0x2CU, "attempt offset");
static_assert(offsetof(struct elysia_fault_info, timestamp_ns) == 0x30U, "timestamp_ns offset");
static_assert(offsetof(struct elysia_fault_info, reserved) == 0x38U, "reserved offset");
#endif

/*
 * Callback invoked by a recovery supervisor upon capturing a fault report.
 * Returns 0 to resume at the armed checkpoint, or non-zero to escalate
 * fail-closed.
 */
typedef int (*elysia_recover_handler_t)(const struct elysia_fault_info *info,
                                      void *user_ctx);

/* RT-M7 stack-safe trampoline contract constants (matches flight_recorder.rs). */
#define ELYSIA_ALT_STACK_MIN_BYTES       16384ULL
#define ELYSIA_TRAMPOLINE_SP_ALIGN       16ULL
#define ELYSIA_TRAMPOLINE_RED_ZONE_BYTES 512ULL
#define ELYSIA_TRAMPOLINE_CONTRACT_SIZE  40U
#define ELYSIA_FLIGHT_RECORD_SIZE        48U

/* Flight-recorder disposition codes. */
#define ELYSIA_FLIGHT_DISP_ESCALATE_FAIL_CLOSED 0U
#define ELYSIA_FLIGHT_DISP_DELIVER_SIGSEGV      1U
#define ELYSIA_FLIGHT_DISP_DELIVER_USERFAULTFD  2U
#define ELYSIA_FLIGHT_DISP_RESUME_CHECKPOINT    3U
#define ELYSIA_FLIGHT_DISP_RESTART_WARM         4U
#define ELYSIA_FLIGHT_DISP_RESTART_COLD         5U
#define ELYSIA_FLIGHT_DISP_QUARANTINED          6U

/* Pinned 40-byte ABI matching Rust #[repr(C)] TrampolineContract. */
struct elysia_trampoline_contract {
    uint64_t alt_stack_base;
    uint64_t alt_stack_size;
    uint64_t resume_ip;
    uint64_t resume_sp;
    uint64_t min_headroom_bytes;
};

/* Pinned 48-byte ABI matching Rust #[repr(C)] FlightRecord. */
struct elysia_flight_record {
    uint64_t seq;
    uint64_t fault_addr;
    uint64_t fault_ip;
    uint64_t fault_sp;
    uint64_t timestamp_ns;
    uint32_t restored_pages;
    uint8_t  fault_kind;
    uint8_t  policy;
    uint8_t  disposition_code;
    uint8_t  access_flags;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct elysia_trampoline_contract) == 40U,
               "struct elysia_trampoline_contract must be exactly 40 bytes");
_Static_assert(offsetof(struct elysia_trampoline_contract, alt_stack_base) == 0x00U, "alt_stack_base");
_Static_assert(offsetof(struct elysia_trampoline_contract, alt_stack_size) == 0x08U, "alt_stack_size");
_Static_assert(offsetof(struct elysia_trampoline_contract, resume_ip) == 0x10U, "resume_ip");
_Static_assert(offsetof(struct elysia_trampoline_contract, resume_sp) == 0x18U, "resume_sp");
_Static_assert(offsetof(struct elysia_trampoline_contract, min_headroom_bytes) == 0x20U, "min_headroom_bytes");
_Static_assert(sizeof(struct elysia_flight_record) == 48U,
               "struct elysia_flight_record must be exactly 48 bytes");
_Static_assert(offsetof(struct elysia_flight_record, seq) == 0x00U, "seq");
_Static_assert(offsetof(struct elysia_flight_record, fault_addr) == 0x08U, "fault_addr");
_Static_assert(offsetof(struct elysia_flight_record, fault_ip) == 0x10U, "fault_ip");
_Static_assert(offsetof(struct elysia_flight_record, fault_sp) == 0x18U, "fault_sp");
_Static_assert(offsetof(struct elysia_flight_record, timestamp_ns) == 0x20U, "timestamp_ns");
_Static_assert(offsetof(struct elysia_flight_record, restored_pages) == 0x28U, "restored_pages");
_Static_assert(offsetof(struct elysia_flight_record, fault_kind) == 0x2CU, "fault_kind");
_Static_assert(offsetof(struct elysia_flight_record, policy) == 0x2DU, "policy");
_Static_assert(offsetof(struct elysia_flight_record, disposition_code) == 0x2EU, "disposition_code");
_Static_assert(offsetof(struct elysia_flight_record, access_flags) == 0x2FU, "access_flags");
#elif defined(__cplusplus) && __cplusplus >= 201103L
static_assert(sizeof(struct elysia_trampoline_contract) == 40U,
              "struct elysia_trampoline_contract must be exactly 40 bytes");
static_assert(offsetof(struct elysia_trampoline_contract, alt_stack_base) == 0x00U, "alt_stack_base");
static_assert(offsetof(struct elysia_trampoline_contract, alt_stack_size) == 0x08U, "alt_stack_size");
static_assert(offsetof(struct elysia_trampoline_contract, resume_ip) == 0x10U, "resume_ip");
static_assert(offsetof(struct elysia_trampoline_contract, resume_sp) == 0x18U, "resume_sp");
static_assert(offsetof(struct elysia_trampoline_contract, min_headroom_bytes) == 0x20U, "min_headroom_bytes");
static_assert(sizeof(struct elysia_flight_record) == 48U,
              "struct elysia_flight_record must be exactly 48 bytes");
static_assert(offsetof(struct elysia_flight_record, seq) == 0x00U, "seq");
static_assert(offsetof(struct elysia_flight_record, fault_addr) == 0x08U, "fault_addr");
static_assert(offsetof(struct elysia_flight_record, fault_ip) == 0x10U, "fault_ip");
static_assert(offsetof(struct elysia_flight_record, fault_sp) == 0x18U, "fault_sp");
static_assert(offsetof(struct elysia_flight_record, timestamp_ns) == 0x20U, "timestamp_ns");
static_assert(offsetof(struct elysia_flight_record, restored_pages) == 0x28U, "restored_pages");
static_assert(offsetof(struct elysia_flight_record, fault_kind) == 0x2CU, "fault_kind");
static_assert(offsetof(struct elysia_flight_record, policy) == 0x2DU, "policy");
static_assert(offsetof(struct elysia_flight_record, disposition_code) == 0x2EU, "disposition_code");
static_assert(offsetof(struct elysia_flight_record, access_flags) == 0x2FU, "access_flags");
#endif

#ifdef __cplusplus
}
#endif

#endif /* ELYSIA_RECOVER_H */
