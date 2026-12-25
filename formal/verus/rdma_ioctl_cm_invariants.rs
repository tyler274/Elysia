// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Unbounded Verus SMT proofs for DAB-197 (RDMA_VERBS_IOCTL method/attribute
// dispatch validation) and DAB-187 (/dev/infiniband/rdma_cm connection manager
// bounds, ownership isolation, and retry/private-data limits).
//
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub mod rdma_ioctl_cm_model {
    use vstd::prelude::*;

    pub spec const UVERBS_ATTR_F_MANDATORY: u16 = 1;
    pub spec const UVERBS_ATTR_F_VALID_OUTPUT: u16 = 2;
    pub spec const UVERBS_ATTR_FLAGS_MASK: u16 = 3;
    pub spec const RDMA_CM_MAX_PRIVATE_DATA: nat = 56;
    pub spec const RDMA_CM_MAX_RETRY: nat = 7;
    pub spec const MAX_CM_EVENTS: nat = 64;
    pub spec const MAX_CM_MCAST_PER_ID: nat = 16;

    // -----------------------------------------------------------------------
    // 1. RDMA_VERBS_IOCTL attribute & driver_id admission
    // -----------------------------------------------------------------------

    pub open spec fn ioctl_attr_admitted(
        driver_id: nat,
        flags: u16,
        known_attr: bool,
        has_dup: bool,
    ) -> bool {
        driver_id == 0
            && !has_dup
            && (flags & !UVERBS_ATTR_FLAGS_MASK) == 0
            && (known_attr || (flags & UVERBS_ATTR_F_MANDATORY) == 0)
    }

    pub proof fn lemma_ioctl_unknown_mandatory_denied(driver_id: nat, flags: u16, has_dup: bool)
        requires
            (flags & UVERBS_ATTR_F_MANDATORY) != 0,
        ensures
            !ioctl_attr_admitted(driver_id, flags, false, has_dup),
    {
    }

    pub proof fn lemma_ioctl_dup_or_nonzero_driver_denied(
        driver_id: nat,
        flags: u16,
        known: bool,
        has_dup: bool,
    )
        ensures
            (driver_id != 0 || has_dup) ==> !ioctl_attr_admitted(driver_id, flags, known, has_dup),
    {
    }

    /// Non-vacuous witness: known mandatory attribute and unknown optional attribute both pass;
    /// unknown mandatory attribute fails closed.
    pub proof fn lemma_ioctl_admission_witness()
        ensures
            ioctl_attr_admitted(0, 1u16, true, false),
            ioctl_attr_admitted(0, 0u16, false, false),
            !ioctl_attr_admitted(0, 1u16, false, false),
            !ioctl_attr_admitted(1, 0u16, true, false),
    {
        assert((1u16 & !3u16) == 0u16) by (bit_vector);
        assert((0u16 & !3u16) == 0u16) by (bit_vector);
        assert((1u16 & 1u16) != 0u16) by (bit_vector);
        assert((0u16 & 1u16) == 0u16) by (bit_vector);
    }

    /// Header + attribute array byte length fits in `u16` without wraparound.
    pub open spec fn ioctl_len_ok(hdr_len: nat, num_attrs: nat) -> bool {
        hdr_len >= 24 + num_attrs * 16
    }

    pub proof fn lemma_ioctl_len_strictly_covers_attrs(hdr_len: nat, num_attrs: nat, idx: nat)
        requires
            ioctl_len_ok(hdr_len, num_attrs),
            idx < num_attrs,
        ensures
            24 + (idx + 1) * 16 <= hdr_len,
    {
    }

    // -----------------------------------------------------------------------
    // 2. /dev/infiniband/rdma_cm ownership, bounds & conn-param validation
    // -----------------------------------------------------------------------

    pub open spec fn cm_owner_ok(owner_file: nat, caller_file: nat) -> bool {
        owner_file == caller_file
    }

    pub proof fn lemma_cm_cross_file_denied(owner_file: nat, caller_file: nat)
        ensures
            (caller_file != owner_file) ==> !cm_owner_ok(owner_file, caller_file),
            cm_owner_ok(owner_file, owner_file),
    {
    }

    pub open spec fn cm_conn_param_valid(
        private_data_len: nat,
        retry_count: nat,
        rnr_retry_count: nat,
    ) -> bool {
        private_data_len <= RDMA_CM_MAX_PRIVATE_DATA
            && retry_count <= RDMA_CM_MAX_RETRY
            && rnr_retry_count <= RDMA_CM_MAX_RETRY
    }

    pub proof fn lemma_cm_conn_param_bounds()
        ensures
            cm_conn_param_valid(56, 7, 7),
            !cm_conn_param_valid(57, 7, 7),
            !cm_conn_param_valid(0, 8, 0),
            !cm_conn_param_valid(0, 0, 8),
    {
    }

    pub open spec fn cm_queue_push_ok(len: nat, limit: nat) -> bool {
        len < limit
    }

    pub proof fn lemma_cm_event_queue_bounded(len: nat)
        requires
            cm_queue_push_ok(len, MAX_CM_EVENTS),
        ensures
            len + 1 <= MAX_CM_EVENTS,
    {
    }

    pub proof fn lemma_cm_mcast_bounded(len: nat)
        requires
            cm_queue_push_ok(len, MAX_CM_MCAST_PER_ID),
        ensures
            len + 1 <= MAX_CM_MCAST_PER_ID,
    {
    }
}

} // verus!
