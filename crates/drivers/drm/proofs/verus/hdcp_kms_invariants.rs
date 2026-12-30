use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

pub spec const CP_UNDESIRED: int = 0;
pub spec const CP_DESIRED: int = 1;
pub spec const CP_ENABLED: int = 2;

pub spec const CT_TYPE0: int = 0;
pub spec const CT_TYPE1: int = 1;

pub spec const HDCP_V14: int = 1;
pub spec const HDCP_V22: int = 2;
pub spec const HDCP_V23: int = 3;

pub spec const HDCP_LC_MAX_RTT_NS: nat = 20_000_000;
pub spec const HDCP_MAX_REPEATER_DEPTH: nat = 4;
pub spec const HDCP_MAX_REPEATER_DEVICES: nat = 31;
pub spec const NV_MAX_SRM_CHUNK_IDS: nat = 32;

pub open spec fn version_satisfies(ver: int, ctype: int) -> bool {
    ctype == CT_TYPE0 || (ver == HDCP_V22 || ver == HDCP_V23)
}

pub open spec fn srm_contains(srm: Seq<nat>, rx: nat) -> bool {
    exists|i: int| 0 <= i < srm.len() && srm[i] == rx
}

pub open spec fn topology_valid(depth: nat, devs: nat, cascade_exc: bool, devs_exc: bool) -> bool {
    !cascade_exc
        && !devs_exc
        && depth <= HDCP_MAX_REPEATER_DEPTH
        && devs <= HDCP_MAX_REPEATER_DEVICES
}

// Models `drm::hdcp::HdcpConnectorState` with arbitrary-length `srm: Seq<nat>`.
tokenized_state_machine! {
    hdcp_state_model {
        fields {
            #[sharding(variable)]
            pub connected: bool,
            #[sharding(variable)]
            pub protection: int,
            #[sharding(variable)]
            pub content_type: int,
            #[sharding(variable)]
            pub active_version: int,
            #[sharding(variable)]
            pub active_rx: nat,
            #[sharding(variable)]
            pub active_lc_rtt_ns: nat,
            #[sharding(variable)]
            pub active_depth: nat,
            #[sharding(variable)]
            pub active_devices: nat,
            #[sharding(variable)]
            pub srm: Seq<nat>,
            #[sharding(variable)]
            pub uevent_emitted: bool,
        }

        init! {
            initialize() {
                init connected = false;
                init protection = CP_UNDESIRED;
                init content_type = CT_TYPE0;
                init active_version = 0;
                init active_rx = 0;
                init active_lc_rtt_ns = 0;
                init active_depth = 0;
                init active_devices = 0;
                init srm = Seq::empty();
                init uevent_emitted = false;
            }
        }

        transition! {
            hotplug_connect() {
                update connected = true;
            }
        }

        transition! {
            hotplug_disconnect() {
                let was_enabled = pre.protection == CP_ENABLED;
                update connected = false;
                update protection = if was_enabled { CP_UNDESIRED } else { pre.protection };
                update active_version = 0;
                update active_lc_rtt_ns = 0;
                update uevent_emitted = was_enabled;
            }
        }

        transition! {
            set_desired(ctype: int) {
                require(pre.connected);
                require(ctype == CT_TYPE0 || ctype == CT_TYPE1);
                update protection = CP_DESIRED;
                update content_type = ctype;
                update active_version = 0;
                update active_lc_rtt_ns = 0;
            }
        }

        transition! {
            revoke_rx(rx: nat) {
                update srm = pre.srm.push(rx);
                // Fail-closed: if the currently enabled receiver is revoked, drop to Desired.
                update protection = if pre.protection == CP_ENABLED && pre.active_rx == rx {
                    CP_DESIRED
                } else {
                    pre.protection
                };
                update active_version = if pre.protection == CP_ENABLED && pre.active_rx == rx {
                    0
                } else {
                    pre.active_version
                };
                update uevent_emitted = (pre.protection == CP_ENABLED && pre.active_rx == rx);
            }
        }

        transition! {
            authenticate_ok(
                ver: int,
                rx: nat,
                lc_rtt_ns: nat,
                depth: nat,
                devs: nat,
                cascade_exc: bool,
                devs_exc: bool,
            ) {
                require(pre.connected);
                require(pre.protection == CP_DESIRED);
                require(ver == HDCP_V14 || ver == HDCP_V22 || ver == HDCP_V23);
                require(version_satisfies(ver, pre.content_type));
                require(!srm_contains(pre.srm, rx));
                require(topology_valid(depth, devs, cascade_exc, devs_exc));
                require(ver == HDCP_V14 || lc_rtt_ns <= HDCP_LC_MAX_RTT_NS);
                update protection = CP_ENABLED;
                update active_version = ver;
                update active_rx = rx;
                update active_lc_rtt_ns = if ver == HDCP_V14 { 0 } else { lc_rtt_ns };
                update active_depth = depth;
                update active_devices = devs;
                update uevent_emitted = true;
            }
        }

        transition! {
            cp_irq_teardown() {
                let was_enabled = pre.protection == CP_ENABLED;
                update protection = if was_enabled { CP_DESIRED } else { pre.protection };
                update active_version = if was_enabled { 0 } else { pre.active_version };
                update active_lc_rtt_ns = if was_enabled { 0 } else { pre.active_lc_rtt_ns };
                update uevent_emitted = was_enabled;
            }
        }

        #[invariant]
        pub fn inv_valid_enums(&self) -> bool {
            (self.protection == CP_UNDESIRED
                || self.protection == CP_DESIRED
                || self.protection == CP_ENABLED)
                && (self.content_type == CT_TYPE0 || self.content_type == CT_TYPE1)
        }

        #[invariant]
        pub fn inv_disconnected_never_enabled(&self) -> bool {
            !self.connected ==> (self.protection != CP_ENABLED && self.active_version == 0)
        }

        #[invariant]
        pub fn inv_enabled_security(&self) -> bool {
            self.protection == CP_ENABLED ==> (
                self.connected
                    && (self.active_version == HDCP_V14
                        || self.active_version == HDCP_V22
                        || self.active_version == HDCP_V23)
                    && version_satisfies(self.active_version, self.content_type)
                    && !srm_contains(self.srm, self.active_rx)
                    && self.active_lc_rtt_ns <= HDCP_LC_MAX_RTT_NS
                    && self.active_depth <= HDCP_MAX_REPEATER_DEPTH
                    && self.active_devices <= HDCP_MAX_REPEATER_DEVICES
            )
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self) {}

        #[inductive(hotplug_connect)]
        fn hotplug_connect_inductive(pre: Self, post: Self) {}

        #[inductive(hotplug_disconnect)]
        fn hotplug_disconnect_inductive(pre: Self, post: Self) {}

        #[inductive(set_desired)]
        fn set_desired_inductive(pre: Self, post: Self, ctype: int) {}

        #[inductive(revoke_rx)]
        fn revoke_rx_inductive(pre: Self, post: Self, rx: nat) {
            if post.protection == CP_ENABLED {
                assert(pre.protection == CP_ENABLED);
                assert(pre.active_rx != rx);
                assert(!srm_contains(post.srm, post.active_rx)) by {
                    if srm_contains(post.srm, post.active_rx) {
                        let i = choose|i: int| 0 <= i < post.srm.len() && post.srm[i] == post.active_rx;
                        if i < pre.srm.len() {
                            assert(pre.srm[i] == pre.active_rx);
                        } else {
                            assert(post.srm[i] == rx);
                        }
                    }
                }
            }
        }

        #[inductive(authenticate_ok)]
        fn authenticate_ok_inductive(
            pre: Self,
            post: Self,
            ver: int,
            rx: nat,
            lc_rtt_ns: nat,
            depth: nat,
            devs: nat,
            cascade_exc: bool,
            devs_exc: bool,
        ) {}

        #[inductive(cp_irq_teardown)]
        fn cp_irq_teardown_inductive(pre: Self, post: Self) {}
    }
}

// Models `elysia_nv_shim::hdcp_gsp::NvHdcpGspBridge<N>` for arbitrary `N >= 1`.
tokenized_state_machine! {
    nv_hdcp_gsp_model {
        fields {
            #[sharding(constant)]
            pub ring_cap: nat,
            #[sharding(variable)]
            pub ring_count: nat,
            #[sharding(variable)]
            pub active_version: int, // 0 = None, 1 = V14, 2 = V22, 3 = V23
            #[sharding(variable)]
            pub active_type: int,
            #[sharding(variable)]
            pub last_srm_count: nat,
        }

        init! {
            initialize(cap: nat) {
                require(cap >= 1);
                init ring_cap = cap;
                init ring_count = 0;
                init active_version = 0;
                init active_type = CT_TYPE0;
                init last_srm_count = 0;
            }
        }

        transition! {
            submit_auth(ver: int, ctype: int) {
                require(pre.ring_count < pre.ring_cap);
                require(ver == HDCP_V14 || ver == HDCP_V22 || ver == HDCP_V23);
                require(ctype == CT_TYPE0 || ctype == CT_TYPE1);
                require(!(ctype == CT_TYPE1 && ver == HDCP_V14));
                update ring_count = pre.ring_count + 1;
                update active_version = ver;
                update active_type = ctype;
            }
        }

        transition! {
            submit_srm(count: nat) {
                require(pre.ring_count < pre.ring_cap);
                require(count <= NV_MAX_SRM_CHUNK_IDS);
                update ring_count = pre.ring_count + 1;
                update last_srm_count = count;
            }
        }

        transition! {
            submit_disable() {
                require(pre.ring_count < pre.ring_cap);
                update ring_count = pre.ring_count + 1;
                update active_version = 0;
                update active_type = CT_TYPE0;
            }
        }

        transition! {
            complete_rpc(rpc_result: nat) {
                require(pre.ring_count > 0);
                update ring_count = (pre.ring_count - 1) as nat;
                update active_version = if rpc_result != 0 { 0 } else { pre.active_version };
                update active_type = if rpc_result != 0 { CT_TYPE0 } else { pre.active_type };
            }
        }

        #[invariant]
        pub fn inv_gsp_hdcp(&self) -> bool {
            self.ring_cap >= 1
                && self.ring_count <= self.ring_cap
                && self.last_srm_count <= NV_MAX_SRM_CHUNK_IDS
                && (self.active_type == CT_TYPE0 || self.active_type == CT_TYPE1)
                && (self.active_version == 0
                    || self.active_version == HDCP_V14
                    || self.active_version == HDCP_V22
                    || self.active_version == HDCP_V23)
                && !(self.active_type == CT_TYPE1 && self.active_version == HDCP_V14)
                && (self.active_version == 0 ==> self.active_type == CT_TYPE0)
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self, cap: nat) {}

        #[inductive(submit_auth)]
        fn submit_auth_inductive(pre: Self, post: Self, ver: int, ctype: int) {}

        #[inductive(submit_srm)]
        fn submit_srm_inductive(pre: Self, post: Self, count: nat) {}

        #[inductive(submit_disable)]
        fn submit_disable_inductive(pre: Self, post: Self) {}

        #[inductive(complete_rpc)]
        fn complete_rpc_inductive(pre: Self, post: Self, rpc_result: nat) {}
    }
}

// Models Multi-CRTC Atomic KMS exclusivity, rollback on failed/TEST_ONLY commit,
// and isolated hotplug disconnect for arbitrary `crtcs >= 1`, `connectors >= 1`.
tokenized_state_machine! {
    atomic_kms_model {
        fields {
            #[sharding(constant)]
            pub num_crtcs: nat,
            #[sharding(constant)]
            pub num_conns: nat,
            // `conn_owner[k] == -1` if unbound, else owning CRTC index in `0..num_crtcs`.
            #[sharding(variable)]
            pub conn_owner: Seq<int>,
            // `crtc_conn[c] == -1` if disabled, else bound connector index in `0..num_conns`.
            #[sharding(variable)]
            pub crtc_conn: Seq<int>,
            // `conn_connected[k]` physical hotplug status.
            #[sharding(variable)]
            pub conn_connected: Seq<bool>,
        }

        init! {
            initialize(c: nat, k: nat) {
                require(c >= 1 && k >= 1);
                init num_crtcs = c;
                init num_conns = k;
                init conn_owner = Seq::new(k, |_i: int| -1int);
                init crtc_conn = Seq::new(c, |_i: int| -1int);
                init conn_connected = Seq::new(k, |_i: int| false);
            }
        }

        transition! {
            connect(k: nat) {
                require(k < pre.num_conns);
                update conn_connected = pre.conn_connected.update(k as int, true);
            }
        }

        transition! {
            atomic_bind(c: nat, k: nat, test_only: bool, ok: bool) {
                require(c < pre.num_crtcs && k < pre.num_conns);
                require(pre.conn_connected[k as int]);
                require(pre.crtc_conn[c as int] == -1);
                require(pre.conn_owner[k as int] == -1);
                // TEST_ONLY and failed commits roll back with zero state mutation.
                let commit = !test_only && ok;
                update crtc_conn = if commit {
                    pre.crtc_conn.update(c as int, k as int)
                } else {
                    pre.crtc_conn
                };
                update conn_owner = if commit {
                    pre.conn_owner.update(k as int, c as int)
                } else {
                    pre.conn_owner
                };
            }
        }

        transition! {
            hotplug_disconnect(k: nat) {
                require(k < pre.num_conns);
                let owner = pre.conn_owner[k as int];
                update conn_connected = pre.conn_connected.update(k as int, false);
                update conn_owner = pre.conn_owner.update(k as int, -1);
                update crtc_conn = if owner >= 0 {
                    pre.crtc_conn.update(owner, -1)
                } else {
                    pre.crtc_conn
                };
            }
        }

        #[invariant]
        pub fn inv_lengths(&self) -> bool {
            self.num_crtcs >= 1
                && self.num_conns >= 1
                && self.conn_owner.len() == self.num_conns
                && self.crtc_conn.len() == self.num_crtcs
                && self.conn_connected.len() == self.num_conns
        }

        #[invariant]
        pub fn inv_bijection_and_connected(&self) -> bool {
            (forall|c: int| 0 <= c < self.num_crtcs ==> (
                self.crtc_conn[c] == -1
                    || (0 <= self.crtc_conn[c] < self.num_conns
                        && self.conn_owner[self.crtc_conn[c]] == c
                        && self.conn_connected[self.crtc_conn[c]])
            ))
            && (forall|k: int| 0 <= k < self.num_conns ==> (
                self.conn_owner[k] == -1
                    || (0 <= self.conn_owner[k] < self.num_crtcs
                        && self.crtc_conn[self.conn_owner[k]] == k
                        && self.conn_connected[k])
            ))
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self, c: nat, k: nat) {}

        #[inductive(connect)]
        fn connect_inductive(pre: Self, post: Self, k: nat) {}

        #[inductive(atomic_bind)]
        fn atomic_bind_inductive(pre: Self, post: Self, c: nat, k: nat, test_only: bool, ok: bool) {}

        #[inductive(hotplug_disconnect)]
        fn hotplug_disconnect_inductive(pre: Self, post: Self, k: nat) {}
    }
}

/// Proves HDCP Type-1 downgrade prevention, SRM revocation, LC RTT, and repeater bounds.
pub proof fn theorem_hdcp_enabled_implies_all_guards(s: hdcp_state_model::State)
    requires
        s.invariant(),
        s.protection == CP_ENABLED,
    ensures
        s.connected,
        s.content_type == CT_TYPE1 ==> (s.active_version == HDCP_V22 || s.active_version == HDCP_V23),
        !srm_contains(s.srm, s.active_rx),
        s.active_lc_rtt_ns <= HDCP_LC_MAX_RTT_NS,
        s.active_depth <= HDCP_MAX_REPEATER_DEPTH,
        s.active_devices <= HDCP_MAX_REPEATER_DEVICES,
{
}

/// Proves GSP-RM HDCP bridge never activates Type 1 over HDCP 1.4 and keeps ring/SRM bounded.
pub proof fn theorem_gsp_hdcp_no_downgrade_and_bounded(s: nv_hdcp_gsp_model::State)
    requires
        s.invariant(),
    ensures
        !(s.active_type == CT_TYPE1 && s.active_version == HDCP_V14),
        s.ring_count <= s.ring_cap,
        s.last_srm_count <= NV_MAX_SRM_CHUNK_IDS,
{
}

/// Proves Multi-CRTC connector exclusivity: no two distinct CRTCs can ever share a connector.
pub proof fn theorem_kms_crtc_connector_exclusivity(
    s: atomic_kms_model::State,
    c1: int,
    c2: int,
)
    requires
        s.invariant(),
        0 <= c1 < s.num_crtcs,
        0 <= c2 < s.num_crtcs,
        s.crtc_conn[c1] != -1,
        s.crtc_conn[c1] == s.crtc_conn[c2],
    ensures
        c1 == c2,
{
}

} // verus!
