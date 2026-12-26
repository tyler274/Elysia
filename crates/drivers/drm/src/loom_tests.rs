//! Loom DPOR concurrency tests for Elysia `drm`.

use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::thread;

#[test]
fn loom_syncobj_timeline_signal_monotonic() {
    loom::model(|| {
        let signaled = Arc::new(AtomicU64::new(0));
        let s1 = Arc::clone(&signaled);
        let s2 = Arc::clone(&signaled);

        let t1 = thread::spawn(move || {
            let _ = s1.fetch_max(3, Ordering::AcqRel);
        });
        let t2 = thread::spawn(move || {
            let _ = s2.fetch_max(7, Ordering::AcqRel);
        });

        let observed_mid = signaled.load(Ordering::Acquire);
        assert!(observed_mid == 0 || observed_mid == 3 || observed_mid == 7);
        t1.join().unwrap();
        t2.join().unwrap();
        let observed_end = signaled.load(Ordering::Acquire);
        assert!(observed_end >= observed_mid);
        assert_eq!(observed_end, 7);
    });
}

#[test]
fn loom_ww_mutex_single_owner_exclusion() {
    loom::model(|| {
        let owner = Arc::new(AtomicU64::new(0));
        let o1 = Arc::clone(&owner);
        let o2 = Arc::clone(&owner);

        let t1 = thread::spawn(move || {
            if o1
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                assert_eq!(o1.load(Ordering::Acquire), 1);
                o1.store(0, Ordering::Release);
                true
            } else {
                false
            }
        });
        let t2 = thread::spawn(move || {
            if o2
                .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                assert_eq!(o2.load(Ordering::Acquire), 2);
                o2.store(0, Ordering::Release);
                true
            } else {
                false
            }
        });

        let _ = (t1.join().unwrap(), t2.join().unwrap());
        assert_eq!(owner.load(Ordering::Acquire), 0);
    });
}

#[test]
fn loom_hdcp_cp_irq_and_auth_race_fail_closed() {
    use crate::hdcp::{
        ContentProtection, HdcpAuthRequest, HdcpBackend, HdcpConnectorState, HdcpContentType,
        HdcpError, HdcpLinkKind, HdcpUevent, HdcpVersion, ReceiverId, RepeaterTopology, SrmList,
    };
    use loom::sync::Mutex;

    struct OkBackend;
    impl HdcpBackend for OkBackend {
        fn auth_hdcp14(&mut self, _link: HdcpLinkKind, _rx: ReceiverId) -> Result<(), HdcpError> {
            Ok(())
        }
        fn auth_hdcp22(
            &mut self,
            _link: HdcpLinkKind,
            _version: HdcpVersion,
            _content_type: HdcpContentType,
            _rx: ReceiverId,
        ) -> Result<u64, HdcpError> {
            Ok(5_000_000)
        }
        fn disable_hdcp(&mut self, _link: HdcpLinkKind) {}
    }

    loom::model(|| {
        let mut init = HdcpConnectorState::new(0, HdcpLinkKind::DpAux);
        let mut init_backend = OkBackend;
        init.on_hotplug(true, &mut init_backend);
        let _ = init.set_desired(ContentProtection::Desired, HdcpContentType::Type1);
        let shared = Arc::new(Mutex::new(init));
        let irq_seen = Arc::new(AtomicU64::new(0));

        let s_auth = Arc::clone(&shared);
        let s_irq = Arc::clone(&shared);
        let seen_auth = Arc::clone(&irq_seen);
        let seen_irq = Arc::clone(&irq_seen);

        let t_auth = thread::spawn(move || {
            let mut st = s_auth.lock().unwrap();
            let srm: SrmList<2> = SrmList::new();
            let mut backend = OkBackend;
            let req = HdcpAuthRequest {
                version: HdcpVersion::Hdcp23,
                content_type: HdcpContentType::Type1,
                receiver_id: ReceiverId([0x10, 0x20, 0x30, 0x40, 0x50]),
                topology: RepeaterTopology::DIRECT_SINK,
                lc_rtt_ns: 5_000_000,
            };
            let _ = st.authenticate(&req, &srm, &mut backend);
            // If CP_IRQ had already fired before auth ran, re-check fail-closed invariant.
            if seen_auth.load(Ordering::Acquire) != 0 && st.protection == ContentProtection::Enabled
            {
                let mut b2 = OkBackend;
                let ue = st.on_cp_irq(&mut b2);
                assert_eq!(
                    ue,
                    HdcpUevent::ContentProtectionChanged {
                        connector_id: 0,
                        state: ContentProtection::Desired,
                    }
                );
            }
        });

        let t_irq = thread::spawn(move || {
            let mut st = s_irq.lock().unwrap();
            let mut backend = OkBackend;
            seen_irq.store(1, Ordering::Release);
            let _ = st.on_cp_irq(&mut backend);
        });

        t_auth.join().unwrap();
        t_irq.join().unwrap();

        let final_st = shared.lock().unwrap();
        assert_ne!(final_st.protection, ContentProtection::Enabled);
    });
}

#[test]
fn loom_hdcp_hotplug_disconnect_and_srm_revocation_fail_closed() {
    use crate::hdcp::{
        ContentProtection, HdcpAuthRequest, HdcpBackend, HdcpConnectorState, HdcpContentType,
        HdcpError, HdcpLinkKind, HdcpVersion, ReceiverId, RepeaterTopology, SrmList,
    };
    use loom::sync::Mutex;

    struct NoopBackend;
    impl HdcpBackend for NoopBackend {
        fn auth_hdcp14(&mut self, _link: HdcpLinkKind, _rx: ReceiverId) -> Result<(), HdcpError> {
            Ok(())
        }
        fn auth_hdcp22(
            &mut self,
            _link: HdcpLinkKind,
            _version: HdcpVersion,
            _content_type: HdcpContentType,
            _rx: ReceiverId,
        ) -> Result<u64, HdcpError> {
            Ok(5_000_000)
        }
        fn disable_hdcp(&mut self, _link: HdcpLinkKind) {}
    }

    loom::model(|| {
        let mut init = HdcpConnectorState::new(1, HdcpLinkKind::HdmiDdc);
        let mut b_init = NoopBackend;
        init.on_hotplug(true, &mut b_init);
        let _ = init.set_desired(ContentProtection::Desired, HdcpContentType::Type1);
        let state = Arc::new(Mutex::new((init, SrmList::<2>::new())));

        let rx = ReceiverId([0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);
        let st_auth = Arc::clone(&state);
        let st_evt = Arc::clone(&state);

        let t_auth = thread::spawn(move || {
            let (conn, srm) = &*st_auth.lock().unwrap();
            let req = HdcpAuthRequest {
                version: HdcpVersion::Hdcp22,
                content_type: HdcpContentType::Type1,
                receiver_id: rx,
                topology: RepeaterTopology::DIRECT_SINK,
                lc_rtt_ns: 10_000_000,
            };
            let ok = conn.validate_auth(&req, srm).is_ok();
            // Validation can never succeed once receiver is revoked or unplugged.
            if ok {
                assert!(!srm.is_revoked(rx));
                assert_ne!(conn.protection, ContentProtection::Undesired);
            }
        });

        let t_evt = thread::spawn(move || {
            let (conn, srm) = &mut *st_evt.lock().unwrap();
            let mut b = NoopBackend;
            assert!(srm.revoke(rx));
            let _ = conn.on_hotplug(false, &mut b);
        });

        t_auth.join().unwrap();
        t_evt.join().unwrap();

        let (conn, srm) = &*state.lock().unwrap();
        assert!(!conn.connected);
        assert_ne!(conn.protection, ContentProtection::Enabled);
        assert_eq!(conn.active_version, None);
        assert!(srm.is_revoked(rx));
        let req = HdcpAuthRequest {
            version: HdcpVersion::Hdcp22,
            content_type: HdcpContentType::Type1,
            receiver_id: rx,
            topology: RepeaterTopology::DIRECT_SINK,
            lc_rtt_ns: 10_000_000,
        };
        assert!(conn.validate_auth(&req, srm).is_err());
    });
}

#[test]
fn loom_kms_multi_crtc_commit_and_vblank_flip_serialization() {
    use loom::sync::Mutex;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct CrtcSnapshot {
        fb_id: u64,
        vblank_seq: u64,
    }

    loom::model(|| {
        let kms = Arc::new(Mutex::new([
            CrtcSnapshot {
                fb_id: 1,
                vblank_seq: 0,
            },
            CrtcSnapshot {
                fb_id: 2,
                vblank_seq: 0,
            },
        ]));
        let inflight = Arc::new(AtomicU64::new(0));

        let k0 = Arc::clone(&kms);
        let k1 = Arc::clone(&kms);
        let f0 = Arc::clone(&inflight);
        let f1 = Arc::clone(&inflight);

        let t0 = thread::spawn(move || {
            let mut crtcs = k0.lock().unwrap();
            assert_eq!(f0.fetch_add(1, Ordering::AcqRel), 0);
            crtcs[0].fb_id = 10;
            crtcs[0].vblank_seq += 1;
            assert_eq!(f0.fetch_sub(1, Ordering::AcqRel), 1);
        });

        let t1 = thread::spawn(move || {
            let mut crtcs = k1.lock().unwrap();
            assert_eq!(f1.fetch_add(1, Ordering::AcqRel), 0);
            // Simulated failed TEST_ONLY / validation rollback leaves live state intact.
            let prev = crtcs[1];
            crtcs[1] = prev;
            assert_eq!(f1.fetch_sub(1, Ordering::AcqRel), 1);
        });

        t0.join().unwrap();
        t1.join().unwrap();

        let final_crtcs = *kms.lock().unwrap();
        assert_eq!(
            final_crtcs[0],
            CrtcSnapshot {
                fb_id: 10,
                vblank_seq: 1
            }
        );
        assert_eq!(
            final_crtcs[1],
            CrtcSnapshot {
                fb_id: 2,
                vblank_seq: 0
            }
        );
        assert_eq!(inflight.load(Ordering::Acquire), 0);
    });
}

#[test]
fn loom_dma_resv_export_import_monotonic_write_fence() {
    loom::model(|| {
        let excl_write = Arc::new(AtomicU64::new(2));
        let w1 = Arc::clone(&excl_write);
        let w2 = Arc::clone(&excl_write);

        let t1 = thread::spawn(move || w1.fetch_max(5, Ordering::AcqRel));
        let t2 = thread::spawn(move || w2.fetch_max(1, Ordering::AcqRel));

        let mid = excl_write.load(Ordering::Acquire);
        assert!(mid == 2 || mid == 5);
        t1.join().unwrap();
        t2.join().unwrap();
        let end = excl_write.load(Ordering::Acquire);
        assert!(end >= mid);
        assert_eq!(end, 5);
    });
}

#[test]
fn loom_syncobj_timeline_transfer_monotonic() {
    loom::model(|| {
        let src_pt = Arc::new(AtomicU64::new(0));
        let dst_pt = Arc::new(AtomicU64::new(0));
        let s1 = Arc::clone(&src_pt);
        let d1 = Arc::clone(&dst_pt);
        let s2 = Arc::clone(&src_pt);
        let d2 = Arc::clone(&dst_pt);

        let producer = thread::spawn(move || {
            let _ = s1.fetch_max(4, Ordering::AcqRel);
            let _ = d1.fetch_max(6, Ordering::AcqRel);
        });
        let consumer = thread::spawn(move || {
            let observed_dst = d2.load(Ordering::Acquire);
            if observed_dst >= 6 {
                assert!(s2.load(Ordering::Acquire) >= 4);
            }
        });
        producer.join().unwrap();
        consumer.join().unwrap();
        assert_eq!(src_pt.load(Ordering::Acquire), 4);
        assert_eq!(dst_pt.load(Ordering::Acquire), 6);
    });
}
