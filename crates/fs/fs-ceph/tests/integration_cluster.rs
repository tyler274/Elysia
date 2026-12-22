use fs_ceph::CephError;
use fs_ceph::cluster::{CephClient, CephCluster};
use fs_ceph::crush::{FailureDomain, OsdEntry};
use fs_ceph::mds::cap_bits;

fn make_cluster() -> CephCluster {
    let osds = vec![
        OsdEntry {
            osd_id: 0,
            host_id: 10,
            rack_id: 1,
            weight: 100,
            up: true,
            in_cluster: true,
        },
        OsdEntry {
            osd_id: 1,
            host_id: 10,
            rack_id: 1,
            weight: 100,
            up: true,
            in_cluster: true,
        },
        OsdEntry {
            osd_id: 2,
            host_id: 20,
            rack_id: 1,
            weight: 100,
            up: true,
            in_cluster: true,
        },
        OsdEntry {
            osd_id: 3,
            host_id: 30,
            rack_id: 2,
            weight: 100,
            up: true,
            in_cluster: true,
        },
    ];
    CephCluster::bootstrap([0xCE; 16], vec![1, 2, 3], osds, 3, FailureDomain::Host)
        .expect("bootstrap 3-MON 4-OSD cluster")
}

#[test]
fn multinode_cephfs_msgr2_quorum_caps_and_recovery() {
    let mut cluster = make_cluster();
    cluster.stripe_bytes = 256; // Force multi-stripe placement across distinct PGs/hosts.

    let mut client_a = CephClient::new(101);
    let mut client_b = CephClient::new(202);
    assert_eq!(client_a.mount(&mut cluster), Ok(1));
    assert_eq!(client_b.mount(&mut cluster), Ok(1));

    // POSIX tree ops.
    let dir_ino = client_a.mkdir(&mut cluster, "/models").expect("mkdir");
    assert!(dir_ino > 1);
    let file_ino = client_a
        .create(&mut cluster, "/models/weights.bin")
        .expect("create");
    assert!(file_ino > dir_ino);

    // Multi-stripe write by client A (1,100 bytes -> 5 stripes across CRUSH host-separated OSDs).
    let payload_v1: Vec<u8> = (0..1100).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
    assert_eq!(
        client_a.write_all(&mut cluster, "/models/weights.bin", &payload_v1),
        Ok(payload_v1.len())
    );
    assert!(cluster.mds.client_has_cap(101, file_ino, cap_bits::WRITE));
    assert!(cluster.frames_exchanged >= 8);

    // Client B reads: verifies byte-exact data and downgrades client A's WRITE cap to READ.
    let read_b = client_b
        .read_all(&mut cluster, "/models/weights.bin")
        .expect("client B read");
    assert_eq!(read_b, payload_v1);
    assert!(!cluster.mds.client_has_cap(101, file_ino, cap_bits::WRITE));
    assert!(cluster.mds.client_has_cap(101, file_ino, cap_bits::READ));
    assert!(cluster.mds.client_has_cap(202, file_ino, cap_bits::READ));

    // Mark OSD 3 down through MON quorum (epoch 1 -> 2, 2/3 majority voters [1, 2]).
    assert_eq!(cluster.set_osd_online(3, false, &[1, 2]), Ok(2));
    assert_eq!(client_b.refresh_map(&mut cluster), Ok(2));

    // Client B overwrites with shorter payload (300 bytes -> 2 stripes), revoking client A's cap.
    let payload_v2: Vec<u8> = (0..300).map(|i| ((i * 13 + 0x5A) & 0xFF) as u8).collect();
    assert_eq!(
        client_b.write_all(&mut cluster, "/models/weights.bin", &payload_v2),
        Ok(payload_v2.len())
    );
    assert!(!cluster.mds.client_has_cap(101, file_ino, cap_bits::READ));
    assert!(cluster.mds.client_has_cap(202, file_ino, cap_bits::WRITE));
    assert!(cluster.mds.revoke_history().len() >= 2);

    // Client A re-reads updated content cleanly despite OSD 3 being offline.
    assert_eq!(client_a.refresh_map(&mut cluster), Ok(2));
    assert_eq!(
        client_a.read_all(&mut cluster, "/models/weights.bin"),
        Ok(payload_v2.clone())
    );

    // Bring OSD 3 back online via MON quorum (epoch 2 -> 3) and recover it from OSD 2.
    assert_eq!(cluster.set_osd_online(3, true, &[2, 3]), Ok(3));
    let recovered = cluster.osds.recover_osd(3, 2).expect("recover osd 3");
    assert!(recovered > 0);

    // readdir + non-empty rmdir rejection + unlink + empty rmdir.
    let entries = client_a.readdir(&mut cluster, "/models").expect("readdir");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, "weights.bin");
    assert_eq!(
        client_a.unlink(&mut cluster, "/models"),
        Err(CephError::DirectoryNotEmpty)
    );
    assert_eq!(client_a.unlink(&mut cluster, "/models/weights.bin"), Ok(()));
    assert_eq!(client_a.unlink(&mut cluster, "/models"), Ok(()));
    assert!(
        client_a
            .readdir(&mut cluster, "/")
            .expect("root readdir")
            .is_empty()
    );

    client_a.umount();
    assert_eq!(
        client_a.read_all(&mut cluster, "/missing"),
        Err(CephError::NotMounted)
    );
}
