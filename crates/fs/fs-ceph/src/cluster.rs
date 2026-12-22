//! In-process CephFS/RADOS cluster and POSIX client wired over `msgr2` frames.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::CephError;
use crate::crush::{CrushMap, FailureDomain, OsdEntry};
use crate::mds::{InodeKind, MdsServer, ROOT_INODE, cap_bits};
use crate::mon::{ClusterMap, MdsMap, MonQuorum};
use crate::msgr2::{FrameTag, decode_frame, encode_frame};
use crate::osd::{ObjectId, OsdCluster};

/// Default pool ID and stripe object size for CephFS file data.
pub const DEFAULT_DATA_POOL: u32 = 1;
pub const DEFAULT_PG_COUNT: u32 = 16;
pub const DEFAULT_POOL_SIZE: usize = 3;
pub const DEFAULT_STRIPE_BYTES: usize = 4096;

/// Combined in-process `MON` quorum + `OSD` cluster + `MDS` server daemons.
#[derive(Clone, Debug)]
pub struct CephCluster {
    pub mon: MonQuorum,
    pub osds: OsdCluster,
    pub mds: MdsServer,
    pub pool_size: usize,
    pub pg_count: u32,
    pub failure_domain: FailureDomain,
    pub stripe_bytes: usize,
    pub frames_exchanged: u64,
}

impl CephCluster {
    /// Bootstrap a fresh cluster with `mon_ids` and `osd_entries`.
    pub fn bootstrap(
        fsid: [u8; 16],
        mon_ids: Vec<u32>,
        osd_entries: Vec<OsdEntry>,
        pool_size: usize,
        failure_domain: FailureDomain,
    ) -> Result<Self, CephError> {
        let osd_ids: Vec<u32> = osd_entries.iter().map(|e| e.osd_id).collect();
        let crush = CrushMap::new(1, osd_entries)?;
        let initial_map = ClusterMap {
            fsid,
            epoch: 1,
            crush,
            mds: MdsMap {
                active_mds_id: 1,
                epoch: 1,
            },
        };
        let mon = MonQuorum::new(mon_ids, initial_map)?;
        let osds = OsdCluster::new(&osd_ids, 1);
        let mds = MdsServer::new(1);
        Ok(Self {
            mon,
            osds,
            mds,
            pool_size,
            pg_count: DEFAULT_PG_COUNT,
            failure_domain,
            stripe_bytes: DEFAULT_STRIPE_BYTES,
            frames_exchanged: 0,
        })
    }

    /// Pass an RPC payload through real `msgr2` frame encode + decode + CRC32C verification.
    fn msgr2_roundtrip(
        &mut self,
        tag: FrameTag,
        front: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>, CephError> {
        let wire = encode_frame(tag, &[front, data], 0)?;
        let (frame, consumed) = decode_frame(&wire)?;
        if consumed != wire.len() || frame.tag != tag || frame.segments.len() != 2 {
            return Err(CephError::InvalidFrame);
        }
        self.frames_exchanged += 1;
        Ok(frame.segments.into_iter().nth(1).unwrap_or_default())
    }

    /// Mark an OSD down/up via strict-majority `MON` quorum commit and propagate epoch.
    pub fn set_osd_online(
        &mut self,
        osd_id: u32,
        online: bool,
        voters: &[u32],
    ) -> Result<u64, CephError> {
        let mut next = self.mon.committed_map().clone();
        next.epoch += 1;
        next.crush.epoch = next.epoch;
        next.mds.epoch = next.epoch;
        let entry = next
            .crush
            .osds
            .iter_mut()
            .find(|e| e.osd_id == osd_id)
            .ok_or(CephError::NotFound)?;
        entry.up = online;

        let leader = *voters.first().ok_or(CephError::NoQuorum)?;
        self.mon.propose(leader, next)?;
        for &voter in &voters[1..] {
            self.mon.vote(voter, self.mon.committed_map().epoch + 1)?;
        }
        let committed = self.mon.try_commit()?.clone();
        self.mds.advance_epoch(committed.epoch)?;
        for replica in self.osds.osds.values_mut() {
            if replica.osd_id == osd_id {
                replica.online = online;
            }
            if replica.online {
                replica.advance_epoch(committed.epoch)?;
            }
        }
        Ok(committed.epoch)
    }

    fn stripe_object(ino: u64, stripe_idx: u64) -> ObjectId {
        ObjectId {
            pool_id: DEFAULT_DATA_POOL,
            name: format!("{ino:x}.{stripe_idx:08x}"),
        }
    }

    /// Resolve a POSIX-like absolute path (e.g. `"/dir/file"`) to `(parent_ino, leaf_name)`.
    fn resolve_parent(&self, path: &str) -> Result<(u64, String), CephError> {
        if !path.starts_with('/') {
            return Err(CephError::InvalidArgument);
        }
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            return Err(CephError::InvalidArgument);
        }
        let mut cur = ROOT_INODE;
        for &comp in &parts[..parts.len() - 1] {
            cur = self.mds.lookup(cur, comp)?;
        }
        Ok((cur, parts[parts.len() - 1].to_string()))
    }

    /// Resolve an absolute path directly to its inode ID.
    pub fn resolve_path(&self, path: &str) -> Result<u64, CephError> {
        if path == "/" {
            return Ok(ROOT_INODE);
        }
        let (parent, leaf) = self.resolve_parent(path)?;
        self.mds.lookup(parent, &leaf)
    }
}

/// Mounted CephFS client handle performing POSIX ops through `msgr2` frames.
#[derive(Clone, Debug)]
pub struct CephClient {
    pub client_id: u64,
    pub mounted: bool,
    pub last_map_epoch: u64,
}

impl CephClient {
    #[must_use]
    pub const fn new(client_id: u64) -> Self {
        Self {
            client_id,
            mounted: false,
            last_map_epoch: 0,
        }
    }

    /// Mount the cluster by fetching the committed `ClusterMap` over `msgr2`.
    pub fn mount(&mut self, cluster: &mut CephCluster) -> Result<u64, CephError> {
        let epoch_bytes = cluster.mon.committed_map().epoch.to_le_bytes();
        let reply = cluster.msgr2_roundtrip(FrameTag::MonGetMap, b"get_map", &epoch_bytes)?;
        let epoch = u64::from_le_bytes(
            reply
                .as_slice()
                .try_into()
                .map_err(|_| CephError::InvalidFrame)?,
        );
        self.mounted = true;
        self.last_map_epoch = epoch;
        Ok(epoch)
    }

    /// Refresh client cluster map epoch from `MON`.
    pub fn refresh_map(&mut self, cluster: &mut CephCluster) -> Result<u64, CephError> {
        if !self.mounted {
            return Err(CephError::NotMounted);
        }
        self.mount(cluster)
    }

    pub fn umount(&mut self) {
        self.mounted = false;
    }

    pub fn mkdir(&mut self, cluster: &mut CephCluster, path: &str) -> Result<u64, CephError> {
        if !self.mounted {
            return Err(CephError::NotMounted);
        }
        let epoch = cluster.mon.committed_map().epoch;
        let _ = cluster.msgr2_roundtrip(FrameTag::MdsOp, b"mkdir", path.as_bytes())?;
        let (parent, leaf) = cluster.resolve_parent(path)?;
        cluster.mds.mkdir(epoch, parent, &leaf, 0o755)
    }

    pub fn create(&mut self, cluster: &mut CephCluster, path: &str) -> Result<u64, CephError> {
        if !self.mounted {
            return Err(CephError::NotMounted);
        }
        let epoch = cluster.mon.committed_map().epoch;
        let _ = cluster.msgr2_roundtrip(FrameTag::MdsOp, b"create", path.as_bytes())?;
        let (parent, leaf) = cluster.resolve_parent(path)?;
        cluster.mds.create_file(epoch, parent, &leaf, 0o644)
    }

    /// Write full file contents: acquires exclusive MDS write cap (revoking conflicting leases),
    /// stripes across CRUSH-selected PG replicas over `msgr2`, commits on strict majority,
    /// then updates MDS inode size.
    pub fn write_all(
        &mut self,
        cluster: &mut CephCluster,
        path: &str,
        data: &[u8],
    ) -> Result<usize, CephError> {
        if !self.mounted {
            return Err(CephError::NotMounted);
        }
        let epoch = cluster.mon.committed_map().epoch;
        let ino = cluster.resolve_path(path)?;
        let (_grant, revokes) = cluster.mds.acquire_cap(
            epoch,
            self.client_id,
            ino,
            cap_bits::READ | cap_bits::WRITE | cap_bits::CACHE,
        )?;
        for rev in revokes {
            let notice = rev.client_id.to_le_bytes();
            let _ = cluster.msgr2_roundtrip(FrameTag::MdsRevokeCap, &ino.to_le_bytes(), &notice)?;
        }

        let old_stripes = cluster
            .mds
            .stat(ino)?
            .size
            .div_ceil(cluster.stripe_bytes as u64);
        let new_stripes = (data.len() as u64).div_ceil(cluster.stripe_bytes as u64);

        for (idx, chunk) in data.chunks(cluster.stripe_bytes).enumerate() {
            let obj = CephCluster::stripe_object(ino, idx as u64);
            let pg = obj.pg_id(cluster.pg_count);
            let acting = cluster.mon.committed_map().crush.select_acting_set(
                pg,
                cluster.pool_size,
                cluster.failure_domain,
            )?;
            let framed = cluster.msgr2_roundtrip(FrameTag::OsdOp, obj.name.as_bytes(), chunk)?;
            cluster.osds.replicated_write(&acting, epoch, obj, framed)?;
        }

        // Remove any trailing stripes from a previously longer file.
        for idx in new_stripes..old_stripes {
            let obj = CephCluster::stripe_object(ino, idx);
            let pg = obj.pg_id(cluster.pg_count);
            let acting = cluster.mon.committed_map().crush.select_acting_set(
                pg,
                cluster.pool_size,
                cluster.failure_domain,
            )?;
            cluster.osds.replicated_delete(&acting, epoch, &obj)?;
        }

        cluster
            .mds
            .update_file_size(epoch, self.client_id, ino, data.len() as u64)?;
        self.last_map_epoch = epoch;
        Ok(data.len())
    }

    /// Read full file contents: acquires MDS read cap (downgrading competing writer),
    /// then fetches CRC32C-verified stripes over `msgr2`.
    pub fn read_all(
        &mut self,
        cluster: &mut CephCluster,
        path: &str,
    ) -> Result<Vec<u8>, CephError> {
        if !self.mounted {
            return Err(CephError::NotMounted);
        }
        let epoch = cluster.mon.committed_map().epoch;
        let ino = cluster.resolve_path(path)?;
        let meta = cluster.mds.stat(ino)?;
        if meta.kind != InodeKind::File {
            return Err(CephError::IsDirectory);
        }
        let size = meta.size as usize;
        let (_grant, revokes) =
            cluster
                .mds
                .acquire_cap(epoch, self.client_id, ino, cap_bits::READ)?;
        for rev in revokes {
            let notice = rev.client_id.to_le_bytes();
            let _ = cluster.msgr2_roundtrip(FrameTag::MdsRevokeCap, &ino.to_le_bytes(), &notice)?;
        }

        let mut out = Vec::with_capacity(size);
        let num_stripes = (size as u64).div_ceil(cluster.stripe_bytes as u64);
        for idx in 0..num_stripes {
            let obj = CephCluster::stripe_object(ino, idx);
            let pg = obj.pg_id(cluster.pg_count);
            let acting = cluster.mon.committed_map().crush.select_acting_set(
                pg,
                cluster.pool_size,
                cluster.failure_domain,
            )?;
            let raw = cluster.osds.read_object(&acting, &obj)?;
            let framed =
                cluster.msgr2_roundtrip(FrameTag::OsdOpReply, obj.name.as_bytes(), &raw)?;
            out.extend_from_slice(&framed);
        }
        out.truncate(size);
        self.last_map_epoch = epoch;
        Ok(out)
    }

    pub fn readdir(
        &self,
        cluster: &mut CephCluster,
        path: &str,
    ) -> Result<Vec<(String, u64)>, CephError> {
        if !self.mounted {
            return Err(CephError::NotMounted);
        }
        let _ = cluster.msgr2_roundtrip(FrameTag::MdsOp, b"readdir", path.as_bytes())?;
        let ino = cluster.resolve_path(path)?;
        cluster.mds.readdir(ino)
    }

    pub fn unlink(&mut self, cluster: &mut CephCluster, path: &str) -> Result<(), CephError> {
        if !self.mounted {
            return Err(CephError::NotMounted);
        }
        let epoch = cluster.mon.committed_map().epoch;
        let _ = cluster.msgr2_roundtrip(FrameTag::MdsOp, b"unlink", path.as_bytes())?;
        let (parent, leaf) = cluster.resolve_parent(path)?;
        let removed = cluster.mds.unlink(epoch, parent, &leaf)?;
        if removed.kind == InodeKind::File {
            let stripes = removed.size.div_ceil(cluster.stripe_bytes as u64);
            for idx in 0..stripes {
                let obj = CephCluster::stripe_object(removed.ino, idx);
                let pg = obj.pg_id(cluster.pg_count);
                let acting = cluster.mon.committed_map().crush.select_acting_set(
                    pg,
                    cluster.pool_size,
                    cluster.failure_domain,
                )?;
                let _ = cluster.osds.replicated_delete(&acting, epoch, &obj);
            }
        }
        Ok(())
    }
}
