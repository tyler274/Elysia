//! End-to-end Ring-3 tests exercising Wave 21/22 pure-safe crates wired via
//! `PR_ELYSIA_*` `prctl(2)` handlers (`DAB-600`, `DAB-602`, `DAB-625`, `DAB-610`).

use crate::register_test;

const PR_ELYSIA_OCI_SANDBOX_OP: u64 = 0x454c_5901;
const PR_ELYSIA_ZFS_LEASE_OP: u64 = 0x454c_5902;
const PR_ELYSIA_EAC_LOCKDOWN_OP: u64 = 0x454c_5903;
const PR_ELYSIA_VMM_NESTED_PROBE: u64 = 0x454c_5904;
const PR_ELYSIA_SECURITY_SELFTEST: u64 = 0x454c_5905;

fn prctl_call(op: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    unsafe { libc::syscall(libc::SYS_prctl, op, a1, a2, a3, a4) as i64 }
}

fn test_oci_sandbox_lifecycle() {
    assert_eq!(prctl_call(PR_ELYSIA_OCI_SANDBOX_OP, 0, 0, 0, 0), 0x0F);

    let grant_gen = prctl_call(PR_ELYSIA_OCI_SANDBOX_OP, 1, 200_000, 65_536, 1000);
    assert!(
        grant_gen >= 1,
        "expected valid SubIdGrant gen, got {grant_gen}"
    );

    // Overlapping range must fail with EEXIST.
    let dup = prctl_call(PR_ELYSIA_OCI_SANDBOX_OP, 1, 210_000, 1024, 1001);
    assert_eq!(dup, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EEXIST)
    );

    // Create Tier-0 `elysian-ns` sandbox, upgrade to `elysian-microvm`, reject downgrade.
    let slot = prctl_call(PR_ELYSIA_OCI_SANDBOX_OP, 2, 0, 1000, 0);
    assert!(slot >= 0, "failed to create sandbox: {slot}");
    assert_eq!(
        prctl_call(PR_ELYSIA_OCI_SANDBOX_OP, 3, slot as u64, 1, 0),
        1
    );
    assert_eq!(
        prctl_call(PR_ELYSIA_OCI_SANDBOX_OP, 4, slot as u64, 0, 0),
        1
    );
    let downgrade = prctl_call(PR_ELYSIA_OCI_SANDBOX_OP, 3, slot as u64, 0, 0);
    assert_eq!(downgrade, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
}
register_test!(test_oci_sandbox_lifecycle);

fn test_zfs_container_lease_auto_reap_on_exit() {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);

    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        unsafe { libc::close(fds[0]) };
        // Acquire ephemeral lease (mode=0) and persistent lease (mode=1).
        let eph = prctl_call(PR_ELYSIA_ZFS_LEASE_OP, 1, 0, 0xAAAA, 0);
        let per = prctl_call(PR_ELYSIA_ZFS_LEASE_OP, 1, 1, 0xBBBB, 0);
        assert!(eph > 0 && per > 0);
        let pair = [eph, per];
        let bytes = unsafe {
            core::slice::from_raw_parts(pair.as_ptr().cast::<u8>(), core::mem::size_of_val(&pair))
        };
        let _ = unsafe { libc::write(fds[1], bytes.as_ptr().cast(), bytes.len()) };
        unsafe { libc::close(fds[1]) };
        unsafe { libc::_exit(0) };
    }
    unsafe { libc::close(fds[1]) };
    let mut pair = [0i64; 2];
    let n = unsafe {
        libc::read(
            fds[0],
            pair.as_mut_ptr().cast(),
            core::mem::size_of_val(&pair),
        )
    };
    unsafe { libc::close(fds[0]) };
    assert_eq!(n as usize, core::mem::size_of_val(&pair));

    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);

    // Ephemeral lease must be auto-reaped (`Reaped` == 5); persistent must be `Retained` (6).
    let eph_state = prctl_call(PR_ELYSIA_ZFS_LEASE_OP, 2, pair[0] as u64, 0, 0);
    let per_state = prctl_call(PR_ELYSIA_ZFS_LEASE_OP, 2, pair[1] as u64, 0, 0);
    assert_eq!(eph_state, 5, "expected Reaped(5), got {eph_state}");
    assert_eq!(per_state, 6, "expected Retained(6), got {per_state}");
    assert!(prctl_call(PR_ELYSIA_ZFS_LEASE_OP, 3, 0, 0, 0) >= 1);
}
register_test!(test_zfs_container_lease_auto_reap_on_exit);

fn test_eac_lockdown_and_vmm_nested_and_cve_selftest() {
    assert_eq!(prctl_call(PR_ELYSIA_EAC_LOCKDOWN_OP, 3, 0, 0, 0), 1);
    assert_eq!(prctl_call(PR_ELYSIA_EAC_LOCKDOWN_OP, 1, 1, 0, 0), 1);
    assert_eq!(prctl_call(PR_ELYSIA_EAC_LOCKDOWN_OP, 0, 0, 0, 0), 1);
    // Downgrade Integrity(1) -> None(0) must fail closed with EPERM.
    assert_eq!(prctl_call(PR_ELYSIA_EAC_LOCKDOWN_OP, 1, 0, 0, 0), -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    // Unsigned kernel module load must be denied (0).
    assert_eq!(prctl_call(PR_ELYSIA_EAC_LOCKDOWN_OP, 2, 2, 0, 0), 0);

    // Nested VMM probe: VMCS12/eVMCS, ARM64 NV2, RISC-V H-ext, Hyper-V hv_sock.
    assert_eq!(prctl_call(PR_ELYSIA_VMM_NESTED_PROBE, 0, 3389, 0, 0), 0x0F);

    // CVE regression proofs (4 advisory domains -> 0x0F).
    assert_eq!(prctl_call(PR_ELYSIA_SECURITY_SELFTEST, 0, 0, 0, 0), 0x0F);
}
register_test!(test_eac_lockdown_and_vmm_nested_and_cve_selftest);
