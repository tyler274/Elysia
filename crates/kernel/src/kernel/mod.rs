pub mod bpf;
#[forbid(unsafe_code)]
pub mod cpu_hotplug;
pub mod cpu_id;
pub mod getcpu;
pub mod hostname;
pub mod kmsg;
pub mod kpipe;
pub mod memguard;
pub mod perf;
pub mod power;
pub mod rand;
pub mod resilience_wire;
pub mod security_wire;
pub mod sysinfo;
pub mod uname;

#[cfg(test)]
mod resilience_wire_tests {
    #[cfg_attr(target_os = "none", elysia_macros::ktest)]
    #[cfg_attr(not(target_os = "none"), test)]
    fn resilience_wire_self_check_and_status() {
        super::resilience_wire::verify_self_check_and_status();
    }
}
