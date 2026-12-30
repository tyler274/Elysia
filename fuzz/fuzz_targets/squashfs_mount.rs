#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    elysia_fuzz::squashfs_mount(data);
});
