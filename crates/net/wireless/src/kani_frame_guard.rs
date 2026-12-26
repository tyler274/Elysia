//! Zero-`kani::assume` bounded proofs for `frame_guard`.

use crate::frame_guard::{
    WIFI7_6GHZ_MAX_FREQ_MHZ, WIFI7_6GHZ_MIN_FREQ_MHZ, WIFI7_MAX_FRAME_BYTES, WIFI7_MAX_MLO_LINKS,
    validate_wifi7_6ghz_mlo_frame,
};

#[kani::proof]
fn kani_wifi7_6ghz_mlo_frame_bounds() {
    let links: u8 = kani::any();
    let freq: u16 = kani::any();
    let hdr: usize = kani::any();
    let payload: usize = kani::any();
    let buf: usize = kani::any();
    if let Ok(total) = validate_wifi7_6ghz_mlo_frame(links, freq, hdr, payload, buf) {
        assert!(links >= 1 && links <= WIFI7_MAX_MLO_LINKS);
        assert!(freq >= WIFI7_6GHZ_MIN_FREQ_MHZ && freq <= WIFI7_6GHZ_MAX_FREQ_MHZ);
        assert!(hdr > 0);
        assert_eq!(total, hdr.checked_add(payload).unwrap());
        assert!(total <= WIFI7_MAX_FRAME_BYTES && total <= buf);
    }
}
