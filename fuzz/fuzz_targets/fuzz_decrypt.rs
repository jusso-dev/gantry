#![no_main]
use gantry_core::attempt_controlled_decryption;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }
    let _ = attempt_controlled_decryption(
        data,
        "fuzz.bin",
        Some("FuzzPassword123!"),
        &["PolicyPass!".to_string()],
    );
});
