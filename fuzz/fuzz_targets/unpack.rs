//! Decryption, diode bundles, and structured data all take files from outside.
#![no_main]
use std::sync::OnceLock;

use gantry_core::{
    attempt_controlled_decryption, verify_and_unpack_diode_bundle, AgencySigningKey,
};
use gantry_fuzz::named_file;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    static KEY: OnceLock<String> = OnceLock::new();
    let key = KEY.get_or_init(|| {
        let key = AgencySigningKey::generate().unwrap();
        key.public_key_pem().to_string()
    });
    let Some((name, file)) = named_file(data) else {
        return;
    };
    let _ = attempt_controlled_decryption(file, name, None, &["infected".to_string()]);
    let accepted = verify_and_unpack_diode_bundle(file, key);
    assert!(
        accepted.is_err(),
        "accepted a bundle that this key never signed"
    );
});
