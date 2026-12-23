#![no_main]
use gantry_markings::{config_from_preset, ClassificationEngine};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 2048 {
        return;
    }
    let s = String::from_utf8_lossy(data);
    for preset in ["tlp", "au_pspf_ism"] {
        if let Some(cfg) = config_from_preset(preset) {
            if let Ok(eng) = ClassificationEngine::new(cfg) {
                let _ = eng.normalize_classification(&s, true);
                let _ = eng.is_accessible(&s, &s);
                let _ = eng.document_dominates(&s, &s);
            }
        }
    }
});
