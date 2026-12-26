//! Video, sound, and pictures of phones that come out of CDR are written the same a second time.
#![no_main]
use gantry_identify::identify_media;
use gantry_models::{CdrOutcome, CdrPolicy, PolicyAction};
use gantry_services::protect_bytes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if identify_media(data).is_none() {
        return;
    }
    let mut keeps_all = CdrPolicy::preset_default();
    keeps_all.media.metadata = PolicyAction::Allow;
    keeps_all.media.other_tracks = PolicyAction::Allow;
    for policy in [CdrPolicy::preset_default(), keeps_all] {
        let (report, out) = protect_bytes(data, "", "a.bin", &policy);
        let is_delivered = matches!(report.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised);
        let Some(out) = out.filter(|_| is_delivered && report.engine == "media-cdr") else {
            continue;
        };
        let (again, second) = protect_bytes(&out, "", "a.bin", &policy);
        assert_eq!(
            again.outcome,
            CdrOutcome::Clean,
            "{:?} {:?}",
            again.sanitisation_items,
            again.issue_items
        );
        assert!(second.as_ref() == Some(&out));
    }
});
