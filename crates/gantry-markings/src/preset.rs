//! The built-in marking schemes, and the one that this process uses.
//!
//! Most code gets the engine from the storage. Code without access to that, such as a service that
//! decides whether a file may be looked up outside, asks here.

use std::sync::OnceLock;

use crate::config::ClassificationDefinition;
use crate::engine::ClassificationEngine;
use crate::pspf::au_pspf_ism_config;

/// A built-in marking scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// FIRST TLP 2.0
    Tlp,
    /// Australian Government PSPF / ISM
    AuPspfIsm,
}

static ACTIVE: OnceLock<Preset> = OnceLock::new();

impl Preset {
    /// The scheme called `name`, in any of its spellings.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "tlp" | "tlp2" | "default" => Some(Self::Tlp),
            "au_pspf_ism" | "au-pspf-ism" | "pspf" | "ism" | "au" => Some(Self::AuPspfIsm),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Tlp => "tlp",
            Self::AuPspfIsm => "au_pspf_ism",
        }
    }

    pub fn definition(self) -> ClassificationDefinition {
        match self {
            Self::Tlp => ClassificationDefinition::default_tlp(),
            Self::AuPspfIsm => au_pspf_ism_config(),
        }
    }

    pub fn engine(self) -> &'static ClassificationEngine {
        static TLP: OnceLock<ClassificationEngine> = OnceLock::new();
        static AU_PSPF_ISM: OnceLock<ClassificationEngine> = OnceLock::new();
        let engine = match self {
            Self::Tlp => &TLP,
            Self::AuPspfIsm => &AU_PSPF_ISM,
        };
        engine.get_or_init(|| {
            ClassificationEngine::new(self.definition()).expect("the built-in schemes are valid")
        })
    }

    /// Make this the scheme that the process uses. Only the first call counts, so it has to come
    /// before anything asks for the scheme.
    pub fn activate(self) {
        let _ = ACTIVE.set(self);
    }

    /// The scheme that the process uses. Tools that do not choose one follow
    /// `GANTRY_CLASSIFICATION_PRESET`.
    pub fn active() -> Self {
        *ACTIVE.get_or_init(|| {
            std::env::var("GANTRY_CLASSIFICATION_PRESET")
                .ok()
                .and_then(|name| Self::from_name(&name))
                .unwrap_or(Self::Tlp)
        })
    }

    /// The engine of the active scheme, and then that of the other one, for markings that were made
    /// elsewhere.
    pub fn engines() -> [&'static ClassificationEngine; 2] {
        match Self::active() {
            Self::Tlp => [Self::Tlp.engine(), Self::AuPspfIsm.engine()],
            Self::AuPspfIsm => [Self::AuPspfIsm.engine(), Self::Tlp.engine()],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spelling_names_one_of_two_schemes() {
        for name in ["tlp", " TLP2 ", "default"] {
            assert_eq!(Preset::from_name(name), Some(Preset::Tlp));
        }
        for name in ["au_pspf_ism", "au-pspf-ism", "PSPF", "ism", "au"] {
            assert_eq!(Preset::from_name(name), Some(Preset::AuPspfIsm));
        }
        assert_eq!(Preset::from_name("aus"), None);
        for preset in [Preset::Tlp, Preset::AuPspfIsm] {
            assert_eq!(Preset::from_name(preset.name()), Some(preset));
        }
        assert_eq!(Preset::AuPspfIsm.engine().unrestricted(), "OFFICIAL");
        assert_eq!(Preset::Tlp.engine().unrestricted(), "TLP:CLEAR");
    }
}
