#[cfg(verus_only)]
mod verus_specs;

pub mod config;
pub mod engine;
pub mod error;
pub mod preset;
pub mod pspf;

pub use config::{
    ClassificationDefinition, Color, CssStyle, DynamicGroupType, GroupDef, LevelDef, RequiredDef,
    SubgroupDef,
};
pub use engine::{
    is_valid_level_number, parts_dominates, parts_is_accessible, parts_restricted_for_egress,
    AccessControlParts, ClassificationEngine, ClassificationParts, EMPTY_GROUP,
    INVALID_CLASSIFICATION, INVALID_LVL, INVALID_SHORT_CLASSIFICATION, MAX_LVL, MIN_LVL, NULL_LVL,
};
pub use error::MarkingsError;
pub use preset::Preset;
pub use pspf::{au_pspf_ism_config, config_from_preset};
