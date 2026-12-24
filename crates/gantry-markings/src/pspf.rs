//! Australian Government Protective Security Policy Framework (PSPF) and
//! ASD Information Security Manual (ISM) classification preset.

use crate::config::{
    ClassificationDefinition, Color, CssStyle, DynamicGroupType, GroupDef, LevelDef, RequiredDef,
};

/// Build the Australian Government PSPF / ASD ISM classification definition.
///
/// Defines the five hierarchical levels (`OFFICIAL`, `OFFICIAL: Sensitive`,
/// `PROTECTED`, `SECRET`, and `TOP SECRET`), PSPF Information Management
/// Markers (`CABINET`, `NATIONAL CABINET`, `LEGAL PRIVILEGE`,
/// `PERSONAL PRIVACY`), and standard dissemination limiting / releasability
/// groups (`AUSTEO`, `AGAO`, `REL FVEY`).
pub fn au_pspf_ism_config() -> ClassificationDefinition {
    ClassificationDefinition {
        enforce: true,
        dynamic_groups: false,
        dynamic_groups_type: DynamicGroupType::Email,
        levels: vec![
            LevelDef {
                lvl: 100,
                name: "OFFICIAL".to_string(),
                short_name: "O".to_string(),
                aliases: vec![
                    "UNOFFICIAL".to_string(),
                    "UNCLASSIFIED".to_string(),
                    "U".to_string(),
                    "TLP:CLEAR".to_string(),
                    "TLP:WHITE".to_string(),
                ],
                css: CssStyle {
                    color: Color::Default,
                    banner: Some("#334155".to_string()),
                    text: Some("#f8fafc".to_string()),
                },
                description: "Routine Australian Government business information; compromise would cause low or no business impact.".to_string(),
                is_hidden: false,
            },
            LevelDef {
                lvl: 110,
                name: "OFFICIAL: Sensitive".to_string(),
                short_name: "OS".to_string(),
                aliases: vec![
                    "OFFICIAL:SENSITIVE".to_string(),
                    "OFFICIAL-SENSITIVE".to_string(),
                    "OFFICIAL SENSITIVE".to_string(),
                    "O:S".to_string(),
                    "SENSITIVE".to_string(),
                    "TLP:GREEN".to_string(),
                ],
                css: CssStyle {
                    color: Color::Info,
                    banner: Some("#0369a1".to_string()),
                    text: Some("#f0f9ff".to_string()),
                },
                description: "Routine government business information requiring limited dissemination; compromise could cause limited damage to an individual, organisation, or government generally.".to_string(),
                is_hidden: false,
            },
            LevelDef {
                lvl: 120,
                name: "PROTECTED".to_string(),
                short_name: "P".to_string(),
                aliases: vec!["PROT".to_string(), "TLP:AMBER".to_string()],
                css: CssStyle {
                    color: Color::Warning,
                    banner: Some("#b45309".to_string()),
                    text: Some("#fffbeb".to_string()),
                },
                description: "Security classified information whose compromise could cause damage to the national interest, organisations, or individuals.".to_string(),
                is_hidden: false,
            },
            LevelDef {
                lvl: 130,
                name: "SECRET".to_string(),
                short_name: "S".to_string(),
                aliases: vec![
                    "SEC".to_string(),
                    "TLP:RED".to_string(),
                    "TLP:AMBER+STRICT".to_string(),
                ],
                css: CssStyle {
                    color: Color::Error,
                    banner: Some("#b91c1c".to_string()),
                    text: Some("#fef2f2".to_string()),
                },
                description: "Security classified information whose compromise could cause serious damage to the national interest, organisations, or individuals.".to_string(),
                is_hidden: false,
            },
            LevelDef {
                lvl: 140,
                name: "TOP SECRET".to_string(),
                short_name: "TS".to_string(),
                aliases: vec![
                    "TOP_SECRET".to_string(),
                    "TOP-SECRET".to_string(),
                    "TOPSECRET".to_string(),
                ],
                css: CssStyle {
                    color: Color::Error,
                    banner: Some("#7f1d1d".to_string()),
                    text: Some("#fef2f2".to_string()),
                },
                description: "Security classified information whose compromise could cause exceptionally grave damage to the national interest.".to_string(),
                is_hidden: false,
            },
        ],
        required: vec![
            RequiredDef {
                name: "CABINET".to_string(),
                short_name: "CAB".to_string(),
                aliases: vec![],
                description: "Information created for or relating to Cabinet deliberations.".to_string(),
                require_lvl: Some(120),
                is_required_group: false,
                is_hidden: false,
            },
            RequiredDef {
                name: "NATIONAL CABINET".to_string(),
                short_name: "NC".to_string(),
                aliases: vec!["NATIONAL_CABINET".to_string()],
                description: "Information created for or relating to National Cabinet deliberations.".to_string(),
                require_lvl: Some(120),
                is_required_group: false,
                is_hidden: false,
            },
            RequiredDef {
                name: "LEGAL PRIVILEGE".to_string(),
                short_name: "LP".to_string(),
                aliases: vec!["LEGAL_PRIVILEGE".to_string()],
                description: "Information subject to legal professional privilege.".to_string(),
                require_lvl: Some(110),
                is_required_group: false,
                is_hidden: false,
            },
            RequiredDef {
                name: "PERSONAL PRIVACY".to_string(),
                short_name: "PP".to_string(),
                aliases: vec!["PERSONAL_PRIVACY".to_string()],
                description: "Information containing sensitive personal information protected under the Privacy Act 1988.".to_string(),
                require_lvl: Some(110),
                is_required_group: false,
                is_hidden: false,
            },
        ],
        groups: vec![
            GroupDef {
                name: "AUSTEO".to_string(),
                short_name: "AUSTEO".to_string(),
                aliases: vec![],
                auto_select: false,
                solitary_display_name: Some("AUSTEO".to_string()),
                description: "Australian Eyes Only".to_string(),
                is_hidden: false,
            },
            GroupDef {
                name: "AGAO".to_string(),
                short_name: "AGAO".to_string(),
                aliases: vec![],
                auto_select: false,
                solitary_display_name: Some("AGAO".to_string()),
                description: "Australian Government Access Only".to_string(),
                is_hidden: false,
            },
            GroupDef {
                name: "REL FVEY".to_string(),
                short_name: "FVEY".to_string(),
                aliases: vec!["FVEY".to_string(), "FIVE EYES".to_string()],
                auto_select: false,
                solitary_display_name: Some("REL FVEY".to_string()),
                description: "Releasable to Five Eyes".to_string(),
                is_hidden: false,
            },
        ],
        subgroups: vec![],
        unrestricted: "OFFICIAL".to_string(),
        restricted: "TOP SECRET".to_string(),
    }
}

/// Resolve a named built-in classification preset to its `ClassificationDefinition`.
///
/// Supported presets (case-insensitive):
/// - `"tlp"`, `"tlp2"`, `"default"` -> FIRST TLP 2.0
/// - `"au_pspf_ism"`, `"pspf"`, `"ism"`, `"au"` -> Australian Government PSPF / ISM
pub fn config_from_preset(preset: &str) -> Option<ClassificationDefinition> {
    match preset.trim().to_ascii_lowercase().as_str() {
        "tlp" | "tlp2" | "default" => Some(ClassificationDefinition::default_tlp()),
        "au_pspf_ism" | "au-pspf-ism" | "pspf" | "ism" | "au" => Some(au_pspf_ism_config()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::ClassificationEngine;
    use crate::error::MarkingsError;

    #[test]
    fn engine_builds_and_sets_defaults() {
        let engine = ClassificationEngine::new(au_pspf_ism_config())
            .expect("PSPF/ISM classification definition must be valid");
        assert!(engine.enforce());
        assert_eq!(engine.unrestricted(), "OFFICIAL");
        assert_eq!(engine.unrestricted_short(), "O");
        assert_eq!(engine.restricted(), "TOP SECRET");
        assert_eq!(engine.restricted_short(), "TS");
    }

    #[test]
    fn normalizes_short_names_and_aliases() {
        let engine = ClassificationEngine::new(au_pspf_ism_config()).unwrap();

        assert_eq!(
            engine.normalize_classification("O", true).unwrap(),
            "OFFICIAL"
        );
        assert_eq!(engine.normalize_classification("O", false).unwrap(), "O");
        assert_eq!(
            engine
                .normalize_classification("UNCLASSIFIED", true)
                .unwrap(),
            "OFFICIAL"
        );
        assert_eq!(
            engine.normalize_classification("TLP:CLEAR", true).unwrap(),
            "OFFICIAL"
        );

        assert_eq!(
            engine
                .normalize_classification("OFFICIAL:SENSITIVE", true)
                .unwrap(),
            "OFFICIAL: SENSITIVE"
        );
        assert_eq!(
            engine
                .normalize_classification("OFFICIAL:SENSITIVE", false)
                .unwrap(),
            "OS"
        );
        assert_eq!(
            engine.normalize_classification("O:S", true).unwrap(),
            "OFFICIAL: SENSITIVE"
        );
        assert_eq!(
            engine.normalize_classification("TLP:GREEN", true).unwrap(),
            "OFFICIAL: SENSITIVE"
        );

        assert_eq!(
            engine.normalize_classification("P", true).unwrap(),
            "PROTECTED"
        );
        assert_eq!(engine.normalize_classification("PROT", false).unwrap(), "P");
        assert_eq!(
            engine.normalize_classification("TLP:AMBER", true).unwrap(),
            "PROTECTED"
        );

        assert_eq!(
            engine.normalize_classification("S", true).unwrap(),
            "SECRET"
        );
        assert_eq!(engine.normalize_classification("SEC", false).unwrap(), "S");
        assert_eq!(
            engine.normalize_classification("TLP:RED", true).unwrap(),
            "SECRET"
        );
        assert_eq!(
            engine
                .normalize_classification("TLP:AMBER+STRICT", true)
                .unwrap(),
            "SECRET"
        );

        assert_eq!(
            engine.normalize_classification("TS", true).unwrap(),
            "TOP SECRET"
        );
        assert_eq!(
            engine
                .normalize_classification("TOP_SECRET", false)
                .unwrap(),
            "TS"
        );
        for (written, level) in [
            ("TOPSECRET", "TOP SECRET"),
            ("Top-Secret", "TOP SECRET"),
            ("OFFICIAL-Sensitive", "OFFICIAL: SENSITIVE"),
            ("OFFICIAL Sensitive", "OFFICIAL: SENSITIVE"),
        ] {
            assert_eq!(
                engine.normalize_classification(written, true).unwrap(),
                level
            );
        }
    }

    #[test]
    fn enforces_hierarchical_ordering() {
        let engine = ClassificationEngine::new(au_pspf_ism_config()).unwrap();

        let levels = [
            "OFFICIAL",
            "OFFICIAL: Sensitive",
            "PROTECTED",
            "SECRET",
            "TOP SECRET",
        ];
        let parsed: Vec<i32> = levels
            .iter()
            .map(|c| engine.parts(c).unwrap().level)
            .collect();
        assert_eq!(parsed, vec![100, 110, 120, 130, 140]);

        for (i, user_c) in levels.iter().enumerate() {
            for (j, target_c) in levels.iter().enumerate() {
                assert_eq!(
                    engine.is_accessible(user_c, target_c).unwrap(),
                    i >= j,
                    "user={user_c}, target={target_c}"
                );
            }
        }
    }

    #[test]
    fn computes_max_classification() {
        let engine = ClassificationEngine::new(au_pspf_ism_config()).unwrap();

        assert_eq!(
            engine.max_classification("OFFICIAL", "PROTECTED").unwrap(),
            "PROTECTED"
        );
        assert_eq!(
            engine
                .max_classification("OFFICIAL:SENSITIVE", "SECRET")
                .unwrap(),
            "SECRET"
        );
        assert_eq!(
            engine.max_classification("SECRET", "TOP SECRET").unwrap(),
            "TOP SECRET"
        );
        assert_eq!(
            engine
                .max_classification("PROTECTED//CABINET", "SECRET//AUSTEO")
                .unwrap(),
            "SECRET//CABINET//AUSTEO"
        );
    }

    #[test]
    fn enforces_cabinet_required_and_austeo_group_markings() {
        let engine = ClassificationEngine::new(au_pspf_ism_config()).unwrap();

        // CABINET requires at least PROTECTED (120)
        assert_eq!(
            engine
                .normalize_classification("OFFICIAL//CABINET", true)
                .unwrap(),
            "PROTECTED//CABINET"
        );
        assert_eq!(
            engine.normalize_classification("P//CAB", false).unwrap(),
            "P//CAB"
        );

        // LEGAL PRIVILEGE / PERSONAL PRIVACY require at least OFFICIAL: Sensitive (110)
        assert_eq!(
            engine
                .normalize_classification("OFFICIAL//LP", true)
                .unwrap(),
            "OFFICIAL: SENSITIVE//LEGAL PRIVILEGE"
        );
        assert_eq!(
            engine
                .normalize_classification("OFFICIAL//PP", true)
                .unwrap(),
            "OFFICIAL: SENSITIVE//PERSONAL PRIVACY"
        );

        // Required marking access control
        assert!(!engine
            .is_accessible("PROTECTED", "PROTECTED//CABINET")
            .unwrap());
        assert!(!engine
            .is_accessible("SECRET", "PROTECTED//CABINET")
            .unwrap());
        assert!(engine
            .is_accessible("PROTECTED//CABINET", "PROTECTED//CABINET")
            .unwrap());
        assert!(engine
            .is_accessible("SECRET//CABINET", "PROTECTED//CABINET")
            .unwrap());

        // Dissemination groups: AUSTEO, AGAO, REL FVEY
        assert_eq!(
            engine
                .normalize_classification("SECRET//AUSTEO", true)
                .unwrap(),
            "SECRET//AUSTEO"
        );
        assert_eq!(
            engine
                .normalize_classification("PROTECTED//AGAO", true)
                .unwrap(),
            "PROTECTED//AGAO"
        );
        assert_eq!(
            engine
                .normalize_classification("SECRET//FIVE EYES", true)
                .unwrap(),
            "SECRET//REL FVEY"
        );
        assert_eq!(
            engine
                .normalize_classification("SECRET//REL FVEY", true)
                .unwrap(),
            "SECRET//REL FVEY"
        );

        assert!(!engine.is_accessible("SECRET", "SECRET//AUSTEO").unwrap());
        assert!(engine
            .is_accessible("SECRET//AUSTEO", "SECRET//AUSTEO")
            .unwrap());
        assert!(engine.is_accessible("SECRET//AUSTEO", "SECRET").unwrap());
        assert!(!engine
            .is_accessible("SECRET//REL FVEY", "SECRET//AUSTEO")
            .unwrap());

        // Disjoint dissemination groups cannot be combined into a max classification
        assert!(matches!(
            engine.max_classification("SECRET//AUSTEO", "SECRET//REL FVEY"),
            Err(MarkingsError::DisjointGroups)
        ));
    }

    #[test]
    fn preset_lookup_resolves_tlp_and_pspf() {
        for key in ["tlp", "tlp2", "default", "TLP"] {
            let def = config_from_preset(key).expect("TLP preset should resolve");
            assert_eq!(def.unrestricted, "TLP:CLEAR");
        }
        for key in ["au_pspf_ism", "pspf", "ism", "au", "PSPF", " AU_PSPF_ISM "] {
            let def = config_from_preset(key).expect("PSPF preset should resolve");
            assert_eq!(def.unrestricted, "OFFICIAL");
            assert_eq!(def.restricted, "TOP SECRET");
        }
        assert!(config_from_preset("unknown_scheme").is_none());
    }
}
