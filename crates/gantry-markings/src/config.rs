use serde::{Deserialize, Serialize};

use crate::error::MarkingsError;

/// UI badge color theme for a classification level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Color {
    #[default]
    Default,
    Primary,
    Secondary,
    Success,
    Info,
    Warning,
    Error,
}

impl Color {
    /// Returns a canonical CSS-friendly color name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Color::Default => "default",
            Color::Primary => "primary",
            Color::Secondary => "secondary",
            Color::Success => "success",
            Color::Info => "info",
            Color::Warning => "warning",
            Color::Error => "error",
        }
    }

    /// Returns a recommended hex color for badges and top banners.
    pub fn hex_color(&self) -> &'static str {
        match self {
            Color::Default => "#64748b",
            Color::Primary => "#2563eb",
            Color::Secondary => "#7c3aed",
            Color::Success => "#16a34a",
            Color::Info => "#0284c7",
            Color::Warning => "#d97706",
            Color::Error => "#dc2626",
        }
    }
}

/// CSS presentation metadata attached to a classification level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CssStyle {
    #[serde(default)]
    pub color: Color,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// Definition of a hierarchical classification level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LevelDef {
    pub lvl: i32,
    pub name: String,
    pub short_name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub css: CssStyle,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub is_hidden: bool,
}

/// Definition of a conjunctive (AND) required control marking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredDef {
    pub name: String,
    pub short_name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub require_lvl: Option<i32>,
    #[serde(default)]
    pub is_required_group: bool,
    #[serde(default)]
    pub is_hidden: bool,
}

/// Definition of a disjunctive (OR) dissemination group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDef {
    pub name: String,
    pub short_name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub auto_select: bool,
    #[serde(default)]
    pub solitary_display_name: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub is_hidden: bool,
}

/// Definition of a disjunctive (OR) subgroup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubgroupDef {
    pub name: String,
    pub short_name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub auto_select: bool,
    #[serde(default)]
    pub require_group: Option<String>,
    #[serde(default)]
    pub limited_to_group: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub is_hidden: bool,
}

/// Dynamic group mode matching Assemblyline 4.8 `dynamic_groups_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DynamicGroupType {
    #[default]
    Email,
    Group,
    All,
}

/// Full classification scheme definition, loadable from YAML or constructed programmatically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassificationDefinition {
    #[serde(default = "default_true")]
    pub enforce: bool,
    #[serde(default)]
    pub dynamic_groups: bool,
    #[serde(default)]
    pub dynamic_groups_type: DynamicGroupType,
    pub levels: Vec<LevelDef>,
    #[serde(default)]
    pub required: Vec<RequiredDef>,
    #[serde(default)]
    pub groups: Vec<GroupDef>,
    #[serde(default)]
    pub subgroups: Vec<SubgroupDef>,
    pub unrestricted: String,
    pub restricted: String,
}

fn default_true() -> bool {
    true
}

impl Default for ClassificationDefinition {
    fn default() -> Self {
        Self::default_tlp()
    }
}

impl ClassificationDefinition {
    /// Default FIRST TLP 2.0 classification definition:
    /// `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED`.
    pub fn default_tlp() -> Self {
        Self {
            enforce: true,
            dynamic_groups: false,
            dynamic_groups_type: DynamicGroupType::Email,
            levels: vec![
                LevelDef {
                    lvl: 100,
                    name: "TLP:CLEAR".to_string(),
                    short_name: "TLP:C".to_string(),
                    aliases: vec![
                        "UNRESTRICTED".to_string(),
                        "UNCLASSIFIED".to_string(),
                        "U".to_string(),
                        "TLP:W".to_string(),
                        "TLP:WHITE".to_string(),
                    ],
                    css: CssStyle {
                        color: Color::Default,
                        banner: Some("#334155".to_string()),
                        text: Some("#f8fafc".to_string()),
                    },
                    description: "Disclosure is not limited. Subject to standard copyright rules, TLP:CLEAR information may be distributed without restriction.".to_string(),
                    is_hidden: false,
                },
                LevelDef {
                    lvl: 110,
                    name: "TLP:GREEN".to_string(),
                    short_name: "TLP:G".to_string(),
                    aliases: vec![],
                    css: CssStyle {
                        color: Color::Success,
                        banner: Some("#15803d".to_string()),
                        text: Some("#f0fdf4".to_string()),
                    },
                    description: "Limited disclosure, recipients can spread this within their community.".to_string(),
                    is_hidden: false,
                },
                LevelDef {
                    lvl: 120,
                    name: "TLP:AMBER".to_string(),
                    short_name: "TLP:A".to_string(),
                    aliases: vec![],
                    css: CssStyle {
                        color: Color::Warning,
                        banner: Some("#b45309".to_string()),
                        text: Some("#fffbeb".to_string()),
                    },
                    description: "Limited disclosure, recipients can only spread this on a need-to-know basis within their organization and its clients.".to_string(),
                    is_hidden: false,
                },
                LevelDef {
                    lvl: 125,
                    name: "TLP:AMBER+STRICT".to_string(),
                    short_name: "TLP:A+S".to_string(),
                    aliases: vec!["TLP:AMBER_STRICT".to_string()],
                    css: CssStyle {
                        color: Color::Warning,
                        banner: Some("#9a3412".to_string()),
                        text: Some("#fff7ed".to_string()),
                    },
                    description: "Restricts sharing strictly to the recipient's organization only.".to_string(),
                    is_hidden: false,
                },
                LevelDef {
                    lvl: 130,
                    name: "TLP:RED".to_string(),
                    short_name: "TLP:R".to_string(),
                    aliases: vec!["RESTRICTED".to_string()],
                    css: CssStyle {
                        color: Color::Error,
                        banner: Some("#b91c1c".to_string()),
                        text: Some("#fef2f2".to_string()),
                    },
                    description: "Not for disclosure, restricted to participants only.".to_string(),
                    is_hidden: false,
                },
            ],
            required: vec![],
            groups: vec![],
            subgroups: vec![],
            unrestricted: "TLP:CLEAR".to_string(),
            restricted: "TLP:RED".to_string(),
        }
    }

    /// Parse a `ClassificationDefinition` from YAML text.
    pub fn from_yaml(yaml: &str) -> Result<Self, MarkingsError> {
        serde_yaml_ng::from_str(yaml).map_err(|e| MarkingsError::YamlError(e.to_string()))
    }

    /// Serialize this definition to YAML.
    pub fn to_yaml(&self) -> Result<String, MarkingsError> {
        serde_yaml_ng::to_string(self).map_err(|e| MarkingsError::YamlError(e.to_string()))
    }
}
