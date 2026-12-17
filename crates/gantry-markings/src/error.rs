use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MarkingsError {
    #[error("invalid classification definition: {0}")]
    InvalidDefinition(String),

    #[error("invalid classification string: {0}")]
    InvalidClassification(String),

    #[error("unknown classification level: {0}")]
    InvalidLevel(String),

    #[error("unknown required marking: {0}")]
    InvalidRequired(String),

    #[error("unknown group: {0}")]
    InvalidGroup(String),

    #[error("unknown subgroup: {0}")]
    InvalidSubgroup(String),

    #[error("incompatible groups: cannot compute max classification of disjoint group sets")]
    DisjointGroups,

    #[error("YAML parse error: {0}")]
    YamlError(String),
}
