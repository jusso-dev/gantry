use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Action applied when a CDR policy rule matches an active or risky file element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyAction {
    /// Strip or neutralize the element and reconstruct a clean file.
    #[default]
    Sanitise,
    /// Permit the element to pass through unmodified (logged in `content_items`).
    Allow,
    /// Reject the entire file (logged in `issue_items`, outcome becomes `Disallowed`).
    Disallow,
}

impl PolicyAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sanitise => "sanitise",
            Self::Allow => "allow",
            Self::Disallow => "disallow",
        }
    }
}

/// PDF Content Disarm & Reconstruction policy switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfPolicyRules {
    #[serde(default)]
    pub javascript: PolicyAction,
    #[serde(default)]
    pub actions: PolicyAction,
    #[serde(default)]
    pub acroform: PolicyAction,
    #[serde(default)]
    pub embedded_files: PolicyAction,
    #[serde(default)]
    pub external_links: PolicyAction,
    #[serde(default)]
    pub metadata: PolicyAction,
}

impl Default for PdfPolicyRules {
    fn default() -> Self {
        Self {
            javascript: PolicyAction::Sanitise,
            actions: PolicyAction::Sanitise,
            acroform: PolicyAction::Sanitise,
            embedded_files: PolicyAction::Sanitise,
            external_links: PolicyAction::Sanitise,
            metadata: PolicyAction::Sanitise,
        }
    }
}

/// Office Open XML (DOCX/DOCM/XLSX/XLSM/PPTX/PPTM) CDR policy switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlPolicyRules {
    #[serde(default)]
    pub macros: PolicyAction,
    #[serde(default)]
    pub activex: PolicyAction,
    #[serde(default)]
    pub embedded_files: PolicyAction,
    #[serde(default)]
    pub external_links: PolicyAction,
    #[serde(default)]
    pub dde_connections: PolicyAction,
    #[serde(default)]
    pub metadata: PolicyAction,
}

impl Default for OoxmlPolicyRules {
    fn default() -> Self {
        Self {
            macros: PolicyAction::Sanitise,
            activex: PolicyAction::Sanitise,
            embedded_files: PolicyAction::Sanitise,
            external_links: PolicyAction::Sanitise,
            dde_connections: PolicyAction::Sanitise,
            metadata: PolicyAction::Sanitise,
        }
    }
}

/// HTML and SVG Content Disarm & Reconstruction policy switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtmlSvgPolicyRules {
    #[serde(default)]
    pub scripts: PolicyAction,
    #[serde(default)]
    pub embedded_objects: PolicyAction,
    #[serde(default)]
    pub event_handlers: PolicyAction,
    #[serde(default)]
    pub external_uris: PolicyAction,
    #[serde(default)]
    pub xml_entities: PolicyAction,
}

impl Default for HtmlSvgPolicyRules {
    fn default() -> Self {
        Self {
            scripts: PolicyAction::Sanitise,
            embedded_objects: PolicyAction::Sanitise,
            event_handlers: PolicyAction::Sanitise,
            external_uris: PolicyAction::Sanitise,
            xml_entities: PolicyAction::Sanitise,
        }
    }
}

/// Image (JPEG / PNG) Content Disarm & Reconstruction policy switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImagePolicyRules {
    #[serde(default)]
    pub metadata: PolicyAction,
    #[serde(default)]
    pub trailing_data: PolicyAction,
}

impl Default for ImagePolicyRules {
    fn default() -> Self {
        Self {
            metadata: PolicyAction::Sanitise,
            trailing_data: PolicyAction::Sanitise,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_max_depth() -> u32 {
    3
}

fn default_max_files() -> usize {
    64
}

/// Recursive archive (ZIP) Content Disarm & Reconstruction policy switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivePolicyRules {
    #[serde(default = "default_true")]
    pub recursive_cdr: bool,
    #[serde(default = "default_max_depth")]
    pub max_depth: u32,
    #[serde(default = "default_max_files")]
    pub max_files: usize,
    #[serde(default)]
    pub on_disallowed_member: PolicyAction,
    #[serde(default)]
    pub strip_executables: PolicyAction,
}

impl Default for ArchivePolicyRules {
    fn default() -> Self {
        Self {
            recursive_cdr: true,
            max_depth: 3,
            max_files: 64,
            on_disallowed_member: PolicyAction::Sanitise,
            strip_executables: PolicyAction::Sanitise,
        }
    }
}

/// Named enterprise CDR policy governing all supported pure-Rust CDR engines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdrPolicy {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub is_builtin: bool,
    #[serde(default)]
    pub pdf: PdfPolicyRules,
    #[serde(default)]
    pub ooxml: OoxmlPolicyRules,
    #[serde(default)]
    pub html_svg: HtmlSvgPolicyRules,
    #[serde(default)]
    pub image: ImagePolicyRules,
    #[serde(default)]
    pub archive: ArchivePolicyRules,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

impl Default for CdrPolicy {
    fn default() -> Self {
        Self::preset_default()
    }
}

impl CdrPolicy {
    /// Balanced enterprise default: sanitise all active/risky elements and recursively rebuild archives.
    pub fn preset_default() -> Self {
        Self {
            name: "default".to_string(),
            description: "Balanced enterprise CDR policy: sanitises all active content, metadata, polyglot payloads, and recursively rebuilds archives.".to_string(),
            is_builtin: true,
            pdf: PdfPolicyRules::default(),
            ooxml: OoxmlPolicyRules::default(),
            html_svg: HtmlSvgPolicyRules::default(),
            image: ImagePolicyRules::default(),
            archive: ArchivePolicyRules {
                recursive_cdr: true,
                max_depth: 3,
                max_files: 64,
                on_disallowed_member: PolicyAction::Sanitise,
                strip_executables: PolicyAction::Sanitise,
            },
            updated_at: Utc::now(),
        }
    }

    /// Strict zero-trust policy: blocks files containing high-risk active code or polyglot payloads.
    pub fn preset_strict() -> Self {
        Self {
            name: "strict".to_string(),
            description: "High-security zero-trust CDR policy: disallows macros, JavaScript, ActiveX, DDE, HTML scripts, and trailing image polyglots.".to_string(),
            is_builtin: true,
            pdf: PdfPolicyRules {
                javascript: PolicyAction::Disallow,
                actions: PolicyAction::Sanitise,
                acroform: PolicyAction::Sanitise,
                embedded_files: PolicyAction::Sanitise,
                external_links: PolicyAction::Sanitise,
                metadata: PolicyAction::Sanitise,
            },
            ooxml: OoxmlPolicyRules {
                macros: PolicyAction::Disallow,
                activex: PolicyAction::Disallow,
                embedded_files: PolicyAction::Sanitise,
                external_links: PolicyAction::Sanitise,
                dde_connections: PolicyAction::Disallow,
                metadata: PolicyAction::Sanitise,
            },
            html_svg: HtmlSvgPolicyRules {
                scripts: PolicyAction::Disallow,
                embedded_objects: PolicyAction::Sanitise,
                event_handlers: PolicyAction::Sanitise,
                external_uris: PolicyAction::Sanitise,
                xml_entities: PolicyAction::Sanitise,
            },
            image: ImagePolicyRules {
                metadata: PolicyAction::Sanitise,
                trailing_data: PolicyAction::Disallow,
            },
            archive: ArchivePolicyRules {
                recursive_cdr: true,
                max_depth: 3,
                max_files: 64,
                on_disallowed_member: PolicyAction::Disallow,
                strip_executables: PolicyAction::Disallow,
            },
            updated_at: Utc::now(),
        }
    }

    /// Permissive business-friendly policy: preserves metadata & external links while still sanitising active threats.
    pub fn preset_permissive() -> Self {
        Self {
            name: "permissive".to_string(),
            description: "Permissive CDR policy: allows document/image metadata and external links while sanitising macros, scripts, and JavaScript.".to_string(),
            is_builtin: true,
            pdf: PdfPolicyRules {
                javascript: PolicyAction::Sanitise,
                actions: PolicyAction::Sanitise,
                acroform: PolicyAction::Sanitise,
                embedded_files: PolicyAction::Sanitise,
                external_links: PolicyAction::Allow,
                metadata: PolicyAction::Allow,
            },
            ooxml: OoxmlPolicyRules {
                macros: PolicyAction::Sanitise,
                activex: PolicyAction::Sanitise,
                embedded_files: PolicyAction::Sanitise,
                external_links: PolicyAction::Allow,
                dde_connections: PolicyAction::Sanitise,
                metadata: PolicyAction::Allow,
            },
            html_svg: HtmlSvgPolicyRules {
                scripts: PolicyAction::Sanitise,
                embedded_objects: PolicyAction::Sanitise,
                event_handlers: PolicyAction::Sanitise,
                external_uris: PolicyAction::Sanitise,
                xml_entities: PolicyAction::Sanitise,
            },
            image: ImagePolicyRules {
                metadata: PolicyAction::Allow,
                trailing_data: PolicyAction::Sanitise,
            },
            archive: ArchivePolicyRules {
                recursive_cdr: true,
                max_depth: 3,
                max_files: 64,
                on_disallowed_member: PolicyAction::Sanitise,
                strip_executables: PolicyAction::Sanitise,
            },
            updated_at: Utc::now(),
        }
    }

    /// All built-in policy presets shipped with Gantry.
    pub fn builtins() -> Vec<Self> {
        vec![
            Self::preset_default(),
            Self::preset_strict(),
            Self::preset_permissive(),
        ]
    }
}

/// Final disposition produced by the enterprise CDR engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CdrOutcome {
    /// Supported format inspected and found free of actionable threats.
    Clean,
    /// Active content or structural hazards were removed and a clean file was reconstructed.
    Sanitised,
    /// Policy disallowed one or more detected constructs, or a fatal structural hazard prevented reconstruction.
    Disallowed,
    /// File type is not handled by any CDR engine (passed through unmodified).
    Unsupported,
}

impl CdrOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Sanitised => "sanitised",
            Self::Disallowed => "disallowed",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Structured item recorded in `content_items`, `sanitisation_items`, `remedy_items`, or `issue_items`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdrReportItem {
    pub code: String,
    pub category: String,
    pub location: String,
    pub description: String,
    /// `"high"` | `"medium"` | `"low"`
    pub risk_level: String,
    pub action_taken: String,
}

/// Per-member summary emitted by the recursive archive CDR engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveMemberReport {
    pub path: String,
    pub file_type: String,
    pub engine: String,
    pub outcome: CdrOutcome,
    pub sanitised_count: usize,
    pub issue_count: usize,
}

/// Enterprise Glasswall-style CDR analysis report detailing policy evaluation,
/// sanitised elements, structural remedies, disallow issues, and archive member breakdowns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdrAnalysisReport {
    pub outcome: CdrOutcome,
    pub policy_name: String,
    pub engine: String,
    pub file_type: String,
    pub original_filename: String,
    pub sanitized_filename: String,
    pub mime: String,
    pub original_size: usize,
    pub sanitized_size: usize,
    pub original_sha256: String,
    pub sanitized_sha256: String,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub content_items: Vec<CdrReportItem>,
    #[serde(default)]
    pub sanitisation_items: Vec<CdrReportItem>,
    #[serde(default)]
    pub remedy_items: Vec<CdrReportItem>,
    #[serde(default)]
    pub issue_items: Vec<CdrReportItem>,
    #[serde(default)]
    pub archive_members: Vec<ArchiveMemberReport>,
}

impl CdrAnalysisReport {
    /// Render a clean, properly XML-escaped Glasswall-style `<AnalysisReport>` document.
    pub fn to_xml(&self) -> String {
        let mut xml = String::with_capacity(1024);
        xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        xml.push_str(&format!(
            "<AnalysisReport xmlns=\"urn:gantry:cdr:analysis-report:1.0\" policy=\"{}\" outcome=\"{}\" engine=\"{}\">\n",
            xml_escape(&self.policy_name),
            xml_escape(self.outcome.as_str()),
            xml_escape(&self.engine),
        ));

        xml.push_str("  <DocumentSummary>\n");
        push_xml_tag(&mut xml, 4, "Outcome", self.outcome.as_str());
        push_xml_tag(&mut xml, 4, "PolicyName", &self.policy_name);
        push_xml_tag(&mut xml, 4, "Engine", &self.engine);
        push_xml_tag(&mut xml, 4, "FileType", &self.file_type);
        push_xml_tag(&mut xml, 4, "OriginalFilename", &self.original_filename);
        push_xml_tag(&mut xml, 4, "SanitizedFilename", &self.sanitized_filename);
        push_xml_tag(&mut xml, 4, "MimeType", &self.mime);
        push_xml_tag(&mut xml, 4, "OriginalSize", &self.original_size.to_string());
        push_xml_tag(
            &mut xml,
            4,
            "SanitizedSize",
            &self.sanitized_size.to_string(),
        );
        push_xml_tag(&mut xml, 4, "OriginalSha256", &self.original_sha256);
        push_xml_tag(&mut xml, 4, "SanitizedSha256", &self.sanitized_sha256);
        push_xml_tag(&mut xml, 4, "ElapsedMs", &self.elapsed_ms.to_string());
        push_xml_tag(
            &mut xml,
            4,
            "TotalSanitisations",
            &self.sanitisation_items.len().to_string(),
        );
        push_xml_tag(
            &mut xml,
            4,
            "TotalRemedies",
            &self.remedy_items.len().to_string(),
        );
        push_xml_tag(
            &mut xml,
            4,
            "TotalIssues",
            &self.issue_items.len().to_string(),
        );
        xml.push_str("  </DocumentSummary>\n");

        push_report_items_section(&mut xml, "ContentItems", "ContentItem", &self.content_items);
        push_report_items_section(
            &mut xml,
            "SanitisationItems",
            "SanitisationItem",
            &self.sanitisation_items,
        );
        push_report_items_section(&mut xml, "RemedyItems", "RemedyItem", &self.remedy_items);
        push_report_items_section(&mut xml, "IssueItems", "IssueItem", &self.issue_items);

        xml.push_str(&format!(
            "  <ArchiveMembers count=\"{}\">\n",
            self.archive_members.len()
        ));
        for member in &self.archive_members {
            xml.push_str(&format!(
                "    <ArchiveMember path=\"{}\" fileType=\"{}\" engine=\"{}\" outcome=\"{}\" sanitisedCount=\"{}\" issueCount=\"{}\"/>\n",
                xml_escape(&member.path),
                xml_escape(&member.file_type),
                xml_escape(&member.engine),
                xml_escape(member.outcome.as_str()),
                member.sanitised_count,
                member.issue_count,
            ));
        }
        xml.push_str("  </ArchiveMembers>\n");

        xml.push_str("</AnalysisReport>\n");
        xml
    }
}

fn push_xml_tag(out: &mut String, indent: usize, tag: &str, value: &str) {
    for _ in 0..indent {
        out.push(' ');
    }
    out.push('<');
    out.push_str(tag);
    out.push('>');
    out.push_str(&xml_escape(value));
    out.push_str("</");
    out.push_str(tag);
    out.push_str(">\n");
}

fn push_report_items_section(
    out: &mut String,
    wrapper_tag: &str,
    item_tag: &str,
    items: &[CdrReportItem],
) {
    out.push_str(&format!("  <{wrapper_tag} count=\"{}\">\n", items.len()));
    for item in items {
        out.push_str(&format!(
            "    <{item_tag} code=\"{}\" category=\"{}\" riskLevel=\"{}\" actionTaken=\"{}\">\n",
            xml_escape(&item.code),
            xml_escape(&item.category),
            xml_escape(&item.risk_level),
            xml_escape(&item.action_taken),
        ));
        push_xml_tag(out, 6, "Location", &item.location);
        push_xml_tag(out, 6, "Description", &item.description);
        out.push_str(&format!("    </{item_tag}>\n"));
    }
    out.push_str(&format!("  </{wrapper_tag}>\n"));
}

fn xml_escape(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            // Strip illegal XML 1.0 control characters while keeping tab, LF, CR
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => escaped.push(c),
        }
    }
    escaped
}
