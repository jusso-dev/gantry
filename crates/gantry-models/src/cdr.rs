use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Permanent immutable catalogue entry identifying a CDR finding, sanitisation, remedy, or issue.
///
/// Numeric IDs are permanently assigned by range and must never be renumbered:
/// - `1001..=1029`: PDF
/// - `2001..=2029`: OOXML
/// - `3001..=3019`: HTML / SVG
/// - `4001..=4019`: Image
/// - `5001..=5019`: Archive
/// - `6001..=6019`: Email, CSV, RTF, OpenDocument & Watermark
/// - `9001..=9019`: Engine / System
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CdrCatalogueEntry {
    pub id: u32,
    pub code: &'static str,
    pub category: &'static str,
    pub risk_level: &'static str,
    pub description: &'static str,
}

const CDR_CATALOGUE: &[CdrCatalogueEntry] = &[
    // PDF (1001..=1029)
    CdrCatalogueEntry {
        id: 1001,
        code: "PDF-JS",
        category: "pdf.javascript",
        risk_level: "high",
        description: "PDF JavaScript action or script payload",
    },
    CdrCatalogueEntry {
        id: 1002,
        code: "PDF-ACTION",
        category: "pdf.actions",
        risk_level: "high",
        description:
            "Active PDF action (OpenAction, AA, Launch, SubmitForm, ImportData, RichMedia, GoToR)",
    },
    CdrCatalogueEntry {
        id: 1003,
        code: "PDF-ACROFORM",
        category: "pdf.acroform",
        risk_level: "high",
        description: "Interactive PDF AcroForm or dynamic XFA form",
    },
    CdrCatalogueEntry {
        id: 1004,
        code: "PDF-EMBEDDED",
        category: "pdf.embedded_files",
        risk_level: "high",
        description: "Embedded PDF file stream or file attachment",
    },
    CdrCatalogueEntry {
        id: 1005,
        code: "PDF-URI",
        category: "pdf.external_links",
        risk_level: "medium",
        description: "External PDF URI hyperlink action",
    },
    CdrCatalogueEntry {
        id: 1006,
        code: "PDF-GOTO",
        category: "pdf.internal_hyperlinks",
        risk_level: "medium",
        description: "Internal PDF GoTo hyperlink action",
    },
    CdrCatalogueEntry {
        id: 1007,
        code: "PDF-META",
        category: "pdf.metadata",
        risk_level: "medium",
        description: "PDF document metadata (/Info dictionary or /Metadata XMP stream)",
    },
    CdrCatalogueEntry {
        id: 1008,
        code: "PDF-SIG",
        category: "pdf.digital_signatures",
        risk_level: "low",
        description: "PDF digital signature (/Sig or /ByteRange)",
    },
    CdrCatalogueEntry {
        id: 1009,
        code: "PDF-IMAGE",
        category: "pdf.embedded_images",
        risk_level: "medium",
        description: "Embedded PDF image XObject",
    },
    CdrCatalogueEntry {
        id: 1010,
        code: "PDF-PRUNE",
        category: "pdf.structure",
        risk_level: "low",
        description: "Unreachable PDF objects or incremental updates stripped during rebuild",
    },
    CdrCatalogueEntry {
        id: 1011,
        code: "PDF-ENCRYPTED",
        category: "pdf.structure",
        risk_level: "high",
        description: "Encrypted or password-protected PDF blocked",
    },
    CdrCatalogueEntry {
        id: 1012,
        code: "PDF-REPAIR",
        category: "pdf.structure",
        risk_level: "medium",
        description: "Malformed PDF repaired via structural fallback",
    },
    CdrCatalogueEntry {
        id: 1013,
        code: "PDF-LIMIT",
        category: "pdf.value_outside_reasonable_limits",
        risk_level: "medium",
        description: "PDF structural value outside reasonable limits",
    },
    // OOXML (2001..=2029)
    CdrCatalogueEntry {
        id: 2001,
        code: "OOXML-VBA",
        category: "ooxml.macros",
        risk_level: "high",
        description: "OOXML VBA macro project or Excel 4.0 XLM macro",
    },
    CdrCatalogueEntry {
        id: 2002,
        code: "OOXML-ACTIVEX",
        category: "ooxml.activex",
        risk_level: "high",
        description: "OOXML ActiveX control part or XML reference",
    },
    CdrCatalogueEntry {
        id: 2003,
        code: "OOXML-OLE",
        category: "ooxml.embedded_files",
        risk_level: "high",
        description: "OOXML embedded file or OLE object package",
    },
    CdrCatalogueEntry {
        id: 2004,
        code: "OOXML-EXTREL",
        category: "ooxml.external_links",
        risk_level: "medium",
        description: "OOXML external relationship, remote template, or external link",
    },
    CdrCatalogueEntry {
        id: 2005,
        code: "OOXML-INTLINK",
        category: "ooxml.internal_hyperlinks",
        risk_level: "medium",
        description: "OOXML internal hyperlink or bookmark reference",
    },
    CdrCatalogueEntry {
        id: 2006,
        code: "OOXML-DDE",
        category: "ooxml.dde_connections",
        risk_level: "high",
        description: "OOXML Dynamic Data Exchange (DDE) field or external data connection",
    },
    CdrCatalogueEntry {
        id: 2007,
        code: "OOXML-META",
        category: "ooxml.metadata",
        risk_level: "medium",
        description: "OOXML document metadata (docProps/core.xml, app.xml, custom.xml)",
    },
    CdrCatalogueEntry {
        id: 2008,
        code: "OOXML-COMMENTS",
        category: "ooxml.review_comments",
        risk_level: "medium",
        description: "OOXML document review comments",
    },
    CdrCatalogueEntry {
        id: 2009,
        code: "OOXML-TRACKED",
        category: "ooxml.tracked_changes",
        risk_level: "medium",
        description: "OOXML tracked changes accepted into final document text",
    },
    CdrCatalogueEntry {
        id: 2010,
        code: "OOXML-HIDDEN",
        category: "ooxml.hidden_data",
        risk_level: "medium",
        description: "OOXML hidden sheets, slides, or text unhidden",
    },
    CdrCatalogueEntry {
        id: 2011,
        code: "OOXML-SIG",
        category: "ooxml.digital_signatures",
        risk_level: "low",
        description: "OOXML digital signature part (_xmlsignatures)",
    },
    CdrCatalogueEntry {
        id: 2012,
        code: "OOXML-FIELD",
        category: "ooxml.field_codes",
        risk_level: "medium",
        description: "OOXML dynamic field code flattened to cached display text",
    },
    CdrCatalogueEntry {
        id: 2013,
        code: "OOXML-FONT",
        category: "ooxml.embedded_fonts",
        risk_level: "low",
        description: "OOXML embedded font resource part",
    },
    CdrCatalogueEntry {
        id: 2014,
        code: "OOXML-IMAGE",
        category: "ooxml.embedded_images",
        risk_level: "medium",
        description: "OOXML embedded media image part",
    },
    CdrCatalogueEntry {
        id: 2015,
        code: "OOXML-NONSPEC",
        category: "ooxml.structure",
        risk_level: "medium",
        description: "Non-ECMA-376 unrecognised OOXML package part dropped",
    },
    CdrCatalogueEntry {
        id: 2016,
        code: "OOXML-EMBED-RECURSE",
        category: "ooxml.embedded_files",
        risk_level: "medium",
        description: "Embedded OOXML package recursively sanitised",
    },
    CdrCatalogueEntry {
        id: 2017,
        code: "OOXML-MAXDEPTH",
        category: "ooxml.structure",
        risk_level: "high",
        description: "Maximum embedded OOXML recursion depth exceeded",
    },
    // HTML / SVG (3001..=3019)
    CdrCatalogueEntry {
        id: 3001,
        code: "HTML-SCRIPT",
        category: "html_svg.scripts",
        risk_level: "high",
        description: "Executable <script> block in HTML or SVG",
    },
    CdrCatalogueEntry {
        id: 3002,
        code: "HTML-EMBED",
        category: "html_svg.embedded_objects",
        risk_level: "high",
        description: "Embedded active container (iframe, object, embed, applet, foreignObject)",
    },
    CdrCatalogueEntry {
        id: 3003,
        code: "HTML-EVENT",
        category: "html_svg.event_handlers",
        risk_level: "high",
        description: "Inline DOM on* event handler attribute",
    },
    CdrCatalogueEntry {
        id: 3004,
        code: "HTML-URI",
        category: "html_svg.external_uris",
        risk_level: "high",
        description: "Executable or unsafe URI scheme (javascript:, vbscript:, data:text/html)",
    },
    CdrCatalogueEntry {
        id: 3005,
        code: "SVG-XXE",
        category: "html_svg.xml_entities",
        risk_level: "high",
        description: "XML DTD or internal entity declaration",
    },
    // Image (4001..=4019)
    CdrCatalogueEntry {
        id: 4001,
        code: "IMG-METADATA",
        category: "image.metadata",
        risk_level: "medium",
        description: "Image metadata (EXIF, XMP, IPTC, comments, or ancillary chunks)",
    },
    CdrCatalogueEntry {
        id: 4002,
        code: "IMG-TRAILING",
        category: "image.trailing_data",
        risk_level: "high",
        description: "Trailing polyglot data appended after image EOF or IEND marker",
    },
    CdrCatalogueEntry {
        id: 4003,
        code: "IMG-REENCODE",
        category: "image.structure",
        risk_level: "low",
        description: "Image pixel buffer decoded and cleanly re-encoded",
    },
    CdrCatalogueEntry {
        id: 4004,
        code: "IMG-DIMLIMIT",
        category: "image.structure",
        risk_level: "high",
        description: "Image dimension or pixel budget limit exceeded",
    },
    CdrCatalogueEntry {
        id: 4005,
        code: "IMG-QRCODE",
        category: "image.qr_codes",
        risk_level: "medium",
        description: "QR code in a picture, or drawn on a page",
    },
    // Archive (5001..=5019)
    CdrCatalogueEntry {
        id: 5001,
        code: "ARCH-ZIPSLIP-NORM",
        category: "archive.unsafe_entry_paths",
        risk_level: "high",
        description: "Unsafe archive entry path (Zip Slip) normalised",
    },
    CdrCatalogueEntry {
        id: 5002,
        code: "ARCH-ZIPSLIP-DENY",
        category: "archive.unsafe_entry_paths",
        risk_level: "high",
        description: "Unsafe archive entry path (Zip Slip) disallowed",
    },
    CdrCatalogueEntry {
        id: 5003,
        code: "ARCH-EXEC",
        category: "archive.strip_executables",
        risk_level: "high",
        description: "Executable archive member stripped or blocked",
    },
    CdrCatalogueEntry {
        id: 5004,
        code: "ARCH-PLACEHOLDER",
        category: "archive.on_disallowed_member",
        risk_level: "medium",
        description: "Disallowed or failed archive member replaced with explanatory placeholder",
    },
    CdrCatalogueEntry {
        id: 5005,
        code: "ARCH-LIMIT",
        category: "archive.structure",
        risk_level: "high",
        description:
            "Archive recursion depth, file count, nested archive count, or size limit exceeded",
    },
    CdrCatalogueEntry {
        id: 5006,
        code: "ARCH-MANIFEST",
        category: "archive.structure",
        risk_level: "low",
        description: "Archive rebuild manifest.json written into reconstructed archive",
    },
    // Email, CSV, RTF, OpenDocument & Watermark (6001..=6019)
    CdrCatalogueEntry {
        id: 6001,
        code: "EML-HEADER",
        category: "email.headers",
        risk_level: "medium",
        description:
            "Sensitive or tracking email header scrubbed (X-Originating-IP, X-Mailer, Received)",
    },
    CdrCatalogueEntry {
        id: 6002,
        code: "EML-HTML",
        category: "email.html_body",
        risk_level: "high",
        description: "Active content sanitized in HTML or SVG email body part",
    },
    CdrCatalogueEntry {
        id: 6003,
        code: "EML-ATTACH",
        category: "email.attachments",
        risk_level: "high",
        description: "Email attachment recursively disarmed or replaced with placeholder",
    },
    CdrCatalogueEntry {
        id: 6004,
        code: "EML-MALFORMED",
        category: "email.structure",
        risk_level: "high",
        description: "Malformed or overly deep RFC 5322 MIME email container rejected",
    },
    CdrCatalogueEntry {
        id: 6005,
        code: "CSV-FORMULA",
        category: "csv.formula_injection",
        risk_level: "high",
        description: "CSV spreadsheet formula or DDE injection cell neutralized",
    },
    CdrCatalogueEntry {
        id: 6006,
        code: "RTF-ACTIVE",
        category: "rtf.active_content",
        risk_level: "high",
        description: "RTF embedded object, field, datastore, or active destination group stripped",
    },
    CdrCatalogueEntry {
        id: 6007,
        code: "RTF-MALFORMED",
        category: "rtf.structure",
        risk_level: "high",
        description: "Malformed, unbalanced, or overly deep RTF document rejected",
    },
    CdrCatalogueEntry {
        id: 6008,
        code: "ODF-SCRIPT",
        category: "odf.scripts",
        risk_level: "high",
        description: "OpenDocument Basic/Scripts part or XML script/event handler stripped",
    },
    CdrCatalogueEntry {
        id: 6009,
        code: "ODF-EXTLINK",
        category: "odf.external_links",
        risk_level: "medium",
        description: "OpenDocument external link or DDE source stripped",
    },
    CdrCatalogueEntry {
        id: 6010,
        code: "ODF-META",
        category: "odf.metadata",
        risk_level: "low",
        description: "OpenDocument metadata (meta.xml) scrubbed",
    },
    CdrCatalogueEntry {
        id: 6011,
        code: "ODF-IMAGE",
        category: "odf.embedded_images",
        risk_level: "medium",
        description: "OpenDocument embedded image pixel-re-encoded",
    },
    CdrCatalogueEntry {
        id: 6012,
        code: "ODF-MALFORMED",
        category: "odf.structure",
        risk_level: "high",
        description: "Malformed OpenDocument archive or Zip Slip path rejected",
    },
    CdrCatalogueEntry {
        id: 6013,
        code: "CDR-WATERMARK",
        category: "cdr.watermark",
        risk_level: "low",
        description: "Sanitization provenance watermark applied to reconstructed artifact",
    },
    // Text of any file (7001..=7019)
    CdrCatalogueEntry {
        id: 7001,
        code: "TEXT-AI-ORDERS",
        category: "text.hidden_ai_instructions",
        risk_level: "high",
        description: "Instructions for an AI in text that nobody sees",
    },
    // AI models (7101..=7119)
    CdrCatalogueEntry {
        id: 7101,
        code: "MODEL-PICKLE",
        category: "model.pickles",
        risk_level: "high",
        description: "AI model in a format that can run code when it is opened",
    },
    CdrCatalogueEntry {
        id: 7102,
        code: "MODEL-TEMPLATE",
        category: "model.chat_templates",
        risk_level: "high",
        description: "Chat template of a language model that runs code or works against the user",
    },
    CdrCatalogueEntry {
        id: 7103,
        code: "MODEL-METADATA",
        category: "model.metadata",
        risk_level: "low",
        description: "Notes on who made an AI model, and how",
    },
    CdrCatalogueEntry {
        id: 7104,
        code: "MODEL-MALFORMED",
        category: "model.structure",
        risk_level: "high",
        description: "AI model that is damaged, or has something in it that nothing describes",
    },
    CdrCatalogueEntry {
        id: 7105,
        code: "MODEL-REBUILT",
        category: "model.structure",
        risk_level: "low",
        description: "AI model written again, or converted to safetensors",
    },
    // Video, sound, and pictures of phones (7201..=7219)
    CdrCatalogueEntry {
        id: 7201,
        code: "MEDIA-METADATA",
        category: "media.metadata",
        risk_level: "low",
        description: "Notes in a recording or picture on its place, time, device, or author",
    },
    CdrCatalogueEntry {
        id: 7202,
        code: "MEDIA-TRACKS",
        category: "media.other_tracks",
        risk_level: "low",
        description: "Subtitles, places, time codes, or other pictures in a recording or picture",
    },
    CdrCatalogueEntry {
        id: 7203,
        code: "MEDIA-HIDDEN",
        category: "media.structure",
        risk_level: "medium",
        description: "Data in a recording or picture that no player shows",
    },
    CdrCatalogueEntry {
        id: 7204,
        code: "MEDIA-MALFORMED",
        category: "media.structure",
        risk_level: "high",
        description: "Recording or picture that is damaged, or of a kind that cannot be cleaned",
    },
    CdrCatalogueEntry {
        id: 7205,
        code: "MEDIA-REBUILT",
        category: "media.structure",
        risk_level: "low",
        description: "Recording or picture written again with nothing but its pictures and sound",
    },
    CdrCatalogueEntry {
        id: 7206,
        code: "MEDIA-EXTERNAL",
        category: "media.structure",
        risk_level: "high",
        description: "Recording that opens another file",
    },
    CdrCatalogueEntry {
        id: 7207,
        code: "MEDIA-CUT",
        category: "media.structure",
        risk_level: "low",
        description: "Part of a recording or picture that is cut away, and still in the file",
    },
    // Engine / System (9001..=9019)
    CdrCatalogueEntry {
        id: 9001,
        code: "SYS-TOOLARGE",
        category: "sys.limits",
        risk_level: "high",
        description: "Input file exceeds maximum permitted byte size",
    },
    CdrCatalogueEntry {
        id: 9002,
        code: "SYS-ZEROBYTES",
        category: "sys.limits",
        risk_level: "medium",
        description: "Input file is zero bytes",
    },
    CdrCatalogueEntry {
        id: 9003,
        code: "SYS-STREAMBOMB",
        category: "sys.limits",
        risk_level: "high",
        description: "Decompression stream bomb or expansion ratio limit exceeded",
    },
    CdrCatalogueEntry {
        id: 9004,
        code: "SYS-OBJLIMIT",
        category: "sys.limits",
        risk_level: "high",
        description: "Document structural object count limit exceeded",
    },
    CdrCatalogueEntry {
        id: 9005,
        code: "SYS-TIMEOUT",
        category: "sys.limits",
        risk_level: "high",
        description: "Per-file CDR wall-clock timeout exceeded",
    },
    CdrCatalogueEntry {
        id: 9006,
        code: "SYS-UNSUPPORTED",
        category: "sys.filetype",
        risk_level: "low",
        description: "Unsupported file type passed through unmodified",
    },
];

/// Return the full immutable catalogue of Gantry CDR item IDs.
pub fn cdr_catalogue() -> &'static [CdrCatalogueEntry] {
    CDR_CATALOGUE
}

/// Look up a permanent CDR catalogue entry by numeric ID.
pub fn lookup_cdr_id(id: u32) -> Option<&'static CdrCatalogueEntry> {
    CDR_CATALOGUE.iter().find(|entry| entry.id == id)
}

/// Standardized per-file processing result codes aligned with enterprise CDR and multiscanning gateways.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum ProcessingResultCode {
    NoThreatDetected = 0,
    Infected = 1,
    Suspicious = 2,
    Failed = 3,
    Allowlisted = 7,
    Blocklisted = 8,
    ExceededArchiveDepth = 9,
    EncryptedArchive = 12,
    ExceededArchiveSize = 13,
    ExceededArchiveFileNumber = 14,
    PasswordProtectedDocument = 15,
    TypeMismatch = 17,
    YaraRuleMatched = 21,
    UnsupportedFileType = 23,
    BlockedByCdr = 30,
    TimeoutExceeded = 31,
    Sanitised = 48,
    Rejected = 55,
    ExceededArchiveExpansionFactor = 60,
    StructuralLimitExceeded = 74,
}

impl ProcessingResultCode {
    pub fn code(&self) -> u16 {
        *self as u16
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::NoThreatDetected => "No Threat Detected",
            Self::Infected => "Infected",
            Self::Suspicious => "Suspicious",
            Self::Failed => "Failed",
            Self::Allowlisted => "Allowlisted",
            Self::Blocklisted => "Blocklisted",
            Self::ExceededArchiveDepth => "Exceeded Archive Depth",
            Self::EncryptedArchive => "Encrypted Archive",
            Self::ExceededArchiveSize => "Exceeded Archive Size",
            Self::ExceededArchiveFileNumber => "Exceeded Archive File Number",
            Self::PasswordProtectedDocument => "Password Protected Document",
            Self::TypeMismatch => "Type Mismatch",
            Self::YaraRuleMatched => "YARA Rule Matched",
            Self::UnsupportedFileType => "Unsupported File Type",
            Self::BlockedByCdr => "Blocked by CDR",
            Self::TimeoutExceeded => "Timeout Exceeded",
            Self::Sanitised => "Sanitised",
            Self::Rejected => "Rejected",
            Self::ExceededArchiveExpansionFactor => "Exceeded Archive Expansion Factor",
            Self::StructuralLimitExceeded => "Structural Limit Exceeded",
        }
    }
}

/// Action applied when a CDR policy rule matches an active or risky file element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyAction {
    /// Strip or neutralize the element and reconstruct a clean file.
    #[default]
    Sanitise,
    /// Permit the element to pass through unmodified (logged in `allowed_items` / `content_items`).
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

fn default_schema_version() -> u32 {
    1
}

fn default_sanitise() -> PolicyAction {
    PolicyAction::Sanitise
}

fn default_allow() -> PolicyAction {
    PolicyAction::Allow
}

fn default_one() -> u32 {
    1
}

fn default_max_input_bytes() -> usize {
    100 * 1024 * 1024
}

fn default_max_stream_bytes() -> u64 {
    50 * 1024 * 1024
}

fn default_max_object_count() -> usize {
    100_000
}

fn default_max_expansion_ratio() -> f64 {
    100.0
}

fn default_timeout_secs() -> u64 {
    30
}

/// Per-file CDR engine resource limits guarding against decompression bombs and object-count DoS.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SysPolicyLimits {
    #[serde(default = "default_max_input_bytes")]
    pub max_input_bytes: usize,
    #[serde(default = "default_max_stream_bytes")]
    pub max_stream_bytes: u64,
    #[serde(default = "default_max_object_count")]
    pub max_object_count: usize,
    #[serde(default = "default_max_expansion_ratio")]
    pub max_expansion_ratio: f64,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Malware-scan files passing through the ICAP gateway under this policy, as well as
    /// rebuilding them. Other gateways and transfers are always scanned.
    #[serde(default = "default_icap_malware_scan")]
    pub icap_malware_scan: bool,
}

fn default_icap_malware_scan() -> bool {
    true
}

impl SysPolicyLimits {
    /// The most XML elements, JSON values, or table cells in a file. An ordinary spreadsheet has
    /// several for each cell, and they are far smaller than the objects that `max_object_count` is
    /// for.
    pub fn max_element_count(&self) -> usize {
        self.max_object_count.saturating_mul(20)
    }
}

impl Default for SysPolicyLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: default_max_input_bytes(),
            max_stream_bytes: default_max_stream_bytes(),
            max_object_count: default_max_object_count(),
            max_expansion_ratio: default_max_expansion_ratio(),
            timeout_secs: default_timeout_secs(),
            icap_malware_scan: default_icap_malware_scan(),
        }
    }
}

/// PDF Content Disarm & Reconstruction policy switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfPolicyRules {
    #[serde(default = "default_sanitise")]
    pub javascript: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub actions: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub acroform: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub embedded_files: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub external_links: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub internal_hyperlinks: PolicyAction,
    #[serde(default = "default_allow")]
    pub embedded_images: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub metadata: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub digital_signatures: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub value_outside_reasonable_limits: PolicyAction,
}

impl Default for PdfPolicyRules {
    fn default() -> Self {
        Self {
            javascript: PolicyAction::Sanitise,
            actions: PolicyAction::Sanitise,
            acroform: PolicyAction::Sanitise,
            embedded_files: PolicyAction::Sanitise,
            external_links: PolicyAction::Sanitise,
            internal_hyperlinks: PolicyAction::Sanitise,
            embedded_images: PolicyAction::Allow,
            metadata: PolicyAction::Sanitise,
            digital_signatures: PolicyAction::Sanitise,
            value_outside_reasonable_limits: PolicyAction::Sanitise,
        }
    }
}

/// Office Open XML (DOCX/DOCM/XLSX/XLSM/PPTX/PPTM) CDR policy switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlPolicyRules {
    #[serde(default = "default_sanitise")]
    pub macros: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub activex: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub embedded_files: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub external_links: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub internal_hyperlinks: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub dde_connections: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub metadata: PolicyAction,
    #[serde(default = "default_allow")]
    pub embedded_images: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub review_comments: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub tracked_changes: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub hidden_data: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub digital_signatures: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub field_codes: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub embedded_fonts: PolicyAction,
}

impl Default for OoxmlPolicyRules {
    fn default() -> Self {
        Self {
            macros: PolicyAction::Sanitise,
            activex: PolicyAction::Sanitise,
            embedded_files: PolicyAction::Sanitise,
            external_links: PolicyAction::Sanitise,
            internal_hyperlinks: PolicyAction::Sanitise,
            dde_connections: PolicyAction::Sanitise,
            metadata: PolicyAction::Sanitise,
            embedded_images: PolicyAction::Allow,
            review_comments: PolicyAction::Sanitise,
            tracked_changes: PolicyAction::Sanitise,
            hidden_data: PolicyAction::Sanitise,
            digital_signatures: PolicyAction::Sanitise,
            field_codes: PolicyAction::Sanitise,
            embedded_fonts: PolicyAction::Sanitise,
        }
    }
}

/// HTML and SVG Content Disarm & Reconstruction policy switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtmlSvgPolicyRules {
    #[serde(default = "default_sanitise")]
    pub scripts: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub embedded_objects: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub event_handlers: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub external_uris: PolicyAction,
    #[serde(default = "default_sanitise")]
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

/// Image (JPEG / PNG / GIF / BMP / WebP) Content Disarm & Reconstruction policy switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImagePolicyRules {
    #[serde(default = "default_sanitise")]
    pub metadata: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub trailing_data: PolicyAction,
    /// `Sanitise` paints over them. Tickets and invoices need theirs, so they stay unless somebody
    /// decides otherwise.
    #[serde(default = "default_allow")]
    pub qr_codes: PolicyAction,
}

impl Default for ImagePolicyRules {
    fn default() -> Self {
        Self {
            metadata: PolicyAction::Sanitise,
            trailing_data: PolicyAction::Sanitise,
            qr_codes: PolicyAction::Allow,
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

fn default_max_uncompressed_bytes() -> u64 {
    500 * 1024 * 1024
}

fn default_max_nested_archives() -> usize {
    50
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
    #[serde(default = "default_sanitise")]
    pub on_disallowed_member: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub strip_executables: PolicyAction,
    #[serde(default = "default_sanitise")]
    pub unsafe_entry_paths: PolicyAction,
    #[serde(default = "default_max_uncompressed_bytes")]
    pub max_uncompressed_bytes: u64,
    #[serde(default = "default_max_nested_archives")]
    pub max_nested_archives: usize,
    #[serde(default = "default_true")]
    pub write_manifest: bool,
    #[serde(default = "default_true")]
    pub write_placeholders: bool,
}

impl Default for ArchivePolicyRules {
    fn default() -> Self {
        Self {
            recursive_cdr: true,
            max_depth: default_max_depth(),
            max_files: default_max_files(),
            on_disallowed_member: PolicyAction::Sanitise,
            strip_executables: PolicyAction::Sanitise,
            unsafe_entry_paths: PolicyAction::Sanitise,
            max_uncompressed_bytes: default_max_uncompressed_bytes(),
            max_nested_archives: default_max_nested_archives(),
            write_manifest: true,
            write_placeholders: true,
        }
    }
}

/// What to do about the text of a document, a page, or an email.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextPolicyRules {
    /// Text that nobody sees, such as white letters, if it tells an AI what to do. `Sanitise` takes it
    /// out, and refuses the file if that cannot be done.
    #[serde(default = "default_sanitise")]
    pub hidden_ai_instructions: PolicyAction,
    /// Labels of Microsoft Purview and STANAG 4774 in Office files and PDFs. `Allow` keeps them, and
    /// nothing else of the properties that they are in.
    #[serde(default = "default_allow")]
    pub security_labels: PolicyAction,
}

impl Default for TextPolicyRules {
    fn default() -> Self {
        Self {
            hidden_ai_instructions: PolicyAction::Sanitise,
            security_labels: PolicyAction::Allow,
        }
    }
}

/// What to do about video, sound, and the HEIC and AVIF pictures of phones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaPolicyRules {
    /// Where and when something was recorded, with what, and by whom.
    #[serde(default = "default_sanitise")]
    pub metadata: PolicyAction,
    /// Subtitles, chapters, places for each moment, and time codes.
    #[serde(default = "default_sanitise")]
    pub other_tracks: PolicyAction,
}

impl Default for MediaPolicyRules {
    fn default() -> Self {
        Self {
            metadata: PolicyAction::Sanitise,
            other_tracks: PolicyAction::Sanitise,
        }
    }
}

/// What to do about AI models.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelPolicyRules {
    /// Models that can run code when they are opened, such as those that PyTorch saves. `Sanitise` keeps
    /// the weights and converts them to safetensors, and refuses the file if that cannot be done.
    #[serde(default = "default_sanitise")]
    pub pickles: PolicyAction,
    /// Templates in a language model that run code, wait for certain words, or tell the model to work
    /// against its user. `Sanitise` takes them out.
    #[serde(default = "default_sanitise")]
    pub chat_templates: PolicyAction,
    /// Who made a model, and how.
    #[serde(default = "default_allow")]
    pub metadata: PolicyAction,
}

impl Default for ModelPolicyRules {
    fn default() -> Self {
        Self {
            pickles: PolicyAction::Sanitise,
            chat_templates: PolicyAction::Sanitise,
            metadata: PolicyAction::Allow,
        }
    }
}

/// Named enterprise CDR policy governing all supported pure-Rust CDR engines.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CdrPolicy {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub is_builtin: bool,
    #[serde(default)]
    pub sys: SysPolicyLimits,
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
    #[serde(default)]
    pub text: TextPolicyRules,
    #[serde(default)]
    pub model: ModelPolicyRules,
    #[serde(default)]
    pub media: MediaPolicyRules,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
    /// Ephemeral caller-supplied candidate passwords used only in memory to decrypt
    /// password-protected PDFs, ZIPs, and 7z archives for deep CDR inspection.
    /// Never serialized to SQLite, API responses, or audit logs.
    #[serde(skip)]
    pub decryption_passwords: Vec<String>,
}

impl Default for CdrPolicy {
    fn default() -> Self {
        Self::preset_default()
    }
}

impl CdrPolicy {
    /// Balanced enterprise default: sanitise active/risky elements while keeping embedded images,
    /// and recursively rebuild archives with manifest and placeholders.
    pub fn preset_default() -> Self {
        Self {
            schema_version: 1,
            name: "default".to_string(),
            description: "Balanced enterprise CDR policy: sanitises active content, metadata, and polyglot payloads, keeps embedded images cleanly re-encoded, and recursively rebuilds archives.".to_string(),
            is_builtin: true,
            sys: SysPolicyLimits::default(),
            pdf: PdfPolicyRules::default(),
            ooxml: OoxmlPolicyRules::default(),
            html_svg: HtmlSvgPolicyRules::default(),
            image: ImagePolicyRules::default(),
            archive: ArchivePolicyRules::default(),
            text: TextPolicyRules::default(),
            model: ModelPolicyRules::default(),
            media: MediaPolicyRules::default(),
            updated_at: Utc::now(),
            decryption_passwords: Vec::new(),
        }
    }

    /// Strict zero-trust policy: blocks files containing high-risk active code or polyglot payloads.
    pub fn preset_strict() -> Self {
        Self {
            schema_version: 1,
            name: "strict".to_string(),
            description: "High-security zero-trust CDR policy: disallows macros, JavaScript, ActiveX, DDE, HTML scripts, unsafe archive paths, and trailing image polyglots.".to_string(),
            is_builtin: true,
            sys: SysPolicyLimits::default(),
            pdf: PdfPolicyRules {
                javascript: PolicyAction::Disallow,
                actions: PolicyAction::Disallow,
                acroform: PolicyAction::Sanitise,
                embedded_files: PolicyAction::Disallow,
                external_links: PolicyAction::Sanitise,
                internal_hyperlinks: PolicyAction::Sanitise,
                embedded_images: PolicyAction::Sanitise,
                metadata: PolicyAction::Sanitise,
                digital_signatures: PolicyAction::Sanitise,
                value_outside_reasonable_limits: PolicyAction::Disallow,
            },
            ooxml: OoxmlPolicyRules {
                macros: PolicyAction::Disallow,
                activex: PolicyAction::Disallow,
                embedded_files: PolicyAction::Disallow,
                external_links: PolicyAction::Sanitise,
                internal_hyperlinks: PolicyAction::Sanitise,
                dde_connections: PolicyAction::Disallow,
                metadata: PolicyAction::Sanitise,
                embedded_images: PolicyAction::Sanitise,
                review_comments: PolicyAction::Sanitise,
                tracked_changes: PolicyAction::Sanitise,
                hidden_data: PolicyAction::Sanitise,
                digital_signatures: PolicyAction::Sanitise,
                field_codes: PolicyAction::Sanitise,
                embedded_fonts: PolicyAction::Sanitise,
            },
            html_svg: HtmlSvgPolicyRules {
                scripts: PolicyAction::Disallow,
                embedded_objects: PolicyAction::Disallow,
                event_handlers: PolicyAction::Sanitise,
                external_uris: PolicyAction::Sanitise,
                xml_entities: PolicyAction::Disallow,
            },
            image: ImagePolicyRules {
                metadata: PolicyAction::Sanitise,
                trailing_data: PolicyAction::Disallow,
                qr_codes: PolicyAction::Sanitise,
            },
            archive: ArchivePolicyRules {
                recursive_cdr: true,
                max_depth: 3,
                max_files: 64,
                on_disallowed_member: PolicyAction::Disallow,
                strip_executables: PolicyAction::Disallow,
                unsafe_entry_paths: PolicyAction::Disallow,
                max_uncompressed_bytes: default_max_uncompressed_bytes(),
                max_nested_archives: default_max_nested_archives(),
                write_manifest: true,
                write_placeholders: true,
            },
            text: TextPolicyRules {
                hidden_ai_instructions: PolicyAction::Disallow,
                security_labels: PolicyAction::Allow,
            },
            media: MediaPolicyRules::default(),
            model: ModelPolicyRules {
                pickles: PolicyAction::Disallow,
                chat_templates: PolicyAction::Disallow,
                metadata: PolicyAction::Sanitise,
            },
            updated_at: Utc::now(),
            decryption_passwords: Vec::new(),
        }
    }

    /// Permissive business-friendly policy: preserves metadata, external links, and embedded images
    /// while still sanitising macros, scripts, DDE, and JavaScript.
    pub fn preset_permissive() -> Self {
        Self {
            schema_version: 1,
            name: "permissive".to_string(),
            description: "Permissive CDR policy: allows document/image metadata, hyperlinks, and embedded images while sanitising macros, scripts, DDE, and JavaScript.".to_string(),
            is_builtin: true,
            sys: SysPolicyLimits::default(),
            pdf: PdfPolicyRules {
                javascript: PolicyAction::Sanitise,
                actions: PolicyAction::Sanitise,
                acroform: PolicyAction::Sanitise,
                embedded_files: PolicyAction::Sanitise,
                external_links: PolicyAction::Allow,
                internal_hyperlinks: PolicyAction::Allow,
                embedded_images: PolicyAction::Allow,
                metadata: PolicyAction::Allow,
                digital_signatures: PolicyAction::Allow,
                value_outside_reasonable_limits: PolicyAction::Sanitise,
            },
            ooxml: OoxmlPolicyRules {
                macros: PolicyAction::Sanitise,
                activex: PolicyAction::Sanitise,
                embedded_files: PolicyAction::Sanitise,
                external_links: PolicyAction::Allow,
                internal_hyperlinks: PolicyAction::Allow,
                dde_connections: PolicyAction::Sanitise,
                metadata: PolicyAction::Allow,
                embedded_images: PolicyAction::Allow,
                review_comments: PolicyAction::Allow,
                tracked_changes: PolicyAction::Allow,
                hidden_data: PolicyAction::Allow,
                digital_signatures: PolicyAction::Allow,
                field_codes: PolicyAction::Allow,
                embedded_fonts: PolicyAction::Allow,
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
                qr_codes: PolicyAction::Allow,
            },
            archive: ArchivePolicyRules {
                recursive_cdr: true,
                max_depth: 3,
                max_files: 64,
                on_disallowed_member: PolicyAction::Sanitise,
                strip_executables: PolicyAction::Sanitise,
                unsafe_entry_paths: PolicyAction::Sanitise,
                max_uncompressed_bytes: default_max_uncompressed_bytes(),
                max_nested_archives: default_max_nested_archives(),
                write_manifest: true,
                write_placeholders: true,
            },
            text: TextPolicyRules {
                hidden_ai_instructions: PolicyAction::Allow,
                security_labels: PolicyAction::Allow,
            },
            model: ModelPolicyRules::default(),
            media: MediaPolicyRules::default(),
            updated_at: Utc::now(),
            decryption_passwords: Vec::new(),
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

/// Structured item recorded in `content_items`, `sanitisation_items`, `allowed_items`, `remedy_items`, or `issue_items`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdrReportItem {
    #[serde(default)]
    pub item_id: u32,
    pub code: String,
    pub category: String,
    pub location: String,
    pub description: String,
    /// `"high"` | `"medium"` | `"low"`
    pub risk_level: String,
    pub action_taken: String,
    #[serde(default = "default_one")]
    pub instance_count: u32,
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
    #[serde(default)]
    pub original_size: usize,
    /// 0 if the member was removed.
    #[serde(default)]
    pub sanitized_size: usize,
}

/// Single entry inside an archive rebuild `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveManifestEntry {
    pub filename: String,
    pub original_filename: String,
    pub outcome: CdrOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Structured archive rebuild manifest detailing rebuilt and failed/placeholdered members.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ArchiveManifest {
    #[serde(default)]
    pub rebuilt: Vec<ArchiveManifestEntry>,
    #[serde(default)]
    pub failed: Vec<ArchiveManifestEntry>,
}

/// Compute logarithmic document complexity (`log10(object_count.max(1))`, rounded to 2 dp, capped at 10.0).
pub fn compute_complexity_level(object_count: usize) -> f64 {
    let raw = (object_count.max(1) as f64).log10().min(10.0);
    (raw * 100.0).round() / 100.0
}

/// Enterprise CDR analysis report detailing policy evaluation, sanitised elements, allowed items,
/// structural remedies, disallow issues, processing result code, and archive member breakdowns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    pub complexity_level: f64,
    #[serde(default)]
    pub file_type_detection_method: String,
    #[serde(default)]
    pub applied_policy_source: String,
    #[serde(default)]
    pub result_code: u16,
    #[serde(default)]
    pub result_label: String,
    #[serde(default)]
    pub content_items: Vec<CdrReportItem>,
    #[serde(default)]
    pub sanitisation_items: Vec<CdrReportItem>,
    #[serde(default)]
    pub allowed_items: Vec<CdrReportItem>,
    #[serde(default)]
    pub remedy_items: Vec<CdrReportItem>,
    #[serde(default)]
    pub issue_items: Vec<CdrReportItem>,
    #[serde(default)]
    pub archive_members: Vec<ArchiveMemberReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_manifest: Option<ArchiveManifest>,
}

impl CdrAnalysisReport {
    /// Render a clean, properly XML-escaped `<AnalysisReport>` document.
    pub fn to_xml(&self) -> String {
        let mut xml = String::with_capacity(1536);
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
        push_xml_tag(
            &mut xml,
            4,
            "AppliedPolicySource",
            if self.applied_policy_source.is_empty() {
                "default"
            } else {
                &self.applied_policy_source
            },
        );
        push_xml_tag(&mut xml, 4, "Engine", &self.engine);
        push_xml_tag(&mut xml, 4, "FileType", &self.file_type);
        push_xml_tag(
            &mut xml,
            4,
            "FileTypeDetectionMethod",
            if self.file_type_detection_method.is_empty() {
                "signature match"
            } else {
                &self.file_type_detection_method
            },
        );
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
            "ComplexityLevel",
            &format!("{:.2}", self.complexity_level),
        );
        push_xml_tag(
            &mut xml,
            4,
            "ProcessingResultCode",
            &self.result_code.to_string(),
        );
        if !self.result_label.is_empty() {
            push_xml_tag(&mut xml, 4, "ProcessingResultLabel", &self.result_label);
        }
        push_xml_tag(
            &mut xml,
            4,
            "TotalSanitisations",
            &self.sanitisation_items.len().to_string(),
        );
        push_xml_tag(
            &mut xml,
            4,
            "TotalAllowed",
            &self.allowed_items.len().to_string(),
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
        push_report_items_section(&mut xml, "AllowedItems", "AllowedItem", &self.allowed_items);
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

        if let Some(ref manifest) = self.archive_manifest {
            xml.push_str("  <ArchiveManifest>\n");
            xml.push_str(&format!(
                "    <Rebuilt count=\"{}\">\n",
                manifest.rebuilt.len()
            ));
            for entry in &manifest.rebuilt {
                push_manifest_entry(&mut xml, entry);
            }
            xml.push_str("    </Rebuilt>\n");
            xml.push_str(&format!(
                "    <Failed count=\"{}\">\n",
                manifest.failed.len()
            ));
            for entry in &manifest.failed {
                push_manifest_entry(&mut xml, entry);
            }
            xml.push_str("    </Failed>\n");
            xml.push_str("  </ArchiveManifest>\n");
        }

        xml.push_str("</AnalysisReport>\n");
        xml
    }
}

fn push_manifest_entry(out: &mut String, entry: &ArchiveManifestEntry) {
    out.push_str(&format!(
        "      <Entry filename=\"{}\" originalFilename=\"{}\" outcome=\"{}\">\n",
        xml_escape(&entry.filename),
        xml_escape(&entry.original_filename),
        xml_escape(entry.outcome.as_str()),
    ));
    if let Some(ref reason) = entry.reason {
        push_xml_tag(out, 8, "Reason", reason);
    }
    out.push_str("      </Entry>\n");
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
            "    <{item_tag} id=\"{}\" code=\"{}\" category=\"{}\" riskLevel=\"{}\" actionTaken=\"{}\">\n",
            item.item_id,
            xml_escape(&item.code),
            xml_escape(&item.category),
            xml_escape(&item.risk_level),
            xml_escape(&item.action_taken),
        ));
        push_xml_tag(out, 6, "ItemId", &item.item_id.to_string());
        push_xml_tag(out, 6, "InstanceCount", &item.instance_count.to_string());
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
