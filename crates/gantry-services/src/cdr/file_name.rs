//! What a recipient's computer does with a file, judged from its name.
//!
//! Operating systems choose a program from the file name. The first bytes of a file and the type its
//! sender declares do not change that. An engine therefore only makes a file safe when it cleans the
//! format that the name opens as: cleaning `a.bat` as an email leaves every command in it working.

use unicode_normalization::UnicodeNormalization as _;

/// Extensions that no program opens by itself, or that open as plain text. Any engine may clean
/// these. Server page extensions such as `.php` are here because downloads are often named after
/// the page that sent them.
const INERT: &[&str] = &[
    "txt", "text", "log", "bin", "dat", "data", "tmp", "part", "download", "file", "unknown",
    "php", "asp", "aspx", "ashx", "axd", "jsp", "jspx", "do", "action", "cfm", "cgi", "nsf",
];

/// Names that programs open only to show the text, or read as plain data. Left out are those that
/// Windows acts on, such as `.ini`, `.reg` and `.url`.
const PLAIN_TEXT: &[&str] = &[
    "txt",
    "text",
    "log",
    "md",
    "markdown",
    "asc",
    "cfg",
    "conf",
    "diff",
    "lst",
    "patch",
    "properties",
    "rst",
    "srt",
    "toml",
    "vtt",
    "yaml",
    "yml",
];

const JSON: &[&str] = &["json", "geojson", "jsonld", "har", "webmanifest"];

const WEB_PAGE: &[&str] = &["html", "htm", "xhtml", "xht", "shtml", "shtm", "stm"];

/// Extensions that run code, change settings or open a web page or link when the file is opened.
/// This list only has to stop engines for binary formats, which accept any other name. Engines for
/// text formats accept nothing beyond their own names, so a missing entry does not let text through.
const RUNS_OR_OPENS_PAGE: &[&str] = &[
    // Windows programs, scripts and shortcuts
    "ade",
    "adp",
    "appinstaller",
    "application",
    "appref-ms",
    "bas",
    "bat",
    "chm",
    "cmd",
    "com",
    "cpl",
    "diagcab",
    "diagcfg",
    "diagpkg",
    "dll",
    "drv",
    "exe",
    "gadget",
    "hlp",
    "hta",
    "htc",
    "img",
    "inf",
    "ins",
    "iso",
    "isp",
    "its",
    "jnlp",
    "js",
    "jse",
    "library-ms",
    "lnk",
    "mad",
    "maf",
    "mag",
    "mam",
    "maq",
    "mar",
    "mas",
    "mat",
    "mau",
    "mav",
    "maw",
    "mda",
    "mde",
    "mdt",
    "mdw",
    "mdz",
    "msc",
    "msh",
    "msh1",
    "msh2",
    "mshxml",
    "msh1xml",
    "msh2xml",
    "msi",
    "msp",
    "mst",
    "msu",
    "ocx",
    "ops",
    "osd",
    "pcd",
    "pif",
    "prf",
    "prg",
    "printerexport",
    "ps1",
    "ps1xml",
    "ps2",
    "ps2xml",
    "psc1",
    "psc2",
    "psd1",
    "psm1",
    "rdp",
    "reg",
    "scf",
    "scr",
    "sct",
    "search-ms",
    "searchconnector-ms",
    "settingcontent-ms",
    "shb",
    "shs",
    "sys",
    "theme",
    "themepack",
    "url",
    "vb",
    "vbe",
    "vbp",
    "vbs",
    "vhd",
    "vhdx",
    "vsmacros",
    "vsw",
    "website",
    "ws",
    "wsc",
    "wsf",
    "wsh",
    "xbap",
    "xll",
    "xnk",
    // Queries and text formats that a spreadsheet opens and runs
    "dif",
    "dqy",
    "iqy",
    "odc",
    "oqy",
    "rqy",
    "slk",
    "sylk",
    "wll",
    // Other systems and languages
    "applescript",
    "awk",
    "bash",
    "class",
    "command",
    "csh",
    "desktop",
    "dylib",
    "elf",
    "fileloc",
    "fish",
    "groovy",
    "inetloc",
    "ksh",
    "lua",
    "mjs",
    "cjs",
    "mobileconfig",
    "pl",
    "pm",
    "py",
    "pyc",
    "pyo",
    "pyw",
    "pyz",
    "rb",
    "run",
    "scpt",
    "sh",
    "so",
    "tcl",
    "terminal",
    "tool",
    "webloc",
    "workflow",
    "zsh",
    // Web pages and data that a browser or another program interprets as text
    "html",
    "htm",
    "xhtml",
    "xht",
    "shtml",
    "shtm",
    "stm",
    "mht",
    "mhtml",
    "webarchive",
    "svg",
    "svgz",
    "xml",
    "xsl",
    "xslt",
    "csv",
    "tsv",
];

/// Office, PDF, image, media and archive files.
const DOCUMENTS: &[&str] = &[
    "pdf", "doc", "docx", "docm", "dot", "dotx", "dotm", "xls", "xlsx", "xlsm", "xlsb", "xlt",
    "xltx", "xltm", "ppt", "pptx", "pptm", "pps", "ppsx", "ppsm", "pot", "potx", "potm", "vsd",
    "vsdx", "vsdm", "msg", "odt", "ods", "odp", "ott", "ots", "otp", "epub", "jpg", "jpeg", "png",
    "gif", "bmp", "webp", "tif", "tiff", "ico", "qoi", "tga", "heic", "avif", "psd", "ai", "eps",
    "ps", "mp3", "mp4", "wav", "avi", "mov", "mkv", "zip", "jar", "apk", "7z", "rar", "tar", "gz",
    "tgz", "bz2", "xz", "zst", "cab",
];

const TEXT_ENGINES: &[&str] = &[
    "email-cdr",
    "rtf-cdr",
    "ics-cdr",
    "vcf-cdr",
    "csv-cdr",
    "text-cdr",
    "html-svg-cdr",
    "xml-cdr",
    "json-cdr",
];

/// Every extension the name could be read as having.
///
/// Windows drops trailing dots and spaces, and `a.bat:notes.txt` and `a.bat::$DATA` both reach
/// `a.bat`. Underscores are dropped from the end as well because Gantry writes them in place of
/// characters it removes from names.
fn extensions(filename: &str) -> Vec<String> {
    let base = filename.rsplit(['/', '\\']).next().unwrap_or(filename);
    base.split([':', '\0'])
        .filter_map(|reading| {
            let visible: String = reading.chars().filter(|c| !is_unseen(*c)).collect();
            let trimmed =
                visible.trim_end_matches(|c: char| c == '.' || c == '_' || c.is_whitespace());
            let (_, ext) = trimmed.rsplit_once('.')?;
            looks_like_extension(ext).then(|| ext.to_ascii_lowercase())
        })
        .collect()
}

/// A name for a file that is handed on. Letters of every language, spaces, and most punctuation stay.
/// Replaced is what Windows does not allow, what looks like a separator, and what cannot be seen.
pub fn safe_name(raw: &str, fallback: &str) -> String {
    /// Room for what is added to a name on the way, within the 255 bytes that disks allow.
    const MAX_BYTES: usize = 200;
    let is_unsafe = |c: char| {
        matches!(
            c,
            '\\' | '/' | ':' | '*' | '?' | '<' | '>' | '|' | ';'
            // Slashes, backslashes, and a colon of other kinds.
                | '\u{2044}' | '\u{2215}' | '\u{2216}' | '\u{29F5}' | '\u{29F8}' | '\u{29F9}'
                | '\u{FE68}' | '\u{FF0F}' | '\u{FF1A}' | '\u{FF3C}'
                | '\u{E000}'..='\u{F8FF}'
                | '\u{FFF0}'..='\u{FFFF}'
        )
    };
    let leaf = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let clean: String = leaf
        .nfc()
        .filter(|c| !is_unseen(*c))
        .map(|c| if is_unsafe(c) { '_' } else { c })
        .collect();
    let clean = clean.trim().trim_end_matches(['.', ' ']);
    if clean.trim_matches(['.', ' ', '_']).is_empty() && !clean.contains('_') {
        return fallback.to_string();
    }
    // Windows takes `con.txt` and the like for a device, whatever the extension.
    let stem = clean.split('.').next().unwrap_or(clean).trim_end();
    let is_device = matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
    ) || (stem.len() == 4
        && stem.is_ascii()
        && matches!(stem[..3].to_ascii_uppercase().as_str(), "COM" | "LPT")
        && stem.ends_with(|c: char| c.is_ascii_digit()));
    if is_device {
        return format!("_{clean}");
    }
    if clean.len() <= MAX_BYTES {
        return clean.to_string();
    }
    // The extension decides how the file is checked and opened, so shorten what comes before it.
    let ext_at = clean.rfind('.').filter(|at| clean.len() - at <= 16);
    let ext = ext_at.map_or("", |at| &clean[at..]);
    let mut end = MAX_BYTES - ext.len();
    while !clean.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{ext}", &clean[..end])
}

/// Whether `c` turns the text after it around, so that `invoice\u{202E}fdp.exe` shows as
/// `invoiceexe.pdf`.
pub(crate) fn turns_text(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn is_unseen(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            // Not allowed in Windows file names, and some programs leave it out.
            '"'
                | '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
        )
}

/// False for the text after the last dot in names such as `Notes v1.2` or `Dr. Smith`.
fn looks_like_extension(ext: &str) -> bool {
    ext.len() <= 24
        && ext.bytes().any(|b| b.is_ascii_alphabetic())
        && ext.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn every_reading(filename: &str, accept: impl Fn(&str) -> bool) -> bool {
    extensions(filename).iter().all(|ext| accept(ext))
}

/// True when `engine`, named as in its report, cleans the format that `filename` opens as.
///
/// `mime` tells the web page and SVG modes of the `html-svg-cdr` engine apart. They differ because a
/// browser reads SVG as XML: text that is harmless in one can run in the other.
pub fn engine_suits_name(engine: &str, mime: &str, filename: &str) -> bool {
    let own: &[&str] = match engine {
        "email-cdr" => &["eml", "email"],
        // Word reads RTF whatever its extension says, and many `.doc` files are RTF.
        "rtf-cdr" => &["rtf", "doc", "dot"],
        "ics-cdr" => &["ics", "ical", "icalendar", "ifb", "vcs"],
        "vcf-cdr" => &["vcf", "vcard"],
        // Reporting systems often send CSV text named `.xls`.
        "csv-cdr" => &["csv", "tsv", "tab", "xls"],
        "text-cdr" => {
            let own = ["mdown", "mkd"];
            return every_reading(filename, |ext| {
                INERT.contains(&ext) || PLAIN_TEXT.contains(&ext) || own.contains(&ext)
            });
        }
        "html-svg-cdr" if mime == "image/svg+xml" => &["svg", "xml"],
        "html-svg-cdr" => &["html", "htm", "xhtml", "xht", "shtml", "shtm", "stm", "xml"],
        "xml-cdr" => &[
            "xml", "xsd", "wsdl", "rss", "atom", "kml", "gpx", "gml", "plist", "config", "resx",
            "xliff", "xlf", "xmp",
        ],
        "json-cdr" => JSON,
        // An empty attachment or archive member holds nothing to run.
        "empty-file" => return true,
        _ => return every_reading(filename, |ext| !RUNS_OR_OPENS_PAGE.contains(&ext)),
    };
    every_reading(filename, |ext| INERT.contains(&ext) || own.contains(&ext))
}

/// True when the name opens as plain text. A name without an extension, such as `README`, goes by
/// whether the content is text.
pub fn is_plain_text(filename: &str, content_is_text: bool) -> bool {
    match extensions(filename).as_slice() {
        [] => content_is_text,
        readings => readings.iter().all(|e| PLAIN_TEXT.contains(&e.as_str())),
    }
}

/// True when the name opens as an HTML page, whatever the content looks like.
pub fn opens_as_web_page(filename: &str) -> bool {
    extensions(filename)
        .iter()
        .any(|ext| WEB_PAGE.contains(&ext.as_str()))
}

/// True when the name is for JSON.
pub fn opens_as_json(filename: &str) -> bool {
    let readings = extensions(filename);
    !readings.is_empty() && readings.iter().all(|e| JSON.contains(&e.as_str()))
}

/// True when the name opens as an SVG image.
pub fn opens_as_svg(filename: &str) -> bool {
    extensions(filename)
        .iter()
        .any(|ext| matches!(ext.as_str(), "svg" | "svgz"))
}

/// True when opening a file with this name runs code or follows a link, and not when it opens as a
/// page or a document that Gantry can clean.
pub fn runs_code(filename: &str) -> bool {
    extensions(filename).iter().any(|ext| {
        RUNS_OR_OPENS_PAGE.contains(&ext.as_str())
            && !WEB_PAGE.contains(&ext.as_str())
            && !matches!(ext.as_str(), "svg" | "svgz" | "xml" | "csv" | "tsv")
    })
}

/// True for script extensions that web servers also use for pages, as in `/search.py`.
pub fn is_server_script(filename: &str) -> bool {
    extensions(filename)
        .iter()
        .all(|ext| matches!(ext.as_str(), "pl" | "py" | "rb"))
}

/// True when some program is known to open files with this extension.
pub fn is_known(filename: &str) -> bool {
    extensions(filename).iter().any(|ext| {
        let ext = ext.as_str();
        !INERT.contains(&ext)
            && (RUNS_OR_OPENS_PAGE.contains(&ext)
                || DOCUMENTS.contains(&ext)
                || TEXT_ENGINES
                    .iter()
                    .any(|engine| engine_suits_name(engine, "", filename)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_kept_but_for_what_is_dangerous() {
        for (name, expected) in [
            (
                "Résumé – été (final) & more.docx",
                "Résumé – été (final) & more.docx",
            ),
            ("e\u{301}te\u{301}.txt", "été.txt"),
            ("報告 1.xlsx", "報告 1.xlsx"),
            ("a/b\\c:d*e?.txt", "c_d_e_.txt"),
            ("a\u{2215}b\u{FF0F}c.txt", "a_b_c.txt"),
            ("invoice\u{202E}fdp.exe ", "invoicefdp.exe"),
            ("a\r\nb\0.txt", "ab.txt"),
            ("notes.txt. . ", "notes.txt"),
            ("con.txt", "_con.txt"),
            ("COM1", "_COM1"),
            ("console.txt", "console.txt"),
            (".gitignore", ".gitignore"),
            ("..", "none"),
            (" ", "none"),
            ("", "none"),
        ] {
            assert_eq!(safe_name(name, "none"), expected, "{name:?}");
        }
        let long = safe_name(&format!("{}.docx", "é".repeat(300)), "none");
        assert!(long.len() <= 200 && long.ends_with("é.docx"), "{long}");
    }

    #[test]
    fn reads_names_the_way_windows_does() {
        for name in [
            "a.bat",
            "A.BAT",
            "a.bat.",
            "a.bat ",
            "a.bat. . ",
            "a.bat_",
            "a.txt.bat",
            "dir/a.bat",
            "C:\\x\\a.bat",
            "a.bat::$DATA",
            "a.bat:notes.txt",
            "a.bat\0.txt",
            "a.b\u{200b}at",
            "a.bat\u{202e}",
            "a.b\"at",
        ] {
            assert!(runs_code(name), "{name:?} runs a batch file");
            assert!(
                !engine_suits_name("email-cdr", "message/rfc822", name),
                "{name:?}"
            );
            assert!(
                !engine_suits_name("image-cdr", "image/png", name),
                "{name:?}"
            );
        }
    }

    #[test]
    fn names_without_a_real_extension_suit_any_engine() {
        for name in [
            "report",
            "Notes v1.2",
            "Dr. Smith letter",
            "Minutes 24.12.2026",
            "a.txt",
            "payload.bin",
            "download.php",
        ] {
            assert!(!runs_code(name), "{name:?}");
            assert!(
                engine_suits_name("email-cdr", "message/rfc822", name),
                "{name:?}"
            );
            assert!(
                engine_suits_name("pdf-cdr", "application/pdf", name),
                "{name:?}"
            );
        }
    }

    #[test]
    fn web_page_and_svg_rules_are_not_interchangeable() {
        assert!(engine_suits_name("html-svg-cdr", "text/html", "a.html"));
        assert!(!engine_suits_name(
            "html-svg-cdr",
            "image/svg+xml",
            "a.html"
        ));
        assert!(engine_suits_name("html-svg-cdr", "image/svg+xml", "a.svg"));
        assert!(!engine_suits_name("html-svg-cdr", "text/html", "a.svg"));
    }

    #[test]
    fn text_engines_refuse_names_they_do_not_know() {
        for engine in TEXT_ENGINES {
            assert!(!engine_suits_name(engine, "", "a.unheardof"), "{engine}");
        }
        assert!(engine_suits_name(
            "pdf-cdr",
            "application/pdf",
            "a.unheardof"
        ));
    }
}
