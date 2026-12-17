use std::sync::OnceLock;

use regex::Regex;

use crate::magic::TypeMatch;

struct TextRules {
    yara_rule: Regex,
    ps_strong: Regex,
    py_strong: Regex,
    js_strong: Regex,
    vbs_strong: Regex,
    batch_strong: Regex,
    shell_strong: Regex,
    c_strong: Regex,
    html_strong: Regex,
}

fn rules() -> &'static TextRules {
    static RULES: OnceLock<TextRules> = OnceLock::new();
    RULES.get_or_init(|| TextRules {
        yara_rule: Regex::new(
            r"(?ms)^\s*(?:private\s+|global\s+)?rule\s+[A-Za-z_][A-Za-z0-9_]*\b.*\{.*\bcondition\s*:",
        )
        .unwrap(),
        ps_strong: Regex::new(
            r"(?i)\b(?:Invoke-(?:Expression|WebRequest|RestMethod|Command|Mimikatz)|Get-(?:Process|Service|ChildItem|Content|WmiObject|CimInstance)|Set-(?:ExecutionPolicy|Content|ItemProperty)|New-Object|Write-(?:Host|Output)|Start-(?:Process|Job)|FromBase64String|DownloadString|DownloadFile|-EncodedCommand|-NoProfile|-WindowStyle)\b|\$env:[A-Za-z_]|\[System\.[A-Za-z]",
        )
        .unwrap(),
        py_strong: Regex::new(
            r"(?m)^\s*(?:def\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\)\s*:|class\s+[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?\s*:|from\s+[A-Za-z0-9_.]+\s+import\s+|import\s+[A-Za-z0-9_.,\s]+$|if\s+__name__\s*==\s*['\x22]__main__['\x22]\s*:)",
        )
        .unwrap(),
        js_strong: Regex::new(
            r"(?m)\b(?:function\s+[A-Za-z_$][A-Za-z0-9_$]*\s*\(|const\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=|let\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=|console\.log\s*\(|document\.(?:getElementById|querySelector|write|createElement)|window\.location|module\.exports|require\s*\(['\x22]|=>\s*\{)",
        )
        .unwrap(),
        vbs_strong: Regex::new(
            r"(?im)^\s*(?:On\s+Error\s+Resume\s+Next|Dim\s+[A-Za-z_]|Sub\s+[A-Za-z_]|End\s+Sub|Function\s+[A-Za-z_].*\n[\s\S]*End\s+Function)|\b(?:CreateObject|WScript\.(?:Shell|Echo|CreateObject|Quit)|MsgBox)\b",
        )
        .unwrap(),
        batch_strong: Regex::new(
            r"(?im)^\s*(?:@echo\s+off|setlocal\b|endlocal\b|goto\s+:|::\s)|%~dp0|\b(?:cmd\.exe\s+/c|reg\s+add|schtasks\s+/create)\b",
        )
        .unwrap(),
        shell_strong: Regex::new(
            r"(?m)^\s*(?:export\s+[A-Za-z_][A-Za-z0-9_]*=|if\s+\[\s+.*\s+\];\s*then|for\s+[A-Za-z_][A-Za-z0-9_]*\s+in\s+.*;\s*do|fi\s*$|done\s*$|chmod\s+\+x\b)",
        )
        .unwrap(),
        c_strong: Regex::new(
            r"(?m)^\s*#include\s+[<'\x22][^>'\x22]+[>'\x22]|\bint\s+main\s*\(|\btypedef\s+struct\b|\bprintf\s*\(",
        )
        .unwrap(),
        html_strong: Regex::new(
            r"(?i)<!doctype\s+html\b|<html[\s>]|<head[\s>]|<body[\s>]|<script[\s>]|<iframe[\s>]",
        )
        .unwrap(),
    })
}

/// Check if byte slice looks like human-readable text (UTF-8 / mostly printable ASCII, no NUL bytes).
pub fn is_likely_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let sample = &data[..data.len().min(8192)];
    if sample.contains(&0) {
        return false;
    }
    let Ok(s) = std::str::from_utf8(sample) else {
        // Check printable ASCII ratio even if trailing UTF-8 sequence was truncated at 8192 boundary
        let printable = sample
            .iter()
            .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7E).contains(&b))
            .count();
        return printable * 100 / sample.len() >= 92;
    };
    let total = s.chars().count();
    if total == 0 {
        return false;
    }
    let control = s
        .chars()
        .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t' | '\x0C'))
        .count();
    control * 100 / total <= 2
}

/// Identify textual & script formats (JSON, XML, HTML, YARA, PowerShell, Python, Shell, Batch, VBS, JS, C, Email, Plain).
pub fn identify_text(data: &[u8], filename: Option<&str>) -> TypeMatch {
    if !is_likely_text(data) {
        return TypeMatch::new("unknown", "application/octet-stream", "data");
    }

    let text = String::from_utf8_lossy(&data[..data.len().min(65_536)]);
    let trimmed = text.trim_start_matches('\u{FEFF}').trim();

    // 1. Shebang inspection
    if let Some(first_line) = trimmed.lines().next() {
        if let Some(shebang) = first_line.strip_prefix("#!") {
            let sb = shebang.to_ascii_lowercase();
            if sb.contains("python") {
                return TypeMatch::new(
                    "code/python",
                    "text/x-python",
                    "Python script, ASCII text executable",
                );
            }
            if sb.contains("bash")
                || sb.contains("/sh")
                || sb.contains("zsh")
                || sb.contains("dash")
            {
                return TypeMatch::new(
                    "code/shell",
                    "text/x-shellscript",
                    "POSIX shell script, ASCII text executable",
                );
            }
            if sb.contains("pwsh") || sb.contains("powershell") {
                return TypeMatch::new("code/powershell", "text/x-powershell", "PowerShell script");
            }
            if sb.contains("node") {
                return TypeMatch::new(
                    "code/javascript",
                    "application/javascript",
                    "Node.js JavaScript script",
                );
            }
            if sb.contains("perl") {
                return TypeMatch::new("code/perl", "text/x-perl", "Perl script");
            }
            if sb.contains("ruby") {
                return TypeMatch::new("code/ruby", "text/x-ruby", "Ruby script");
            }
        }
    }

    // 2. JSON (only when full document parses as a JSON object or array)
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        if let Ok(full_str) = std::str::from_utf8(data) {
            let full_trim = full_str.trim_start_matches('\u{FEFF}').trim();
            if serde_json::from_str::<serde_json::Value>(full_trim).is_ok() {
                return TypeMatch::new("code/json", "application/json", "JSON text data");
            }
        }
    }

    let r = rules();

    // 3. HTML vs XML
    if r.html_strong.is_match(trimmed) {
        return TypeMatch::new("code/html", "text/html", "HTML document text");
    }
    if trimmed.starts_with("<?xml")
        || (trimmed.starts_with('<')
            && trimmed.ends_with('>')
            && trimmed.contains("</")
            && !trimmed.starts_with("<%"))
    {
        return TypeMatch::new("code/xml", "application/xml", "XML document text");
    }

    // 4. YARA rule
    if r.yara_rule.is_match(trimmed) {
        return TypeMatch::new("code/yara", "text/plain", "YARA signature rule");
    }

    // 5. Email (RFC 5322)
    if (trimmed.starts_with("From:")
        || trimmed.starts_with("Return-Path:")
        || trimmed.starts_with("Received:"))
        && (trimmed.contains("\nSubject:") || trimmed.contains("\nMIME-Version:"))
    {
        return TypeMatch::new("document/email", "message/rfc822", "RFC 5322 mail text");
    }

    // 6. Scored language classification across PowerShell, Python, Batch, VBS, JS, Shell, C
    let ps_hits = r.ps_strong.find_iter(trimmed).count();
    let py_hits = r.py_strong.find_iter(trimmed).count();
    let js_hits = r.js_strong.find_iter(trimmed).count();
    let vbs_hits = r.vbs_strong.find_iter(trimmed).count();
    let bat_hits = r.batch_strong.find_iter(trimmed).count();
    let sh_hits = r.shell_strong.find_iter(trimmed).count();
    let c_hits = r.c_strong.find_iter(trimmed).count();

    let ext = filename
        .and_then(|f| f.rsplit('.').next())
        .map(|e| e.to_ascii_lowercase());

    let mut candidates: [(&str, &str, &str, usize); 7] = [
        (
            "code/powershell",
            "text/x-powershell",
            "PowerShell script text",
            ps_hits * 2 + usize::from(matches!(ext.as_deref(), Some("ps1" | "psm1" | "psd1"))),
        ),
        (
            "code/python",
            "text/x-python",
            "Python script text",
            py_hits * 2 + usize::from(matches!(ext.as_deref(), Some("py" | "pyw"))),
        ),
        (
            "code/javascript",
            "application/javascript",
            "JavaScript source text",
            js_hits * 2 + usize::from(matches!(ext.as_deref(), Some("js" | "mjs" | "cjs"))),
        ),
        (
            "code/vbs",
            "text/vbscript",
            "VBScript source text",
            vbs_hits * 2 + usize::from(matches!(ext.as_deref(), Some("vbs" | "vba"))),
        ),
        (
            "code/batch",
            "text/x-msdos-batch",
            "DOS batch file text",
            bat_hits * 2 + usize::from(matches!(ext.as_deref(), Some("bat" | "cmd"))),
        ),
        (
            "code/shell",
            "text/x-shellscript",
            "Shell script text",
            sh_hits * 2 + usize::from(matches!(ext.as_deref(), Some("sh" | "bash" | "zsh"))),
        ),
        (
            "code/c",
            "text/x-c",
            "C source text",
            c_hits * 2 + usize::from(matches!(ext.as_deref(), Some("c" | "h" | "cpp" | "cc"))),
        ),
    ];

    candidates.sort_by_key(|a| std::cmp::Reverse(a.3));
    if candidates[0].3 >= 2 {
        let (ft, mime, magic, _) = candidates[0];
        return TypeMatch::new(ft, mime, magic);
    }

    // Extension tiebreaker for short clean text files
    if let Some(ref e) = ext {
        match e.as_str() {
            "yar" | "yara" => return TypeMatch::new("code/yara", "text/plain", "YARA rule file"),
            "ps1" | "psm1" => {
                return TypeMatch::new(
                    "code/powershell",
                    "text/x-powershell",
                    "PowerShell script text",
                )
            }
            "py" => return TypeMatch::new("code/python", "text/x-python", "Python script text"),
            "js" | "mjs" => {
                return TypeMatch::new(
                    "code/javascript",
                    "application/javascript",
                    "JavaScript source text",
                )
            }
            "vbs" => return TypeMatch::new("code/vbs", "text/vbscript", "VBScript source text"),
            "bat" | "cmd" => {
                return TypeMatch::new("code/batch", "text/x-msdos-batch", "DOS batch file text")
            }
            "sh" | "bash" => {
                return TypeMatch::new("code/shell", "text/x-shellscript", "Shell script text")
            }
            "html" | "htm" => {
                return TypeMatch::new("code/html", "text/html", "HTML document text")
            }
            "xml" => return TypeMatch::new("code/xml", "application/xml", "XML document text"),
            "json" => return TypeMatch::new("code/json", "application/json", "JSON text data"),
            "c" | "h" => return TypeMatch::new("code/c", "text/x-c", "C source text"),
            _ => {}
        }
    }

    TypeMatch::new("text/plain", "text/plain", "UTF-8 Unicode text")
}
