//! Files that start a program, or open a file on another computer, when somebody opens them or only
//! looks at the folder: Windows shortcuts (`.lnk`), and small text files that Windows treats alike.

use std::sync::OnceLock;

use regex::Regex;

/// Programs that run whatever command they are given.
const INTERPRETERS: &[&str] = &[
    "bash",
    "bitsadmin",
    "certutil",
    "cmd",
    "cmstp",
    "conhost",
    "cscript",
    "curl",
    "forfiles",
    "ftp",
    "hh",
    "installutil",
    "msbuild",
    "mshta",
    "node",
    "odbcconf",
    "pcalua",
    "powershell",
    "powershell_ise",
    "pwsh",
    "python",
    "pythonw",
    "regasm",
    "regsvcs",
    "regsvr32",
    "rundll32",
    "schtasks",
    "scriptrunner",
    "ssh",
    "wmic",
    "wscript",
    "wsl",
];
/// Windows shows no more of a command than this. Longer ones are padded to hide their end.
const SHOWN_CHARS: usize = 260;
/// White space in a row that nobody types.
const PADDING: usize = 32;
/// Less than this after the end of a shortcut is no program.
pub(crate) const MIN_APPENDED: usize = 512;

/// What is in a Windows shortcut (MS-SHLLINK).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Shortcut {
    pub target: String,
    pub arguments: String,
    pub working_dir: String,
    pub icon: String,
    pub description: String,
    /// The computer that it was made on.
    pub computer: String,
    /// Where data that is not part of the shortcut starts, if there is any.
    pub end: usize,
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let part = self.data.get(self.at..self.at.checked_add(len)?)?;
        self.at += len;
        Some(part)
    }

    fn u16(&mut self) -> Option<usize> {
        let bytes = self.take(2)?;
        Some(usize::from(u16::from_le_bytes(bytes.try_into().ok()?)))
    }

    /// A string with its number of characters in front.
    fn counted(&mut self, wide: bool) -> Option<String> {
        let count = self.u16()?;
        let bytes = self.take(if wide { count * 2 } else { count })?;
        Some(if wide { utf16(bytes) } else { latin1(bytes) })
    }
}

fn u32_at(data: &[u8], at: usize) -> Option<usize> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    usize::try_from(u32::from_le_bytes(bytes.try_into().ok()?)).ok()
}

/// Text up to the first NUL.
fn utf16(bytes: &[u8]) -> String {
    let units = bytes.as_chunks::<2>().0.iter().copied();
    let units: Vec<u16> = units
        .map(u16::from_le_bytes)
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn latin1(bytes: &[u8]) -> String {
    let text = bytes.iter().take_while(|byte| **byte != 0);
    text.map(|byte| char::from(*byte)).collect()
}

/// The path in the part that says where the target was when the shortcut was made.
fn link_info(info: &[u8]) -> Option<String> {
    const LOCAL: usize = 1;
    const NETWORK: usize = 2;
    let (header, flags) = (u32_at(info, 4)?, u32_at(info, 8)?);
    let text = |at: usize| {
        let offset = u32_at(info, at).filter(|offset| *offset != 0)?;
        info.get(offset..).map(latin1)
    };
    let wide = |at: usize| {
        let offset = u32_at(info, at).filter(|offset| header >= 0x24 && *offset != 0)?;
        info.get(offset..).map(utf16)
    };
    let rest = wide(0x20).or_else(|| text(0x18)).unwrap_or_default();
    if flags & NETWORK != 0 {
        let network = info.get(u32_at(info, 0x14)?..)?;
        let share = latin1(network.get(u32_at(network, 8)?..)?);
        let rest = rest.trim_start_matches('\\');
        return Some(format!("{}\\{rest}", share.trim_end_matches('\\')));
    }
    let base = wide(0x1C).or_else(|| text(0x10));
    base.filter(|_| flags & LOCAL != 0)
        .map(|base| base + rest.as_str())
}

/// The path in the list of folders that lead to the target. Windows goes by this one first.
fn id_list(list: &[u8]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut items = Reader { data: list, at: 0 };
    while let Some(len) = items.u16().filter(|len| *len > 2) {
        let Some(item) = items.take(len - 2) else {
            break;
        };
        let name = match item.first() {
            // A drive, such as `C:\`.
            Some(0x20..=0x2F) => latin1(&item[1..]),
            // A share, a server, or something else on the network.
            Some(0x40..=0x4F) => item.get(3..).map(latin1).unwrap_or_default(),
            // A folder or a file: a short name, and then a longer one behind a mark.
            Some(0x30..=0x3F) => {
                let short = item.get(12..).map(latin1).unwrap_or_default();
                long_name(item).unwrap_or(short)
            }
            _ => String::new(),
        };
        if !name.is_empty() {
            parts.push(name.trim_end_matches('\\').to_string());
        }
    }
    parts.join("\\")
}

/// The name of a folder or file as people see it, which follows a mark. How far it is from there
/// depends on the version of Windows.
fn long_name(item: &[u8]) -> Option<String> {
    let mark = item
        .windows(4)
        .position(|w| w == [0x04, 0x00, 0xEF, 0xBE])?;
    let version = item.get(mark.checked_sub(2)?)?;
    let distance = match version {
        0..=2 => return None,
        3..=6 => 16,
        7 => 34,
        8 => 38,
        _ => 42,
    };
    let name = utf16(item.get(mark + distance..)?);
    (!name.is_empty() && !name.contains(char::is_control)).then_some(name)
}

/// Read a Windows shortcut. Returns `None` if this is not one, or is cut short.
pub(crate) fn read_lnk(data: &[u8]) -> Option<Shortcut> {
    const HEADER: usize = 76;
    const ID_LIST: usize = 1;
    const LINK_INFO: usize = 1 << 1;
    const NAME: usize = 1 << 2;
    const RELATIVE_PATH: usize = 1 << 3;
    const WORKING_DIR: usize = 1 << 4;
    const ARGUMENTS: usize = 1 << 5;
    const ICON: usize = 1 << 6;
    const UNICODE: usize = 1 << 7;
    /// Blocks at the end: the target with variables in it, and the computer.
    const ENVIRONMENT: usize = 0xA000_0001;
    const TRACKER: usize = 0xA000_0003;
    const ICON_ENVIRONMENT: usize = 0xA000_0007;

    if data.len() < HEADER || u32_at(data, 0)? != HEADER {
        return None;
    }
    let flags = u32_at(data, 20)?;
    let mut reader = Reader { data, at: HEADER };
    let mut link = Shortcut::default();
    if flags & ID_LIST != 0 {
        let len = reader.u16()?;
        link.target = id_list(reader.take(len)?);
    }
    if flags & LINK_INFO != 0 {
        let len = u32_at(data, reader.at)?;
        let info = reader.take(len)?;
        if let Some(path) = link_info(info).filter(|path| path.len() > 3) {
            link.target = path;
        }
    }
    let wide = flags & UNICODE != 0;
    let mut text = |flag: usize| match flags & flag {
        0 => Some(String::new()),
        _ => reader.counted(wide),
    };
    link.description = text(NAME)?;
    let relative = text(RELATIVE_PATH)?;
    link.working_dir = text(WORKING_DIR)?;
    link.arguments = text(ARGUMENTS)?;
    link.icon = text(ICON)?;
    if link.target.is_empty() {
        link.target = relative;
    }
    while let Some(len) = u32_at(data, reader.at) {
        if len < 8 {
            reader.at += 4;
            break;
        }
        let Some(block) = reader.take(len) else {
            break;
        };
        let expanded = |block: &[u8]| {
            let wide = block.get(268..788).map(utf16).unwrap_or_default();
            if wide.is_empty() {
                block.get(8..268).map(latin1).unwrap_or_default()
            } else {
                wide
            }
        };
        match u32_at(block, 4)? {
            // Windows uses this one if it is there.
            ENVIRONMENT => link.target = Some(expanded(block)).filter(|t| !t.is_empty())?,
            ICON_ENVIRONMENT => link.icon = expanded(block),
            TRACKER => link.computer = block.get(16..32).map(latin1).unwrap_or_default(),
            _ => {}
        }
    }
    link.end = reader.at.min(data.len());
    Some(link)
}

/// What is wrong with a shortcut or a file of that kind: a short name for each reason, and what
/// shows it.
pub(crate) type Findings = Vec<(&'static str, String)>;

impl Shortcut {
    /// The command as Windows runs it.
    pub(crate) fn command(&self) -> String {
        format!("{} {}", self.target, self.arguments)
            .trim()
            .to_string()
    }

    pub(crate) fn judge(&self, data: &[u8]) -> Findings {
        let mut found = Findings::new();
        if runs_a_command(&self.target, &self.arguments) {
            found.push(("runs_command", shortened(&self.command())));
        }
        for path in [&self.target, &self.icon, &self.working_dir] {
            if is_on_a_share(path) {
                found.push(("network_share", path.clone()));
            }
        }
        found.extend(shares_in(&self.arguments).map(|share| ("network_share", share)));
        let mut blank = 0;
        let is_padded = self.arguments.chars().any(|c| {
            blank = if c.is_whitespace() { blank + 1 } else { 0 };
            blank >= PADDING
        });
        if is_padded || self.arguments.chars().count() > SHOWN_CHARS {
            let hidden = self.arguments.split_whitespace().collect::<Vec<_>>();
            found.push(("hidden_command", shortened(&hidden.join(" "))));
        }
        let appended = data.len() - self.end;
        if appended >= MIN_APPENDED {
            found.push(("appended_data", format!("{appended} bytes after the end")));
        }
        found
    }
}

fn shortened(text: &str) -> String {
    const MAX: usize = 400;
    let mut short: String = text.chars().take(MAX).collect();
    if short.len() < text.len() {
        short.push('…');
    }
    short
}

/// Whether a program that takes commands is given one.
fn runs_a_command(target: &str, arguments: &str) -> bool {
    let name = target.trim().trim_matches('"').to_ascii_lowercase();
    let name = name.rsplit(['\\', '/']).next().unwrap_or_default();
    let name = name.strip_suffix(".exe").unwrap_or(name);
    let arguments = arguments.trim().to_ascii_lowercase();
    match name {
        // Uninstallers are shortcuts to this one, and are harmless.
        "msiexec" | "explorer" => arguments.contains("://") || arguments.contains("\\\\"),
        _ => INTERPRETERS.contains(&name) && !arguments.is_empty(),
    }
}

/// Whether a path is on another computer, as in `\\server\share`, `//server/share`, or
/// `file://server/share`. `file:///C:/a` and `\\.\device` are on this one.
pub(crate) fn is_on_a_share(path: &str) -> bool {
    let path = path.trim().to_ascii_lowercase().replace('\\', "/");
    let path = path.strip_prefix("file:").unwrap_or(&path);
    let host = path.trim_start_matches('/');
    let slashes = path.len() - host.len();
    let host = host.split(['/', '@', ':']).next().unwrap_or_default();
    (slashes == 2 || slashes == 4) && !matches!(host, "" | "." | "?" | "localhost" | "127.0.0.1")
}

/// The shares that a command mentions.
fn shares_in(command: &str) -> impl Iterator<Item = String> + '_ {
    static SHARE: OnceLock<Regex> = OnceLock::new();
    let share = SHARE.get_or_init(|| {
        Regex::new(r#"(?:^|[\s"'=,;(:])(\\\\[\w.-]+(?:@\w+)*\\[^\s"',;)&|<>]+)"#).expect("static")
    });
    share
        .captures_iter(command)
        .map(|found| found[1].to_string())
        .filter(|path| is_on_a_share(path))
}

/// Judge a small text file that Windows acts on, going by its name. Returns `None` for any other
/// file.
pub(crate) fn judge_by_name(name: &str, text: &str) -> Option<Findings> {
    static ELEMENT: OnceLock<Regex> = OnceLock::new();
    let name = name.rsplit(['/', '\\']).next()?.to_ascii_lowercase();
    let ending = name.rsplit_once('.')?.1;
    let settings = |separator: char| {
        text.lines()
            .filter_map(move |line| line.split_once(separator))
            .map(|(key, value)| (key.trim().to_ascii_lowercase(), value.trim().to_string()))
            .collect::<Vec<_>>()
    };
    let mut found = Findings::new();
    match ending {
        // Windows gets the icon of these when it shows the folder that they are in.
        "url" | "scf" | "theme" | "themepack" | "website" => {
            for (key, value) in settings('=') {
                if is_on_a_share(&value) {
                    found.push(("network_share", value));
                } else if key == "url" && !opens_in_browser(&value) {
                    found.push(("runs_command", shortened(&value)));
                }
            }
        }
        "ini" | "inf" if matches!(name.as_str(), "desktop.ini" | "autorun.inf") => {
            for (key, value) in settings('=') {
                if is_on_a_share(&value) {
                    found.push(("network_share", value));
                } else if matches!(key.as_str(), "open" | "shellexecute") {
                    found.push(("runs_command", shortened(&value)));
                }
            }
        }
        // Folders and searches that show what is on another computer as if it were here.
        "library-ms" | "searchconnector-ms" | "settingcontent-ms" | "asx" | "wax" | "wvx"
        | "jnlp" => {
            let element = ELEMENT.get_or_init(|| {
                Regex::new(
                    r#"(?is)<(?:\w+:)?(url|deeplink)\b[^>]*>\s*([^<]+?)\s*<|\b(href|codebase|src)\s*=\s*["']([^"']+)["']"#,
                )
                .expect("static")
            });
            for part in element.captures_iter(text) {
                let key = part.get(1).or(part.get(3)).map_or("", |m| m.as_str());
                let value = part.get(2).or(part.get(4)).map_or("", |m| m.as_str());
                let value = quick_xml::escape::unescape(value).unwrap_or(value.into());
                let is_web = ending.ends_with("-ms") && value.to_lowercase().starts_with("http");
                if key.eq_ignore_ascii_case("deeplink") {
                    found.push(("runs_command", shortened(&value)));
                } else if is_on_a_share(&value) || is_web {
                    found.push(("network_share", value.into_owned()));
                }
            }
        }
        "rdp" => {
            let setting = |wanted: &str| {
                let line = settings(':').into_iter().find(|(key, _)| key == wanted);
                let value = line?.1;
                Some(value.split_once(':')?.1.trim().to_string()).filter(|v| !v.is_empty())
            };
            let server = setting("full address").unwrap_or_default();
            if let Some(drives) = setting("drivestoredirect") {
                found.push((
                    "gives_drives",
                    format!("{server} can use these drives: {drives}"),
                ));
            }
            if let Some(shell) = setting("alternate shell") {
                found.push((
                    "runs_command",
                    format!("on {server}: {}", shortened(&shell)),
                ));
            }
        }
        _ => return None,
    }
    Some(found)
}

/// Whether a link opens a web page, writes an email, or shows a file on this computer. Any other
/// kind hands it to a program.
fn opens_in_browser(link: &str) -> bool {
    let link = link.trim().to_ascii_lowercase();
    let is_program = [
        ".exe", ".bat", ".cmd", ".com", ".js", ".vbs", ".hta", ".lnk",
    ]
    .iter()
    .any(|ending| link.ends_with(ending));
    let is_known = ["http://", "https://", "mailto:"]
        .iter()
        .any(|scheme| link.starts_with(scheme));
    is_known || (link.starts_with("file:///") && !is_program) || !link.contains(':')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A shortcut with a path in each of the places that can have one, if it is given.
    fn lnk(local: &str, relative: &str, arguments: &str, expanded: &str) -> Vec<u8> {
        let mut flags = 1u32 << 7 | 1 << 5;
        let mut body = Vec::new();
        if !local.is_empty() {
            flags |= 1 << 1;
            let is_share = local.starts_with('\\');
            let mut info = Vec::new();
            for n in [0, 0x1C, if is_share { 2 } else { 1 }, 0, 0x1C, 0x1C, 0] {
                info.extend(u32::to_le_bytes(n));
            }
            if is_share {
                for n in [0u32, 0, 20, 0, 0] {
                    info.extend(n.to_le_bytes());
                }
            }
            info.extend(local.bytes());
            info.push(0);
            let (info_len, end) = (info.len() as u32 + 1, info.len() as u32);
            info.push(0);
            info[..4].copy_from_slice(&info_len.to_le_bytes());
            info[24..28].copy_from_slice(&end.to_le_bytes());
            body.extend(info);
        }
        if !relative.is_empty() {
            flags |= 1 << 3;
            body.extend((relative.encode_utf16().count() as u16).to_le_bytes());
            body.extend(wide(relative));
        }
        body.extend((arguments.encode_utf16().count() as u16).to_le_bytes());
        body.extend(wide(arguments));
        if !expanded.is_empty() {
            body.extend(788u32.to_le_bytes());
            body.extend(0xA000_0001u32.to_le_bytes());
            let mut block = vec![0; 780];
            block[260..260 + expanded.len() * 2].copy_from_slice(&wide(expanded));
            body.extend(block);
        }
        body.extend([0; 4]);
        let mut out = vec![0; 76];
        out[0] = 0x4C;
        out[20..24].copy_from_slice(&flags.to_le_bytes());
        out.extend(body);
        out
    }

    fn reasons(data: &[u8]) -> Vec<&'static str> {
        let link = read_lnk(data).unwrap();
        link.judge(data).into_iter().map(|(why, _)| why).collect()
    }

    #[test]
    fn reads_the_command_of_a_shortcut_wherever_it_is() {
        let cmd = r"C:\Windows\System32\cmd.exe";
        let link = read_lnk(&lnk(cmd, "", "/c calc", "")).unwrap();
        assert_eq!(link.command(), format!("{cmd} /c calc"));
        let link = read_lnk(&lnk("", r"..\a.exe", "", "")).unwrap();
        assert_eq!(link.command(), r"..\a.exe");
        // The one with variables wins.
        let link = read_lnk(&lnk(r"C:\a.txt", "", "-c 1", "%windir%\\pwsh.exe")).unwrap();
        assert_eq!(link.command(), "%windir%\\pwsh.exe -c 1");
        let link = read_lnk(&lnk(r"\\files.example\a", "", "", "")).unwrap();
        assert_eq!(link.target, r"\\files.example\a\");
    }

    #[test]
    fn only_shortcuts_that_run_a_command_or_leave_the_computer_stand_out() {
        for (target, arguments, expected) in [
            (r"C:\Program Files\App\app.exe", "--open", vec![]),
            (r"C:\Windows\System32\cmd.exe", "", vec![]),
            (r"C:\Windows\System32\msiexec.exe", "/x{1234}", vec![]),
            (r"C:\Users\a\Report.docx", "", vec![]),
            (
                r"C:\Windows\System32\cmd.exe",
                "/c calc",
                vec!["runs_command"],
            ),
            (
                r"C:\Windows\explorer.exe",
                r"\\a.example\b",
                vec!["runs_command", "network_share"],
            ),
            (r"\\a.example\b", "", vec!["network_share"]),
        ] {
            assert_eq!(
                reasons(&lnk(target, "", arguments, "")),
                expected,
                "{target}"
            );
        }
        let hidden = format!("/c{}calc", " ".repeat(300));
        let hidden = reasons(&lnk(r"C:\a\powershell.exe", "", &hidden, ""));
        assert_eq!(hidden, ["runs_command", "hidden_command"]);
        let mut appended = lnk(r"C:\a.txt", "", "", "");
        appended.extend([1; 600]);
        assert_eq!(reasons(&appended), ["appended_data"]);
    }

    #[test]
    fn damaged_shortcuts_do_no_harm() {
        let whole = lnk(r"\\a.example\b", "x", "/c calc", "%a%");
        for end in 0..whole.len() {
            let _ = read_lnk(&whole[..end]);
            let mut changed = whole.clone();
            changed[end] ^= 0xFF;
            if let Some(link) = read_lnk(&changed) {
                let _ = link.judge(&changed);
            }
        }
    }

    #[test]
    fn small_files_that_windows_acts_on_are_judged_by_name() {
        for (name, text, expected) in [
            (
                "a.url",
                "[InternetShortcut]\r\nURL=https://www.example.org/\r\n",
                vec![],
            ),
            (
                "a.url",
                "URL=file://a.example/b/c.zip",
                vec!["network_share"],
            ),
            (
                "a.url",
                "URL=https://a.example/\nIconFile=\\\\b.example\\c.ico",
                vec!["network_share"],
            ),
            (
                "a.url",
                "URL=search-ms:query=a&crumb=location:b",
                vec!["runs_command"],
            ),
            (
                "a.url",
                "URL=file:///C:/Windows/System32/calc.exe",
                vec!["runs_command"],
            ),
            (
                "x/desktop.ini",
                "[.ShellClassInfo]\nIconResource=\\\\a.example\\b,1",
                vec!["network_share"],
            ),
            (
                "desktop.ini",
                "[.ShellClassInfo]\nIconResource=C:\\a.dll,1",
                vec![],
            ),
            (
                "autorun.inf",
                "[autorun]\nopen=setup.exe",
                vec!["runs_command"],
            ),
            (
                "Docs.library-ms",
                "<l:url xmlns:l=\"a\">\\\\a.example\\b</l:url>",
                vec!["network_share"],
            ),
            (
                "Docs.searchConnector-ms",
                "<url>https://a.example/dav</url>",
                vec!["network_share"],
            ),
            (
                "a.settingcontent-ms",
                "<DeepLink>%windir%\\cmd.exe /c calc</DeepLink>",
                vec!["runs_command"],
            ),
            (
                "a.rdp",
                "full address:s:a.example\ndrivestoredirect:s:*",
                vec!["gives_drives"],
            ),
            (
                "a.rdp",
                "full address:s:a.example\ndrivestoredirect:s:",
                vec![],
            ),
        ] {
            let found = judge_by_name(name, text).unwrap();
            let reasons: Vec<_> = found.iter().map(|(why, _)| *why).collect();
            assert_eq!(reasons, expected, "{name}: {text}");
        }
        assert!(judge_by_name("setup.ini", "a=\\\\a.example\\b").is_none());
        assert!(judge_by_name("notes.txt", "URL=file://a.example/b").is_none());
    }
}
