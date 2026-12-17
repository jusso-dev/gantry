/// Built-in MITRE ATT&CK Enterprise technique reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttackTechnique {
    pub id: &'static str,
    pub name: &'static str,
    pub tactics: &'static [&'static str],
}

/// Curated MITRE ATT&CK lookup table covering key techniques used in malware analysis heuristics.
pub const ATTACK_TECHNIQUES: &[AttackTechnique] = &[
    // Initial Access
    AttackTechnique {
        id: "T1189",
        name: "Drive-by Compromise",
        tactics: &["initial-access"],
    },
    AttackTechnique {
        id: "T1190",
        name: "Exploit Public-Facing Application",
        tactics: &["initial-access"],
    },
    AttackTechnique {
        id: "T1566",
        name: "Phishing",
        tactics: &["initial-access"],
    },
    AttackTechnique {
        id: "T1566.001",
        name: "Spearphishing Attachment",
        tactics: &["initial-access"],
    },
    AttackTechnique {
        id: "T1566.002",
        name: "Spearphishing Link",
        tactics: &["initial-access"],
    },
    AttackTechnique {
        id: "T1204",
        name: "User Execution",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1204.001",
        name: "Malicious Link",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1204.002",
        name: "Malicious File",
        tactics: &["execution"],
    },
    // Execution
    AttackTechnique {
        id: "T1059",
        name: "Command and Scripting Interpreter",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1059.001",
        name: "PowerShell",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1059.003",
        name: "Windows Command Shell",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1059.004",
        name: "Unix Shell",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1059.005",
        name: "Visual Basic",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1059.006",
        name: "Python",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1059.007",
        name: "JavaScript",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1047",
        name: "Windows Management Instrumentation",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1053",
        name: "Scheduled Task/Job",
        tactics: &["execution", "persistence", "privilege-escalation"],
    },
    AttackTechnique {
        id: "T1053.005",
        name: "Scheduled Task",
        tactics: &["execution", "persistence", "privilege-escalation"],
    },
    AttackTechnique {
        id: "T1106",
        name: "Native API",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1129",
        name: "Shared Modules",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1203",
        name: "Exploitation for Client Execution",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1559",
        name: "Inter-Process Communication",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1559.002",
        name: "Dynamic Data Exchange",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1569",
        name: "System Services",
        tactics: &["execution"],
    },
    AttackTechnique {
        id: "T1569.002",
        name: "Service Execution",
        tactics: &["execution"],
    },
    // Persistence
    AttackTechnique {
        id: "T1547",
        name: "Boot or Logon Autostart Execution",
        tactics: &["persistence", "privilege-escalation"],
    },
    AttackTechnique {
        id: "T1547.001",
        name: "Registry Run Keys / Startup Folder",
        tactics: &["persistence", "privilege-escalation"],
    },
    AttackTechnique {
        id: "T1543",
        name: "Create or Modify System Process",
        tactics: &["persistence", "privilege-escalation"],
    },
    AttackTechnique {
        id: "T1543.003",
        name: "Windows Service",
        tactics: &["persistence", "privilege-escalation"],
    },
    AttackTechnique {
        id: "T1546",
        name: "Event Triggered Execution",
        tactics: &["persistence", "privilege-escalation"],
    },
    AttackTechnique {
        id: "T1574",
        name: "Hijack Execution Flow",
        tactics: &["persistence", "privilege-escalation", "defense-evasion"],
    },
    AttackTechnique {
        id: "T1574.001",
        name: "DLL Search Order Hijacking",
        tactics: &["persistence", "privilege-escalation", "defense-evasion"],
    },
    AttackTechnique {
        id: "T1574.002",
        name: "DLL Side-Loading",
        tactics: &["persistence", "privilege-escalation", "defense-evasion"],
    },
    AttackTechnique {
        id: "T1098",
        name: "Account Manipulation",
        tactics: &["persistence", "privilege-escalation"],
    },
    AttackTechnique {
        id: "T1136",
        name: "Create Account",
        tactics: &["persistence"],
    },
    AttackTechnique {
        id: "T1137",
        name: "Office Application Startup",
        tactics: &["persistence"],
    },
    // Privilege Escalation & Defense Evasion
    AttackTechnique {
        id: "T1055",
        name: "Process Injection",
        tactics: &["defense-evasion", "privilege-escalation"],
    },
    AttackTechnique {
        id: "T1055.001",
        name: "Dynamic-link Library Injection",
        tactics: &["defense-evasion", "privilege-escalation"],
    },
    AttackTechnique {
        id: "T1055.012",
        name: "Process Hollowing",
        tactics: &["defense-evasion", "privilege-escalation"],
    },
    AttackTechnique {
        id: "T1027",
        name: "Obfuscated Files or Information",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1027.001",
        name: "Binary Padding",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1027.002",
        name: "Software Packing",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1027.003",
        name: "Steganography",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1027.005",
        name: "Indicator Removal from Tools",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1027.006",
        name: "HTML Smuggling",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1027.010",
        name: "Command Obfuscation",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1140",
        name: "Deobfuscate/Decode Files or Information",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1036",
        name: "Masquerading",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1036.005",
        name: "Match Legitimate Name or Location",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1036.007",
        name: "Double File Extension",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1070",
        name: "Indicator Removal",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1070.004",
        name: "File Deletion",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1112",
        name: "Modify Registry",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1218",
        name: "System Binary Proxy Execution",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1218.005",
        name: "Mshta",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1218.010",
        name: "Regsvr32",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1218.011",
        name: "Rundll32",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1497",
        name: "Virtualization/Sandbox Evasion",
        tactics: &["defense-evasion", "discovery"],
    },
    AttackTechnique {
        id: "T1497.001",
        name: "System Checks",
        tactics: &["defense-evasion", "discovery"],
    },
    AttackTechnique {
        id: "T1497.003",
        name: "Time Based Evasion",
        tactics: &["defense-evasion", "discovery"],
    },
    AttackTechnique {
        id: "T1553",
        name: "Subvert Trust Controls",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1553.002",
        name: "Code Signing",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1562",
        name: "Impair Defenses",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1562.001",
        name: "Disable or Modify Tools",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1564",
        name: "Hide Artifacts",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1564.001",
        name: "Hidden Files and Directories",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1564.003",
        name: "Hidden Window",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1620",
        name: "Reflective Code Loading",
        tactics: &["defense-evasion"],
    },
    AttackTechnique {
        id: "T1622",
        name: "Debugger Evasion",
        tactics: &["defense-evasion", "discovery"],
    },
    AttackTechnique {
        id: "T1548",
        name: "Abuse Elevation Control Mechanism",
        tactics: &["privilege-escalation", "defense-evasion"],
    },
    AttackTechnique {
        id: "T1548.002",
        name: "Bypass User Account Control",
        tactics: &["privilege-escalation", "defense-evasion"],
    },
    // Credential Access
    AttackTechnique {
        id: "T1003",
        name: "OS Credential Dumping",
        tactics: &["credential-access"],
    },
    AttackTechnique {
        id: "T1003.001",
        name: "LSASS Memory",
        tactics: &["credential-access"],
    },
    AttackTechnique {
        id: "T1056",
        name: "Input Capture",
        tactics: &["collection", "credential-access"],
    },
    AttackTechnique {
        id: "T1056.001",
        name: "Keylogging",
        tactics: &["collection", "credential-access"],
    },
    AttackTechnique {
        id: "T1552",
        name: "Unsecured Credentials",
        tactics: &["credential-access"],
    },
    AttackTechnique {
        id: "T1555",
        name: "Credentials from Password Stores",
        tactics: &["credential-access"],
    },
    AttackTechnique {
        id: "T1555.003",
        name: "Credentials from Web Browsers",
        tactics: &["credential-access"],
    },
    // Discovery
    AttackTechnique {
        id: "T1012",
        name: "Query Registry",
        tactics: &["discovery"],
    },
    AttackTechnique {
        id: "T1016",
        name: "System Network Configuration Discovery",
        tactics: &["discovery"],
    },
    AttackTechnique {
        id: "T1057",
        name: "Process Discovery",
        tactics: &["discovery"],
    },
    AttackTechnique {
        id: "T1082",
        name: "System Information Discovery",
        tactics: &["discovery"],
    },
    AttackTechnique {
        id: "T1083",
        name: "File and Directory Discovery",
        tactics: &["discovery"],
    },
    AttackTechnique {
        id: "T1518",
        name: "Software Discovery",
        tactics: &["discovery"],
    },
    // Collection
    AttackTechnique {
        id: "T1005",
        name: "Data from Local System",
        tactics: &["collection"],
    },
    AttackTechnique {
        id: "T1113",
        name: "Screen Capture",
        tactics: &["collection"],
    },
    AttackTechnique {
        id: "T1115",
        name: "Clipboard Data",
        tactics: &["collection"],
    },
    AttackTechnique {
        id: "T1560",
        name: "Archive Collected Data",
        tactics: &["collection"],
    },
    // Command and Control
    AttackTechnique {
        id: "T1071",
        name: "Application Layer Protocol",
        tactics: &["command-and-control"],
    },
    AttackTechnique {
        id: "T1071.001",
        name: "Web Protocols",
        tactics: &["command-and-control"],
    },
    AttackTechnique {
        id: "T1071.004",
        name: "DNS",
        tactics: &["command-and-control"],
    },
    AttackTechnique {
        id: "T1090",
        name: "Proxy",
        tactics: &["command-and-control"],
    },
    AttackTechnique {
        id: "T1095",
        name: "Non-Application Layer Protocol",
        tactics: &["command-and-control"],
    },
    AttackTechnique {
        id: "T1105",
        name: "Ingress Tool Transfer",
        tactics: &["command-and-control"],
    },
    AttackTechnique {
        id: "T1132",
        name: "Data Encoding",
        tactics: &["command-and-control"],
    },
    AttackTechnique {
        id: "T1132.001",
        name: "Standard Encoding",
        tactics: &["command-and-control"],
    },
    AttackTechnique {
        id: "T1571",
        name: "Non-Standard Port",
        tactics: &["command-and-control"],
    },
    AttackTechnique {
        id: "T1573",
        name: "Encrypted Channel",
        tactics: &["command-and-control"],
    },
    // Exfiltration
    AttackTechnique {
        id: "T1041",
        name: "Exfiltration Over C2 Channel",
        tactics: &["exfiltration"],
    },
    AttackTechnique {
        id: "T1048",
        name: "Exfiltration Over Alternative Protocol",
        tactics: &["exfiltration"],
    },
    AttackTechnique {
        id: "T1567",
        name: "Exfiltration Over Web Service",
        tactics: &["exfiltration"],
    },
    // Impact
    AttackTechnique {
        id: "T1485",
        name: "Data Destruction",
        tactics: &["impact"],
    },
    AttackTechnique {
        id: "T1486",
        name: "Data Encrypted for Impact",
        tactics: &["impact"],
    },
    AttackTechnique {
        id: "T1489",
        name: "Service Stop",
        tactics: &["impact"],
    },
    AttackTechnique {
        id: "T1490",
        name: "Inhibit System Recovery",
        tactics: &["impact"],
    },
    AttackTechnique {
        id: "T1496",
        name: "Resource Hijacking",
        tactics: &["impact"],
    },
];

/// Look up a MITRE ATT&CK technique by ID (case-insensitive).
/// If a sub-technique ID like `T1059.999` is not in the table, falls back to parent `T1059`.
pub fn lookup_attack(attack_id: &str) -> Option<&'static AttackTechnique> {
    let norm = attack_id.trim().to_ascii_uppercase();
    if let Some(found) = ATTACK_TECHNIQUES.iter().find(|t| t.id == norm) {
        return Some(found);
    }
    if let Some((parent, _)) = norm.split_once('.') {
        return ATTACK_TECHNIQUES.iter().find(|t| t.id == parent);
    }
    None
}

/// Return the full built-in MITRE ATT&CK technique slice.
pub fn all_attack_techniques() -> &'static [AttackTechnique] {
    ATTACK_TECHNIQUES
}
