use std::path::{Path, PathBuf};
use std::process::Command;

/// A certificate for some hosts, with its key and the authority that it is from, as PEM files.
pub struct Certificate {
    pub authority: PathBuf,
    pub chain: PathBuf,
    pub key: PathBuf,
}

impl Certificate {
    /// Make a new authority called `name`, and have it sign a certificate for `hosts`.
    pub fn new(dir: &Path, name: &str, hosts: &[&str]) -> Self {
        let openssl = |arguments: String| {
            let made = Command::new("openssl")
                .current_dir(dir)
                .args(arguments.split(' '))
                .output()
                .unwrap();
            let why = String::from_utf8_lossy(&made.stderr);
            assert!(made.status.success(), "{why}");
        };
        let hosts: Vec<String> = hosts.iter().map(|host| format!("DNS:{host}")).collect();
        let extensions = format!(
            "subjectAltName={}\nbasicConstraints=CA:FALSE",
            hosts.join(",")
        );
        std::fs::write(dir.join(format!("{name}.ext")), extensions).unwrap();
        let key = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes";
        openssl(format!(
            "req -x509 {key} -days 2 -subj /CN={name}-CA -keyout {name}-ca.key -out {name}-ca.pem"
        ));
        openssl(format!(
            "req {key} -subj /CN={name} -keyout {name}.key -out {name}.csr"
        ));
        openssl(format!(
            "x509 -req -in {name}.csr -CA {name}-ca.pem -CAkey {name}-ca.key -CAcreateserial -days 2 -extfile {name}.ext -out {name}.pem"
        ));
        let file = |suffix: &str| dir.join(format!("{name}{suffix}"));
        Self {
            authority: file("-ca.pem"),
            chain: file(".pem"),
            key: file(".key"),
        }
    }
}
