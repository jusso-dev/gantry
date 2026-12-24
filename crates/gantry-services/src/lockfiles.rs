//! Files in which package managers write down exactly which packages a project uses.

use std::collections::BTreeSet;

use serde_json::Value;

/// A package: its ecosystem as `sbom_vuln` names it, its name, and its version.
pub(crate) type Package = (&'static str, String, String);

/// Which file this is, by its name in lower case with forward slashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lockfile {
    /// Poetry, uv, and PDM.
    PythonToml,
    Pipfile,
    /// What a wheel or a source distribution says about itself.
    PythonMetadata,
    Yarn,
    Pnpm,
    Bundler,
    NuGetLock,
    /// Next to a .NET program.
    DotNetDeps,
    NuGetConfig,
    Gradle,
}

impl Lockfile {
    pub(crate) fn from_path(path: &str) -> Option<Self> {
        let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
        Some(match name {
            "poetry.lock" | "uv.lock" | "pdm.lock" => Self::PythonToml,
            "pipfile.lock" => Self::Pipfile,
            "metadata" if folder.ends_with(".dist-info") => Self::PythonMetadata,
            "pkg-info" => Self::PythonMetadata,
            "yarn.lock" => Self::Yarn,
            "pnpm-lock.yaml" => Self::Pnpm,
            "gemfile.lock" | "gems.locked" => Self::Bundler,
            "packages.lock.json" => Self::NuGetLock,
            "packages.config" => Self::NuGetConfig,
            "gradle.lockfile" | "buildscript-gradle.lockfile" => Self::Gradle,
            name if name.ends_with(".deps.json") => Self::DotNetDeps,
            _ => return None,
        })
    }

    /// The packages in the file, up to `limit`, each once.
    pub(crate) fn packages(self, text: &str, limit: usize) -> Vec<Package> {
        let packages: Box<dyn Iterator<Item = Package> + '_> = match self {
            Self::PythonToml => Box::new(python_toml(text)),
            Self::Pipfile => Box::new(pipfile(text).into_iter()),
            Self::PythonMetadata => Box::new(python_metadata(text).into_iter()),
            Self::Yarn => Box::new(yarn(text)),
            Self::Pnpm => Box::new(pnpm(text)),
            Self::Bundler => Box::new(bundler(text)),
            Self::NuGetLock => Box::new(nuget_lock(text).into_iter()),
            Self::DotNetDeps => Box::new(dotnet_deps(text).into_iter()),
            Self::NuGetConfig => Box::new(nuget_config(text)),
            Self::Gradle => Box::new(gradle(text)),
        };
        let mut seen = BTreeSet::new();
        packages
            .filter(|(_, name, version)| !name.is_empty() && !version.is_empty())
            .filter(|package| seen.insert(package.clone()))
            .take(limit)
            .collect()
    }
}

fn unquoted(text: &str) -> &str {
    text.trim().trim_matches(['"', '\''])
}

fn python_toml(text: &str) -> impl Iterator<Item = Package> + '_ {
    text.split("[[package]]").skip(1).filter_map(|block| {
        // Tables of the package itself follow, and have names and versions of their own.
        let own = block.split("\n[").next()?;
        let value = |wanted: &str| {
            own.lines().find_map(|line| {
                let (key, value) = line.split_once('=')?;
                (key.trim() == wanted).then(|| unquoted(value).to_string())
            })
        };
        Some(("pypi", value("name")?, value("version")?))
    })
}

fn pipfile(text: &str) -> Vec<Package> {
    let Ok(lock) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    ["default", "develop"]
        .into_iter()
        .filter_map(|section| lock.get(section)?.as_object())
        .flatten()
        .filter_map(|(name, package)| {
            let version = package.get("version")?.as_str()?;
            let version = version.trim_start_matches('=').to_string();
            Some(("pypi", name.clone(), version))
        })
        .collect()
}

fn python_metadata(text: &str) -> Option<Package> {
    let headers = text.split("\n\n").next()?;
    let value = |wanted: &str| {
        headers.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(wanted)
                .then(|| value.trim().to_string())
        })
    };
    Some(("pypi", value("Name")?, value("Version")?))
}

fn yarn(text: &str) -> impl Iterator<Item = Package> + '_ {
    let mut name: Option<String> = None;
    text.lines().filter_map(move |line| {
        if line.trim().is_empty() || line.starts_with('#') {
            return None;
        }
        if !line.starts_with(' ') {
            // `"@babel/core@^7.0.0", "@babel/core@npm:^7.1.0":`
            let first = unquoted(line.trim_end_matches(':').split(',').next()?);
            let at = first.get(1..)?.find('@')? + 1;
            // An alias: `"old-name@npm:real-name@^1.0"`.
            let target = first[at + 1..].strip_prefix("npm:").unwrap_or("");
            let is_alias = target.get(1..).is_some_and(|t| t.contains('@'));
            let real = target.rfind('@').filter(|_| is_alias);
            name = Some(match real {
                Some(end) => target[..end].to_string(),
                None => first[..at].to_string(),
            });
            return None;
        }
        // Dependencies are indented further.
        let rest = line.strip_prefix("  version")?;
        let version = unquoted(rest.trim_start_matches([':', ' ']));
        // Part of the project itself.
        let is_local = version == "0.0.0-use.local";
        let name = name.take().filter(|_| !is_local)?;
        Some(("npm", name, version.to_string()))
    })
}

fn pnpm(text: &str) -> impl Iterator<Item = Package> + '_ {
    let mut is_packages = false;
    text.lines().filter_map(move |line| {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            is_packages = line.trim_end() == "packages:" || line.trim_end() == "snapshots:";
            return None;
        }
        let key = line.strip_prefix("  ").filter(|l| !l.starts_with(' '))?;
        let key = key
            .trim_end()
            .strip_suffix(": {}")
            .or_else(|| key.trim_end().strip_suffix(':'))?;
        if !is_packages {
            return None;
        }
        // `/@scope/name@1.2.3(peer@4.5.6)`, and `/name/1.2.3_peer@4.5.6` in old versions.
        let key = unquoted(key);
        let key = key.strip_prefix('/').unwrap_or(key);
        let key = key.split('(').next()?;
        // Only the name of a package with a scope has a slash.
        let slashes = usize::from(key.starts_with('@'));
        let separator = match key.match_indices('/').nth(slashes) {
            Some((at, _)) => at,
            None => key.get(1..)?.find('@')? + 1,
        };
        let version = key[separator + 1..].split('_').next()?;
        version
            .starts_with(|c: char| c.is_ascii_digit())
            .then(|| ("npm", key[..separator].to_string(), version.to_string()))
    })
}

fn bundler(text: &str) -> impl Iterator<Item = Package> + '_ {
    let mut is_gems = false;
    text.lines().filter_map(move |line| {
        if !line.starts_with(' ') {
            is_gems = line.trim_end() == "GEM";
        }
        // Exactly four spaces: what a gem needs is indented by six.
        let gem = line.strip_prefix("    ").filter(|l| !l.starts_with(' '))?;
        let (name, version) = gem.trim_end().strip_suffix(')')?.split_once(" (")?;
        // `1.2.3-x86_64-linux` is a build for one platform.
        let version = version.split('-').next()?;
        is_gems.then(|| ("rubygems", name.to_string(), version.to_string()))
    })
}

fn nuget_lock(text: &str) -> Vec<Package> {
    let lock = serde_json::from_str::<Value>(text).unwrap_or_default();
    let frameworks = lock.get("dependencies").and_then(Value::as_object);
    frameworks
        .into_iter()
        .flat_map(|frameworks| frameworks.values())
        .filter_map(Value::as_object)
        .flatten()
        .filter_map(|(name, package)| {
            let version = package.get("resolved")?.as_str()?;
            Some(("nuget", name.clone(), version.to_string()))
        })
        .collect()
}

fn dotnet_deps(text: &str) -> Vec<Package> {
    let deps = serde_json::from_str::<Value>(text).unwrap_or_default();
    let libraries = deps.get("libraries").and_then(Value::as_object);
    libraries
        .into_iter()
        .flatten()
        .filter(|(_, library)| library.get("type").and_then(Value::as_str) == Some("package"))
        .filter_map(|(key, _)| {
            let (name, version) = key.split_once('/')?;
            Some(("nuget", name.to_string(), version.to_string()))
        })
        .collect()
}

fn nuget_config(text: &str) -> impl Iterator<Item = Package> + '_ {
    text.split("<package ").skip(1).filter_map(|rest| {
        let tag = rest.split('>').next()?;
        let value = |attribute: &str| {
            let after = tag.split(&format!("{attribute}=\"")).nth(1)?;
            Some(after.split('"').next()?.to_string())
        };
        Some(("nuget", value("id")?, value("version")?))
    })
}

fn gradle(text: &str) -> impl Iterator<Item = Package> + '_ {
    text.lines().filter_map(|line| {
        let coordinates = line.split_once('=')?.0;
        let mut parts = coordinates.split(':');
        let (group, artifact, version) = (parts.next()?, parts.next()?, parts.next()?);
        Some(("maven", format!("{group}/{artifact}"), version.to_string()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packages_are_read_from_every_kind_of_file() {
        type Found = [(&'static str, &'static str, &'static str)];
        let cases: &[(&str, &str, &Found)] = &[
            (
                "app/poetry.lock",
                "[[package]]\nname = \"zope.interface\"\nversion = \"5.1\"\n\n[package.dependencies]\nname = \"x\"\n\n[[package]]\nname = \"idna\"\nversion = \"3.7\"\n\n[metadata]\n",
                &[("pypi", "zope.interface", "5.1"), ("pypi", "idna", "3.7")],
            ),
            (
                "pipfile.lock",
                r#"{"_meta": {}, "default": {"idna": {"version": "==3.7"}, "own": {"path": "."}}, "develop": {"six": {"version": "==1.16"}}}"#,
                &[("pypi", "idna", "3.7"), ("pypi", "six", "1.16")],
            ),
            (
                "idna-3.7.dist-info/metadata",
                "Metadata-Version: 2.1\nName: idna\nVersion: 3.7\n\nName: other\n",
                &[("pypi", "idna", "3.7")],
            ),
            (
                "yarn.lock",
                "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.24.0\"\n  dependencies:\n    version \"^1.0\"\n\nms@2.0.0:\n  version \"2.0.0\"\n\n\"old@npm:real@^1.0\":\n  version \"1.4.0\"\n",
                &[("npm", "@babel/core", "7.24.0"), ("npm", "ms", "2.0.0"), ("npm", "real", "1.4.0")],
            ),
            (
                "yarn.lock",
                "__metadata:\n  version: 8\n\n\"@babel/core@npm:^7.0.0\":\n  version: 7.24.0\n  resolution: \"@babel/core@npm:7.24.0\"\n\n\"own@workspace:.\":\n  version: 0.0.0-use.local\n",
                &[("npm", "@babel/core", "7.24.0")],
            ),
            (
                "pnpm-lock.yaml",
                "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\npackages:\n\n  '@babel/core@7.24.0':\n    resolution: {}\n\n  ms@2.0.0:\n    resolution: {}\nsnapshots:\n\n  '@babel/core@7.24.0(ms@2.0.0)':\n    dependencies:\n      ms: 2.0.0\n\n  ms@2.0.0: {}\n",
                &[("npm", "@babel/core", "7.24.0"), ("npm", "ms", "2.0.0")],
            ),
            (
                "pnpm-lock.yaml",
                "packages:\n\n  /@babel/core/7.24.0:\n    dev: true\n\n  /ms/2.0.0_react@18.0.0:\n    dev: true\n\n  /vue@3.4.0(ms@2.0.0):\n    dev: true\n\n  /string_decoder/1.1.1:\n    dev: true\n\n  '@types/babel__core@7.20.5':\n    dev: true\n",
                &[("npm", "@babel/core", "7.24.0"), ("npm", "ms", "2.0.0"), ("npm", "vue", "3.4.0"), ("npm", "string_decoder", "1.1.1"), ("npm", "@types/babel__core", "7.20.5")],
            ),
            (
                "gemfile.lock",
                "GIT\n  remote: x\n  specs:\n    own (0.1)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n    nokogiri (1.15.0-x86_64-linux)\n      racc (~> 1.4)\n\nDEPENDENCIES\n  rack\n",
                &[("rubygems", "rack", "2.2.3"), ("rubygems", "nokogiri", "1.15.0")],
            ),
            (
                "packages.lock.json",
                r#"{"version": 1, "dependencies": {"net8.0": {"Newtonsoft.Json": {"type": "Direct", "resolved": "12.0.1"}, "Own": {"type": "Project"}}}}"#,
                &[("nuget", "Newtonsoft.Json", "12.0.1")],
            ),
            (
                "bin/app.deps.json",
                r#"{"libraries": {"App/1.0.0": {"type": "project"}, "Newtonsoft.Json/12.0.1": {"type": "package"}}}"#,
                &[("nuget", "Newtonsoft.Json", "12.0.1")],
            ),
            (
                "packages.config",
                "<packages>\n  <package id=\"jQuery\" version=\"3.4.1\" targetFramework=\"net48\" />\n</packages>",
                &[("nuget", "jQuery", "3.4.1")],
            ),
            (
                "gradle.lockfile",
                "# comment\norg.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath\nempty=annotationProcessor\n",
                &[("maven", "org.apache.logging.log4j/log4j-core", "2.14.1")],
            ),
        ];
        for (path, text, expected) in cases {
            let file = Lockfile::from_path(path).unwrap();
            let found = file.packages(text, 100);
            let found: Vec<_> = found
                .iter()
                .map(|(e, n, v)| (*e, n.as_str(), v.as_str()))
                .collect();
            assert_eq!(&found, expected, "{path}");
            assert_eq!(file.packages(text, 1).len(), 1);
        }
        assert_eq!(Lockfile::from_path("docs/metadata"), None);
    }

    #[test]
    fn a_damaged_file_gives_nothing_and_does_not_fail() {
        let texts = [
            "",
            "\n",
            "@",
            "@:",
            "\"\":",
            "  version",
            "packages:\n  /:\n  @:\n  é:\n  '@é/1':\n  /_:\n  a_b@1:",
            "[[package]]",
            "[[package]]\nname",
            "GEM\n     (\n    x (\n    x ()",
            "<package ",
            "<package id=\"",
            "{\"dependencies\": 1}",
            "{\"libraries\": {\"a\": {\"type\": \"package\"}}}",
            "::=",
            "é@é@é:\n  version é",
        ];
        for text in texts {
            for name in [
                "uv.lock",
                "pipfile.lock",
                "pkg-info",
                "yarn.lock",
                "pnpm-lock.yaml",
                "gemfile.lock",
                "packages.lock.json",
                "a.deps.json",
                "packages.config",
                "gradle.lockfile",
            ] {
                let packages = Lockfile::from_path(name).unwrap().packages(text, 10);
                assert!(packages.len() < 2, "{name}: {packages:?}");
            }
        }
    }
}
