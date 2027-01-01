//! Bumps PQSee, or syncs the release instructions with the current Cargo version.

use regex::{Captures, Regex};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const MANIFEST: &str = "src/pqsee-rs/Cargo.toml";
const LOCKFILE: &str = "src/pqsee-rs/Cargo.lock";
const DOCS: [&str; 7] = [
    "README.md",
    "docs/PLATFORMS.md",
    "docs/ROUTERS.md",
    "community-pqc-adoption/README.md",
    "src/getting-started/README.md",
    "src/getting-started/DETAILS.md",
    "src/pqsee-rs/README.md",
];
/// The containers: the release they package and the image tag.
const DEPLOY: [&str; 6] = [
    "deploy/container/Dockerfile",
    CHART,
    "deploy/k8s/Dockerfile",
    "deploy/k8s/daemonset.yaml",
    "deploy/k8s/daemonset-local.yaml",
    "deploy/k8s/README.md",
];
const CHART: &str = "deploy/helm/pqsee/Chart.yaml";
const INSTALLERS: [&str; 3] = ["install.sh", "install.cmd", "install-router.sh"];
const NOTES: &str = "RELEASE_NOTES.md";
const DOWNLOAD: &str = "https://github.com/ncsa/pqsee/releases/download/v";
const NUMBER: &str = r"[0-9]+\.[0-9]+\.[0-9]+";
pub const COMMAND: &str = "cargo run -q --manifest-path src/pqsee-tools/Cargo.toml -- bump-version";

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid pattern")
}

static PACKAGE: LazyLock<Regex> = LazyLock::new(|| regex(&format!(r#"(?m)(^name = "pqsee"\r?\nversion = ")({NUMBER})""#)));
/// A generated command: its marker and opening fence, the command, and the closing fence.
static BLOCK: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(<!-- pqsee:(\w+) -->\r?\n```(sh|cmd)\r?\n)[^\r\n]+(\r?\n```)"));
// Only change current release references. Recorded output, screenshots and
// historical release notes have their own versions.
static PIN: LazyLock<Regex> = LazyLock::new(|| {
    // Only the Docker build tag and the manifest track the current image.
    let agent_image = r"(?:-t|image:)[ \t]+ghcr\.io/ncsa/pqsee-node-agent:";
    regex(&format!(
        r"(github\.com/ncsa/pqsee/releases/(?:download|tag)/v|raw\.githubusercontent\.com/ncsa/pqsee/v|crates\.io/crates/pqsee/|git clone --branch v|cargo install --locked --version |pqsee[-_]|{agent_image}|PQSEE_VERSION=v|`pqsee ){NUMBER}"
    ))
});
static CHART_VERSION: LazyLock<Regex> = LazyLock::new(|| regex(&format!(r#"(?m)^(version: |appVersion: "){NUMBER}"#)));
static LABEL: LazyLock<Regex> = LazyLock::new(|| {
    regex(&format!(r"(PQSee ){NUMBER}( source | from crates\.io\]|\]\(https://github\.com/ncsa/pqsee/releases/tag/)"))
});
static INSTALLER_BASE: LazyLock<Regex> = LazyLock::new(|| regex(r#"base=https://github\.com/ncsa/pqsee/releases/[^"\s]+"#));

/// The generated command of a marked block.
pub fn command(mode: &str, shell: &str, version: &str) -> Result<String, String> {
    let windows = shell == "cmd";
    let base = format!("{DOWNLOAD}{version}");
    let start = if windows {
        format!(r#"cmd /c "curl.exe -fsSLo install.cmd {base}/install.cmd && call .\install.cmd"#)
    } else {
        format!("curl -fsSLo install.sh {base}/install.sh && bash install.sh")
    };
    let tail = match mode {
        "replay" => {
            let (curl, exe) = if windows { ("curl.exe", r".\pqsee.exe") } else { ("curl", "./pqsee") };
            let url = format!("https://raw.githubusercontent.com/ncsa/pqsee/v{version}/data/pqc-pcaps/real/real-handshakes.pcap");
            format!(" && {curl} -fsSLO {url} && {exe} analyze real-handshakes.pcap --live --tui --extended --refresh 0.5")
        }
        "install" => String::new(),
        "sample" => " sample".into(),
        "analyze" if windows => r" analyze C:\zeek-logs".into(),
        "analyze" => " analyze /path/to/zeek-logs".into(),
        "live" => " live --duration 300".into(),
        "community" => " community --duration 300".into(),
        _ => return Err(format!("unknown command '{mode}'")),
    };
    Ok(start + &tail + if windows { "\"" } else { "" })
}

/// `text` of the file at `path` with the release references of `version`.
pub fn update(path: &str, text: &str, version: &str) -> Result<String, String> {
    if path == MANIFEST || path == LOCKFILE {
        let count = PACKAGE.find_iter(text).count();
        if count != 1 {
            return Err(format!("{path} must have one pqsee package version"));
        }
        return Ok(PACKAGE.replace(text, |m: &Captures| format!("{}{version}\"", &m[1])).into_owned());
    }
    if path == CHART {
        if CHART_VERSION.find_iter(text).count() != 2 {
            return Err(format!("{path} must have a version and an appVersion"));
        }
        return Ok(CHART_VERSION.replace_all(text, |m: &Captures| format!("{}{version}", &m[1])).into_owned());
    }
    if INSTALLERS.contains(&path) {
        if INSTALLER_BASE.find_iter(text).count() != 1 {
            return Err(format!("Expected one release URL in {path}"));
        }
        return Ok(INSTALLER_BASE.replace(text, format!("base={DOWNLOAD}{version}").as_str()).into_owned());
    }
    let mut failure = None;
    let mut count = 0;
    let mut result = BLOCK
        .replace_all(text, |m: &Captures| {
            count += 1;
            match command(&m[2], &m[3], version) {
                Ok(command) => format!("{}{command}{}", &m[1], &m[4]),
                Err(error) => {
                    failure.get_or_insert(error);
                    m[0].to_string()
                }
            }
        })
        .into_owned();
    if let Some(error) = failure {
        return Err(error);
    }
    if count != text.matches("<!-- pqsee:").count() {
        return Err(format!("Malformed release command in {path}"));
    }
    if result.contains("certutil.exe -hashfile") || result.contains("bin=pqsee-") {
        return Err(format!("Unmarked direct download in {path}"));
    }
    result = result.replace("/releases/latest/download/", &format!("/releases/download/v{version}/"));
    result = result.replace(
        "raw.githubusercontent.com/ncsa/pqsee/main/data/",
        &format!("raw.githubusercontent.com/ncsa/pqsee/v{version}/data/"),
    );
    result = PIN.replace_all(&result, |m: &Captures| format!("{}{version}", &m[1])).into_owned();
    result = LABEL.replace_all(&result, |m: &Captures| format!("{}{version}{}", &m[1], &m[2])).into_owned();
    Ok(result)
}

/// The release notes of `version`, without the heading.
fn notes_of<'a>(text: &'a str, version: &str) -> Option<&'a str> {
    let heading = format!("# PQSee {version}\n");
    let start = if text.starts_with(&heading) { 0 } else { text.find(&format!("\n{heading}"))? + 1 } + heading.len();
    let rest = &text[start..];
    Some(rest.find("\n# PQSee ").map_or(rest, |end| &rest[..end + 1]))
}

/// `text` of the release notes with a section for `version`. A new section has
/// the download table of the previous release and TODO where the changes go.
fn add_notes(text: &str, version: &str) -> Result<String, String> {
    // A checkout on Windows can have CRLF line ends. They stay.
    if text.contains("\r\n") {
        return add_notes(&text.replace("\r\n", "\n"), version).map(|notes| notes.replace('\n', "\r\n"));
    }
    if notes_of(text, version).is_some() {
        return Ok(text.to_string());
    }
    let previous = text.strip_prefix("# PQSee ").and_then(|rest| rest.lines().next()).ok_or("no release on the first line")?;
    let section = notes_of(text, previous).ok_or("no previous section")?;
    let table = section.find("## Download PQSee ").ok_or("no download table in the previous section")?;
    let table = section[table..].replace(previous, version);
    Ok(format!(
        "# PQSee {version}\n\n## TODO: name the main changes\n\n- TODO: describe each change for users.\n\n\
         [Getting Started](https://github.com/ncsa/pqsee/blob/v{version}/src/getting-started/README.md) · \
         [PQSee {version} on crates.io](https://crates.io/crates/pqsee/{version})\n\n{table}{text}"
    ))
}

/// Whether the release notes of `version` are written: no TODO is left.
pub fn notes_written(root: &Path, version: &str) -> bool {
    let text = std::fs::read_to_string(root.join(NOTES)).unwrap_or_default().replace("\r\n", "\n");
    notes_of(&text, version).is_some_and(|notes| !notes.contains("TODO"))
}

/// The repository that this tool was built from.
pub fn default_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Brings every pinned file to `version`, by default the version in Cargo.toml.
/// With `check`, changes nothing. Returns the version and the files that were or
/// would be updated. An error is a usage error.
pub fn bump(root: &Path, version: Option<&str>, check: bool) -> Result<(String, Vec<String>), String> {
    let read = |name: &str| {
        std::fs::read(root.join(name))
            .map_err(|error| format!("{name}: {error}"))
            .and_then(|bytes| String::from_utf8(bytes).map_err(|_| format!("{name}: not UTF-8")))
    };
    let manifest = read(MANIFEST)?;
    let Some(current) = PACKAGE.captures(&manifest) else {
        return Err(format!("Cannot find the pqsee version in {MANIFEST}"));
    };
    let version = version.unwrap_or(&current[2]).to_string();
    if !regex(&format!("^{NUMBER}$")).is_match(&version) || regex(r"\b0[0-9]").is_match(&version) {
        return Err("Expected a release version such as 0.3.11".into());
    }
    let parts: Vec<u64> = version.split('.').map(|part| part.parse().unwrap_or(u64::MAX)).collect();
    // 0.3.5's installers fetched rolling downloads, so pinned examples start at 0.3.6.
    if parts < vec![0, 3, 6] {
        return Err("Releases before 0.3.6 do not include pinned installers.".into());
    }
    let mut changes = Vec::new();
    for name in [MANIFEST, LOCKFILE].into_iter().chain(DOCS).chain(DEPLOY).chain(INSTALLERS) {
        // Bytes in, bytes out: install.cmd keeps its CRLF endings on every platform.
        let text = read(name)?;
        let result = update(name, &text, &version).map_err(|error| format!("{name}: {error}"))?;
        if text != result {
            changes.push((name, result));
        }
    }
    let text = read(NOTES)?;
    let result = add_notes(&text, &version).map_err(|error| format!("{NOTES}: {error}"))?;
    if text != result {
        changes.push((NOTES, result));
    }
    if !check {
        for (name, result) in &changes {
            std::fs::write(root.join(name), result).map_err(|error| format!("{name}: {error}"))?;
        }
    }
    Ok((version, changes.into_iter().map(|(name, _)| name.to_string()).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const COMMUNITY_GUIDE: &str = "community-pqc-adoption/README.md";

    /// A copy of the files the bump script reads, in a fresh temporary directory.
    struct Copy(PathBuf);

    impl Copy {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let name = format!("pqsee-bump-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
            let root = std::env::temp_dir().join(name);
            for name in [MANIFEST, LOCKFILE].into_iter().chain(DOCS).chain(DEPLOY).chain(INSTALLERS) {
                std::fs::create_dir_all(root.join(name).parent().unwrap()).unwrap();
                std::fs::copy(default_root().join(name), root.join(name)).unwrap();
            }
            std::fs::copy(default_root().join(NOTES), root.join(NOTES)).unwrap();
            Copy(root)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        fn read(&self, name: &str) -> String {
            std::fs::read_to_string(self.path(name)).unwrap()
        }

        fn write(&self, name: &str, text: &str) {
            std::fs::write(self.path(name), text).unwrap();
        }

        /// Whether `bump-version [VERSION] [--check]` would exit 0.
        fn bump(&self, version: Option<&str>, check: bool) -> bool {
            matches!(bump(&self.0, version, check), Ok((_, changes)) if !check || changes.is_empty())
        }

        fn docs(&self) -> Vec<PathBuf> {
            fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
                for entry in std::fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        walk(&path, out);
                    } else if path.extension().is_some_and(|ext| ext == "md") && !path.ends_with(NOTES) {
                        out.push(path);
                    }
                }
            }
            let mut out = Vec::new();
            walk(&self.0, &mut out);
            out
        }
    }

    impl Drop for Copy {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn commands_match_by_mode_and_platform() {
        let copy = Copy::new();
        let block = regex("<!-- pqsee:(\\w+) -->\n```(sh|cmd)\n([^\n]+)");
        let live = "analyze -i auto --live --tui --extended --system-info --duration 300";
        let community = "contribute";
        for version in [None, Some("9.87.65")] {
            if version.is_some() {
                assert!(copy.bump(version, false));
            }
            let mut examples = std::collections::HashMap::new();
            for doc in copy.docs() {
                let text = std::fs::read_to_string(&doc).unwrap();
                for m in block.captures_iter(&text) {
                    let key = (m[1].to_string(), m[2].to_string());
                    let line = m[3].to_string();
                    assert_eq!(examples.entry(key.clone()).or_insert_with(|| line.clone()), &line, "{doc:?}: {key:?}");
                }
            }
            for shell in ["sh", "cmd"] {
                for mode in ["install", "sample", "analyze", "replay", "live", "community"] {
                    assert!(examples.contains_key(&(mode.to_string(), shell.to_string())), "{mode} {shell}");
                }
                for (mode, args) in [("live", live), ("community", community)] {
                    let line = &examples[&(mode.to_string(), shell.to_string())];
                    let line = line.strip_suffix('"').unwrap_or(line);
                    if line.contains("/install.") {
                        assert!(line.ends_with(&format!(" {mode} --duration 300")), "{line}");
                    } else {
                        let exe = if shell == "sh" { "sudo ./pqsee" } else { r".\pqsee.exe" };
                        assert!(line.ends_with(&format!(" && {exe} {args}")), "{line}");
                    }
                }
            }
            let crate_readme = copy.read("src/pqsee-rs/README.md");
            assert!(crate_readme.contains(&format!("`pqsee {live}`")));
            assert!(crate_readme.contains(&format!("`pqsee {community}`")));
        }
    }

    /// install.sh carries the sample logs, so that its sample mode needs no unzip.
    #[test]
    fn installer_sample_logs() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let read = |name: &str| std::fs::read_to_string(root.join(name)).unwrap();
        let script = read("install.sh");
        for name in ["ssh", "ssl", "x509"] {
            let logs = read(&format!("data/sample/{name}.log"));
            assert!(script.contains(&format!("{name}.log\" <<'EOF'\n{logs}EOF\n")), "{name}.log");
        }
    }

    #[test]
    fn bump_and_repeat() {
        let copy = Copy::new();
        let guide = "src/getting-started/README.md";
        let historical = "![PQSee 0.1.2 dashboard](old.svg)\nCertificate OID `2.16.840.1.101.3.4.3.17`";
        copy.write(guide, &format!("{}\n{historical}\n", copy.read(guide)));
        assert!(copy.bump(Some("9.87.65"), false));
        assert!(copy.bump(None, true));
        for doc in copy.docs() {
            let text = std::fs::read_to_string(&doc).unwrap();
            if doc != copy.path(COMMUNITY_GUIDE) && !doc.starts_with(copy.path("deploy")) {
                assert!(text.contains("/releases/download/v9.87.65/"), "{doc:?}");
            }
            assert!(!text.contains("/releases/latest/download"));
            assert!(!text.contains("certutil.exe -hashfile"));
            for line in text.lines().filter(|line| line.contains("cargo install ") && !line.contains("--path")) {
                assert!(line.contains("--version 9.87.65"), "{line}");
            }
        }
        let text = copy.read(guide);
        assert!(text.contains("bash install.sh sample"));
        assert!(text.contains(r"call .\install.cmd sample"));
        assert!(text.contains("/pqsee/v9.87.65/data/pqc-pcaps/"));
        assert!(text.contains(historical));
        assert!(std::fs::read(copy.path("install.cmd")).unwrap().windows(2).any(|pair| pair == b"\r\n"));
        for name in ["deploy/k8s/Dockerfile", "deploy/container/Dockerfile"] {
            assert!(copy.read(name).contains("ARG PQSEE_VERSION=v9.87.65\n"), "{name}");
        }
        assert!(copy.read(CHART).contains("\nversion: 9.87.65\nappVersion: \"9.87.65\"\n"));
        for name in ["deploy/k8s/daemonset.yaml", "deploy/k8s/daemonset-local.yaml", "deploy/k8s/README.md"] {
            assert!(copy.read(name).contains("ghcr.io/ncsa/pqsee-node-agent:9.87.65"), "{name}");
        }
        assert!(copy.bump(Some("9.87.66"), false));
        assert!(copy.bump(None, true));
        for doc in copy.docs() {
            assert!(!std::fs::read_to_string(&doc).unwrap().contains("9.87.65"), "{doc:?}");
        }
    }

    #[test]
    fn starts_the_release_notes_once() {
        let copy = Copy::new();
        let old = copy.read(NOTES);
        assert!(copy.bump(Some("9.87.65"), false));
        let new = copy.read(NOTES);
        assert!(new.starts_with("# PQSee 9.87.65\n\n## TODO") && new.ends_with(&old));
        let notes = notes_of(&new, "9.87.65").unwrap();
        assert!(notes.contains("/v9.87.65/pqsee-9.87.65-Windows-x86_64.exe") && !notes.contains("\n# PQSee "));
        let previous = old["# PQSee ".len()..].lines().next().unwrap();
        assert!(!notes.contains(previous), "{notes}");
        assert!(!notes_written(&copy.0, "9.87.65") && notes_written(&copy.0, previous));
        copy.write(NOTES, &new.replacen("TODO", "Done", 2));
        assert!(notes_written(&copy.0, "9.87.65"));
        assert!(copy.bump(Some("9.87.65"), false));
        assert_eq!(copy.read(NOTES), new.replacen("TODO", "Done", 2));
        assert!(!notes_written(&copy.0, "9.87.66"));
    }

    #[test]
    fn release_notes_keep_crlf_line_ends() {
        let copy = Copy::new();
        let old = copy.read(NOTES).replace("\r\n", "\n");
        let crlf = old.replace('\n', "\r\n");
        let new = add_notes(&crlf, "9.87.65").unwrap();
        assert_eq!(new, add_notes(&old, "9.87.65").unwrap().replace('\n', "\r\n"));
        assert_eq!(add_notes(&new, "9.87.65").unwrap(), new);
        copy.write(NOTES, &crlf);
        assert!(notes_written(&copy.0, old["# PQSee ".len()..].lines().next().unwrap()));
    }

    #[test]
    fn preserves_the_recorded_kubernetes_image() {
        let trace = "```console\ndaemonset.apps/pqsee-node-agent   1   pqsee-agent   ghcr.io/ncsa/pqsee-node-agent:0.3.12\n```";
        assert_eq!(update("deploy/k8s/README.md", trace, "9.87.65").unwrap(), trace);
    }

    #[test]
    fn community_report_versions() {
        let copy = Copy::new();
        assert!(copy.bump(Some("9.87.65"), false));
        let link = "[PQSee 9.87.65](https://github.com/ncsa/pqsee/releases/tag/v9.87.65)";
        for (name, heading) in [(COMMUNITY_GUIDE, "## Algorithm details"), ("src/pqsee-rs/README.md", "## Optional community reports")] {
            let good = copy.read(name);
            let (before, after) = good.split_once(heading).unwrap();
            assert!(after.split("\n## ").next().unwrap().contains(link), "{name}");
            let stale = after.replacen(link, &link.replace("9.87.65", "0.2.6"), 1);
            copy.write(name, &format!("{before}{heading}{stale}"));
            assert!(!copy.bump(None, true));
            assert!(copy.bump(None, false));
            assert_eq!(good, copy.read(name));
        }
    }

    #[test]
    fn rolling_download_is_rejected_and_repaired() {
        let copy = Copy::new();
        assert!(copy.bump(Some("9.87.65"), false));
        let good = copy.read("README.md");
        copy.write("README.md", &good.replace("releases/download/v9.87.65", "releases/latest/download"));
        assert!(!copy.bump(None, true));
        assert!(copy.bump(None, false));
        assert_eq!(good, copy.read("README.md"));
    }

    #[test]
    fn manual_manifest_change_requires_sync() {
        let copy = Copy::new();
        let old = copy.read(MANIFEST);
        copy.write(MANIFEST, &regex(r#"(?m)^version = ".*""#).replace(&old, r#"version = "9.87.65""#));
        let before = copy.read("README.md");
        assert!(!copy.bump(None, true));
        assert_eq!(before, copy.read("README.md"));
        assert!(copy.bump(None, false));
        assert!(copy.bump(None, true));
        for name in INSTALLERS {
            assert!(copy.read(name).contains("/releases/download/v9.87.65"), "{name}");
        }
        assert!(copy.read(LOCKFILE).contains("name = \"pqsee\"\nversion = \"9.87.65\""));
    }

    #[test]
    fn rejects_bad_and_early_versions() {
        let copy = Copy::new();
        for version in ["0.3", "0.03.1", "0.3.5", "v0.3.11"] {
            assert!(!copy.bump(Some(version), false), "{version}");
        }
    }
}
