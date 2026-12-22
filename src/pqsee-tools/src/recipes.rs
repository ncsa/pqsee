//! Writes the package recipes that name a published release and its checksums:
//! the Homebrew formula, the Arch Linux PKGBUILD and the winget manifests.

use regex::Regex;
use std::collections::HashMap;
use std::path::Path;

const FORMULA: &str = "Formula/pqsee.rb";
const PKGBUILD: &str = "packaging/aur/PKGBUILD";
const SRCINFO: &str = "packaging/aur/.SRCINFO";
const WINGET: &str = "packaging/winget/NCSA.PQSee";
const ABOUT: &str = "Measure post-quantum cryptography in network traffic";
const MADE: &str = "Written by `pqsee-tools package-recipes` from the release's SHA256SUMS. Do not edit by hand.";

/// The version and the checksum of each platform's binary.
struct Release<'a> {
    version: &'a str,
    sums: HashMap<&'a str, &'a str>,
}

impl<'a> Release<'a> {
    fn parse(sums: &'a str) -> Result<Self, String> {
        let line = Regex::new(r"(?m)^([0-9a-f]{64})  pqsee-([0-9]+\.[0-9]+\.[0-9]+)-((?:Darwin|Linux|Windows)-[0-9a-z_.]+)\r?$").expect("valid pattern");
        let mut version: Option<&str> = None;
        let mut found = HashMap::new();
        for m in line.captures_iter(sums) {
            let (_, [sum, this, platform]) = m.extract();
            if version.is_some_and(|version| version != this) {
                return Err("SHA256SUMS names two PQSee versions".into());
            }
            version = Some(this);
            found.insert(platform, sum);
        }
        Ok(Release { version: version.ok_or("SHA256SUMS names no PQSee binary")?, sums: found })
    }

    fn sum(&self, platform: &str) -> Result<&str, String> {
        self.sums.get(platform).copied().ok_or(format!("SHA256SUMS has no {platform} binary"))
    }

    fn url(&self, platform: &str) -> String {
        let version = self.version;
        format!("https://github.com/ncsa/pqsee/releases/download/v{version}/pqsee-{version}-{platform}")
    }
}

/// Each recipe's path and text.
fn recipes(release: &Release) -> Result<Vec<(String, String)>, String> {
    let mut files = vec![
        (FORMULA.to_string(), formula(release)?),
        (PKGBUILD.to_string(), pkgbuild(release)?),
        (SRCINFO.to_string(), srcinfo(release)?),
    ];
    files.extend(winget(release)?);
    Ok(files)
}

fn pkgbuild(release: &Release) -> Result<String, String> {
    let version = release.version;
    Ok(format!(
        r#"# {MADE}
# Maintainer: PQSee project <https://github.com/ncsa/pqsee>
pkgname=pqsee-bin
pkgver={version}
pkgrel=1
pkgdesc="{ABOUT}"
arch=('x86_64' 'aarch64')
url="https://github.com/ncsa/pqsee"
license=('Apache-2.0')
optdepends=('curl: send community reports with pqsee contribute')
provides=('pqsee')
conflicts=('pqsee')
options=('!strip' '!debug')
source_x86_64=("{}")
source_aarch64=("{}")
sha256sums_x86_64=('{}')
sha256sums_aarch64=('{}')

package() {{
  install -Dm755 "$srcdir/pqsee-$pkgver-Linux-$CARCH" "$pkgdir/usr/bin/pqsee"
}}
"#,
        release.url("Linux-x86_64"),
        release.url("Linux-aarch64"),
        release.sum("Linux-x86_64")?,
        release.sum("Linux-aarch64")?,
    ))
}

/// What `makepkg --printsrcinfo` prints for the PKGBUILD; the AUR asks for both.
fn srcinfo(release: &Release) -> Result<String, String> {
    let version = release.version;
    let mut text = format!(
        "pkgbase = pqsee-bin\n\tpkgdesc = {ABOUT}\n\tpkgver = {version}\n\tpkgrel = 1\n\turl = https://github.com/ncsa/pqsee\n\
         \tarch = x86_64\n\tarch = aarch64\n\tlicense = Apache-2.0\n\
         \toptdepends = curl: send community reports with pqsee contribute\n\tprovides = pqsee\n\tconflicts = pqsee\n\
         \toptions = !strip\n\toptions = !debug\n"
    );
    for arch in ["x86_64", "aarch64"] {
        let platform = format!("Linux-{arch}");
        text += &format!("\tsource_{arch} = {}\n\tsha256sums_{arch} = {}\n", release.url(&platform), release.sum(&platform)?);
    }
    Ok(text + "\npkgname = pqsee-bin\n")
}

fn winget(release: &Release) -> Result<Vec<(String, String)>, String> {
    let version = release.version;
    let file = |suffix: &str, kind: &str, body: &str| {
        let text = format!(
            "# {MADE}\n# yaml-language-server: $schema=https://aka.ms/winget-manifest.{kind}.1.28.0.schema.json\n\
             PackageIdentifier: NCSA.PQSee\nPackageVersion: {version}\n{body}ManifestType: {kind}\nManifestVersion: 1.28.0\n"
        );
        (format!("{WINGET}{suffix}.yaml"), text)
    };
    // Later programs contain the Visual C++ runtime.
    let runtime = if version == "0.3.15" { "Dependencies:\n  PackageDependencies:\n    - PackageIdentifier: Microsoft.VCRedist.2015+.x64\n" } else { "" };
    let mut installer = format!("InstallerType: portable\nCommands:\n  - pqsee\n{runtime}Installers:\n");
    for (architecture, platform) in [("x64", "Windows-x86_64.exe"), ("arm64", "Windows-aarch64.exe")] {
        // Releases up to 0.3.16 have no program for ARM64.
        if architecture == "arm64" && release.sum(platform).is_err() {
            continue;
        }
        let (url, sum) = (release.url(platform), release.sum(platform)?.to_uppercase());
        installer += &format!("  - Architecture: {architecture}\n    InstallerUrl: {url}\n    InstallerSha256: {sum}\n");
    }
    let locale = format!(
        "PackageLocale: en-US\nPublisher: NCSA\nPublisherUrl: https://github.com/ncsa\nPackageName: PQSee\n\
         PackageUrl: https://github.com/ncsa/pqsee\nLicense: Apache-2.0\n\
         LicenseUrl: https://github.com/ncsa/pqsee/blob/v{version}/src/pqsee-rs/LICENSE\nShortDescription: {ABOUT}\n\
         Tags:\n  - cryptography\n  - network\n  - post-quantum\n  - tls\n\
         ReleaseNotesUrl: https://github.com/ncsa/pqsee/releases/tag/v{version}\n"
    );
    Ok(vec![
        file("", "version", "DefaultLocale: en-US\n"),
        file(".installer", "installer", &installer),
        file(".locale.en-US", "defaultLocale", &locale),
    ])
}

fn formula(release: &Release) -> Result<String, String> {
    let download = |platform: &str| {
        Ok::<_, String>(format!("      url \"{}\"\n      sha256 \"{}\"\n", release.url(platform), release.sum(platform)?))
    };
    let text = format!(
        r##"# {MADE}
class Pqsee < Formula
  desc "{ABOUT}"
  homepage "https://github.com/ncsa/pqsee"
  license "Apache-2.0"

  on_macos do
    on_arm do
{}    end
    on_intel do
{}    end
  end

  on_linux do
    on_arm do
{}    end
    on_intel do
{}    end
  end

  def install
    bin.install Dir["pqsee-*"].first => "pqsee"
  end

  def caveats
    <<~EOS
      Live capture needs administrator rights:
        sudo #{{opt_bin}}/pqsee live
    EOS
  end

  test do
    assert_match "pqsee #{{version}}", shell_output("#{{bin}}/pqsee --version")
    (testpath/"logs/ssl.log").write <<~JSON
      {{"ts":1735689600.0,"uid":"C1","version":"TLSv13","curve":"X25519MLKEM768","established":true}}
    JSON
    assert_match "X25519MLKEM768 1", shell_output("#{{bin}}/pqsee analyze logs results --summary")
  end
end
"##,
        download("Darwin-arm64")?,
        download("Darwin-x86_64")?,
        download("Linux-aarch64")?,
        download("Linux-x86_64")?,
    );
    Ok(text)
}

/// Writes the recipes under `root` and returns the version they install.
pub fn write(root: &Path, sums: &Path) -> Result<String, String> {
    let sums = std::fs::read_to_string(sums).map_err(|error| format!("{}: {error}", sums.display()))?;
    let release = Release::parse(&sums)?;
    for (name, text) in recipes(&release)? {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().expect("a folder")).map_err(|error| error.to_string())?;
        std::fs::write(&path, text).map_err(|error| format!("{}: {error}", path.display()))?;
    }
    Ok(release.version.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_recipes_are_the_generated_ones() {
        let read = |name: &str| std::fs::read_to_string(crate::bump::default_root().join(name)).unwrap();
        // The checksums of the recipes themselves, in the form of SHA256SUMS.
        let pair = Regex::new(r#"/(pqsee-[^"/]+)"\n +sha256 "([0-9a-f]{64})""#).unwrap();
        let mut sums: String = pair.captures_iter(&read(FORMULA)).map(|m| format!("{}  {}\n", &m[2], &m[1])).collect();
        let windows = Regex::new(r"/(pqsee-\S+\.exe)\n +InstallerSha256: ([0-9A-F]{64})").unwrap();
        let manifest = read(&format!("{WINGET}.installer.yaml"));
        for m in windows.captures_iter(&manifest) {
            sums += &format!("{}  {}\n", m[2].to_lowercase(), &m[1]);
        }
        for (name, text) in recipes(&Release::parse(&sums).unwrap()).unwrap() {
            assert_eq!(read(&name), text, "{name}");
        }
    }

    #[test]
    fn rejects_incomplete_or_mixed_checksums() {
        let line = |version: &str, platform: &str| format!("{}  pqsee-{version}-{platform}\n", "a".repeat(64));
        let platforms = ["Darwin-arm64", "Darwin-x86_64", "Linux-aarch64", "Linux-x86_64", "Windows-x86_64.exe"];
        let all: String = platforms.iter().map(|platform| line("9.8.7", platform)).collect();
        assert_eq!(recipes(&Release::parse(&all).unwrap()).unwrap().len(), 6);
        let both = all.clone() + &line("9.8.7", "Windows-aarch64.exe");
        let installer = |sums: &str| recipes(&Release::parse(sums).unwrap()).unwrap()[4].1.clone();
        assert!(installer(&both).contains("Architecture: arm64") && !installer(&all).contains("arm64"));
        assert!(Release::parse("").is_err());
        assert!(recipes(&Release::parse(&line("9.8.7", platforms[0])).unwrap()).is_err());
        assert!(Release::parse(&(all + &line("9.8.6", platforms[0]))).is_err());
    }
}
