//! Writes the Homebrew formula from the SHA256SUMS of a published release.

use regex::Regex;
use std::path::Path;

pub const FORMULA: &str = "Formula/pqsee.rb";

/// The formula of the release whose SHA256SUMS is `sums`, and its version.
pub fn formula(sums: &str) -> Result<(String, String), String> {
    let line = Regex::new(r"(?m)^([0-9a-f]{64})  pqsee-([0-9]+\.[0-9]+\.[0-9]+)-(Darwin-arm64|Darwin-x86_64|Linux-aarch64|Linux-x86_64)\r?$")
        .expect("valid pattern");
    let mut version: Option<&str> = None;
    let mut found = std::collections::HashMap::new();
    for m in line.captures_iter(sums) {
        let (_, [sum, this, platform]) = m.extract();
        if version.is_some_and(|version| version != this) {
            return Err("SHA256SUMS names two PQSee versions".into());
        }
        version = Some(this);
        found.insert(platform, sum);
    }
    let version = version.ok_or("SHA256SUMS names no PQSee binary")?;
    let download = |platform: &str| {
        let sum = found.get(platform).ok_or(format!("SHA256SUMS has no {platform} binary"))?;
        Ok::<_, String>(format!(
            "      url \"https://github.com/ncsa/pqsee/releases/download/v{version}/pqsee-{version}-{platform}\"\n      sha256 \"{sum}\"\n"
        ))
    };
    let text = format!(
        r##"# Written by `pqsee-tools homebrew-formula` from the release's SHA256SUMS. Do not edit by hand.
class Pqsee < Formula
  desc "Measure post-quantum cryptography in network traffic"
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
    Ok((version.to_string(), text))
}

/// Writes the formula under `root` and returns the version it installs.
pub fn write(root: &Path, sums: &Path) -> Result<String, String> {
    let sums = std::fs::read_to_string(sums).map_err(|error| format!("{}: {error}", sums.display()))?;
    let (version, text) = formula(&sums)?;
    let path = root.join(FORMULA);
    std::fs::create_dir_all(path.parent().expect("a folder")).map_err(|error| error.to_string())?;
    std::fs::write(&path, text).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_formula_is_the_generated_one() {
        let text = std::fs::read_to_string(crate::bump::default_root().join(FORMULA)).unwrap();
        let pair = Regex::new(r#"/(pqsee-[^"/]+)"\n +sha256 "([0-9a-f]{64})""#).unwrap();
        let sums: String = pair.captures_iter(&text).map(|m| format!("{}  {}\n", &m[2], &m[1])).collect();
        assert_eq!(formula(&sums).unwrap().1, text);
    }

    #[test]
    fn rejects_incomplete_or_mixed_checksums() {
        let line = |version: &str, platform: &str| format!("{}  pqsee-{version}-{platform}\n", "a".repeat(64));
        let platforms = ["Darwin-arm64", "Darwin-x86_64", "Linux-aarch64", "Linux-x86_64"];
        let all: String = platforms.iter().map(|platform| line("9.8.7", platform)).collect();
        assert_eq!(formula(&all).unwrap().0, "9.8.7");
        assert!(formula("").is_err());
        assert!(formula(&line("9.8.7", platforms[0])).is_err());
        assert!(formula(&(all + &line("9.8.6", platforms[0]))).is_err());
    }
}
