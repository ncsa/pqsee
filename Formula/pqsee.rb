# Written by `pqsee-tools package-recipes` from the release's SHA256SUMS. Do not edit by hand.
class Pqsee < Formula
  desc "Measure post-quantum cryptography in network traffic"
  homepage "https://github.com/ncsa/pqsee"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-Darwin-arm64"
      sha256 "919c48c0d5ef7d8eda1fbe0e3feee8e5ee97aa0fb8f3cdcfd9b864654fc31ffd"
    end
    on_intel do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-Darwin-x86_64"
      sha256 "0cbf53ae69580f138d8241b90fc801da02829c06f132333733396a8c0faabfcb"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-Linux-aarch64"
      sha256 "93a04832a87fc00229062909034dc3580bb1efb9d26dc57aa87abb362a4efa6c"
    end
    on_intel do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.16/pqsee-0.3.16-Linux-x86_64"
      sha256 "f7d701d3a75ba74f93fb4c601a122e710997ed1776bb9fd1ba9dd0101ea74f73"
    end
  end

  def install
    bin.install Dir["pqsee-*"].first => "pqsee"
  end

  def caveats
    <<~EOS
      Live capture needs administrator rights:
        sudo #{opt_bin}/pqsee live
    EOS
  end

  test do
    assert_match "pqsee #{version}", shell_output("#{bin}/pqsee --version")
    (testpath/"logs/ssl.log").write <<~JSON
      {"ts":1735689600.0,"uid":"C1","version":"TLSv13","curve":"X25519MLKEM768","established":true}
    JSON
    assert_match "X25519MLKEM768 1", shell_output("#{bin}/pqsee analyze logs results --summary")
  end
end
