# Written by `pqsee-tools package-recipes` from the release's SHA256SUMS. Do not edit by hand.
class Pqsee < Formula
  desc "Measure post-quantum cryptography in network traffic"
  homepage "https://github.com/ncsa/pqsee"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Darwin-arm64"
      sha256 "43f8dd0fc75285e63f7ca45a614abc402407ce2a0643619cc6f87f53aaf073f1"
    end
    on_intel do
      url "https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Darwin-x86_64"
      sha256 "55776e07910abb8ce2489a548f13371babd673acf9772919f675dad2ea6f1d7f"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Linux-aarch64"
      sha256 "0e3ae2c7b51886e716b5758510dc618058d68f72b12a3e1525efe2a76c65a51b"
    end
    on_intel do
      url "https://github.com/ncsa/pqsee/releases/download/v1.1.0/pqsee-1.1.0-Linux-x86_64"
      sha256 "90a6035f0572bec4176f344ecfd8fd31c3faf6bea1131bab07e1a527a127652a"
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
