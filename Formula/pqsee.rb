# Written by `pqsee-tools package-recipes` from the release's SHA256SUMS. Do not edit by hand.
class Pqsee < Formula
  desc "Measure post-quantum cryptography in network traffic"
  homepage "https://github.com/ncsa/pqsee"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Darwin-arm64"
      sha256 "b478467a638bb0207af86b8038b392db308d652588a4f8da628178f70925c84d"
    end
    on_intel do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Darwin-x86_64"
      sha256 "6ae9e5d8ebb529bb5971117a65c0a60ac1c4958f1cd58df75893be8d92f664e7"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Linux-aarch64"
      sha256 "d56e5ff0325f631153a5ffc87f2f1908e8e97469fb3c358aeb2222aa6bf01cf8"
    end
    on_intel do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Linux-x86_64"
      sha256 "826e9fdae3afa6f3acc8f557e4401ea71f5095e313a26e82d8555d333651d21a"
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
