# Written by `pqsee-tools homebrew-formula` from the release's SHA256SUMS. Do not edit by hand.
class Pqsee < Formula
  desc "Measure post-quantum cryptography in network traffic"
  homepage "https://github.com/ncsa/pqsee"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.13/pqsee-0.3.13-Darwin-arm64"
      sha256 "6ca1628191921ed4035a4b7a316a47ed9447dcd76680c035509b314ee1b7e6c0"
    end
    on_intel do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.13/pqsee-0.3.13-Darwin-x86_64"
      sha256 "379472c0402593348cc8256b53ac0f66e728c4dc9de5ab388530e16fd5e6df13"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.13/pqsee-0.3.13-Linux-aarch64"
      sha256 "d7f78da4e4e3635b70fc227f71a8b740f8b2a2c466796527642bf01444cd8e67"
    end
    on_intel do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.13/pqsee-0.3.13-Linux-x86_64"
      sha256 "3d92c6c8ee0db883fffd7c1c52adad32ee30fd2907c82466f548c784a9ba00aa"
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
