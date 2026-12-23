# Written by `pqsee-tools package-recipes` from the release's SHA256SUMS. Do not edit by hand.
class Pqsee < Formula
  desc "Measure post-quantum cryptography in network traffic"
  homepage "https://github.com/ncsa/pqsee"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Darwin-arm64"
      sha256 "852f3c297de6f8f474c7c32970ebd73f9773a4c15fe4429332c7fba83ef5bb3f"
    end
    on_intel do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Darwin-x86_64"
      sha256 "2bcf86ee7044b5327766edf899750c40e7feef0241f7d03961c33854fd1ab5b5"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Linux-aarch64"
      sha256 "0f77387c7b97abb74e89f9363e537673a2b02335aed664c75ade986a02906872"
    end
    on_intel do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.18/pqsee-0.3.18-Linux-x86_64"
      sha256 "958a29f0b5bcdbbe4f0bf420e9b1451994145a14e61238b14434b43b8c96fc18"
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
