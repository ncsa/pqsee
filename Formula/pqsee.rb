# Written by `pqsee-tools homebrew-formula` from the release's SHA256SUMS. Do not edit by hand.
class Pqsee < Formula
  desc "Measure post-quantum cryptography in network traffic"
  homepage "https://github.com/ncsa/pqsee"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee-0.3.14-Darwin-arm64"
      sha256 "6bff9dba81f04987e43c589d7f453d95cbe4afde8b9e69ea4c69add701b264b8"
    end
    on_intel do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee-0.3.14-Darwin-x86_64"
      sha256 "b87de07dcb7b8faba48008f0ba6120fbaf09b7264d96ac21dd2a8c8820e14bf2"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee-0.3.14-Linux-aarch64"
      sha256 "15632087e031aec5ff05c0b75b0b8de74f836cb0f249a6c912eff52a1e0972da"
    end
    on_intel do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.14/pqsee-0.3.14-Linux-x86_64"
      sha256 "089ad02c08d50584731d55bb22641f215b45f394cd125e8b4909cddb3f7e54ad"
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
