# Written by `pqsee-tools package-recipes` from the release's SHA256SUMS. Do not edit by hand.
class Pqsee < Formula
  desc "Measure post-quantum cryptography in network traffic"
  homepage "https://github.com/ncsa/pqsee"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-Darwin-arm64"
      sha256 "03aca7a887810ac4c88a81f30a5d9ab255443bef928613d678c464eb2d153b3a"
    end
    on_intel do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-Darwin-x86_64"
      sha256 "73af89dfbc4a89b95ef0d4c6653883b7ff6688046ae92f0efd117822f386848b"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-Linux-aarch64"
      sha256 "c561cbb65b1f13b986a92f874c65c1c1381baebbf2412d0bc7fd6d812c556e53"
    end
    on_intel do
      url "https://github.com/ncsa/pqsee/releases/download/v0.3.15/pqsee-0.3.15-Linux-x86_64"
      sha256 "668b326944d7e96067730e9328c62411b7e60f4f799eb35ac5d643b420c27929"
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
