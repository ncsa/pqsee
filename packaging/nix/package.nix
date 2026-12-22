{
  lib,
  rustPlatform,
  tzdata,
}:

let
  root = ../..;
  crate = lib.importTOML (root + "/src/pqsee-rs/Cargo.toml");
in
rustPlatform.buildRustPackage {
  pname = "pqsee";
  inherit (crate.package) version;

  # The tests read the sample captures in data/.
  src = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions [
      (root + "/src/pqsee-rs")
      (root + "/data")
    ];
  };
  sourceRoot = "source/src/pqsee-rs";
  cargoLock.lockFile = root + "/src/pqsee-rs/Cargo.lock";

  # A test reads a time zone.
  preCheck = ''
    export TZDIR=${tzdata}/share/zoneinfo
  '';

  # These run the system's curl, which the build sandbox does not have.
  checkFlags = [ "--skip=community::upload_" ];

  meta = {
    description = "Measure post-quantum cryptography in network traffic";
    homepage = "https://github.com/ncsa/pqsee";
    changelog = "https://github.com/ncsa/pqsee/blob/main/RELEASE_NOTES.md";
    license = lib.licenses.asl20;
    mainProgram = "pqsee";
  };
}
