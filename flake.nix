{
  description = "Measure post-quantum cryptography in network traffic";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
    in
    {
      packages = nixpkgs.lib.genAttrs systems (system: rec {
        pqsee = nixpkgs.legacyPackages.${system}.callPackage ./packaging/nix/package.nix { };
        default = pqsee;
      });
      overlays.default = final: _: { pqsee = final.callPackage ./packaging/nix/package.nix { }; };
    };
}
