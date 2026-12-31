# Releasing PQSee

[`scripts/release.sh`](scripts/release.sh) does each step of a release. Run the steps in this order from the repository root, on a commit that will become `main`. A step that fails can run again.

| Step | What it does |
|---|---|
| `scripts/release.sh prepare X.Y.Z` | Sets the version everywhere and starts the release notes |
| `scripts/release.sh check` | Tests the committed source, runs the Verus proofs, and packs the crate without uploading it |
| `scripts/release.sh build` | Builds and tests every target on GitHub, and leaves a draft release |
| `scripts/release.sh publish` | Publishes the crate and the draft. A crate version cannot be replaced |
| `scripts/release.sh recipes` | Updates Homebrew, DNF, Arch and winget, pushes them, and waits for their install tests |
| `scripts/release.sh winget` | Opens or updates the pull request to Microsoft's winget catalog |
| `scripts/release.sh verify` | Checks what each channel serves |

You need `git`, `cargo`, `curl`, `python3`, [Verus](src/pqsee-rs/VERUS.md#running-the-verification), and `gh` with a login that may write to `ncsa/pqsee`. `publish` also needs a crates.io token for `cargo`.

## Prepare

`prepare` runs the bump tool, which you can also run alone:

```sh
cargo run -q --manifest-path src/pqsee-tools/Cargo.toml -- bump-version X.Y.Z
```

The tool updates the package version in `src/pqsee-rs/Cargo.toml`, its entry in `Cargo.lock`, the three installers, the project and crate READMEs, the [community reporting guide](community-pqc-adoption/README.md), the Getting Started guide and details, the [router](docs/ROUTERS.md) and [platform](docs/PLATFORMS.md) guides, and the containers and the Helm chart in `deploy`. It adds a section to [RELEASE_NOTES.md](RELEASE_NOTES.md) with the download table and a `TODO` for the changes. It leaves historical examples, submitted CSVs and older release notes alone. If you already edited `Cargo.toml`, run the same command without a version.

Write the changes in place of each `TODO`, review `git diff`, commit, run `check`, then push to `main`. GitHub Actions runs `bump-version --check` on pull requests, on pushes to `main` and before a release build. It fails while a file has another version or a `TODO` is left in the notes of the current version.

`check` also compares the [transition rules](src/pqsee-rs/data/transition-rules.csv) with the status data that NIST publishes, and fails if NIST changed a date, an algorithm or the version of the data. `scripts/check-transition-rules.py` runs that comparison alone. The joint statement of the agencies has no data file, so read [its page](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) for changes.

`check` runs the [Verus](src/pqsee-rs/VERUS.md) proofs with `verus` from your `PATH`, or the program that the variable `VERUS` names. It fails on an error, or if the number of proofs differs from the one in `VERUS.md`. It does not run [ReFlex](ReFlex.md): if parser code changed since the last ReFlex run, run it again before the build.

## Build

`build` starts the **Release builds** workflow on `main` and waits for it. The workflow tests and builds these targets:

| Target | Files |
|---|---|
| Windows x86-64 and ARM64 | programs |
| macOS on Apple silicon and Intel | programs |
| Linux x86-64 and ARM64 | programs, `.deb`, `.rpm` and `.apk` packages, signed APT and DNF indexes |
| Routers: x86-64, ARM64, ARMv7, MIPS and MIPSel | small programs |
| FreeBSD x86-64 | program and `.pkg` |
| OpenBSD 8.0 and NetBSD, x86-64 | programs |
| Linux on RISC-V, IBM Power and IBM Z | programs |
| Container image and Helm chart | tests both, which another workflow publishes after the release |
| Kubernetes node agent | tests the image, which another workflow publishes after the release |

The workflow then creates a draft. `build` compares the draft with the previous release and fails if a file is missing. The workflow uses these scripts:

| Script | Result |
|---|---|
| [`scripts/build-packages.sh`](scripts/build-packages.sh) | `.deb`, `.rpm` and `.apk` packages |
| [`scripts/build-repos.sh`](scripts/build-repos.sh) | signed `.rpm` packages, and the signed APT and DNF indexes |
| [`scripts/build-router.sh`](scripts/build-router.sh) | small binaries for OpenWrt and Ubiquiti routers |
| [`scripts/build-freebsd.sh`](scripts/build-freebsd.sh) | FreeBSD binary and `.pkg` |
| [`scripts/build-platforms.sh`](scripts/build-platforms.sh) | OpenBSD, NetBSD, and Linux on RISC-V, IBM Power and IBM Z |

An OpenBSD program runs on one OpenBSD release. When a new one comes out, about every six months, change the release, its URL and its checksums in `build-platforms.sh`, the name in `release.yml`, and the [platform guide](docs/PLATFORMS.md).

The repository secret `PQSEE_SIGNING_KEY` holds the private signing key. Its public half is in [`docs/pqsee.asc`](docs/pqsee.asc) and [`docs/pqsee.sources`](docs/pqsee.sources). It expires on December 21, 2031.

## Publish

Read the draft, then run `publish`. It takes the crate from the commit that the draft was built from. The download links and the APT repository work once the release is out, and two workflows upload the container images and the Helm chart to `ghcr.io`. A new image name starts private: open its package settings on GitHub once and make it public.

Homebrew and DNF install the previous release until you run `recipes`. This repository is also the Homebrew tap, and GitHub Pages serves the DNF index from `docs/rpm`. `recipes` writes both, with the Arch and winget recipes, from the release's `SHA256SUMS`, commits them and pushes to `main`. The [Package recipes](.github/workflows/package-recipes.yml) workflow then installs the release with winget, Homebrew, `makepkg` and Nix. The Nix flake builds the current `main` branch and needs no step of its own.

## Microsoft's winget catalog

`winget` sends the files of `packaging/winget` to [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs) as `manifests/n/NCSA/PQSee/X.Y.Z/`. It works from a fork in your GitHub account, and only after the winget job of **Package recipes** has passed with the same files. If your earlier PQSee pull request is still open, the step replaces its version with the new one, because Microsoft accepts one version per pull request.

Before your first pull request, read and accept Microsoft's contributor agreement; the checklist in the pull request says that you did. Microsoft's checks and review can take days. Once the first pull request is merged, remove the two notes in the README that say winget is waiting for approval.

## Arch User Repository

PQSee is not in the AUR, because the project has no AUR account. Arch users build the package from `packaging/aur/PKGBUILD` in this repository, which `recipes` updates, so a release needs no step here. Someone with an account could publish `PKGBUILD` and `.SRCINFO` from that folder as `pqsee-bin`.

## Maintaining the examples

The HTML comments such as `<!-- pqsee:sample -->` identify the commands generated by [the bump script](src/pqsee-tools/src/bump.rs). Update its `command()` function when changing those commands, then rerun the script. The installers fetch the binary, sample and `SHA256SUMS` from their own release tag.
