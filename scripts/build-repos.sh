#!/usr/bin/env bash
# Sign the .rpm packages and the APT and DNF repositories of one release.
#
#   scripts/build-repos.sh VERSION DIR
#
# DIR holds the .deb and .rpm packages of build-packages.sh. APT reads its index
# (InRelease, Packages, ...) from the assets of the latest GitHub release. The
# DNF index names the release's packages and goes into docs/rpm, which GitHub
# Pages serves; it is written to DIR/pqsee-rpm-repodata.tar.gz. Needs apt-utils,
# createrepo_c, rpmsign and gpg with the signing key in its keyring.
set -euo pipefail

version=${1:?usage: build-repos.sh VERSION DIR}
dir=$(cd "${2:?usage: build-repos.sh VERSION DIR}" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/apt" "$work/rpm"

cp "$dir"/pqsee_"$version"_*.deb "$work/apt"
(
    cd "$work/apt"
    apt-ftparchive packages . > Packages
    gzip -9kn Packages
    apt-ftparchive -o APT::FTPArchive::Release::Origin=PQSee -o APT::FTPArchive::Release::Label=PQSee \
        -o APT::FTPArchive::Release::Architectures="amd64 arm64" release . > "$work/Release"
    mv "$work/Release" Release
    gpg --batch --yes --clearsign -o InRelease Release
    gpg --batch --yes --armor --detach-sign -o Release.gpg Release
    cp Packages Packages.gz Release Release.gpg InRelease "$dir"
)

key=$(gpg --batch --list-secret-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')
rpmsign --define "__gpg $(command -v gpg)" --define "_gpg_name $key" --addsign "$dir"/pqsee-"$version"-*.rpm
cp "$dir"/pqsee-"$version"-*.rpm "$work/rpm"
createrepo_c --quiet --general-compress-type gz --baseurl "${PQSEE_BASEURL:-https://github.com/ncsa/pqsee/releases/download/v$version/}" "$work/rpm"
gpg --batch --yes --armor --detach-sign "$work/rpm/repodata/repomd.xml"
tar -C "$work/rpm" -czf "$dir/pqsee-rpm-repodata.tar.gz" repodata
