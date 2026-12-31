#!/usr/bin/env bash
# Release PQSee, one step at a time. RELEASING.md explains the steps.
#
#   scripts/release.sh prepare X.Y.Z   set the version and start the release notes
#   scripts/release.sh check           test the committed source
#   scripts/release.sh build           build every target on GitHub into a draft release
#   scripts/release.sh publish         publish the draft and the crate
#   scripts/release.sh recipes         update Homebrew, DNF, Arch and winget, and push
#   scripts/release.sh winget          open or update the pull request at microsoft/winget-pkgs
#   scripts/release.sh verify          check what each channel serves
#
# After `prepare`, every step reads the version from Cargo.toml. A step that
# fails can run again. Needs git, cargo, curl, python3, Verus, and gh with a login that may
# write to ncsa/pqsee; `publish` also needs a crates.io token for cargo.
set -euo pipefail

repo=ncsa/pqsee
upstream=microsoft/winget-pkgs
cd "$(dirname "$0")/.."

die() { echo "error: $*" >&2; exit 1; }
tools() { cargo run -q --locked --manifest-path src/pqsee-tools/Cargo.toml -- "$@"; }

work=$(mktemp -d)
source_tree=
cleanup() {
    if [ -n "$source_tree" ]; then git worktree remove --force "$source_tree" 2>/dev/null || true; fi
    rm -rf "$work"
}
trap cleanup EXIT

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' src/pqsee-rs/Cargo.toml | head -1)
tag=v$version

# The commit is on main at GitHub and no tracked file differs from it.
pushed() {
    git diff --quiet HEAD -- || die "commit the changed files first"
    git fetch -q origin main
    [ "$(git rev-parse HEAD)" = "$(git rev-parse FETCH_HEAD)" ] || die "HEAD is not origin's main; push or pull first"
}

published() {
    [ "$(gh release view "$tag" -R "$repo" --json isDraft --jq .isDraft 2>/dev/null)" = false ]
}

# Wait for the newest run of a workflow at a commit, and fail if it failed.
wait_for() { # WORKFLOW COMMIT
    local run='' _
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
        run=$(gh run list -R "$repo" --workflow "$1" --commit "$2" -L 1 --json databaseId --jq '.[0].databaseId // empty')
        if [ -n "$run" ]; then break; fi
        sleep 5
    done
    [ -n "$run" ] || die "$1 did not start at $2"
    echo "Waiting for https://github.com/$repo/actions/runs/$run"
    gh run watch "$run" -R "$repo" --exit-status --interval 20 > /dev/null ||
        die "$1 failed: gh run view $run -R $repo --log-failed"
}

# Every file of the previous release has its counterpart in this one.
same_assets() {
    local previous
    previous=$(gh release list -R "$repo" --exclude-drafts --exclude-pre-releases -L 5 --json tagName --jq "[.[].tagName | select(. != \"$tag\")][0]")
    gh release view "$previous" -R "$repo" --json assets --jq '.assets[].name' | sed "s/${previous#v}/$version/" | sort > "$work/expected"
    gh release view "$tag" -R "$repo" --json assets --jq '.assets[].name' | sort > "$work/found"
    if [ -n "$(comm -23 "$work/expected" "$work/found")" ]; then
        comm -23 "$work/expected" "$work/found" >&2
        die "$tag lacks these files, which $previous has"
    fi
    echo "$tag has $(wc -l < "$work/found" | tr -d ' ') files, with every target of $previous"
}

prepare() {
    [ -n "${1:-}" ] || die "usage: scripts/release.sh prepare X.Y.Z"
    tools bump-version "$1"
    echo "Next: write the changes in RELEASE_NOTES.md, review git diff, commit, then scripts/release.sh check"
}

# Every module passes Verus with the number of proofs that VERUS.md gives. The number
# shows a module whose specifications are switched off, which also has no errors.
proofs() {
    local verus want got
    verus=${VERUS:-$(command -v verus || echo "$HOME/.local/verus/verus-arm64-macos/verus")}
    [ -x "$verus" ] || { echo "no Verus at $verus: see src/pqsee-rs/VERUS.md, or set VERUS"; return 1; }
    "$verus" --version | sed -n 's/^ *Version: /Verus /p'
    src/pqsee-rs/verify-verus.sh "$verus" > "$work/verus.log" 2>&1 || { cat "$work/verus.log"; return 1; }
    want=$(sed -n 's/^\([0-9]*\) verified proof obligations.*/\1/p' src/pqsee-rs/VERUS.md)
    got=$(awk '/^verification results::/ { n += $3 } END { print n + 0 }' "$work/verus.log")
    if [ "$got" != "$want" ]; then
        cat "$work/verus.log"
        echo "Verus proved $got obligations; src/pqsee-rs/VERUS.md says ${want:-nothing}"
        return 1
    fi
    echo "Verus proved $got obligations, 0 errors"
}

check() {
    git diff --quiet HEAD -- || die "commit the changed files first"
    tools bump-version --check
    tools catalog-page --check
    python3 scripts/check-transition-rules.py || die "the transition rules do not match NIST's data, or it could not be read"
    # The proofs and the two crates share nothing, so check them at the same time.
    local crate pids=() pid failed=0
    for crate in pqsee-tools pqsee-rs; do
        {
            cargo test -q --locked --manifest-path "src/$crate/Cargo.toml" &&
                cargo clippy -q --locked --all-targets --manifest-path "src/$crate/Cargo.toml" -- -D warnings
        } > "$work/$crate.txt" 2>&1 &
        pids+=($!)
    done
    proofs > "$work/verus.txt" 2>&1 &
    pids+=($!)
    for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
    cat "$work/pqsee-tools.txt" "$work/pqsee-rs.txt" "$work/verus.txt"
    [ "$failed" = 0 ] || die "the tests or the proofs failed"
    cargo publish --dry-run --locked --manifest-path src/pqsee-rs/Cargo.toml
    echo "Next: git push origin HEAD:main, then scripts/release.sh build"
}

build() {
    pushed
    tools bump-version --check
    if gh release view "$tag" -R "$repo" > /dev/null 2>&1; then die "$tag already has a draft or a release"; fi
    gh workflow run release.yml -R "$repo" --ref main
    sleep 5
    wait_for release.yml "$(git rev-parse HEAD)"
    same_assets
    echo "Next: read the draft at https://github.com/$repo/releases, then scripts/release.sh publish"
}

publish() {
    local commit
    if ! published; then
        same_assets
        commit=$(gh release view "$tag" -R "$repo" --json targetCommitish --jq .targetCommitish)
    else
        git fetch -q origin "refs/tags/$tag"
        commit=$(git rev-parse 'FETCH_HEAD^{commit}')
    fi
    # The crate comes from the commit that the draft was built from.
    if curl -fsS -o /dev/null "https://static.crates.io/crates/pqsee/pqsee-$version.crate" 2>/dev/null; then
        echo "crates.io already has pqsee $version"
    else
        source_tree=$work/source
        git worktree add -q --detach "$source_tree" "$commit"
        cargo publish --locked --manifest-path "$source_tree/src/pqsee-rs/Cargo.toml"
    fi
    if ! published; then gh release edit "$tag" -R "$repo" --draft=false --latest; fi
    echo "Next: scripts/release.sh recipes"
}

recipes() {
    local tested
    published || die "$tag is not published"
    pushed
    gh release download "$tag" -R "$repo" --pattern SHA256SUMS --pattern pqsee-rpm-repodata.tar.gz --dir "$work"
    (cd "$work" && grep ' pqsee-rpm-repodata.tar.gz$' SHA256SUMS | shasum -a 256 -c -)
    tools package-recipes "$work/SHA256SUMS"
    rm -rf docs/rpm/repodata
    tar xzf "$work/pqsee-rpm-repodata.tar.gz" -C docs/rpm
    # -f: a global gitignore may hide the .gz files of the DNF index.
    git add -f Formula/pqsee.rb packaging/aur packaging/winget docs/rpm/repodata
    if git diff --cached --quiet; then
        echo "The recipes already install $version"
        # The newest test of these recipes, which can have failed.
        tested=$(gh run list -R "$repo" --workflow package-recipes.yml -L 20 --json headSha --jq '.[].headSha' |
            while read -r sha; do
                if git diff --quiet HEAD "$sha" -- Formula packaging/aur packaging/winget .github/workflows/package-recipes.yml 2>/dev/null; then
                    echo "$sha"
                    break
                fi
            done)
        wait_for package-recipes.yml "${tested:-$(git rev-parse HEAD)}"
    else
        git commit -q -m "Homebrew, DNF, Arch and winget: install PQSee $version"
        git push -q origin HEAD:main
        wait_for package-recipes.yml "$(git rev-parse HEAD)"
    fi
    echo "Next: scripts/release.sh winget"
}

winget() {
    local login fork path files title kind number branch base head tree commit file blob fields=() run body
    published || die "$tag is not published"
    [ "$(sed -n 's/^PackageVersion: //p' packaging/winget/NCSA.PQSee.yaml)" = "$version" ] || die "run scripts/release.sh recipes first"
    path=manifests/n/NCSA/PQSee
    kind="New package"
    if files=$(gh api "repos/$upstream/contents/$path" --jq '.[].name' 2>/dev/null); then
        kind="New version"
        if grep -Fxq "$version" <<< "$files"; then echo "winget already has $version"; return; fi
    fi
    # Microsoft asks for a test of the manifest: the winget job of package-recipes.yml.
    commit=$(git log -1 --format=%H -- packaging/winget)
    run=$(gh run list -R "$repo" --workflow package-recipes.yml -L 20 --json databaseId,headSha --jq '.[] | "\(.databaseId) \(.headSha)"' |
        while read -r id sha; do
            if git diff --quiet "$commit" "$sha" -- packaging/winget 2>/dev/null &&
                [ "$(gh run view "$id" -R "$repo" --json jobs --jq '.jobs[] | select(.name == "winget") | .conclusion')" = success ]; then
                echo "$id"
                break
            fi
        done)
    [ -n "$run" ] || die "no successful winget job of package-recipes.yml tested these manifests"

    login=$(gh api user --jq .login)
    fork=$login/winget-pkgs
    gh api "repos/$fork" > /dev/null 2>&1 || gh repo fork "$upstream" --clone=false --default-branch-only
    title="$kind: NCSA.PQSee version $version"
    # One open pull request at a time: a newer release replaces the one that waits.
    read -r number branch <<< "$(gh pr list -R "$upstream" --author "$login" --state open --search 'NCSA.PQSee in:title' --json number,headRefName --jq '.[0] // empty | "\(.number) \(.headRefName)"')" || true
    if [ -n "$number" ]; then
        head=$(gh api "repos/$fork/git/ref/heads/$branch" --jq .object.sha)
        base=$(gh api "repos/$upstream/compare/master...$login:$branch" --jq .merge_base_commit.sha)
    else
        branch=NCSA.PQSee-$version
        base=$(gh api "repos/$upstream/git/ref/heads/master" --jq .object.sha)
        head=$base
    fi
    for file in packaging/winget/*.yaml; do
        # Only -f here: gh sends every -f before any -F, which would split the entries.
        blob=$(gh api "repos/$fork/git/blobs" -F content="@$file" -f encoding=utf-8 --jq .sha)
        fields+=(-f "tree[][path]=$path/$version/$(basename "$file")" -f 'tree[][mode]=100644' -f 'tree[][type]=blob' -f "tree[][sha]=$blob")
    done
    # From the tree of `base`, so files of a replaced version drop out.
    tree=$(gh api "repos/$fork/git/trees" -f base_tree="$(gh api "repos/$fork/git/commits/$base" --jq .tree.sha)" "${fields[@]}" --jq .sha)
    if [ "$tree" != "$(gh api "repos/$fork/git/commits/$head" --jq .tree.sha)" ]; then
        # GitHub's no-reply address, so the public commit shows no email.
        local email name
        name=$login
        email=$(gh api user --jq '"\(.id)+\(.login)@users.noreply.github.com"')
        head=$(gh api "repos/$fork/git/commits" -f message="$title" -f tree="$tree" -f 'parents[]='"$head" \
            -f author[name]="$name" -f author[email]="$email" -f committer[name]="$name" -f committer[email]="$email" --jq .sha)
        gh api -X PATCH "repos/$fork/git/refs/heads/$branch" -f sha="$head" -F force=true > /dev/null 2>&1 ||
            gh api "repos/$fork/git/refs" -f ref="refs/heads/$branch" -f sha="$head" > /dev/null
    fi
    body=$work/body.md
    cat > "$body" <<BODY
## 📖 Description

$title.

PQSee measures the use of post-quantum cryptography in network traffic. It is a free, open-source command-line tool from the National Center for Supercomputing Applications (NCSA). The source is at https://github.com/$repo, under the Apache-2.0 license.

The installers are the portable x64 and ARM64 executables of the [GitHub release](https://github.com/$repo/releases/tag/$tag).

[This run](https://github.com/$repo/actions/runs/$run) on Windows Server 2025 validated the manifest, installed the x64 one with \`winget install --manifest\`, ran \`pqsee\` and uninstalled it.

## ✅ Checklist

- [x] Signed the [Contributor License Agreement](https://cla.opensource.microsoft.com)

## 📦 Manifest Checklist

- [x] Checked that there aren't other open [pull requests](https://github.com/$upstream/pulls) for the same manifest update/change
- [x] This PR only modifies one (1) manifest
- [x] Validated manifest with \`winget validate --manifest <path>\`
- [x] Tested manifest with \`winget install --manifest <path>\`
- [x] Manifest conforms to the [1.28 schema](https://github.com/$upstream/tree/master/doc/manifest/schema/1.28.0)
BODY
    if [ -n "$number" ]; then
        gh api -X PATCH "repos/$upstream/pulls/$number" -f title="$title" -F body="@$body" --jq '"Updated \(.html_url)"'
    else
        gh pr create -R "$upstream" --head "$login:$branch" --base master --title "$title" --body-file "$body"
    fi
}

verify() {
    get() { curl -gfsSL --retry 2 -m 60 "$1"; }
    report() { # NAME COMMAND...
        local name=$1
        shift
        if "$@" > /dev/null 2>&1; then echo "ok       $name"; else echo "MISSING  $name"; touch "$work/missing"; fi
    }
    latest() { [ "$(gh release view -R "$repo" --json tagName --jq .tagName)" = "$tag" ]; }
    crate() { get "https://static.crates.io/crates/pqsee/pqsee-$version.crate"; }
    installers() { local f; for f in install.sh install.cmd install-router.sh; do get "https://github.com/$repo/releases/latest/download/$f" | grep -F "/$tag" || return 1; done; }
    apt() { get "https://github.com/$repo/releases/latest/download/Packages" | grep -Fx "Version: $version-1" && get "https://github.com/$repo/releases/latest/download/InRelease"; }
    dnf() { get "https://ncsa.github.io/pqsee/rpm/repodata/repomd.xml" > "$work/repomd.xml" && cmp "$work/repomd.xml" docs/rpm/repodata/repomd.xml &&
        gunzip -c docs/rpm/repodata/*-primary.xml.gz | grep -F "ver=\"$version\""; }
    formula() { gh api -H "Accept: application/vnd.github.raw" "repos/$repo/contents/Formula/pqsee.rb" | grep -F "/$tag/"; }
    image() { # NAME
        local token
        token=$(get "https://ghcr.io/token?scope=repository:$1:pull" | sed 's/.*"token":"\([^"]*\)".*/\1/')
        curl -fsS -m 60 -H "Authorization: Bearer $token" -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json' "https://ghcr.io/v2/$1/manifests/$version"
    }
    report "GitHub: $tag is the latest release" latest &
    report "crates.io" crate &
    report "Installers name $tag" installers &
    report "APT index" apt &
    report "DNF index on GitHub Pages" dnf &
    report "Homebrew formula" formula &
    report "Kubernetes image" image "$repo-node-agent" &
    report "Container image" image "$repo" &
    report "Helm chart" image "${repo%/*}/charts/pqsee" &
    wait
    if gh api "repos/$upstream/contents/manifests/n/NCSA/PQSee/$version" > /dev/null 2>&1; then
        echo "ok       winget"
    else
        echo "waiting  winget: $(gh pr list -R "$upstream" --state open --search 'NCSA.PQSee in:title' --json title,url --jq '.[0] | "\(.title) \(.url)"')"
    fi
    [ ! -e "$work/missing" ]
}

step=${1:-}
case "$step" in
    prepare | check | build | publish | recipes | winget | verify) shift; "$step" "$@" ;;
    *) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p;}' "$0" >&2; exit 2 ;;
esac
