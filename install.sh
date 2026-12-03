#!/bin/sh
# Build a redistributable wheel and install pqsee-campus for the current user.
# From the checkout: ./install.sh
# To analyze the synthetic SSH, TLS and X.509 archives: uv run analyze.py ./data/sample
# Requires uv, gzip and grep. TLS analysis needs c++, pkg-config and json-c headers.
set -eu

if ! command -v uv >/dev/null 2>&1; then
    echo "Install uv first: https://docs.astral.sh/uv/getting-started/installation/" >&2
    exit 1
fi

project_dir=$(CDPATH= cd -P "$(dirname "$0")" && pwd)
wheel_dir="$project_dir/dist"
mkdir -p "$wheel_dir"
stage=$(mktemp -d "$wheel_dir/.build.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT

uv build --wheel --out-dir "$stage" "$project_dir"
set -- "$stage"/pqsee_campus-*.whl
wheel="$wheel_dir/${1##*/}"
mv "$1" "$wheel"
uv tool install --reinstall "$wheel"
uv run --no-project "$project_dir/src/getting-started/sample.py"
printf 'Wheel: %s\nFrom the checkout, run: uv run analyze.py ./data/sample\n' "$wheel"
