#!/bin/sh
set -eu
script_dir=$(CDPATH= cd -P "$(dirname "$0")" && pwd)
exec uv run --project "$script_dir/../.." "$script_dir/inspect_logs.py" certificates "$@"
