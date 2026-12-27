#!/bin/bash
# Publish this page to https://postquantum.web.illinois.edu/
# Usage: website/tools/publish.sh [--dry-run]
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
SITE="${SITE:-$HOME/sync/w/postquantum.web.illinois.edu}"
HOST=postquantum@web.illinois.edu
python3 "$SRC/tools/make-is-pqc.py"
[ -f "$SRC/demo/vm/guest.bin" ] || { echo "Run website/tools/demo/build.py first." >&2; exit 1; }
python3 "$SRC/tools/make-demo.py"
mkdir -p "$SITE"
rsync -a --delete --exclude tools --exclude '*.md' --exclude .DS_Store --exclude .gitignore --exclude __pycache__ "$SRC/" "$SITE/"
# The server caches assets for months, so tag each one with a hash of its content.
python3 - "$SITE" <<'PY'
import hashlib, pathlib, re, sys
root = pathlib.Path(sys.argv[1])
tag = lambda m: f'{m[1]}{m[2]}{m[3]}?v={hashlib.sha256((root / m[3]).read_bytes()).hexdigest()[:8]}"'
for page in (root / 'index.html', root / 'is-pqc' / 'index.html', root / 'demo' / 'index.html'):
    page.write_text(re.sub(r'((?:src|href)=")((?:\.\./)?)(assets/[^"?#]+|fonts/[^"?#]+\.css)"', tag, page.read_text()))
# demo.js passes its own tag on to the files in demo/vm, so the tag covers all of them.
demo = root / 'demo'
mark = hashlib.sha256(b''.join(p.read_bytes() for p in sorted(demo.rglob('*')) if p.is_file() and p.name != 'index.html')).hexdigest()[:8]
page = demo / 'index.html'
page.write_text(re.sub(r'((?:src|href)="(?:demo\.(?:js|css)|preview-[a-z]+\.webp))"', rf'\1?v={mark}"', page.read_text()))
PY
SSH="/usr/bin/ssh -o ConnectTimeout=20"
# No --delete: cPanel keeps its own files in public_html.
rsync -rlcvz ${1:+"$1"} --exclude /.htaccess --chmod=Du=rwx,Dgo=rx,Fu=rw,Fgo=r -e "$SSH" "$SITE/" "$HOST:public_html/"
# cPanel also writes to .htaccess, so replace only the block between our two marker lines.
[ "${1:-}" = --dry-run ] || $SSH "$HOST" 'cd public_html && t=$(mktemp) && touch .htaccess &&
  sed "/^# BEGIN PQSee page/,/^# END PQSee page/d" .htaccess > "$t" && cat >> "$t" && cat "$t" > .htaccess && rm "$t"' < "$SITE/.htaccess"
