#!/bin/bash
# Publish this page to https://postquantum.web.illinois.edu/
# Usage: website/tools/publish.sh [--dry-run]
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
SITE="${SITE:-$HOME/sync/w/postquantum.web.illinois.edu}"
HOST=postquantum@web.illinois.edu
python3 "$SRC/tools/make-is-pqc.py"
[ -f "$SRC/demo/vm/guest.bin" ] || { echo "Run website/tools/demo/build.py first." >&2; exit 1; }
[ ! -e "$SRC/demo/vm/TEST-BUILD" ] || { echo "demo/vm has a test program. Run website/tools/demo/build.py without PQSEE_PROGRAM." >&2; exit 1; }
# The page offers IKEv2 and WireGuard, which PQSee reads from 1.1.0 on.
grep -Eq '^PQSee (1\.[1-9]|1\.[1-9][0-9]|[2-9])' "$SRC/demo/vm/LICENSES.txt" || { echo "demo/vm has an older PQSee. Run website/tools/demo/build.py." >&2; exit 1; }
python3 "$SRC/tools/make-demo.py"
mkdir -p "$SITE"
rsync -a --delete --exclude tools --exclude '*.md' --exclude .DS_Store --exclude .gitignore --exclude __pycache__ "$SRC/" "$SITE/"
# The server caches assets for months, so tag each one with a hash of its content.
python3 - "$SITE" <<'PY'
import hashlib, json, pathlib, re, sys
root = pathlib.Path(sys.argv[1])
tag = lambda m: f'{m[1]}{m[2]}{m[3]}?v={hashlib.sha256((root / m[3]).read_bytes()).hexdigest()[:8]}"'
for page in (root / 'index.html', root / 'is-pqc' / 'index.html', root / 'demo' / 'index.html'):
    page.write_text(re.sub(r'((?:src|href)=")((?:\.\./)?)(assets/[^"?#]+|fonts/[^"?#]+\.css)"', tag, page.read_text()))
# Each file of the virtual machine has its own tag, so visitors download only the files that changed.
demo = root / 'demo'
mark = hashlib.sha256(b''.join(p.read_bytes() for p in sorted(demo.rglob('*')) if p.is_file() and p.name != 'index.html' and demo / 'vm' not in p.parents)).hexdigest()[:8]
page = demo / 'index.html'
text = re.sub(r'((?:src|href)="(?:demo\.(?:js|css)|preview-[a-z]+\.webp))"', rf'\1?v={mark}"', page.read_text())
vm = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()[:12] for p in sorted((demo / 'vm').iterdir()) if p.is_file() and p.name != 'LICENSES.txt'}
assert text.count('id="vm-files">{}<') == 1
page.write_text(text.replace('id="vm-files">{}<', f'id="vm-files">{json.dumps(vm)}<'))
PY
SSH="/usr/bin/ssh -o ConnectTimeout=20"
# No --delete: cPanel keeps its own files in public_html.
rsync -rlcvz ${1:+"$1"} --exclude /.htaccess --chmod=Du=rwx,Dgo=rx,Fu=rw,Fgo=r -e "$SSH" "$SITE/" "$HOST:public_html/"
# cPanel also writes to .htaccess, so replace only the block between our two marker lines.
[ "${1:-}" = --dry-run ] || $SSH "$HOST" 'cd public_html && t=$(mktemp) && touch .htaccess &&
  sed "/^# BEGIN PQSee page/,/^# END PQSee page/d" .htaccess > "$t" && cat >> "$t" && cat "$t" > .htaccess && rm "$t"' < "$SITE/.htaccess"
