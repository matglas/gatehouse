#!/bin/sh
# Install the gatehouse main-push guard into the active git hooks directory.
#
# beads owns core.hooksPath in this repo, and its shims preserve non-beads
# content around their BEGIN/END markers. So instead of replacing the hooks
# path, this script chains .githooks/pre-push into the existing pre-push shim.
# Re-running it is safe: the guard block is removed and re-inserted.
set -eu

root=$(git rev-parse --show-toplevel)
hooks=$(git config --get core.hooksPath || true)

case "$hooks" in
"") hooks=".git/hooks" ;;
esac
case "$hooks" in
/*) ;;
*) hooks="$root/$hooks" ;;
esac

target="$hooks/pre-push"
mkdir -p "$hooks"

if [ ! -f "$target" ]; then
	printf '#!/usr/bin/env sh\n' >"$target"
fi

block=$(mktemp "$hooks/.gatehouse-block.XXXXXX")
tmp=$(mktemp "$hooks/.gatehouse-pre-push.XXXXXX")
trap 'rm -f "$block" "$tmp"' EXIT

cat >"$block" <<'EOF'
# --- BEGIN GATEHOUSE MAIN GUARD ---
_gh_root=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
if [ -x "$_gh_root/.githooks/pre-push" ]; then
  if ! "$_gh_root/.githooks/pre-push" "$@"; then
    exit 1
  fi
fi
# --- END GATEHOUSE MAIN GUARD ---
EOF

awk -v bfile="$block" '
BEGIN { while ((getline line < bfile) > 0) block = block line "\n" }
$0 == "# --- BEGIN GATEHOUSE MAIN GUARD ---" { skip = 1; next }
$0 == "# --- END GATEHOUSE MAIN GUARD ---" { skip = 0; next }
skip { next }
{ lines[++n] = $0 }
END {
	i = 1
	if (n >= 1 && lines[1] ~ /^#!/) { print lines[1]; i = 2 }
	printf "%s", block
	for (; i <= n; i++) print lines[i]
}
' "$target" >"$tmp"

mv -f "$tmp" "$target"
chmod +x "$target"

echo "gatehouse: main-push guard installed in $target"
