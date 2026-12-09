#!/usr/bin/env bash
# Runs the fleet brand checker (scripts/check-brand.mjs, --app mode) on the pages
# the server renders itself: the hosted sign-in (/oidc/*), /passkeys, /orgs/*, the
# account pages (verify, reset, confirm email), the OAuth2 done page, and every
# stylesheet and font they link. The pages and assets are dumped from the real
# routes by TestDumpHostedPagesForBrandCheck (apis and oidc), then the golden
# HTML files (apis/testdata/i18n_golden, oidc/testdata/i18n_golden) are added.
# Exit status is the checker's.
#
#   scripts/check-brand-hosted.sh            # uses a temporary directory
#   KEEP=1 scripts/check-brand-hosted.sh     # keeps it and prints its path
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

dir="$(mktemp -d "${TMPDIR:-/tmp}/clv-brand-hosted.XXXXXX")"
if [ -z "${KEEP:-}" ]; then trap 'rm -rf "$dir"' EXIT; else echo "pages and assets in $dir"; fi

export BRAND_DUMP_DIR="$dir"
dump() {
  local out
  if ! out="$(go test "$1" -count=1 -run '^TestDumpHostedPagesForBrandCheck$' 2>&1)"; then
    printf '%s\n' "$out" >&2
    exit 1
  fi
}
dump ./apis
dump ./oidc

# the golden files are the English pages as the tests pin them
mkdir -p "$dir/golden"
for f in apis/testdata/i18n_golden/*.html; do cp "$f" "$dir/golden/apis_$(basename "$f")"; done
for f in oidc/testdata/i18n_golden/*.html; do cp "$f" "$dir/golden/oidc_$(basename "$f")"; done

echo "pages: $(find "$dir" -name '*.html' | wc -l | tr -d ' '), stylesheets: $(find "$dir" -name '*.css' | wc -l | tr -d ' '), fonts: $(find "$dir" -name '*.woff2' | wc -l | tr -d ' ')"
node scripts/check-brand.mjs --app "$dir" --brand presence/brand.json
