#!/usr/bin/env bash
# install.sh FILE: download a kguardian-scan release to FILE and check that
# kguardian's release workflow signed it. Needs curl and cosign.
# VERSION picks a release; without it, the one this script was released with.
set -euo pipefail

to=$1
repo=kguardian-dev/kguardian
version=${VERSION:-$(cut -d' ' -f1 "$(dirname "${BASH_SOURCE[0]}")/VERSION")}
version=${version#v}
if [ "$version" = 0.0.0 ]; then
  echo "This is not a released version of the action: use kguardian-dev/kguardian/scan@scan/v<version>, or set version." >&2
  exit 2
fi

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case $(uname -m) in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "There is no kguardian-scan for $(uname -m)." >&2; exit 2 ;;
esac
case $os in
  linux | darwin) ;;
  *) echo "There is no kguardian-scan for $os." >&2; exit 2 ;;
esac

file=kguardian-scan-$os-$arch
url=${KGUARDIAN_SCAN_URL:-https://github.com/$repo/releases/download/scan/v$version}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/$file" "$url/$file"
curl -fsSL --retry 3 -o "$tmp/$file.sigstore.json" "$url/$file.sigstore.json"
cosign verify-blob "$tmp/$file" --bundle "$tmp/$file.sigstore.json" \
  --certificate-identity "https://github.com/$repo-core/.github/workflows/scan-release.yml@refs/tags/scan/v$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# Only what was checked gets the name it is run by.
chmod +x "$tmp/$file"
mv "$tmp/$file" "$to"
