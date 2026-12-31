#!/usr/bin/env bash
# install.sh FILE: download a kguardian-scan release to FILE and check that this
# repository's release workflow built it. Needs the gh program and GH_TOKEN.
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

gh release download "scan/v$version" --repo "$repo" --pattern "kguardian-scan-$os-$arch" --output "$to" --clobber
gh attestation verify "$to" --repo "$repo" --signer-workflow "$repo/.github/workflows/scan-release.yml"
chmod +x "$to"
