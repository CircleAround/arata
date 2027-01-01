#!/bin/bash
# イメージに入れる arata・aratam を Release から取り、チェックサムと署名を確かめて dist/ に置く。
# 使い方: ./fetch-release.sh v0.84.0 [arm64|amd64]      (gh が要る。取った物は実行しない)
set -euo pipefail
version="${1:-}"
arch="${2:-arm64}"
if ! [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || ! [[ "$arch" =~ ^(arm64|amd64)$ ]]; then
  echo "使い方: $0 v1.2.3 [arm64|amd64]" >&2
  exit 2
fi
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
gh release download "$version" -R CircleAround/arata -D "$tmp" -p "arata-linux-$arch" -p "aratam-linux-$arch" -p SHA256SUMS
rm -rf dist
mkdir dist
for name in arata aratam; do
  file="$name-linux-$arch"
  (cd "$tmp" && grep " ${file}\$" SHA256SUMS | sha256sum --check --strict --quiet -)
  gh attestation verify "$tmp/$file" -R CircleAround/arata >/dev/null
  install -m 0755 "$tmp/$file" "dist/$name"
done
echo "dist/ に $version ($arch) を置いた。チェックサムと署名は確かめた"
