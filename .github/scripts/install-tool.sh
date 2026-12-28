#!/usr/bin/env bash
# Installs a released program into a folder after checking its SHA-256.
# Usage: install-tool.sh sops|golangci-lint FOLDER
#
# To update a tool, change its version and both checksums. They are in the
# checksums file of the tool's release on GitHub.
set -euo pipefail

tool=$1
folder=$2

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) arch=amd64 ;;
  Linux-aarch64) arch=arm64 ;;
  *) echo "no $tool for this system: only Linux on amd64 and arm64" >&2; exit 1 ;;
esac

case $tool in
  sops)
    version=3.13.3 # the version in internal/sopsfile
    url=https://github.com/getsops/sops/releases/download/v$version/sops-v$version.linux.$arch
    declare -A sha256=(
      [amd64]=e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b
      [arm64]=53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77
    )
    ;;
  golangci-lint)
    version=2.16.0
    url=https://github.com/golangci/golangci-lint/releases/download/v$version/golangci-lint-$version-linux-$arch.tar.gz
    declare -A sha256=(
      [amd64]=9bb2f6f4a1d527a30f4dbf185efcb6435e86578f3bef62eb0a476467ca15e758
      [arm64]=528fd13315d32c624407cbd1f8e0193cbb469c3911ff5c998fbc5a40091e1066
    )
    ;;
  *) echo "unknown tool $tool" >&2; exit 1 ;;
esac

download=$(mktemp -d)
trap 'rm -rf "$download"' EXIT
curl --proto '=https' --fail --silent --show-error --location --retry 3 --output "$download/file" "$url"
echo "${sha256[$arch]}  $download/file" | sha256sum --check --quiet

mkdir -p "$folder"
if [[ $url == *.tar.gz ]]; then
  tar -xzf "$download/file" -C "$download" --strip-components=1
  install -m 755 "$download/$tool" "$folder/$tool"
else
  install -m 755 "$download/file" "$folder/$tool"
fi
echo "installed $tool $version"
