#!/usr/bin/env bash
# Builds rap for all released systems and writes the checksums.
# Usage: VERSION=v1.2.3 build.sh FOLDER
set -euo pipefail

mkdir -p "$1"
folder=$(cd "$1" && pwd)
cd "$(dirname "$0")/../.."

files=()
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${target%/*}
  arch=${target#*/}
  file=rap_${os}_$arch
  if [[ $os == windows ]]; then file+=.exe; fi
  echo "building $file"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -X github.com/0xcfff/rap.version=$VERSION" -o "$folder/$file" ./cmd/rap
  files+=("$file")
done
(cd "$folder" && sha256sum "${files[@]}" >checksums.txt)

# The linker ignores an -X for a variable that does not exist, so look.
shown=$("$folder/rap_$(go env GOHOSTOS)_$(go env GOHOSTARCH)" version | head -n 1)
if [[ $shown != "rap $VERSION" ]]; then
  echo "rap version shows \"$shown\" instead of \"rap $VERSION\"" >&2
  exit 1
fi
