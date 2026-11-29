#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo 'Usage: bash build-go.sh OUTPUT_DIRECTORY' >&2
    exit 2
fi

stage_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
mkdir -p -- "$1"
output_dir=$(cd -- "$1" && pwd -P)
cc=${STAGE0_CC:-x86_64-w64-mingw32-gcc}
build_tmp=$(mktemp -d)
trap 'rm -rf -- "$build_tmp"' EXIT

(
    cd -- "$stage_dir/go"
    GOOS=windows GOARCH=amd64 CGO_ENABLED=1 CC="$cc" \
        go build -trimpath -buildmode=c-shared -o "$build_tmp/stage0_adapter.dll" .
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
        go build -trimpath -o "$build_tmp/stage0-ig.exe" ./ig
)
bash "$stage_dir/package.sh" "$build_tmp" "$output_dir"
