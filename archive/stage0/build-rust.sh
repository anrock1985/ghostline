#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo 'Usage: bash build-rust.sh OUTPUT_DIRECTORY' >&2
    exit 2
fi

stage_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
mkdir -p -- "$1"
output_dir=$(cd -- "$1" && pwd -P)
cc=${STAGE0_CC:-x86_64-w64-mingw32-gcc}
build_tmp=$(mktemp -d)
trap 'rm -rf -- "$build_tmp"' EXIT

rustc --edition 2024 --target x86_64-pc-windows-gnu --crate-type cdylib \
    -C opt-level=3 -C panic=abort -C linker="$cc" \
    "$stage_dir/rust/adapter.rs" -o "$build_tmp/stage0_adapter.dll"
rustc --edition 2024 --target x86_64-pc-windows-gnu \
    -C opt-level=3 -C linker="$cc" \
    "$stage_dir/rust/ig.rs" -o "$build_tmp/stage0-ig.exe"
bash "$stage_dir/package.sh" "$build_tmp" "$output_dir"
