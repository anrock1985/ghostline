#!/usr/bin/env bash
set -euo pipefail

stage_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
artifacts=$1
output_dir=$2
cc=${STAGE0_CC:-x86_64-w64-mingw32-gcc}
dlltool=${STAGE0_DLLTOOL:-x86_64-w64-mingw32-dlltool}
build_tmp=$(mktemp -d)
trap 'rm -rf -- "$build_tmp"' EXIT

"$dlltool" -d "$stage_dir/adapter.def" -l "$build_tmp/libstage0_adapter.dll.a"
compiler_flags=(-std=c17 -O2 -Wall -Wextra -Werror -Wno-cast-function-type -municode)
"$cc" "${compiler_flags[@]}" -DSTAGE0_IMPORT "$stage_dir/host.c" \
    "$build_tmp/libstage0_adapter.dll.a" -luser32 -ladvapi32 -o "$build_tmp/stage0-import.exe"
"$cc" "${compiler_flags[@]}" -DSTAGE0_RUNTIME "$stage_dir/host.c" \
    -luser32 -ladvapi32 -o "$build_tmp/stage0-runtime.exe"
"$cc" -std=c17 -O2 -Wall -Wextra -Werror -municode "$stage_dir/faults/stage0-fault.c" \
    -o "$build_tmp/stage0-fault.exe"
"$cc" -std=c17 -O2 -Wall -Wextra -Werror -shared "$stage_dir/faults/stage0_bad_abi.c" \
    -o "$build_tmp/stage0_bad_abi.dll"

for mode in import runtime; do
    bundle="$output_dir/$mode"
    mkdir -p -- "$bundle"
    cp -- "$build_tmp/stage0-$mode.exe" "$bundle/stage0.exe"
    cp -- "$artifacts/stage0_adapter.dll" "$bundle/stage0_adapter.dll"
    cp -- "$artifacts/stage0-ig.exe" "$bundle/stage0-ig.exe"
    cp -- "$build_tmp/stage0-fault.exe" "$bundle/stage0-fault.exe"
    cp -- "$build_tmp/stage0_bad_abi.dll" "$bundle/stage0_bad_abi.dll"
    cp -- "$stage_dir/run.ps1" "$bundle/run.ps1"
    cp -- "$stage_dir/run-acceptance.ps1" "$bundle/run-acceptance.ps1"
    printf '%s\n' "$mode" > "$bundle/loader.txt"
done
