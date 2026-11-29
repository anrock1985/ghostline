#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dist_dir="${1:-$root_dir/dist}"
cc32="${CC32:-i686-w64-mingw32-gcc}"

command -v cargo >/dev/null || { echo "cargo not found" >&2; exit 1; }
command -v "$cc32" >/dev/null || { echo "$cc32 not found" >&2; exit 1; }

staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT

mkdir -p "$dist_dir"

# 1. Автопроба _Unwind_Resume для MinGW GCC (совместимость с GCC <16 и 16.2.0+)
rust_x86_rustflags="-C linker=$cc32 -C panic=abort"
cat > "$staging/unwind_probe.c" <<'EOF'
extern void _Unwind_Resume(void *exc);
int main(void) { return (int)(long long)&_Unwind_Resume; }
EOF
if ! "$cc32" -O2 "$staging/unwind_probe.c" -lgcc_eh -o "$staging/unwind_probe.exe" >/dev/null 2>&1; then
    cat > "$staging/unwind_stub.c" <<'EOF'
void _Unwind_Resume(void *exc) { (void)exc; __builtin_trap(); }
EOF
    "$cc32" -c -O2 "$staging/unwind_stub.c" -o "$staging/unwind_stub.o"
    rust_x86_rustflags="$rust_x86_rustflags -C link-arg=$staging/unwind_stub.o"
fi

# 2. Сборка x86 DLL-адаптера на Rust
echo "Building ghostline-adapter (i686-pc-windows-gnu)..."
(
    cd "$root_dir"
    CARGO_TARGET_I686_PC_WINDOWS_GNU_LINKER="$cc32" \
    RUSTFLAGS="$rust_x86_rustflags" \
    cargo build --release -p ghostline-adapter --target i686-pc-windows-gnu
)
cp "$root_dir/target/i686-pc-windows-gnu/release/ghostline_adapter.dll" \
   "$dist_dir/ghostline_adapter_x86.dll"

# 3. Сборка нативного x86-загрузчика
echo "Building ghostline-loader-x86.exe..."
"$cc32" -O2 -s -municode "$root_dir/native/loader_x86.c" -o "$dist_dir/ghostline-loader-x86.exe"

# 4. Сборка CLI ghostline-ctl (x64)
echo "Building ghostline-ctl..."
(
    cd "$root_dir"
    cargo build --release -p ghostline-ctl
)
cp "$root_dir/target/release/ghostline-ctl.exe" "$dist_dir/ghostline-ctl.exe"

echo "Done. Artifacts in: $dist_dir"
ls -la "$dist_dir"
