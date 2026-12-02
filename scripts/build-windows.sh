#!/usr/bin/env bash
set -euo pipefail

# Сборка Windows-комплекта ghostline и упаковка в версионированный каталог
# builds/<назначение>/<версия>/ (REQUIREMENT-DOC-05).
#
# Каждый комплект содержит README.md (назначение, причина, дата, версия, состав,
# запуск, состояние проверки), BUILD-INFO.txt (машиночитаемые сведения),
# SHA256SUMS.txt (контрольные суммы файлов), подробную INSTRUCTIONS.md и
# пусковые файлы run-stage1.cmd/.ps1.
#
# Переменные окружения:
#   BUNDLE_VERSION=...   версия комплекта; по умолчанию <cargo-version>+<hash>
#   BUNDLE_PURPOSE=...   назначение комплекта (каталог верхнего уровня)
#   FORCE=1              разрешить перезапись уже существующей версии
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
purpose="${BUNDLE_PURPOSE:-stage1-windows}"
cc32="${CC32:-i686-w64-mingw32-gcc}"
cc64="${CC64:-x86_64-w64-mingw32-gcc}"

command -v cargo >/dev/null || { echo "cargo not found" >&2; exit 1; }
command -v "$cc32" >/dev/null || { echo "$cc32 not found" >&2; exit 1; }

# --- Версия комплекта ------------------------------------------------------
pkg_version="$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$root_dir/Cargo.toml" | head -1)"
git_rev="$(git -C "$root_dir" rev-parse --short HEAD 2>/dev/null || echo nogit)"
git_dirty=""
if ! git -C "$root_dir" diff --quiet 2>/dev/null; then git_dirty="-dirty"; fi
version="${BUNDLE_VERSION:-${pkg_version}+${git_rev}${git_dirty}}"

builds_dir="$root_dir/builds/$purpose"
bundle_dir="$builds_dir/$version"

if [ -e "$bundle_dir" ] && [ "${FORCE:-0}" != "1" ]; then
    echo "Комплект $purpose/$version уже существует: $bundle_dir" >&2
    echo "При изменении состава или бинарников выпустите новую версию:" >&2
    echo "  BUNDLE_VERSION=<новая> $0" >&2
    echo "Для осознанной перезаписи: FORCE=1 $0" >&2
    exit 1
fi

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
dist="$stage/dist"
mkdir -p "$dist"

# 1. Автопроба _Unwind_Resume для MinGW GCC (совместимость с GCC <16 и 16.2.0+)
rust_x86_rustflags="-C linker=$cc32 -C panic=abort"
cat > "$stage/unwind_probe.c" <<'EOF'
extern void _Unwind_Resume(void *exc);
int main(void) { return (int)(long long)&_Unwind_Resume; }
EOF
if ! "$cc32" -O2 "$stage/unwind_probe.c" -lgcc_eh -o "$stage/unwind_probe.exe" >/dev/null 2>&1; then
    cat > "$stage/unwind_stub.c" <<'EOF'
void _Unwind_Resume(void *exc) { (void)exc; __builtin_trap(); }
EOF
    "$cc32" -c -O2 "$stage/unwind_stub.c" -o "$stage/unwind_stub.o"
    rust_x86_rustflags="$rust_x86_rustflags -C link-arg=$stage/unwind_stub.o"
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
   "$dist/ghostline_adapter_x86.dll"

# 3. Сборка нативного x86-загрузчика
echo "Building ghostline-loader-x86.exe..."
"$cc32" -O2 -s -municode "$root_dir/native/loader_x86.c" -o "$dist/ghostline-loader-x86.exe"

# 4. Сборка CLI ghostline-ctl (x64)
# 5. Сборка тестового клиента ghostline-probe (x64)
# На Windows собираем родным тулчейном (получаем .exe без внешнего линкера).
# На других хостах (macOS/Linux) — кросс-сборка под x86_64-pc-windows-gnu,
# для которой нужен x86_64-w64-mingw32-gcc.
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        cli_target=""
        cli_dir="$root_dir/target/release"
        cli_target_name="host"
        ;;
    *)
        command -v "$cc64" >/dev/null || { echo "$cc64 not found" >&2; exit 1; }
        cli_target="--target x86_64-pc-windows-gnu"
        cli_dir="$root_dir/target/x86_64-pc-windows-gnu/release"
        cli_target_name="x86_64-pc-windows-gnu"
        ;;
esac

echo "Building ghostline-ctl..."
(
    cd "$root_dir"
    cargo build --release -p ghostline-ctl $cli_target
)
cp "$cli_dir/ghostline-ctl.exe" "$dist/ghostline-ctl.exe"

echo "Building ghostline-probe..."
(
    cd "$root_dir"
    cargo build --release -p ghostline-probe $cli_target
)
cp "$cli_dir/ghostline-probe.exe" "$dist/ghostline-probe.exe"

# 6. Инструкция, пусковые файлы и README комплекта.
cp "$root_dir/packaging/INSTRUCTIONS.md" "$dist/INSTRUCTIONS.md"
cp "$root_dir/packaging/run-stage1.cmd" "$dist/run-stage1.cmd"
cp "$root_dir/packaging/run-stage1.ps1" "$dist/run-stage1.ps1"

# --- Контрольные суммы -----------------------------------------------------
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

echo "Writing SHA256SUMS.txt..."
(
    cd "$dist"
    : > SHA256SUMS.txt
    for file in ghostline_adapter_x86.dll ghostline-loader-x86.exe ghostline-ctl.exe ghostline-probe.exe \
                run-stage1.cmd run-stage1.ps1 INSTRUCTIONS.md; do
        if command -v sha256sum >/dev/null 2>&1; then
            sha256sum "$file" >> SHA256SUMS.txt
        else
            shasum -a 256 "$file" >> SHA256SUMS.txt
        fi
    done
)
manifest_sha="$(sha256_of "$dist/SHA256SUMS.txt")"

# --- BUILD-INFO.txt --------------------------------------------------------
now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
cat > "$dist/BUILD-INFO.txt" <<EOF
name=ghostline ${purpose}
purpose=Этап 1: инжект адаптера в l2.exe и наблюдение потока (backend engine_packet)
version=${version}
date=${now}
git_rev=$(git -C "$root_dir" rev-parse HEAD 2>/dev/null || echo unknown)
git_dirty=$([ -n "$git_dirty" ] && echo 1 || echo 0)
rust_target_adapter=i686-pc-windows-gnu
rust_target_cli=${cli_target_name}
windows_target=x64 (Intel/AMD)
manifest=SHA256SUMS.txt
manifest_sha256=${manifest_sha}
files=ghostline_adapter_x86.dll,ghostline-loader-x86.exe,ghostline-ctl.exe,ghostline-probe.exe,run-stage1.cmd,run-stage1.ps1,INSTRUCTIONS.md,README.md,BUILD-INFO.txt,SHA256SUMS.txt
EOF

# --- README.md комплекта ---------------------------------------------------
cat > "$dist/README.md" <<EOF
# Комплект ghostline: этап 1 (${purpose}) ${version}

Готовый Windows-комплект. Он описывает, что это за комплект, зачем он собран,
что в него входит, как запустить и в каком состоянии проверен. Подробная
пошаговая инструкция по прогону — в \`INSTRUCTIONS.md\`.

| Поле | Значение |
|---|---|
| Назначение | Этап 1: инжект адаптера в \`l2.exe\` и наблюдение потока (backend \`engine_packet\`) |
| Причина создания | Проверка, что in-process хук \`Engine.dll\` снимает plaintext L2, до реализации отправки \`SendPacket\` |
| Дата подготовки | ${now} |
| Версия комплекта | ${version} |
| Состояние проверки | Не проверен на Windows: приёмочный прогон выполняет владелец комплекта по \`INSTRUCTIONS.md\` |

## Состав комплекта

| Файл | Назначение |
|---|---|
| \`ghostline-ctl.exe\` | Управление подключением (\`version\`, \`status\`, \`attach\`) |
| \`ghostline-loader-x86.exe\` | Нативный x86-загрузчик (вызывается \`attach\`) |
| \`ghostline_adapter_x86.dll\` | Адаптер: канал и хук \`Engine.dll\` |
| \`ghostline-probe.exe\` | Тестовый клиент канала (\`watch\`) |
| \`run-stage1.cmd\` / \`run-stage1.ps1\` | Пусковой файл приёмочного прогона |
| \`INSTRUCTIONS.md\` | Подробная пошаговая инструкция |
| \`BUILD-INFO.txt\` | Машиночитаемые сведения о сборке |
| \`SHA256SUMS.txt\` | Контрольные суммы \`SHA-256\` всех файлов |

Все файлы должны лежать в одной папке: \`ghostline-ctl\` ищет загрузчик и
адаптер строго рядом с собой.

## Запуск

Двойной щелчок по \`run-stage1.cmd\` (права администратора запрашиваются сами).
Пусковой файл сам определяет рабочий каталог, пишет журнал прогона в \`logs\\\`
рядом с собой, а по завершении оставляет окно открытым, чтобы прочитать итог.
Подробности и разбор проблем — в \`INSTRUCTIONS.md\`.

## Проверка целостности

Контрольные суммы всех файлов — в \`SHA256SUMS.txt\`. Сверьте их после переноса:
в PowerShell из папки комплекта выполните
\`Get-FileHash .\\ghostline-*.exe, .\\ghostline_adapter_x86.dll -Algorithm SHA256\`
и сравните результат (регистр букв не важен).

## Сборка

Собрано из ревизии \`${git_rev}${git_dirty:-}\`, rustc \`$(rustc --version 2>/dev/null | awk '{print $2}')\`,
цель адаптера \`i686-pc-windows-gnu\`, цель CLI — \`${cli_target_name}\`.
EOF

# --- Публикация ------------------------------------------------------------
mkdir -p "$bundle_dir"
cp -R "$dist"/. "$bundle_dir/"

echo "Комплект собран: $bundle_dir"
ls -la "$bundle_dir"
