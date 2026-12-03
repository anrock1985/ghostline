#!/usr/bin/env bash
set -euo pipefail

# Сборка Windows-комплекта ghostline и его ZIP-архива в каталоге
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
for tool in zip unzip; do
    command -v "$tool" >/dev/null || { echo "Для упаковки комплекта требуется $tool." >&2; exit 1; }
done

# --- Версия комплекта ------------------------------------------------------
# Функция вынесена, чтобы её можно было проверить на временном репозитории
# (шаг 10 плана 12): правдивые git_rev и git_dirty в чистом дереве, при
# незакоммиченных правках и при правке только в индексе.
compute_git_rev() {
    git -C "$1" rev-parse --short HEAD 2>/dev/null || echo nogit
}

is_git_dirty() {
    # `git diff --quiet` видит только незакоммиченные правки отслеживаемых
    # файлов и пропускает staged-правку и новый файл. `git status --porcelain`
    # учитывает и индекс, и рабочий каталог, и неотслеживаемые файлы.
    [ -n "$(git -C "$1" status --porcelain 2>/dev/null)" ]
}

version_selftest() {
    # Проверяет определение версии и грязного состояния на временном
    # репозитории. Возвращает 0 при успехе.
    local tmp repo rc=0
    tmp="$(mktemp -d)"
    repo="$tmp/repo"
    mkdir -p "$repo"
    (
        cd "$repo"
        git init -q
        git config user.email t@example.com
        git config user.name test
        echo one > tracked.txt
        git add tracked.txt
        git commit -qm init
    ) || { echo "selftest: не удалось создать репозиторий" >&2; rm -rf "$tmp"; return 1; }

    # 1. Чистое дерево: dirty ложно.
    if is_git_dirty "$repo"; then
        echo "selftest: чистое дерево помечено грязным" >&2; rc=1
    fi

    # 2. Правка в рабочем каталоге: dirty истинно.
    echo two >> "$repo/tracked.txt"
    if ! is_git_dirty "$repo"; then
        echo "selftest: рабочая правка не помечена" >&2; rc=1
    fi

    # 3. Правка только в индексе: тоже dirty.
    ( cd "$repo" && git checkout -q -- tracked.txt && echo staged >> tracked.txt && git add tracked.txt )
    if ! is_git_dirty "$repo"; then
        echo "selftest: staged-правка не помечена" >&2; rc=1
    fi

    # 4. Новый неотслеживаемый файл, влияющий на сборку: тоже dirty.
    ( cd "$repo" && git reset -q --hard HEAD && echo new > new_source.txt )
    if ! is_git_dirty "$repo"; then
        echo "selftest: новый файл не помечен" >&2; rc=1
    fi

    # 5. Версия содержит непустую ревизию.
    local rev; rev="$(compute_git_rev "$repo")"
    if [ -z "$rev" ] || [ "$rev" = "nogit" ]; then
        echo "selftest: пустая ревизия" >&2; rc=1
    fi

    rm -rf "$tmp"
    return "$rc"
}

if [ "${1:-}" = "--self-test" ]; then
    if version_selftest; then
        echo "version self-test: OK"
        exit 0
    fi
    echo "version self-test: FAILED" >&2
    exit 1
fi

pkg_version="$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$root_dir/Cargo.toml" | head -1)"
git_rev="$(compute_git_rev "$root_dir")"
git_dirty=""
if is_git_dirty "$root_dir"; then git_dirty="-dirty"; fi
version="${BUNDLE_VERSION:-${pkg_version}+${git_rev}${git_dirty}}"

# Назначение и версия задают только сегменты внутри builds: без разделителей
# пути, «..» и абсолютных путей (шаг 10.2 плана 12).
validate_segment() {
    local label="$1" value="$2"
    case "$value" in
        ''|.|..|*/*|*\\*)
            echo "Недопустимое значение $label: '$value'. Разрешён только один сегмент пути внутри builds." >&2
            return 1
            ;;
    esac
    return 0
}
validate_segment purpose "$purpose"
validate_segment version "$version"

builds_dir="$root_dir/builds/$purpose"
bundle_dir="$builds_dir/$version"

if [ -e "$bundle_dir" ] && [ "${FORCE:-0}" != "1" ]; then
    echo "Комплект $purpose/$version уже существует: $bundle_dir" >&2
    echo "При изменении состава или бинарников выпустите новую версию:" >&2
    echo "  BUNDLE_VERSION=<новая> $0" >&2
    echo "Для осознанной перезаписи: FORCE=1 $0" >&2
    exit 1
fi

mkdir -p "$(dirname "$bundle_dir")"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
publish_stage="$(mktemp -d "$(dirname "$bundle_dir")/.bundle.XXXXXXXX")"
trap 'rm -rf "$stage" "$publish_stage"' EXIT
dist="$publish_stage/dist"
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

# --- Проверка манифеста ----------------------------------------------------
# Каждый файл из манифеста должен существовать и совпадать по SHA-256 до
# публикации. Частичный или расходящийся комплект дальше не проходит
# (шаг 10.2 плана 12).
echo "Verifying manifest..."
(
    cd "$dist"
    verify_failed=0
    while read -r expected name; do
        [ -n "$name" ] || continue
        if [ ! -f "$name" ]; then
            echo "В манифесте нет файла: $name" >&2
            verify_failed=1
            continue
        fi
        actual="$(sha256_of "$name")"
        if [ "$actual" != "$expected" ]; then
            echo "Несовпадение SHA-256: $name" >&2
            verify_failed=1
        fi
    done < SHA256SUMS.txt
    exit "$verify_failed"
)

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
| \`SHA256SUMS.txt\` | Контрольные суммы исполняемых файлов, библиотеки, пусковых файлов и \`INSTRUCTIONS.md\` |

Все файлы должны лежать в одной папке: \`ghostline-ctl\` ищет загрузчик и
адаптер строго рядом с собой.

## Запуск

Двойной щелчок по \`run-stage1.cmd\` (права администратора запрашиваются сами).
Пусковой файл сам определяет рабочий каталог, пишет журнал прогона в \`logs\\\`
рядом с собой, а по завершении оставляет окно открытым, чтобы прочитать итог.
Подробности и разбор проблем — в \`INSTRUCTIONS.md\`.

## Проверка целостности

Контрольные суммы перечисленных файлов приведены в \`SHA256SUMS.txt\`. Для проверки исполняемых файлов и библиотеки после переноса
в PowerShell из папки комплекта выполните
\`Get-FileHash .\\ghostline-*.exe, .\\ghostline_adapter_x86.dll -Algorithm SHA256\`
и сравните результат (регистр букв не важен).

## Сборка

Собрано из ревизии \`${git_rev}${git_dirty:-}\`, rustc \`$(rustc --version 2>/dev/null | awk '{print $2}')\`,
цель адаптера \`i686-pc-windows-gnu\`, цель CLI — \`${cli_target_name}\`.
EOF

# --- Публикация ------------------------------------------------------------
archive_name="ghostline-${bundle_dir##*/}.zip"
(
    cd "$dist"
    zip -qr "$publish_stage/$archive_name" .
    unzip -tq "$publish_stage/$archive_name"
)

# Новая версия становится видна целиком. При явной пересборке сохраняем
# пользовательские файлы в каталоге версии и заменяем ZIP последним.
publish_lock="$bundle_dir.publishing"
if ! mkdir "$publish_lock"; then
    echo "Не удалось занять каталог для публикации: $publish_lock" >&2
    echo "Если он остался после прерванной сборки, убедитесь, что сборка закончилась, и удалите пустой каталог блокировки." >&2
    exit 1
fi
trap 'rmdir "$publish_lock"; rm -rf "$stage" "$publish_stage"' EXIT
if [ -d "$bundle_dir" ] && [ "${FORCE:-0}" = "1" ]; then
    cp -R "$dist"/. "$bundle_dir/"
    mv -f "$publish_stage/$archive_name" "$bundle_dir/$archive_name"
else
    if [ -e "$bundle_dir" ]; then
        echo "Каталог версии уже существует: $bundle_dir" >&2
        exit 1
    fi
    mv "$publish_stage/$archive_name" "$dist/$archive_name"
    mv "$dist" "$bundle_dir"
fi

echo "Комплект собран: $bundle_dir"
echo "ZIP-архив: $bundle_dir/$archive_name"
ls -la "$bundle_dir"
