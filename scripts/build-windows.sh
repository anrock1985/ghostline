#!/usr/bin/env bash
set -euo pipefail

# Сборка Windows-релиза ghostline по принятому процессу выпуска.
#
# Процесс (каждый релиз):
#   0. удалить прежние выпуски этой цели, временные файлы и артефакты cargo;
#   1. собрать из актуальных версий исходников;
#   2. разложить релиз в builds/ghostline-<версия>/;
#   3. упаковать каталог в builds/ghostline-<версия>.zip;
#   4. перенести zip на Windows-компьютер, распаковать и запустить
#      ghostline-launcher.exe из распакованного каталога;
#   5. журналы прогона — в logs/ распакованного каталога на том компьютере;
#   6. вернуть logs/ архивом, прочитать журналы, выдать отчёт и дальнейшие действия;
#   7. следующий запуск оформлять новым релизом с увеличенным C.
#
# Шаги 0-3 выполняет этот скрипт; шаги 4-7 — на Windows, см.
# docs/archive/development/windows-environment.md#цикл-выпуска-релиза.
#
# Версия релиза — это `version` из Cargo.toml в формате A.B.C. Скрипт не
# придумывает версию сам: чтобы выпустить следующий релиз, увеличьте C
# (патч) в Cargo.toml. Так версия в cargo и версия релиза всегда совпадают.
#
# Сборка идёт в промежуточный каталог на том же томе, что и `builds`, поэтому
# недосборка не оставляет наполовину заполненного каталога версии.
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cc32="${CC32:-i686-w64-mingw32-gcc}"
cc64="${CC64:-x86_64-w64-mingw32-gcc}"

command -v cargo >/dev/null || { echo "cargo not found" >&2; exit 1; }
command -v "$cc32" >/dev/null || { echo "$cc32 not found" >&2; exit 1; }
for tool in zip unzip; do
    command -v "$tool" >/dev/null || { echo "Для упаковки релиза требуется $tool." >&2; exit 1; }
done

# --- Служебные проверки -----------------------------------------------------
compute_git_rev() {
    git -C "$1" rev-parse --short HEAD 2>/dev/null || echo nogit
}

is_git_dirty() {
    # `git status --porcelain` учитывает правки в рабочем каталоге, в индексе
    # и новые неотслеживаемые файлы — всё, что влияет на сборку.
    [ -n "$(git -C "$1" status --porcelain 2>/dev/null)" ]
}

# Версия релиза — строго A.B.C (ни pre-release, ни суффиксов, ни git-хеша).
is_semver_a_b_c() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
}

# Назначение и версия задают только сегменты внутри builds: без разделителей
# пути, «..» и абсолютных путей.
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

version_selftest() {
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

    # 5. Ревизия читается.
    local rev; rev="$(compute_git_rev "$repo")"
    if [ -z "$rev" ] || [ "$rev" = "nogit" ]; then
        echo "selftest: пустая ревизия" >&2; rc=1
    fi

    # 6. Формат версии A.B.C.
    if ! is_semver_a_b_c "0.1.160"; then
        echo "selftest: валидная A.B.C отвергнута" >&2; rc=1
    fi
    for bad in "0.1" "0.1.2+abc" "v0.1.2" "0.1.2-dirty"; do
        if is_semver_a_b_c "$bad"; then
            echo "selftest: невалидная версия '$bad' принята" >&2; rc=1
        fi
    done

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

# --- Версия и пути ----------------------------------------------------------
pkg_version="$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$root_dir/Cargo.toml" | head -1)"
if ! is_semver_a_b_c "$pkg_version"; then
    echo "Версия в Cargo.toml должна быть в формате A.B.C, получено: '$pkg_version'" >&2
    exit 1
fi

validate_segment version "$pkg_version"

builds_dir="$root_dir/builds"
kit_name="ghostline-$pkg_version"
dest_dir="$builds_dir/$kit_name"
archive_path="$builds_dir/$kit_name.zip"

# --- Шаг 0. Чистая сборка: прежние выпуски и артефакты удаляются ------------
# Каталог назначения очищается целиком: прежних релизов и архивов не остаётся.
rm -rf "$builds_dir"
mkdir -p "$builds_dir"
# Артефакты cargo тоже удаляются: каждая сборка начинается с пустого target,
# иначе в релиз может попасть бинарник от прежних исходников.
( cd "$root_dir" && cargo clean )

# --- Шаг 1. Сборка во временном каталоге на том же томе --------------------
bundle_root="$(mktemp -d "$builds_dir/.bundle.XXXXXXXX")"
trap 'rm -rf "$bundle_root"' EXIT
dist="$bundle_root/$kit_name"
mkdir -p "$dist"
# Инструменты собираются отдельно и ВСТРАИВАЮТСЯ в лаунчер; в релизе их нет.
tools="$bundle_root/tools"
mkdir -p "$tools"

# 1. Автопроба _Unwind_Resume для MinGW GCC (совместимость с GCC <16 и 16.2.0+).
rust_x86_rustflags="-C linker=$cc32 -C panic=abort"
probe_c="$bundle_root/unwind_probe.c"
cat > "$probe_c" <<'EOF'
extern void _Unwind_Resume(void *exc);
int main(void) { return (int)(long long)&_Unwind_Resume; }
EOF
if ! "$cc32" -O2 "$probe_c" -lgcc_eh -o "$bundle_root/unwind_probe.exe" >/dev/null 2>&1; then
    cat > "$bundle_root/unwind_stub.c" <<'EOF'
void _Unwind_Resume(void *exc) { (void)exc; __builtin_trap(); }
EOF
    "$cc32" -c -O2 "$bundle_root/unwind_stub.c" -o "$bundle_root/unwind_stub.o"
    rust_x86_rustflags="$rust_x86_rustflags -C link-arg=$bundle_root/unwind_stub.o"
fi

# 2. Адаптер (x86 DLL) — i686-pc-windows-gnu.
echo "Building ghostline-adapter (i686-pc-windows-gnu)..."
(
    cd "$root_dir"
    CARGO_TARGET_I686_PC_WINDOWS_GNU_LINKER="$cc32" \
    RUSTFLAGS="$rust_x86_rustflags" \
    cargo build --release -p ghostline-adapter --target i686-pc-windows-gnu
)
cp "$root_dir/target/i686-pc-windows-gnu/release/ghostline_adapter.dll" \
   "$tools/ghostline_adapter_x86.dll"

# 3. Нативный x86-загрузчик.
echo "Building ghostline-loader-x86.exe..."
"$cc32" -O2 -s -municode "$root_dir/native/loader_x86.c" -o "$tools/ghostline-loader-x86.exe"

# 4. CLI и probe. На Windows собираем родным тулчейном, иначе — кросс-сборкой
#    под x86_64-pc-windows-gnu (нужен x86_64-w64-mingw32-gcc).
#
#    Лаунчер всегда собираем под i686-pc-windows-gnu: цель уже нужна адаптеру,
#    а результат одинаково запускается на Windows x64 и создаёт x64-процессы.
launcher_target="--target i686-pc-windows-gnu"
launcher_dir="$root_dir/target/i686-pc-windows-gnu/release"
launcher_target_name="i686-pc-windows-gnu"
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
( cd "$root_dir" && cargo build --release -p ghostline-ctl $cli_target )
cp "$cli_dir/ghostline-ctl.exe" "$tools/ghostline-ctl.exe"

echo "Building ghostline-probe..."
( cd "$root_dir" && cargo build --release -p ghostline-probe $cli_target )
cp "$cli_dir/ghostline-probe.exe" "$tools/ghostline-probe.exe"

echo "Building ghostline-launcher (встраивает ctl/probe/loader/adapter)..."
(
    cd "$root_dir"
    CARGO_TARGET_I686_PC_WINDOWS_GNU_LINKER="$cc32" \
    RUSTFLAGS="$rust_x86_rustflags" \
    GHOSTLINE_EMBED_CTL="$tools/ghostline-ctl.exe" \
    GHOSTLINE_EMBED_PROBE="$tools/ghostline-probe.exe" \
    GHOSTLINE_EMBED_LOADER="$tools/ghostline-loader-x86.exe" \
    GHOSTLINE_EMBED_ADAPTER="$tools/ghostline_adapter_x86.dll" \
    cargo build --release -p ghostline-launcher $launcher_target
)
cp "$launcher_dir/ghostline-launcher.exe" "$dist/ghostline-launcher.exe"

# 5. Агент высокоуровневого управления: собирается той же целью, что CLI, и
#    ВСТРАИВАЕТ ctl/загрузчик/адаптер так же, как лаунчер. Внешнее приложение
#    запускает только `ghostline-agent.exe` и общается с ним по каналу.
echo "Building ghostline-agent (встраивает ctl/loader/adapter)..."
(
    cd "$root_dir"
    GHOSTLINE_EMBED_CTL="$tools/ghostline-ctl.exe" \
    GHOSTLINE_EMBED_LOADER="$tools/ghostline-loader-x86.exe" \
    GHOSTLINE_EMBED_ADAPTER="$tools/ghostline_adapter_x86.dll" \
    cargo build --release -p ghostline-agent $cli_target
)
cp "$cli_dir/ghostline-agent.exe" "$dist/ghostline-agent.exe"

cp "$root_dir/packaging/INSTRUCTIONS.md" "$dist/INSTRUCTIONS.md"
cp "$root_dir/packaging/ghostline.ini" "$dist/ghostline.ini"
# Справочник ошибок входит в поставку: по коду из кадра или журнала оператор
# находит причину и действия без обращения к репозиторию.
cp "$root_dir/docs/error-catalog.md" "$dist/error-catalog.md"

# --- Контрольные суммы и проверка манифеста --------------------------------
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
git_rev="$(compute_git_rev "$root_dir")"
git_dirty=0
if is_git_dirty "$root_dir"; then git_dirty=1; fi

# README генерируется до манифеста: он тоже файл релиза и должен быть
# покрыт контрольной суммой.
cat > "$dist/README.md" <<EOF
# Релиз ghostline ${pkg_version}

Готовый Windows-релиз для управления игровым клиентом \`l2.exe\`:
высокоуровневый агент для внешних приложений и ручной лаунчер для проверки.
Подробная пошаговая инструкция — в \`INSTRUCTIONS.md\`.

| Поле | Значение |
|---|---|
| Назначение | Управление \`l2.exe\` и наблюдение потока: агент по каналу, лаунчер вручную (backend \`engine_packet\`) |
| Причина создания | Внешний высокоуровневый интерфейс (запуск, вход, команды, мир, ошибки) и проверка снятия plaintext L2 |
| Дата подготовки | ${now} |
| Версия релиза | ${pkg_version} |
| Состояние проверки | Не проверен на Windows: приёмочный прогон выполняет владелец релиза |

## Состав релиза

| Файл | Назначение |
|---|---|
| \`ghostline-agent.exe\` | **Высокоуровневый агент.** Запускает клиентов, выполняет вход/релогин, команды, отдаёт состояние мира по именованному каналу |
| \`ghostline-launcher.exe\` | Ручной запуск: само поднимает UAC, показывает меню, инжектирует адаптер, запускает наблюдение/расшифровку |
| \`ghostline.ini\` | Настройки ручного лаунчера: путь к игре (\`game_path\`), длительность наблюдения, кадр эхо-теста (\`send_hex\`); по умолчанию \`C:\\L2CAT\\system\` |
| \`INSTRUCTIONS.md\` | Подробная пошаговая инструкция |
| \`error-catalog.md\` | Справочник кодов \`ERR-GL-*\`: значение, влияние, причина и действия |
| \`BUILD-INFO.txt\` | Машиночитаемые сведения о сборке |
| \`SHA256SUMS.txt\` | Контрольные суммы файлов |

Вспомогательные компоненты (\`ghostline-ctl.exe\`, \`ghostline-probe.exe\`,
\`ghostline-loader-x86.exe\`, \`ghostline_adapter_x86.dll\`) **встроены внутрь**
\`ghostline-agent.exe\` и \`ghostline-launcher.exe\` и раскладываются в приватный
временный каталог при запуске — отдельно их класть и запускать не нужно.

## Запуск

Внешнее приложение (например, бот) запускает \`ghostline-agent.exe\`,
подключается к именованному каналу \`\\\\.\\pipe\\ghostline-agent\` и работает по
управляющему протоколу: запуск клиента, вход персонажа, релогин, команды,
снимки и события мира, ошибки. Контракт и примеры — в документации
\`ghostline\`.

Для ручной проверки: двойной щелчок по \`ghostline-launcher.exe\` (UAC
запрашивается автоматически). При необходимости лаунчер сам запускает
\`l2.exe\` (**с правами администратора** — требование сервера) и сразу после
появления процесса подключает адаптер — до ввода логина, без ручного Enter.
Затем — меню необязательных режимов: очистка клиента (снять хуки) и затем
стандартный запуск; режим «Расшифровать» (криптоанализ снятого дампа); режим
«Калибровка входа» (длинное окно наблюдения с паузами). Без выбора через 3
секунды выполняется стандартный запуск. Путь к игре задаётся ключом \`game_path\`
в \`ghostline.ini\`, флагом \`--game <path>\` или переменной \`GHOSTLINE_L2_PATH\`.
Эхо-тест \`SendPacket\` задаётся ключом \`send_hex\` в \`ghostline.ini\`. Журналы
пишутся в \`logs\\\`. Подробности — в \`INSTRUCTIONS.md\`.

## Сборка

Собрано из ревизии \`${git_rev}\` (dirty=${git_dirty}). Адаптер — \`i686-pc-windows-gnu\`,
CLI и агент — \`${cli_target_name}\`, лаунчер — \`${launcher_target_name}\`.
EOF

# Манифест покрывает все файлы релиза, кроме самих метаданных
# (`BUILD-INFO.txt` и `SHA256SUMS.txt`): иначе `manifest_sha256` ссылался бы
# на файл, который сам себя содержит.
echo "Writing SHA256SUMS.txt..."
(
    cd "$dist"
    : > SHA256SUMS.txt
    for file in ghostline-agent.exe ghostline-launcher.exe INSTRUCTIONS.md error-catalog.md ghostline.ini README.md; do
        if command -v sha256sum >/dev/null 2>&1; then
            sha256sum "$file" >> SHA256SUMS.txt
        else
            shasum -a 256 "$file" >> SHA256SUMS.txt
        fi
    done
)
manifest_sha="$(sha256_of "$dist/SHA256SUMS.txt")"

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

# --- Метаданные релиза ---------------------------------------------------
cat > "$dist/BUILD-INFO.txt" <<EOF
name=ghostline
purpose=Высокоуровневое управление l2.exe и наблюдение потока (backend engine_packet)
version=${pkg_version}
date=${now}
git_rev=${git_rev}
git_dirty=${git_dirty}
rust_target_adapter=i686-pc-windows-gnu
rust_target_cli=${cli_target_name}
rust_target_launcher=${launcher_target_name}
rust_target_agent=${cli_target_name}
windows_target=x64 (Intel/AMD)
manifest=SHA256SUMS.txt
manifest_sha256=${manifest_sha}
manifest_files=ghostline-agent.exe,ghostline-launcher.exe,INSTRUCTIONS.md,error-catalog.md,ghostline.ini,README.md
files=ghostline-agent.exe,ghostline-launcher.exe,INSTRUCTIONS.md,error-catalog.md,ghostline.ini,README.md,BUILD-INFO.txt,SHA256SUMS.txt
embedded=ghostline_adapter_x86.dll,ghostline-loader-x86.exe,ghostline-ctl.exe,ghostline-probe.exe
EOF

# --- Шаги 2-3. Публикация каталога и архива --------------------------------
# Переносим готовый каталог на место версии (в пределах одного тома — атомарно).
mv "$dist" "$dest_dir"
rmdir "$bundle_root" 2>/dev/null || true

echo "Packaging $kit_name.zip..."
(
    cd "$builds_dir"
    zip -qr "$archive_path" "$kit_name"
    unzip -tq "$archive_path"
)

echo "Релиз собран: $dest_dir"
echo "ZIP-архив: $archive_path"
ls -la "$dest_dir" "$archive_path"