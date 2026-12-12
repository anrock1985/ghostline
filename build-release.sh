#!/usr/bin/env bash
# Самостоятельная сборка Windows-релиза Ghostline.
#
# Тонкая обёртка над scripts/build-windows.sh: проверяет инструменты, печатает
# версию и предупреждение об очистке, а после сборки показывает архив и SHA-256.
#
# Запуск вручную:
#   ./build-release.sh            собрать релиз из текущих исходников
#   ./build-release.sh --check    только проверить готовность машины, ничего не менять
#   ./build-release.sh --self-test  проверить определение версии в сборщике
#
# Запуск в IDEA: откройте файл и нажмите зелёную стрелку Run у первой строки
# (нужен плагин Shell Script) либо выполните его в терминале IDEA.
#
# Внимание: сборка удаляет весь builds/ и артефакты Cargo (target/).
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
build_script="$root_dir/scripts/build-windows.sh"

usage() {
    sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

fail() {
    echo "Ошибка: $*" >&2
    exit 1
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

case "${1:-}" in
    -h|--help)
        usage
        exit 0
        ;;
esac

[ -f "$root_dir/Cargo.toml" ] || fail "не найден Cargo.toml рядом с $root_dir"
[ -x "$build_script" ] || fail "не найден или не исполняем $build_script"

version="$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$root_dir/Cargo.toml" | head -1)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || fail "версия в Cargo.toml должна быть в формате A.B.C, получено: '$version'"

cc32="${CC32:-i686-w64-mingw32-gcc}"
cc64="${CC64:-x86_64-w64-mingw32-gcc}"
missing=()
for tool in cargo zip unzip "$cc32" "$cc64"; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
done
if [ "${#missing[@]}" -gt 0 ]; then
    echo "Не хватает инструментов сборки: ${missing[*]}" >&2
    echo "Установите их или задайте CC32/CC64 с путями к кросс-компиляторам." >&2
    exit 1
fi

archive="$root_dir/builds/ghostline-$version.zip"

echo "Ghostline — Windows-релиз"
echo "  исходники: $root_dir"
echo "  версия:    $version"
echo "  архив:     builds/ghostline-$version.zip"

if [ "${1:-}" = "--check" ]; then
    echo "Проверка готова: инструменты на месте, версия читается."
    exit 0
fi

if [ "${1:-}" = "--self-test" ]; then
    exec "$build_script" --self-test
fi

echo
echo "Сборщик полностью очистит builds/ и артефакты Cargo (target/)."
echo "Нужные ZIP и распакованные комплекты сохраните вне builds/."
echo

status=0
"$build_script" "$@" || status=$?
if [ "$status" -ne 0 ]; then
    echo "Сборка не завершена (код $status). Готовый ZIP не публикуется." >&2
    exit "$status"
fi

[ -f "$archive" ] || fail "сборщик завершился, но $archive не найден"
unzip -tq "$archive" >/dev/null || fail "архив $archive повреждён"

manifest_sha="$(sed -n 's/^manifest_sha256=//p' "$root_dir/builds/ghostline-$version/BUILD-INFO.txt" | head -1)"

echo
echo "Готово: builds/ghostline-$version.zip"
echo "  SHA-256 архива:    $(sha256_file "$archive")"
[ -n "$manifest_sha" ] && echo "  SHA-256 манифеста: $manifest_sha"
echo "Передайте ZIP на Windows, распакуйте в отдельную папку и запустите ghostline-launcher.exe."
