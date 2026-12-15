#!/usr/bin/env bash
# Самостоятельная сборка Windows-релиза Ghostline.
#
# Реализация — scripts/build_release.py по процессу выпуска Eidolon,
# адаптированному под самостоятельную поставку Ghostline. Обёртка нужна как
# точка входа из терминала и IDEA:
#   ./build-release.sh             собрать релиз из текущих исходников
#   ./build-release.sh --check     проверить готовность машины без изменений
#   ./build-release.sh --self-test запустить автотесты сборщика
#
# После успешной сборки в builds/ остаётся только ghostline-<версия>.zip.
# Внимание: сборка удаляет весь builds/ и артефакты Cargo (target/).
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python_bin="${PYTHON:-python3}"
if ! command -v "$python_bin" >/dev/null 2>&1; then
    echo "Не найдена программа: $python_bin (нужен Python 3 для сборщика)." >&2
    exit 1
fi
exec "$python_bin" -B "$root_dir/scripts/build_release.py" "$@"
