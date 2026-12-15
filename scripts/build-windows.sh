#!/usr/bin/env bash
# Совместимый путь к сборщику Ghostline. Реализация — scripts/build_release.py,
# основная точка входа — build-release.sh в корне проекта.
set -euo pipefail
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec "$root_dir/build-release.sh" "$@"
