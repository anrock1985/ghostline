"""Сверка справочника Lineage II и обновление представлений Ghostline."""

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SECTION = Path("docs/protocol")
MANIFEST = "checksums.json"
LINK = re.compile(r"\[([^\[\]]*(?:\[[^\]\n]*\][^\[\]]*)?)\]\(([^ )\n]+)\)")
VIEWS = {
    "docs/ghostline/05-l2-codec.md": "ghostline/05-l2-codec.md",
    "docs/ghostline/08-movement-observations.md": "ghostline/08-movement-observations.md",
    "docs/interlude-coverage.md": "ghostline/interlude-coverage.md",
    "docs/mechanics/movement/gl-ig-11-position-after-move.md": "ghostline/gl-ig-11-position-after-move.md",
    "docs/interface-requests.md": "ghostline/interface-requests.md",
    "docs/external/03-control-protocol.md": "ghostline/03-control-protocol.md",
    "docs/external/message-flow.svg": "ghostline/message-flow.svg",
    "docs/external/message-flow.dot": "ghostline/message-flow.dot",
    "docs/external/04-world-model.md": "ghostline/04-world-model.md",
    "docs/external/05-commands.md": "ghostline/05-commands.md",
    "crates/ghostline-l2/src/INVARIANTS.md": "ghostline/codec-invariants.md",
    "crates/ghostline-agent/src/INVARIANTS.md": "ghostline/agent-invariants.md",
}


def read_tree(folder):
    if folder.is_symlink() or folder.parent.is_symlink() or not folder.is_dir():
        raise ValueError(f"Недоступен каталог {folder}")
    files = {}
    for entry in sorted(folder.rglob("*")):
        if entry.is_symlink():
            raise ValueError(f"Символьная ссылка в справочнике: {entry}")
        if entry.is_dir() or entry.name == ".DS_Store":
            continue
        name = entry.relative_to(folder).as_posix()
        if name not in {MANIFEST, "sync.py"} and entry.suffix not in {".md", ".tsv", ".svg", ".dot", ".pcap", ".hex"}:
            raise ValueError(f"Неизвестный файл {entry}")
        files[name] = entry.read_bytes()
    return files


def render_view(root, source, destination, views):
    def rewrite(match):
        address = match[2]
        path, marker, fragment = address.partition("#")
        if not path or ":" in path:
            return match[0]
        target = (source.parent / path).resolve()
        if target in views:
            relative = views[target]
        elif target.is_relative_to(root / SECTION):
            relative = target.relative_to(root / SECTION)
        elif target.is_relative_to(root / "docs/exchange"):
            relative = Path("../exchange") / target.relative_to(root / "docs/exchange")
        elif target.is_relative_to(root / "docs/sources"):
            relative = Path("../sources") / target.relative_to(root / "docs/sources")
        else:
            location = target.relative_to(root).as_posix()
            return f"{match[1]} ({root.name.capitalize()} \x60{location}{marker}{fragment}\x60)"
        link = Path(os.path.relpath(relative, Path(destination).parent)).as_posix()
        return f"[{match[1]}]({link}{marker}{fragment})"

    if source.is_symlink() or not source.resolve().is_relative_to(root):
        raise ValueError(f"Проверьте путь к оригиналу {source}")
    if source.suffix != ".md":
        return source.read_bytes()

    note = f"> Копия для справочника. Оригинал — \x60{root.name}/{source.relative_to(root).as_posix()}\x60."
    body = LINK.sub(rewrite, source.read_text(encoding="utf-8"))
    return f"{note}\n\n{body}".encode("utf-8")


def project_views():
    result = {}
    root = ROOT
    if not (root / ".git").exists():
        raise ValueError(f"Не найдена рабочая копия {root}")
    views = {root / path: destination for path, destination in VIEWS.items()}
    for source, destination in views.items():
        if destination in result:
            raise ValueError(f"У страницы {destination} несколько оригиналов")
        result[destination] = render_view(root, source, destination, views)
    return result


def digest(data):
    return hashlib.sha256(data).hexdigest()


def reconcile(local, views):
    baseline = json.loads(local.get(MANIFEST, b"{}"))
    expected = {name: data for name, data in local.items() if name != MANIFEST}
    for name in baseline:
        if name not in expected and name not in views:
            raise ValueError(f"Пропал файл справочника {name}")
    # Учебный курс и материалы потребителя остаются локальными снимками.
    for name, data in views.items():
        current = local.get(name)
        if current is not None and current != data and digest(current) != baseline.get(name):
            raise ValueError(f"Правки в копии {name}. Сверьте её с оригиналом.")
        expected[name] = data

    for required in ("README.md", "INVARIANTS.md", "sync.py", "guide/README.md", "guide/training-h5.pcap"):
        if required not in expected:
            raise ValueError(f"Отсутствует {required}")
    hashes = {name: digest(data) for name, data in expected.items()}
    expected[MANIFEST] = (json.dumps(hashes, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check", action="store_true", help="проверить без записи")
    modes.add_argument("--sync", action="store_true", help="обновить локальные представления")
    args = parser.parse_args()
    files = read_tree(ROOT / SECTION)
    views = project_views()
    expected = reconcile(files, views)
    changes = [
        (ROOT / SECTION / name, data)
        for name, data in expected.items()
        if files.get(name) != data
    ]
    if args.check and changes:
        for path, _ in changes:
            print(f"Требуется синхронизация: {path}", file=sys.stderr)
        return 1
    for path, data in changes:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    print(f"Файлов: {len(expected)}. Из первичных документов: {len(views)}. Обновлено: {len(changes)}.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        sys.exit(f"PRT01 — {error}")
