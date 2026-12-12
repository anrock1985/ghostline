"""Обновление локального каталога источников Ghostline без обращения к сети."""

import argparse
import hashlib
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

SECTION = Path("docs/sources")
PROTOCOL = Path("docs/protocol")
CODE = "04-repositories.md"
WEB = "05-publications.md"
GENERATED = {CODE, WEB}
REQUIRED = {"README.md", "01-bots.md", "02-resources.md", "03-projects.md", "INVARIANTS.md", "sync.py"}
HOSTS = {"github.com", "bitbucket.org", "gitlab.com", "raw.githubusercontent.com"}
INTERNAL = {("anrock1985", "eidolon"), ("anrock1985", "ghostline")}
URL = re.compile(r"""https?://[^\s<>"\x60\[\]{}|\\]+|(?<![/@\w.-])github\.com/[\w.-]+/[\w.-]+""")
LABEL = re.compile(r"\[([^\[\]]{1,100})\]\($")


def read_section(folder):
    if folder.is_symlink() or folder.parent.is_symlink():
        raise ValueError(f"Недопустимая ссылка на каталог {folder}")

    files = {}
    for entry in folder.iterdir():
        if entry.name == ".DS_Store":
            continue
        if entry.is_symlink() or not entry.is_file() or (entry.suffix != ".md" and entry.name != "sync.py"):
            raise ValueError(f"Неизвестный объект в каталоге {entry}")
        files[entry.name] = entry.read_bytes()

    missing = REQUIRED - files.keys()
    if missing:
        raise ValueError(f"В {folder} отсутствуют {sorted(missing)}")
    return files


def fingerprint(files):
    digest = hashlib.sha256()
    for name in sorted(files):
        digest.update(name.encode("utf-8") + b"\0" + hashlib.sha256(files[name]).digest())
    return digest.hexdigest()


def collect(index, origin, content):
    for line in content.splitlines():
        for match in URL.finditer(line):
            address = match.group().rstrip(".,;:!?»’'…")
            while address.endswith(")") and address.count(")") > address.count("("):
                address = address[:-1]
            if address.startswith("github.com/"):
                address = "https://" + address

            parts = urlsplit(address)
            if not parts.hostname or parts.username is not None:
                raise ValueError(f"Проверьте адрес в {origin}. Данные доступа запрещены.")
            if parts.hostname == "www.w3.org" and parts.path.startswith(("/Graphics/SVG/", "/2000/svg", "/1999/xlink")):
                continue
            if parts.hostname == "github.com" and tuple(parts.path.lower().split("/")[1:3]) in INTERNAL:
                continue

            label = LABEL.search(line[:match.start()])
            title = label[1].replace("\x60", "").strip() if label else ""
            # В таблицах ссылки подписаны стрелкой или номером ревизии.
            # Имя сообщения или профиль в первой кодовой ячейке дают им контекст.
            if title in {"↗", "К→С", "С→К"} or title.isdecimal():
                cell = re.search(r"\x60([^\x60|]+)\x60", line[:match.start()])
                if cell:
                    title = cell[1] if title == "↗" else f"{cell[1]} · {title}"
                elif title == "↗":
                    title = ""
            index[address][origin] = title or index[address].get(origin, "")


def read_content(path, pending):
    return pending[path] if path in pending else path.read_bytes()


def scan(roots, manual, pending):
    index = defaultdict(dict)
    for name, data in sorted(manual.items()):
        if name.endswith(".md"):
            collect(index, f"Каталог/{name}", data.decode("utf-8"))

    # Учитываем его один раз, включая ещё не добавленные в Git страницы.
    # Производные материалы уже представлены в указателе своими оригиналами.
    for folder in ("client-reference", "research", "ghostline", "guide", "eidolon"):
        for path in sorted((roots[0] / PROTOCOL / folder).rglob("*.md")):
            if not path.is_symlink():
                collect(index, f"Протокол/{path.relative_to(roots[0] / PROTOCOL).as_posix()}", read_content(path, pending).decode("utf-8"))
    for path in sorted((roots[0] / PROTOCOL).glob("*.md")):
        if not path.is_symlink():
            collect(index, f"Протокол/{path.name}", read_content(path, pending).decode("utf-8"))

    for root in roots:
        # Перенос в docs/ должен менять путь источника сразу, до добавления файла в индекс Git.
        list_files = ["git", "-C", str(root), "ls-files", "-z"]
        tracked = subprocess.check_output([*list_files, "--cached"])
        new_docs = subprocess.check_output([*list_files, "--others", "--exclude-standard", "--", "docs/*.md"])
        names = set((tracked + new_docs).decode("utf-8").split("\0"))
        names.update(path.relative_to(root).as_posix() for path in pending if path.suffix == ".md")
        for name in sorted(names):
            path = root / name
            if not name or {SECTION, PROTOCOL}.intersection(Path(name).parents) or path.suffix == ".lock":
                continue
            if path.is_symlink() or (path not in pending and not path.is_file()):
                continue
            data = read_content(path, pending)
            if b"\0" not in data and (b"http" in data or b"github.com/" in data):
                collect(index, f"{root.name.capitalize()}/{name}", data.decode("utf-8", errors="replace"))
    return index


def render(index, repositories, digest):
    groups = defaultdict(list)
    for address, origins in sorted(index.items()):
        parts = urlsplit(address)
        if (parts.hostname in HOSTS) != repositories:
            continue
        group = parts.hostname
        if repositories:
            group += "/" + "/".join(parts.path.strip("/").split("/")[:2])
        tail = parts.path.rstrip("/").split("/")[-1] or parts.hostname
        label = next((title for title in origins.values() if title), tail)
        if label in {"Пакет", "мутатор", "Источник"}:
            label = tail
        if parts.fragment and parts.fragment not in label:
            label += " #" + parts.fragment
        label = label.replace("|", r"\|").replace("*", r"\*")
        sources = ", ".join(f"\x60{name}\x60" for name in sorted(origins))
        groups[group].append(f"| [{label}]({address}) | {sources} |")

    heading = "04. Репозитории и исходные файлы" if repositories else "05. Статьи, справочники и инструменты"
    count = sum(map(len, groups.values()))
    lines = [
        f"# {heading}", "", f"<!-- sources: {digest} -->", "",
        f"[Каталог источников](README.md) · Уникальных адресов — {count}.", "",
        "Указатель создаёт \x60sync.py\x60. Исправляйте ссылки в указанных материалах. "
        "Префикс \x60Каталог/\x60 обозначает этот раздел, "
        "\x60Протокол/\x60 — [справочник](../protocol/README.md). "
        "Остальные пути начинаются с названия проекта.", "",
    ]
    for group in sorted(groups, key=str.casefold):
        lines.extend([f"## {group}", "", "| Источник | Где упоминается |", "|---|---|", *groups[group], ""])
    return "\n".join(lines).encode("utf-8")


def prepare(root, pending):
    if not (root / ".git").exists():
        raise ValueError(f"Не найдена рабочая копия {root}")
    folder = root / SECTION
    files = read_section(folder)
    manual = {
        name: pending.get(folder / name, content)
        for name, content in files.items() if name not in GENERATED
    }
    index = scan([root], manual, pending)
    digest = fingerprint(manual)
    expected = {CODE: render(index, True, digest), WEB: render(index, False, digest)}
    changes = {folder / name: data for name, data in expected.items() if files.get(name) != data}
    return changes, len(index)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check", action="store_true", help="проверить указатели")
    modes.add_argument("--sync", action="store_true", help="обновить указатели")
    args = parser.parse_args()

    changes, count = prepare(Path(__file__).resolve().parents[2], {})
    if args.check and changes:
        for path in changes:
            print(f"Требуется синхронизация: {path}", file=sys.stderr)
        return 1

    for path, data in changes.items():
        path.write_bytes(data)
    print(f"Источников: {count}. Обновлено файлов: {len(changes)}.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"SRC01 — {error}")
