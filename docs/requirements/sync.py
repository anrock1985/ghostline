"""Проверка требований Ghostline и обновление локальной очереди задач."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
SHARED = {"requirements/infrastructure": "INFRA", "requirements/integration": "INT"}
LOCAL = "requirements/project"
INDEX = "exchange/INDEX.md"
MANIFEST = "requirements/checksums.json"
TESTS = "requirements/test_sync.py"
ID = re.compile(r"REQUIREMENT-(INFRA|INT|EID|GL)-[A-Z][A-Z0-9]*-[0-9]{2,}")
ID_TOKEN = r"\bREQUIREMENT-[A-Z0-9-]+-\d+\b"
TASK = re.compile(r"(?:TASK-(?:EID|GL)-[0-9]{4,}|GL-IG-(?:0[1-46-9]|1[01])|GL-OOG-01)")
STATES = ("Новая", "В работе", "Заблокирована", "На проверке", "Закрыта")
FIELDS = ("Автор", "Получатель", "Статус", "Версия")
SECTIONS = ("Запрос", "Критерий закрытия", "Ответ получателя", "Действия автора", "Проверка автора")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_documents(root, exchange_only=False):
    if not (root.parent / ".git").exists() or root.parent.is_symlink() or root.is_symlink():
        raise ValueError(f"Недоступна рабочая копия {root.parent}")

    files = {}
    folder = root / "requirements"
    exchange = root / "exchange"
    directories = (exchange,) if exchange_only else (folder, exchange)
    if exchange_only:
        manifest = root / MANIFEST
        if folder.is_symlink() or manifest.is_symlink():
            raise ValueError(f"Недопустимая ссылка {manifest}")
        files[MANIFEST] = manifest.read_bytes()
    for directory in directories:
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError(f"Проверьте каталог {directory}")
        for path in sorted(directory.rglob("*")):
            if path.is_symlink():
                raise ValueError(f"Недопустимая ссылка {path}")
            if path.is_dir() or path.name == ".DS_Store" or "__pycache__" in path.parts:
                continue

            name = path.relative_to(root).as_posix()
            if path.suffix != ".md" and name not in {MANIFEST, TESTS, "requirements/sync.py"}:
                raise ValueError(f"Неизвестный файл {path}")
            files[name] = path.read_bytes()
    return files


def shared(name):
    return name.startswith(("exchange/", *(directory + "/" for directory in SHARED))) or name in {
        TESTS, "requirements/sync.py", "requirements/INVARIANTS.md"
    }


def reconcile(local):
    baseline = json.loads(local.get(MANIFEST) or b"{}")
    if not isinstance(baseline, dict):
        raise ValueError("Повреждён список контрольных сумм")
    for name in baseline:
        if shared(name) and name not in local:
            raise ValueError(f"Пропал файл {name}. Восстановите его перед синхронизацией.")
    result = {name: data for name, data in local.items() if shared(name)}

    for directory in (*SHARED, "exchange"):
        if directory + "/README.md" not in result:
            raise ValueError(f"Нет оглавления {directory}")
    return result


def requirements(files, local_prefix):
    definitions = {}
    for name, data in files.items():
        if not name.startswith("requirements/") or not name.endswith(".md"):
            continue
        directory = "/".join(name.split("/")[:2])
        prefix = SHARED.get(directory, local_prefix if directory == LOCAL else None)
        for line in data.decode().splitlines():
            if not re.match(r"^#+\s+[\x60*]*REQUIREMENT-", line, re.I):
                continue
            key = line.removeprefix("### ")
            match = ID.fullmatch(key)
            if not match or match[1] != prefix or key in definitions:
                raise ValueError(f"{name}: неверное или повторное определение {line}")
            definitions[key] = name
    for directory in (*SHARED, LOCAL):
        if directory + "/README.md" not in files or not any(
                name.startswith(directory + "/") for name in definitions.values()
        ):
            raise ValueError(f"Нет требований или оглавления в {directory}")
    for name, data in files.items():
        if name.startswith("requirements/") and name.endswith(".md"):
            for key in re.findall(ID_TOKEN, data.decode()):
                if key not in definitions:
                    raise ValueError(f"{name}: неизвестное требование {key}")
    return definitions


def parse_task(name, data):
    text = data.decode()
    key = Path(name).stem
    title = text.splitlines()[0] if text else ""
    if not TASK.fullmatch(key) or not title.startswith(f"# {key} — ") or name != f"exchange/{key}.md":
        raise ValueError(f"Некорректное имя или заголовок задачи {name}")
    if key.startswith("TASK-"):
        number = key.rsplit("-", 1)[1]
        if int(number) == 0 or number != f"{int(number):04d}":
            raise ValueError(f"{key}: неверная запись номера задачи")
    topic = title.split(" — ", 1)[1].strip()
    if not topic or "|" in topic:
        raise ValueError(f"{key}: проверьте тему")

    parts = re.split(r"^## (.+)$", text, flags=re.M)
    fields = []
    for field in FIELDS:
        values = re.findall(rf"^{field}: (.+)$", parts[0], re.M)
        if len(values) != 1 or not values[0].strip() or "|" in values[0]:
            raise ValueError(f"{key}: проверьте поле «{field}»")
        fields.append(values[0].strip())
    author, recipient, state, version = fields
    pair = ("Ghostline", "Eidolon") if key.startswith("TASK-GL-") else ("Eidolon", "Ghostline")
    if (author, recipient) != pair or state not in STATES:
        raise ValueError(f"{key}: неверное направление или состояние")

    sections = dict(zip(parts[1::2], parts[2::2]))
    if len(sections) != len(parts[1::2]) or not sections.keys() >= set(SECTIONS):
        raise ValueError(f"{key}: проверьте разделы карточки")
    if state == "Закрыта" and version == "не определена":
        raise ValueError(f"{key}: укажите выпуск или объясните, почему выпуск не требуется")
    for number, section in enumerate(SECTIONS):
        value = sections[section].strip()
        answered = state in {"На проверке", "Заблокирована", "Закрыта"}
        required = number < 2 or state == "Закрыта" or (number < 4 and answered)
        if required and (not value or value.startswith(("Ожидается", "Ожидаются"))):
            raise ValueError(f"{key}: заполните «{section}»")
        if number == 3 and required and not re.search(r"^- \S", value, re.M):
            raise ValueError(f"{key}: перечислите действия автора списком")
    return STATES.index(state), key, topic, author, recipient, state, version


def normalize(text):
    return " ".join(text.casefold().split())


def task_details(data):
    text = data.decode()
    parts = re.split(r"^## (.+)$", text, flags=re.M)
    sections = dict(zip(parts[1::2], parts[2::2]))
    topic = parts[0].splitlines()[0].split(" — ", 1)[1]
    return normalize(topic), normalize(sections["Запрос"]), normalize(sections["Критерий закрытия"])


def validate_links(key, data, files):
    links = re.findall(r"\]\((?:\./)?((?:TASK-|GL-IG-|GL-OOG-)[^/)#\s]+)\.md(?:#[^)]*)?\)", data.decode())
    for target in links:
        if target == key or f"exchange/{target}.md" not in files:
            raise ValueError(f"{key}: проверьте ссылку на {target}")


def task_metadata(data):
    text = data.decode()
    tags = set(re.findall(ID_TOKEN, text))
    for label, value in re.findall(r"^(Компонент|Причина): (.+)$", text, re.M):
        tags.add(f"{label}: {normalize(value)}")
    return tags


def review_candidates(files, name, data):
    topic, request, criterion = task_details(data)
    words = set(re.findall(r"\w{4,}", topic + " " + request))
    metadata = task_metadata(data)
    for path, other in sorted(files.items()):
        if path == name or not path.startswith("exchange/") or not TASK.fullmatch(Path(path).stem):
            continue
        old_topic, old_request, old_criterion = task_details(other)
        old_words = set(re.findall(r"\w{4,}", old_topic + " " + old_request))
        reasons = []
        if topic == old_topic:
            reasons.append("тема")
        if request == old_request:
            reasons.append("запрос")
        if criterion == old_criterion:
            reasons.append("критерий")
        if words and len(words & old_words) / len(words | old_words) >= 0.4:
            reasons.append("похожие формулировки")
        reasons.extend(sorted(metadata & task_metadata(other)))
        if reasons:
            _, key, title, _, recipient, state, _ = parse_task(path, other)
            print(f"{key} | {recipient} | {state} | {title} | {', '.join(reasons)}")


def validate_public_task(text):
    """Проверка явных ссылок на реализацию дополняет смысловую сверку отправителем."""
    text = unquote(text)
    if re.search(
        r"(?i)(?:\bREQUIREMENT-(?:EID|GL)-|\b(?:crates|src|docs|internal)[/\\]|\.\.[/\\]"
        r"|\b[a-z]:\\|/(?:Users|home)/|\.(?:rs|go|cpp|hpp|dll|py|java|cs)\b"
        r"|https?://|file:|<!--|ghostline|\]\((?!(?:\./)?(?:TASK-(?:EID|GL)|GL-(?:IG|OOG))-\d+\.md(?:#[^)]*)?\)))",
        text,
    ):
        raise ValueError("Оставьте публичные условия API IG и ссылки на карточки. Внутренние материалы храните у себя.")


def prepare_task(files, draft, reviewed):
    if not draft.startswith("# NEW — "):
        raise ValueError("Начните черновик с «# NEW — Тема»")
    if not re.search(r"^Автор: Ghostline$", draft, re.M):
        raise ValueError("Новые задачи регистрирует только проект автора")
    prefix = "TASK-GL-"
    validate_public_task(re.sub(r"^Автор: Ghostline$", "", draft, count=1, flags=re.M))
    numbers = [int(Path(path).stem[len(prefix):]) for path in files if path.startswith("exchange/" + prefix)]
    key = f"{prefix}{max(numbers, default=0) + 1:04d}"
    name = f"exchange/{key}.md"
    data = draft.replace("# NEW — ", f"# {key} — ", 1).encode()
    files[name] = data
    index = task_index(files)
    queue = {path: digest(content) for path, content in files.items() if path.startswith("exchange/")}
    token = digest(json.dumps(queue, sort_keys=True).encode())
    if reviewed is None:
        review_candidates(files, name, data)
        print(f"review={token}")
    elif reviewed != token:
        raise ValueError("Очередь или черновик изменились. Повторите --review-task.")
    return key, index


def task_index(files):
    tasks = []
    seen = {}
    for name, data in files.items():
        if name.startswith("exchange/") and name not in {INDEX, "exchange/README.md"}:
            task = parse_task(name, data)
            key = task[1]
            validate_links(key, data, files)
            identity = task_details(data)
            if identity in seen:
                raise ValueError(f"{key}: совпадают тема, запрос и критерий с {seen[identity]}. Проверьте карточку.")
            seen[identity] = key
            tasks.append(task)
    tasks.sort()
    lines = [
        "# Очередь межпроектных задач", "",
        "[Правила и образец](README.md). Статус меняют в карточке. Указатель обновляет sync.py.", "",
        "| Задача | Тема | Автор | Получатель | Статус | Версия |",
        "|---|---|---|---|---|---|",
    ]
    for _, key, topic, author, recipient, state, version in tasks:
        lines.append(f"| [{key}]({key}.md) | {topic} | {author} | {recipient} | {state} | {version} |")
    return ("\n".join(lines) + "\n").encode()


@contextmanager
def queue_lock():
    # Блокировка каталога сохраняется при замене отдельных файлов.
    directory = ROOT / "exchange"
    if sys.platform == "win32":
        import msvcrt

        lock_name = "l2bot-" + digest(str(directory.resolve()).casefold().encode()) + ".lock"
        with (Path(tempfile.gettempdir()) / lock_name).open("a+b") as lock:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
            yield
    else:
        import fcntl

        descriptor = os.open(directory, os.O_RDONLY)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            os.close(descriptor)


def prepare(local, draft=None, reviewed=None, exchange_only=False, approved=()):
    key = None
    if exchange_only:
        files = {name: data for name, data in local.items() if name.startswith("exchange/")}
        if "exchange/README.md" not in files or draft is not None:
            raise ValueError("Передача требует готовой очереди без черновика")
    else:
        files = reconcile(local)
        requirements(local, "GL")

    if draft is not None:
        key, index = prepare_task(files, draft, reviewed)
        if reviewed is None:
            return {}, key
    else:
        index = task_index(files)
    baseline = json.loads(local.get(MANIFEST, b"{}"))
    if not isinstance(baseline, dict):
        raise ValueError("Повреждён список контрольных сумм")
    if exchange_only and any(name.startswith("exchange/") and name not in files for name in baseline):
        raise ValueError("Пропал документ обмена")
    if INDEX in files and files[INDEX] != index and digest(files[INDEX]) != baseline.get(INDEX):
        raise ValueError("Не редактируйте INDEX.md напрямую. Перенесите изменения в карточки.")
    files[INDEX] = index
    # Согласие отправителя относится только к прочитанной редакции карточки.
    # Обычный пересчёт контрольных сумм не даёт разрешения на передачу.
    if exchange_only:
        hashes = {name: value for name, value in baseline.items() if not name.startswith("outbox/")}
    else:
        hashes = {name: value for name, value in baseline.items() if name.startswith("outbox/")}
        for task in ([key] if key else approved):
            name = f"exchange/{task}.md"
            if not TASK.fullmatch(task) or name not in files:
                raise ValueError(f"Неизвестная задача {task}")
            hashes[f"outbox/{task}"] = digest(files[name])
    hashes.update({name: digest(data) for name, data in files.items()})
    files[MANIFEST] = (json.dumps(hashes, indent=2, sort_keys=True) + "\n").encode()
    changes = {
        ROOT / name: data
        for name, data in files.items()
        if local.get(name) != data
    }
    return changes, key


def synchronize(check, draft=None, reviewed=None, approved=()):
    local = read_documents(ROOT)
    changes, key = prepare(local, draft, reviewed, approved=approved)
    if check and changes:
        for path in changes:
            print(f"Требуется синхронизация {path}", file=sys.stderr)
        return 1
    if not changes:
        return 0
    if local != read_documents(ROOT):
        raise ValueError("Документы изменились во время сверки. Повторите проверку.")

    for path, data in changes.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
            temporary.write(data)
        pending = Path(temporary.name)
        try:
            if path.exists():
                pending.chmod(path.stat().st_mode & 0o777)
            pending.replace(path)
        finally:
            pending.unlink(missing_ok=True)
    if draft is not None:
        print(f"Зарегистрирована {key}")
    print(f"Обновлено файлов — {len(changes)}")
    return 0


def deliver(coordinator, inbox):
    # Вызываем только после освобождения местной блокировки. Обе очереди
    # блокирует оператор обмена в одном и том же порядке с любой стороны.
    root = ROOT.parent
    if coordinator is None:
        coordinator = root / "docs/sync/pair.py"
    script = Path(os.path.abspath(coordinator))
    if script.resolve() != script or script.parts[-3:] != ("docs", "sync", "pair.py"):
        raise ValueError("Недопустимый путь оператора обмена")
    owner = script.parents[2]
    if owner.parent != root.parent or root not in (owner, owner.parent / "eidolon"):
        raise ValueError("Оператор обмена должен обслуживать текущую пару проектов")
    if not script.is_file() or not (owner.parent / "eidolon/.git").exists():
        print("Очередь локальная. Доставка ожидает доступности обеих копий.", file=sys.stderr)
        return 2 if inbox else 0
    return subprocess.run(
        [sys.executable, "-B", str(script), "--exchange", "--auto"], cwd=owner, check=False
    ).returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="проверить без записи")
    mode.add_argument("--sync", action="store_true", help="обновить контрольные суммы и собрать очередь")
    mode.add_argument("--review-task", action="store_true", help="сверить черновик из stdin без записи")
    mode.add_argument("--create-task", metavar="TOKEN", help="зарегистрировать проверенный черновик из stdin")
    mode.add_argument("--inbox", action="store_true", help="доставить проверенные редакции перед разбором входящих")
    parser.add_argument("--task", action="append", default=[], metavar="ID", help="сохранить проверенную правку карточки")
    parser.add_argument("--pair", type=Path, help="путь к доверенному локальному оператору обмена")
    args = parser.parse_args()
    if args.task and not args.sync:
        parser.error("--task применяется с --sync")
    if args.pair and not (args.inbox or args.task or args.create_task):
        parser.error("--pair требует операции с карточками")
    try:
        if args.inbox:
            sys.exit(deliver(args.pair, True))
        draft = sys.stdin.read() if args.review_task or args.create_task is not None else None
        with queue_lock():
            result = synchronize(args.check, draft, args.create_task, args.task)
        if not result and (args.create_task or args.task):
            result = deliver(args.pair, False)
        sys.exit(result)
    except (OSError, ValueError) as error:
        sys.exit(f"REQ01 — {error}")
