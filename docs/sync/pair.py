"""Проверка и перенос согласованных материалов между двумя локальными проектами."""

import argparse
import difflib
import hashlib
import json
import re
import runpy
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import unquote

PROVIDER = Path(__file__).resolve().parents[2]
CONSUMER = PROVIDER.parent / "eidolon"
STATE = PROVIDER / "docs/sync/state.json"
SECTIONS = ("requirements", "protocol", "sources")
REQUIREMENTS = ("requirements/infrastructure/README.md", "requirements/integration/README.md")
SOURCES = ("sources/01-bots.md", "sources/02-resources.md", "sources/03-projects.md")
RULE = "requirements/project/README.md"
BOUNDARY = "**Граница ответственности Eidolon.**"
PRIVATE = re.compile(
    r"ghostline|инжект|инъекци\w*\s+dll|внедр\w*\s+(?:dll|в\s+(?:процесс|(?:игровой\s+)?клиент))"
    r"|модификаци\w*\s+(?:dll|игрового клиента)|взлом|обход\w*\s+(?:античита|защиты)"
    r"|dll[-_ ]?inject|inject(?:ion)?[-_ ]?dll|engine\.dll|CreateRemoteThread|WriteProcessMemory"
    r"|перехват\w*\s+(?:трафика|пакетов)|SetWindowsHookEx|l2phx|packet[-_ ]?hack",
    re.IGNORECASE,
)
CARD = re.compile(r"^(?:# |Автор: |Получатель: |Статус: |Версия: |План Eidolon: |\[|## .+$)", re.M)
HEADING = re.compile(r"^#{2,3} .+$", re.M)
SOURCE_HEADING = re.compile(r"^## .+$", re.M)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(state):
    return (json.dumps(state, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def stamp(text):
    return f"{len(text)}:{digest(text.encode())}"


def public(text, name):
    if PRIVATE.search(unquote(text)):
        raise ValueError(f"{name}: EID-ARCH-10, выделите публичную формулировку")
    return text


def sections(text, pattern):
    """Сохраняем исходную разметку и порядок, включая локальное вступление."""
    result = {}
    start = 0
    key = ""
    for match in pattern.finditer(text):
        result[key] = text[start:match.start()]
        key = match[0]
        if key in result:
            raise ValueError(f"Повтор секции {key}")
        start = match.start()
    result[key] = text[start:]
    return result


def roles(text, consumer):
    header, separator, body = text.partition("\n## ")
    source, target = ("Ghostline", "Сервис IG") if consumer else ("Сервис IG", "Ghostline")
    return re.sub(rf"^(Автор|Получатель): {source}$", rf"\1: {target}", header, flags=re.M) + separator + body


def merge(key, left, right, previous):
    """У разных местных редакций можно перенести дополнение без замены прежнего текста."""
    if previous is not None and (left is None or right is None):
        raise ValueError(f"{key}: отсутствует ранее согласованный материал")
    if left == right:
        return left, right
    if previous is None:
        if left is not None and right is not None:
            raise ValueError(f"{key}: разные новые записи")
        value = left if left is not None else public(right, key)
        return value, value

    changed = [stamp(left) != previous[0], stamp(right) != previous[1]]
    if not any(changed):
        return left, right
    if all(changed):
        raise ValueError(f"{key}: конфликт двух правок")
    sender = int(changed[1])
    incoming, existing = (right, left) if sender else (left, right)
    if previous[0] != previous[1] and not key.endswith("#Версия: "):
        size = int(previous[sender].split(":")[0])
        if stamp(incoming[:size]) != previous[sender]:
            raise ValueError(f"{key}: разные местные редакции, согласуйте общий текст или добавьте абзац")
        incoming = existing + incoming[size:]
    if sender:
        return public(incoming, key), right
    return left, incoming


class Pair:
    def __init__(self, documents, baseline, reconciled=()):
        self.documents = documents
        self.baseline = baseline
        self.result = {}
        self.reconciled = {key.rstrip() for key in reconciled}

    def record(self, key, values):
        self.result[key] = [stamp(value) for value in values]

    def transfer(self, key, values):
        previous = self.baseline.get(key)
        if key.rstrip() in self.reconciled:
            if not previous or previous[0] == previous[1] or None in values:
                raise ValueError(f"{key}: нет двух местных редакций для сверки")
            if any(stamp(value) == old for value, old in zip(values, previous)):
                raise ValueError(f"{key}: сначала согласуйте изменения в обоих проектах")
            public(values[0], key)
            self.reconciled.remove(key.rstrip())
            self.record(key, values)
            return values
        merged = merge(key, *values, previous)
        self.record(key, merged)
        return merged

    def files(self, name):
        return [tree.get(name) for tree in self.documents]

    def store(self, name, versions):
        for tree, text in zip(self.documents, versions):
            tree[name] = text

    def cards(self, name, validate=None, approvals=None):
        versions = self.files(name)
        if None in versions and any(key.startswith(name + "#") for key in self.baseline):
            raise ValueError(f"{name}: пропала карточка")
        if None in versions:
            sender = 1 if versions[0] is None else 0
            if name.startswith("exchange/TASK-GL-") != (sender == 1):
                raise ValueError(f"{name}: новую карточку создаёт только автор")
        bodies = []
        for text in versions:
            head, separator, rest = roles(text or "", True).partition("\n## ")
            body = sections(head + ("\n" if separator else ""), CARD)
            if separator:
                details = sections("## " + rest, re.compile(r"^## .+$", re.M))
                details.pop("")
                body.update(details)
            bodies.append(body)
        for field in dict.fromkeys([*bodies[0], *bodies[1]]):
            values = [body.get(field) for body in bodies]
            if field == "" and not any(values):
                continue
            if None in values and None not in versions:
                raise ValueError(f"{name}: согласуйте структуру раздела {field}")
            key = name + "#" + field
            if approvals is not None:
                previous = self.baseline.get(key, (None, None))
                for side, value in enumerate(values):
                    if value is not None and stamp(value) != previous[side] and name not in approvals[side]:
                        raise ValueError(f"{name}: редакция не подтверждена отправителем, проверьте --sync --task")
            merged = self.transfer(key, values)
            if validate:
                for old, new in zip(values, merged):
                    if old == new:
                        continue
                    # При дополнении разных редакций переносится только новый абзац.
                    if old and new.startswith(old) and old.endswith("\n"):
                        validate(public(new[len(old):], name))
                    else:
                        validate(public(new, name))
            for body, text in zip(bodies, merged):
                body[field] = text
        self.store(name, [roles("".join(body.values()), i == 0) for i, body in enumerate(bodies)])

    def article(self, name, pattern):
        bodies = [sections(text, pattern) for text in self.files(name)]
        for field in dict.fromkeys([*bodies[0], *bodies[1]]):
            key = name + "#" + field
            if pattern is SOURCE_HEADING:
                if key not in self.baseline:
                    continue
            elif not field.startswith(("### REQUIREMENT-INFRA-", "### REQUIREMENT-INT-")):
                continue
            values = [body[field].rstrip("\n") if field in body else None for body in bodies]
            merged = self.transfer(key, values)
            for body, text in zip(bodies, merged):
                if field not in body:
                    # Новый ID помещается после ближайшего общего предшественника.
                    original = bodies[1] if body is bodies[0] else bodies[0]
                    before = list(original)[:list(original).index(field)]
                    previous = next((item for item in reversed(before) if item in body), None)
                    if not previous or not previous.startswith("### REQUIREMENT-"):
                        raise ValueError(f"{field}: добавьте заголовок в нужную группу с обеих сторон")
                    body[previous] = body[previous].rstrip("\n") + "\n\n"
                    tail = list(body)[list(body).index(previous) + 1:]
                    rest = {item: body.pop(item) for item in tail}
                    body[field] = text.rstrip("\n") + ("\n\n" if rest else "\n")
                    body.update(rest)
                else:
                    original = body[field]
                    body[field] = text + original[len(original.rstrip("\n")):]
        self.store(name, ["".join(body.values()) for body in bodies])

    def rule(self):
        parts = []
        for body in self.files(RULE):
            if body.count(BOUNDARY) != 1:
                raise ValueError("Не найдена единственная граница Eidolon")
            start = body.index(BOUNDARY)
            end = re.search(r"^#{1,3} ", body[start:], re.M)
            parts.append(body[start:start + end.start() if end else None].rstrip())
        key = "EID-ARCH-10"
        if parts[0] != parts[1]:
            if key not in self.baseline or stamp(parts[1]) != self.baseline[key][1]:
                raise ValueError("EID-ARCH-10: исправляйте определение в Eidolon, проверьте памятку")
            provider = self.documents[1]
            provider[RULE] = provider[RULE].replace(parts[1], parts[0])
        self.record(key, [parts[0], parts[0]])

    def reconcile(self, validate_task=None, approvals=None):
        exchange_only = validate_task is not None
        self.result.update({
            key: value for key, value in self.baseline.items()
            if key.startswith("exchange/") != exchange_only
        })
        if exchange_only:
            for name in sorted(self.documents[0].keys() | self.documents[1].keys()):
                if name.startswith("exchange/") and name not in {"exchange/INDEX.md", "exchange/README.md"}:
                    self.cards(name, validate_task, approvals)
        else:
            self.articles()
        if self.reconciled:
            raise ValueError(f"Неизвестный ключ сверки {min(self.reconciled)}")
        missing = self.baseline.keys() - self.result.keys()
        if missing:
            raise ValueError(f"Отсутствует общий материал {min(missing)}")
        return self.result

    def release_rules(self):
        name = "requirements/infrastructure/release.md"
        versions = self.files(name)
        if not all(versions):
            raise ValueError(f"{name}: отсутствует общий документ выпуска")
        self.store(name, self.transfer(name, versions))

    def articles(self):
        self.rule()
        self.release_rules()
        for name in REQUIREMENTS:
            self.article(name, HEADING)
        for name in SOURCES:
            self.article(name, SOURCE_HEADING)
        for name in sorted(self.documents[0].keys() | self.documents[1].keys()):
            if name.startswith(("protocol/client-reference/", "protocol/research/")) and name in self.baseline:
                self.store(name, self.transfer(name, self.files(name)))


def modules(root, exchange_only=False):
    if root.is_symlink() or not (root / ".git").exists():
        raise ValueError(f"Недоступна рабочая копия {root}")
    result = {}
    sections_to_load = ("requirements",) if exchange_only else SECTIONS
    for section in sections_to_load:
        script = root / "docs" / section / "sync.py"
        if script.resolve() != script:
            raise ValueError(f"Недопустимая ссылка {script}")
        result[section] = runpy.run_path(str(script))
    return result


def snapshot(root, scripts):
    docs = root / "docs"
    requirements = scripts["requirements"]
    exchange_only = "protocol" not in scripts
    files = requirements["read_documents"](docs, exchange_only=exchange_only)
    requirements["task_index"](files)
    if exchange_only:
        return files
    for section, reader in (("sources", "read_section"), ("protocol", "read_tree")):
        for name, data in scripts[section][reader](docs / section).items():
            files[f"{section}/{name}"] = data
    return files


def editable(files):
    return {name: data.decode() for name, data in files.items() if name.endswith((".md", ".tsv"))}


def derived(root, scripts, files, pending):
    docs = root / "docs"
    inputs = {name: pending.get(docs / name, data) for name, data in files.items()}
    inputs.update({path.relative_to(docs).as_posix(): data for path, data in pending.items()})
    local = {name: data for name, data in inputs.items() if name.startswith(("requirements/", "exchange/"))}
    exchange_only = "protocol" not in scripts
    updates, _ = scripts["requirements"]["prepare"](local, exchange_only=exchange_only)
    pending.update(updates)
    if exchange_only:
        return
    protocol = scripts["protocol"]
    pages = {name[9:]: data for name, data in inputs.items() if name.startswith("protocol/")}
    for name, data in protocol["reconcile"](pages, protocol["project_views"]()).items():
        if pages.get(name) != data:
            pending[docs / "protocol" / name] = data
    indexes, _ = scripts["sources"]["prepare"](root, pending)
    pending.update(indexes)


def include_shared(documents, baseline, names):
    """Новые страницы и подборки подключаются явно после сверки обеих редакций."""
    for name in names:
        if name in baseline:
            continue
        if name.startswith(("protocol/client-reference/", "protocol/research/")) and name.endswith((".md", ".tsv")):
            values = [tree.get(name) for tree in documents]
        elif any(name.startswith(path + "### ") for path in SOURCES):
            path, field = name.split("#", 1)
            values = [sections(tree[path], SOURCE_HEADING).get(field, "").rstrip("\n") for tree in documents]
        else:
            raise ValueError(f"{name}: недопустимая область обмена")
        if not values[0] or values[0] != values[1]:
            raise ValueError(f"{name}: для подключения нужны одинаковые исходники в обоих проектах")
        public(name, name)
        public(values[0], name)
        baseline[name] = [stamp(value) for value in values]


def approved_cards(files):
    hashes = json.loads(files["requirements/checksums.json"])
    if not isinstance(hashes, dict):
        raise ValueError("Повреждены контрольные суммы очереди")
    approved = set()
    for key, expected in hashes.items():
        if not key.startswith("outbox/"):
            continue
        name = f"exchange/{key.removeprefix('outbox/')}.md"
        if name not in files or digest(files[name]) != expected:
            raise ValueError(f"{name}: редакция изменилась после проверки отправителем")
        approved.add(name)
    return approved


def plan(projects, include=(), reconciled=(), automatic=False):
    if STATE.resolve() != STATE:
        raise ValueError("Недопустимая ссылка на состояние обмена")
    state = STATE.read_bytes()
    baseline = json.loads(state)
    if not isinstance(baseline, dict) or "EID-ARCH-10" not in baseline or any(
        not isinstance(pair, list) or len(pair) != 2 or
        any(not isinstance(item, str) or not re.fullmatch(r"\d+:[a-f0-9]{64}", item) for item in pair)
        for pair in baseline.values()
    ):
        raise ValueError("Повреждено состояние обмена")

    originals = [snapshot(root, scripts) for root, scripts in projects]
    documents = [editable(files) for files in originals]
    for name, text in documents[0].items():
        public(name, name)
        public(text, name)
    include_shared(documents, baseline, include)
    validator = None
    if "protocol" not in projects[1][1]:
        validator = projects[1][1]["requirements"]["validate_public_task"]
    approvals = [approved_cards(files) for files in originals] if automatic else None
    updated = encode(Pair(documents, baseline, reconciled).reconcile(validator, approvals))
    changes = {}
    transfers = set()
    for (root, scripts), files, edits in zip(projects, originals, documents):
        pending = {
            root / "docs" / name: text.encode()
            for name, text in edits.items() if files.get(name) != text.encode()
        }
        transfers.update(pending)
        derived(root, scripts, files, pending)
        for path, data in pending.items():
            name = path.relative_to(root / "docs").as_posix()
            if path.resolve() != path:
                raise ValueError(f"Недопустимый путь {path}")
            if root == CONSUMER and path.suffix in {".md", ".tsv"}:
                public(data.decode(), name)
            changes[path] = files.get(name), data
    if state != updated:
        changes[STATE] = state, updated
    return changes, transfers


def review_token(changes):
    return digest(encode({
        str(path.relative_to(PROVIDER.parent)): [None if old is None else digest(old), digest(new)]
        for path, (old, new) in changes.items()
    }))


def replace(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(data)
        except OSError:
            handle.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        temporary.chmod(path.stat().st_mode & 0o777 if path.exists() else 0o644)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def apply(changes, transfers, reviewed):
    if (transfers or reviewed is not None) and reviewed != review_token(changes):
        raise ValueError("Для переноса нужен актуальный TOKEN из --check")
    written = []
    try:
        for path, (old, new) in changes.items():
            if path.resolve() != path or (path.read_bytes() if path.exists() else None) != old:
                raise ValueError(f"Изменён файл {path}, повторите проверку")
            replace(path, new)
            written.append(path)
    except (OSError, ValueError):
        for path in reversed(written):
            old, new = changes[path]
            if path.resolve() == path and path.read_bytes() == new:
                if old is None:
                    path.unlink()
                else:
                    replace(path, old)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--sync", action="store_true")
    mode.add_argument("--auto", action="store_true", help="доставить только проверенные отправителями редакции")
    parser.add_argument("--exchange", action="store_true", help="передать только публичные карточки")
    parser.add_argument("--reviewed", metavar="TOKEN")
    parser.add_argument("--include", action="append", default=[], metavar="KEY")
    parser.add_argument("--reconciled", action="append", default=[], metavar="KEY")
    args = parser.parse_args()
    if args.auto and (not args.exchange or args.reviewed is not None or args.reconciled):
        parser.error("--auto допускается только для --exchange без ручной сверки")
    if args.exchange and args.include:
        parser.error("--include применим только к справочникам")
    if args.check and args.reviewed:
        parser.error("--reviewed применяется только с --sync")
    with ExitStack() as locks:
        projects = [(root, modules(root, args.exchange)) for root in (CONSUMER, PROVIDER)]
        for _, scripts in projects:
            locks.enter_context(scripts["requirements"]["queue_lock"]())
        changes, transfers = plan(projects, args.include, args.reconciled, automatic=args.auto)
        print(f"Переносов: {len(transfers)}, всего файлов к обновлению: {len(changes)}")
        if args.auto:
            # Проверенная редакция привязана к SHA-256 у отправителя. Перед
            # записью повторно сверяем источники, включая неизменяемые файлы.
            if changes:
                if plan(projects, automatic=True) != (changes, transfers):
                    raise ValueError("Очередь изменилась во время передачи")
                apply(changes, transfers, review_token(changes))
                if plan(projects, automatic=True)[0]:
                    raise ValueError("После передачи очередь изменилась, повторите сверку")
            for path in sorted(transfers):
                print(f"{path.stem}: доставлена в {path.parents[2].name}")
            print("Очереди согласованы")
            return 0
        if args.check:
            for key in args.reconciled:
                print(f"Местные редакции после ручной сверки: {key}")
            for path, (old, new) in changes.items():
                name = str(path.relative_to(PROVIDER.parent))
                if path in transfers:
                    if args.exchange:
                        print(name)
                        before = (old or b"").decode().splitlines()
                        after = new.decode().splitlines()
                        diff = difflib.SequenceMatcher(a=before, b=after, autojunk=False)
                        for action, start, end, first, last in diff.get_opcodes():
                            if action == "equal":
                                continue
                            print(f"Строка {start + 1}, заменено строк: {end - start}")
                            for line in after[first:last]:
                                print("+", line)
                        continue
                    print("".join(difflib.unified_diff(
                        (old or b"").decode().splitlines(True), new.decode().splitlines(True), name, name
                    )))
                else:
                    print(name)
            if changes:
                print(f"TOKEN={review_token(changes)}")
            return int(bool(changes))
        if changes:
            apply(changes, transfers or args.include or args.reconciled, args.reviewed)
        return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        print(f"PAIR01: {error}", file=sys.stderr)
        sys.exit(2)
