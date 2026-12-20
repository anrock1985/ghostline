"""Проверка обмена на изолированных документах без записи в проекты."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pair


class PairTests(unittest.TestCase):
    def test_merge_both_directions_and_conflict(self):
        old = [pair.stamp("А")] * 2
        self.assertEqual(pair.merge("id", "А", "Б", old), ("Б", "Б"))
        self.assertEqual(pair.merge("id", "Б", "А", old), ("Б", "Б"))
        self.assertEqual(pair.merge("id", "Б", "Б", old), ("Б", "Б"))
        with self.assertRaisesRegex(ValueError, "конфликт"):
            pair.merge("id", "Б", "В", old)
        with self.assertRaises(ValueError):
            pair.merge("id", "А", None, old)

    def test_different_local_versions(self):
        old = [pair.stamp("итог"), pair.stamp("Ghostline")]
        self.assertEqual(pair.merge("id", "итог", "Ghostline + ответ", old), ("итог + ответ", "Ghostline + ответ"))
        with self.assertRaisesRegex(ValueError, "местные редакции"):
            pair.merge("id", "замена", "Ghostline", old)

    def test_manual_reconciliation_is_limited_to_existing_differences(self):
        key = "exchange/TASK-EID-0001.md#Версия: "
        old = {key: [pair.stamp("API IG 1"), pair.stamp("Ghostline 1")]}
        versions = ["API IG 2", "Ghostline 2"]
        reviewed = pair.Pair([], old, [key.rstrip()])
        self.assertEqual(reviewed.transfer(key, versions), versions)
        self.assertFalse(reviewed.reconciled)
        with self.assertRaises(ValueError):
            pair.Pair([], old, [key]).transfer(key, ["API IG 1", "Ghostline 2"])
        with self.assertRaises(ValueError):
            pair.Pair([], old, [key]).transfer(key, ["Ghostline 2", "Ghostline 2"])
        with self.assertRaises(ValueError):
            pair.Pair([], {key: [pair.stamp("1")] * 2}, [key]).transfer(key, versions)

    def test_private_material(self):
        for text in ("GhostLine", "https://example.org/%67hostline", "engine.dll"):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "EID-ARCH-10"):
                pair.merge("id", None, text, None)

    def test_card_roundtrip(self):
        name = "exchange/TASK-EID-0001.md"
        text = "# Тема\n\nАвтор: Eidolon\n\nПолучатель: Сервис IG\n\n## Запрос\n\nВопрос\n\n## Ответ\n\nЖдём\n"
        trees = [{name: text}, {}]
        first = pair.Pair(trees, {})
        first.cards(name)
        self.assertIn("Получатель: Ghostline", trees[1][name])
        trees[1][name] = trees[1][name].replace("Ждём", "Готово")
        trees[0][name] = text.replace("Вопрос", "Уточнение")
        second = pair.Pair(trees, first.result)
        second.cards(name)
        self.assertEqual(trees[0][name], text.replace("Ждём", "Готово").replace("Вопрос", "Уточнение"))
        self.assertIn("Уточнение", trees[1][name])
        third = pair.Pair(trees, second.result)
        third.cards(name)
        self.assertEqual(third.result, second.result)
        del trees[0][name]
        with self.assertRaises(ValueError):
            third.cards(name)

    def test_boundary_owner(self):
        rule = pair.BOUNDARY + " Текст"
        trees = [{pair.RULE: rule}, {pair.RULE: rule}]
        first = pair.Pair(trees, {})
        first.rule()
        trees[0][pair.RULE] += " 2"
        second = pair.Pair(trees, first.result)
        second.rule()
        self.assertEqual(trees[0], trees[1])
        trees[1][pair.RULE] += " 3"
        with self.assertRaises(ValueError):
            pair.Pair(trees, second.result).rule()

    def test_insert_requirement(self):
        name = pair.REQUIREMENTS[0]
        old = "### REQUIREMENT-INFRA-DOC-01\n\nУсловие\n"
        new = old + "\n### REQUIREMENT-INFRA-DOC-02\n\nНовое\n"
        trees = [{name: new}, {name: old}]
        first = pair.Pair(trees, {})
        first.article(name, pair.HEADING)
        self.assertEqual(trees[1][name], new)
        second = pair.Pair(trees, first.result)
        second.article(name, pair.HEADING)
        self.assertEqual(second.result, first.result)

    def test_release_rules_are_shared_as_one_document(self):
        name = "requirements/infrastructure/release.md"
        original = "# Выпуск\n\n### REQUIREMENT-INFRA-RELEASE-01\n\nПравило\n"
        trees = [{name: original}, {name: original}]
        baseline = pair.Pair(trees, {})
        baseline.release_rules()

        changed = original.replace("# Выпуск", "# Общий выпуск")
        trees[1][name] = changed
        update = pair.Pair(trees, baseline.result)
        update.release_rules()
        self.assertEqual(trees[0][name], changed)

        trees[0][name] += "Новое условие\n"
        repeat = pair.Pair(trees, update.result)
        repeat.release_rules()
        self.assertEqual(trees[1][name], trees[0][name])

        trees[0][name] += "А"
        trees[1][name] += "Б"
        with self.assertRaisesRegex(ValueError, "конфликт"):
            pair.Pair(trees, repeat.result).release_rules()

        del trees[0][name]
        with self.assertRaisesRegex(ValueError, "отсутствует"):
            pair.Pair(trees, repeat.result).release_rules()

    def test_opt_in_only(self):
        name = pair.SOURCES[0]
        key = name + "### Общие"
        trees = [{name: "## Общие\nТекст\n## Локальные\nА"}, {name: "## Общие\nТекст\n## Локальные\nБ"}]
        shared = {}
        pair.include_shared(trees, shared, [key])
        trees[1][name] = trees[1][name].replace("Текст", "Правка")
        pair.Pair(trees, shared).article(name, pair.SOURCE_HEADING)
        self.assertEqual(trees[0][name], "## Общие\nПравка\n## Локальные\nА")
        for value in (name + "### Локальные", "protocol/sync.py"):
            with self.assertRaises(ValueError):
                pair.include_shared(trees, shared, [value])

    def test_stale_review_and_rollback(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            first = root / "one"
            second = root / "two"
            changes = {first: (None, b"one"), second: (None, b"two")}
            with patch.object(pair, "PROVIDER", root):
                token = pair.review_token(changes)
                with self.assertRaises(ValueError):
                    pair.apply(changes, {first}, None)
                with self.assertRaises(ValueError):
                    pair.apply({first: (None, b"new")}, {first}, token)
                self.assertFalse(first.exists())
                second.write_bytes(b"manual")
                with self.assertRaises(ValueError):
                    pair.apply(changes, {first}, token)
                self.assertFalse(first.exists())
                self.assertEqual(second.read_bytes(), b"manual")


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        base = Path(workspace.name).resolve()
        self.consumer = base / "eidolon"
        self.provider = base / "ghostline"
        self.script = self.provider / "docs/sync/pair.py"
        self.script.parent.mkdir(parents=True)
        shutil.copyfile(pair.__file__, self.script)
        self.state = self.script.with_name("state.json")
        self.rule = [pair.stamp("Ранее согласованный текст")] * 2
        self.state.write_bytes(pair.encode({"EID-ARCH-10": self.rule}))
        for project, original in ((self.consumer, pair.CONSUMER), (self.provider, pair.PROVIDER)):
            (project / ".git").mkdir(parents=True)
            (project / "docs/exchange").mkdir(parents=True)
            (project / "docs/exchange/README.md").write_bytes(b"# Exchange\n")
            requirements = project / "docs/requirements"
            requirements.mkdir()
            shutil.copyfile(original / "docs/requirements/sync.py", requirements / "sync.py")
            (requirements / "checksums.json").write_bytes(pair.encode({"other.md": "untouched"}))
            local = "EID" if project == self.consumer else "GL"
            for folder, prefix in (("project", local), ("integration", "INT"), ("infrastructure", "INFRA")):
                directory = requirements / folder
                directory.mkdir()
                (directory / "README.md").write_text(f"### REQUIREMENT-{prefix}-CHECK-01\n", encoding="utf-8")

    def local(self, root, *args, draft=None, expected=0):
        result = subprocess.run(
            [sys.executable, "-B", "docs/requirements/sync.py", *args],
            cwd=root, input=draft, text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(result.returncode, expected, result.stderr + result.stdout)
        return result.stdout + result.stderr

    def test_auto_from_registration_through_return_and_acceptance(self):
        for author, recipient, key in (
            (self.consumer, self.provider, "TASK-EID-0001"),
            (self.provider, self.consumer, "TASK-GL-0001"),
        ):
            path = self.card(author, key, f"Вопрос {key}")
            draft = path.read_text(encoding="utf-8").replace(key, "NEW", 1)
            path.unlink()
            review = self.local(author, "--review-task", draft=draft)
            token = review.split("review=")[-1].strip()
            self.local(author, "--create-task", token, "--pair", str(self.script), draft=draft)
            other = recipient / "docs/exchange" / path.name
            self.assertTrue(other.is_file())
            for source, target, state in (
                (other, path, "В работе"), (other, path, "На проверке"),
                (path, other, "В работе"), (other, path, "На проверке"), (path, other, "Закрыта"),
            ):
                body = source.read_text(encoding="utf-8")
                old = next(line for line in body.splitlines() if line.startswith("Статус:"))
                body = body.replace(old, f"Статус: {state}")
                if state == "На проверке" and "Ответ получателя." not in body:
                    body = body.replace("Ожидается.", "Ответ получателя.", 1).replace("Ожидаются.", "- Проверить.")
                if state == "Закрыта":
                    body = body.replace("Ожидается.", "Подтверждено.")
                source.write_text(body, encoding="utf-8")
                self.local(source.parents[2], "--sync", "--task", key, "--pair", str(self.script))
                self.assertIn(f"Статус: {state}", target.read_text(encoding="utf-8"))
            self.local(author, "--check")
            self.local(recipient, "--check")
            self.invoke("--check")

    def test_inbox_rejects_duplicate_from_other_queue_without_partial_delivery(self):
        key = "TASK-EID-0001"
        out = self.card(self.consumer, key, "Один вопрос")
        self.local(self.consumer, "--sync", "--task", key)
        other = self.card(self.provider, "TASK-GL-0001", "Один вопрос")
        body = other.read_text(encoding="utf-8").replace("Проверка TASK-GL-0001", f"Проверка {key}")
        other.write_text(body, encoding="utf-8")
        before = self.state.read_bytes()
        conflict = self.local(self.provider, "--sync", "--task", "TASK-GL-0001", expected=2)
        self.assertIn("совпадают тема", conflict)
        self.assertEqual(self.state.read_bytes(), before)
        self.assertFalse((out.parent / other.name).exists())
        self.assertFalse((other.parent / out.name).exists())

    def test_inbox_retries_offline_and_ignores_general_sync(self):
        key = "TASK-EID-0001"
        path = self.card(self.consumer, key, "Запрос")
        target = self.provider / "docs/exchange" / path.name
        self.local(self.consumer, "--sync")
        self.local(self.provider, "--inbox", expected=2)
        self.assertFalse(target.exists())
        self.assertIn("ожидает", self.local(self.consumer, "--sync", "--task", key))
        self.local(self.consumer, "--sync")
        self.local(self.consumer, "--check")
        self.assertFalse(target.exists())
        body = path.read_bytes()
        path.write_bytes(body + b"\n")
        self.assertIn("изменилась", self.local(self.provider, "--inbox", expected=2))
        self.assertFalse(target.exists())
        path.write_bytes(body)
        self.local(self.provider, "--inbox")
        self.assertTrue(target.exists())
        before = self.state.read_bytes()
        self.local(self.provider, "--inbox")
        self.assertEqual(self.state.read_bytes(), before)
        self.invoke("--check")

    def test_auto_refuses_conflicts_and_private_details(self):
        key = "TASK-EID-0001"
        path = self.card(self.consumer, key, "Вопрос")
        self.deliver()
        other = self.provider / "docs/exchange" / path.name
        before = self.state.read_bytes()
        original = path.read_text(encoding="utf-8")
        path.write_text(original.replace("Вопрос", "См. src/private.rs"), encoding="utf-8")
        self.local(self.consumer, "--sync", "--task", key, "--pair", str(self.script), expected=2)
        self.assertNotIn("private.rs", other.read_text(encoding="utf-8"))
        path.write_text(original.replace("Вопрос", "Правка автора"), encoding="utf-8")
        self.local(self.consumer, "--sync", "--task", key)
        reply = other.read_text(encoding="utf-8").replace("Вопрос", "Встречная правка")
        other.write_text(reply, encoding="utf-8")
        result = self.local(self.provider, "--sync", "--task", key, expected=2)
        self.assertIn("конфликт", result)
        self.assertEqual(self.state.read_bytes(), before)
        self.assertEqual(other.read_text(encoding="utf-8"), reply)
        self.assertIn("Правка автора", path.read_text(encoding="utf-8"))

    def invoke(self, *args, expected=0):
        result = subprocess.run(
            [sys.executable, "-B", str(self.script), "--exchange", *args],
            text=True,
            capture_output=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, expected, result.stderr + result.stdout)
        return result.stdout

    def card(self, project, name, request):
        author, recipient = ("Eidolon", "Сервис IG") if project == self.consumer else ("Ghostline", "Eidolon")
        text = (
            f"# {name} — Проверка {name}\n\nАвтор: {author}\n\nПолучатель: {recipient}\n\n"
            f"Статус: Новая\n\nВерсия: 1\n\n## Запрос\n\n{request}\n\n"
            "## Критерий закрытия\n\nОтвет\n\n## Ответ получателя\n\nОжидается.\n\n"
            "## Действия автора\n\nОжидаются.\n\n## Проверка автора\n\nОжидается.\n"
        )
        path = project / f"docs/exchange/{name}.md"
        path.write_text(text, encoding="utf-8")
        return path

    def deliver(self):
        preview = self.invoke("--check", expected=1)
        token = preview.split("TOKEN=")[-1].strip()
        self.invoke("--sync", "--reviewed", token)
        self.invoke("--check")

    def test_general_sync_leaves_queue_pending(self):
        name = "exchange/TASK-EID-0001.md"
        trees = [{name: "Новый запрос"}, {}]
        saved = {name + "## ": [pair.stamp("Ранее")] * 2}
        with patch.object(pair.Pair, "articles"):
            self.assertEqual(pair.Pair(trees, saved).reconcile(), saved)
        self.assertNotIn(name, trees[1])

    def test_private_context_is_not_in_preview(self):
        path = self.card(self.consumer, "TASK-EID-0001", "Как проверить подтверждение?")
        self.deliver()
        answer = self.provider / "docs/exchange/TASK-EID-0001.md"
        before = answer.read_text(encoding="utf-8")
        state = json.loads(self.state.read_bytes())
        key = "exchange/TASK-EID-0001.md### Ответ получателя"
        local = "## Ответ получателя\n\nСм. src/private.rs\n\n"
        state[key][1] = pair.stamp(local)
        self.state.write_bytes(pair.encode(state))
        reply = before.replace("## Ответ получателя\n\nОжидается.\n\n", local + "Общий ответ.\n\n")
        answer.write_text(reply, encoding="utf-8")
        preview = self.invoke("--check", expected=1)
        self.assertNotIn("private.rs", preview)
        self.assertIn("Общий ответ.", preview)
        self.deliver()
        self.assertNotIn("private.rs", path.read_text(encoding="utf-8"))
        self.assertIn("Общий ответ.", path.read_text(encoding="utf-8"))

    def test_isolated_roundtrip(self):
        first = self.card(self.consumer, "TASK-EID-0001", "Как проверить подтверждение?")
        self.card(self.provider, "TASK-GL-0001", "Какая версия контракта нужна?")
        self.deliver()
        incoming = self.consumer / "docs/exchange/TASK-GL-0001.md"
        self.assertIn("Автор: Сервис IG", incoming.read_text(encoding="utf-8"))
        self.assertNotIn("Ghostline", incoming.read_text(encoding="utf-8"))
        response = self.provider / "docs/exchange/TASK-EID-0001.md"
        content = response.read_text(encoding="utf-8").replace("Ожидается.", "Дождаться события.", 1)
        response.write_text(content, encoding="utf-8")
        self.deliver()
        self.assertIn("Дождаться события.", first.read_text(encoding="utf-8"))
        self.assertEqual(json.loads(self.state.read_bytes())["EID-ARCH-10"], self.rule)
        for project in (self.consumer, self.provider):
            hashes = json.loads((project / "docs/requirements/checksums.json").read_bytes())
            self.assertEqual(hashes["other.md"], "untouched")
            self.assertIn("exchange/INDEX.md", hashes)
            self.assertFalse((project / "docs/protocol").exists())

    def test_private_detail_blocks_both_directions(self):
        for project, key in ((self.consumer, "TASK-EID-0001"), (self.provider, "TASK-GL-0001")):
            with self.subTest(key=key):
                path = self.card(project, key, "См. src/private.rs")
                before = self.state.read_bytes()
                self.invoke("--check", expected=2)
                self.invoke("--sync", expected=2)
                self.assertEqual(self.state.read_bytes(), before)
                self.assertEqual(len(list(project.parent.glob("*/docs/exchange/TASK-*.md"))), 1)
                path.unlink()


if __name__ == "__main__":
    unittest.main()
