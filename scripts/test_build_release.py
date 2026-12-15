import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import build_release


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def pe(machine):
    return b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + b"PE\0\0" + machine


class ReleaseDirectoryTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.builds = self.root / "builds"
        self.builds.mkdir()
        self.previous = self.builds / "ghostline-1.0.9.zip"
        self.previous.touch()

    def test_cleanup_precedes_work_and_failure_leaves_no_old_release(self):
        nested = self.builds / "other" / "nested"
        nested.mkdir(parents=True)
        (nested / "data").touch()
        (self.builds / ".temporary").touch()
        with self.assertRaisesRegex(RuntimeError, "сбой"):
            with build_release.release_directory(self.root, "1.0.10") as builds:
                self.assertEqual(list(builds.iterdir()), [])
                raise RuntimeError("сбой")
        self.assertEqual(list(self.builds.iterdir()), [])
        self.assertFalse((self.root / build_release.LOCK_NAME).exists())
        with build_release.release_directory(self.root, "1.0.10") as builds:
            self.assertEqual(builds, self.builds)
        self.assertFalse((self.root / build_release.LOCK_NAME).exists())

    def test_second_build_cannot_clear_first_build(self):
        with build_release.release_directory(self.root, "1.0.10") as builds:
            active = builds / "active"
            active.touch()
            with self.assertRaisesRegex(FileExistsError, "уже занят"):
                with build_release.release_directory(self.root, "1.0.11"):
                    self.fail("Параллельная сборка получила каталог")
            self.assertTrue(active.exists())

    def test_version_is_checked_before_removal(self):
        for version in ("1.0.9", "1.0.8"):
            with self.assertRaisesRegex(FileExistsError, "той же или более новой"):
                with build_release.release_directory(self.root, version):
                    self.fail("Разрешена замена той же или более новой версии")
            self.assertTrue(self.previous.exists())
        with build_release.release_directory(self.root, "1.0.10") as builds:
            self.assertEqual(list(builds.iterdir()), [])

    def test_cleanup_does_not_follow_links(self):
        external = self.root / "input"
        external.mkdir()
        keep = external / "keep"
        keep.touch()
        try:
            (self.builds / "link").symlink_to(external, target_is_directory=True)
        except OSError as error:
            self.skipTest(f"Система не разрешила создать ссылку: {error}")
        with build_release.release_directory(self.root, "1.0.10") as builds:
            self.assertEqual(list(builds.iterdir()), [])
        self.assertTrue(keep.exists())

    def test_builds_symlink_and_file_are_rejected(self):
        external = self.root / "external"
        external.mkdir()
        keep = external / "keep"
        keep.touch()
        shutil.rmtree(self.builds)
        self.builds.symlink_to(external, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "ссылка"):
            build_release.validate_release_directory(self.root, "1.0.10")
        with self.assertRaisesRegex(ValueError, "ссылка"):
            with build_release.release_directory(self.root, "1.0.10"):
                self.fail("Разрешена очистка каталога по ссылке")
        self.assertTrue(keep.exists())
        self.assertFalse((self.root / build_release.LOCK_NAME).exists())
        self.builds.unlink()
        self.builds.touch()
        with self.assertRaisesRegex(ValueError, "обычный каталог"):
            build_release.validate_release_directory(self.root, "1.0.10")

    def test_mount_point_is_rejected(self):
        with patch.object(Path, "is_mount", return_value=True):
            with self.assertRaisesRegex(ValueError, "точка монтирования"):
                build_release.validate_release_directory(self.root, "1.0.10")


class ValidationTest(unittest.TestCase):
    def test_validate_segment(self):
        build_release.validate_segment("version", "1.2.3")
        for bad in ("", ".", "..", "1.2/3", "1.2\\3", "/abs", "C:\\abs", "1:2"):
            with self.assertRaisesRegex(ValueError, "Недопустимое значение"):
                build_release.validate_segment("version", bad)

    def test_version_from_cargo_uses_workspace_members(self):
        metadata = {
            "workspace_members": ["pkg a", "pkg b"],
            "packages": [
                {"id": "pkg a", "version": "1.2.3"},
                {"id": "pkg b", "version": "1.2.3"},
                {"id": "external", "version": "9.9.9"},
            ],
        }
        with patch.object(subprocess, "check_output", return_value=json.dumps(metadata)):
            self.assertEqual(build_release.version_from_cargo(Path(".")), "1.2.3")
        for version in ("1.2", "1.2.3+meta", "v1.2.3"):
            bad = {
                "workspace_members": ["pkg a"],
                "packages": [{"id": "pkg a", "version": version}],
            }
            with patch.object(subprocess, "check_output", return_value=json.dumps(bad)):
                with self.assertRaisesRegex(ValueError, "A.B.C"):
                    build_release.version_from_cargo(Path("."))
        mixed = {
            "workspace_members": ["pkg a", "pkg b"],
            "packages": [
                {"id": "pkg a", "version": "1.2.3"},
                {"id": "pkg b", "version": "1.2.4"},
            ],
        }
        with patch.object(subprocess, "check_output", return_value=json.dumps(mixed)):
            with self.assertRaisesRegex(ValueError, "однозначно"):
                build_release.version_from_cargo(Path("."))

    def test_git_state_detects_worktree_index_and_untracked_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "test"], cwd=repo, check=True)
            tracked = repo / "tracked.txt"
            tracked.write_text("one\n", encoding="utf-8")
            subprocess.run(["git", "add", "tracked.txt"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=repo, check=True)
            revision, dirty = build_release.git_state(repo)
            self.assertNotEqual(revision, "nogit")
            self.assertEqual(dirty, 0)
            tracked.write_text("two\n", encoding="utf-8")
            self.assertEqual(build_release.git_state(repo)[1], 1)
            subprocess.run(["git", "add", "tracked.txt"], cwd=repo, check=True)
            self.assertEqual(build_release.git_state(repo)[1], 1)
            subprocess.run(["git", "reset", "-q", "--hard", "HEAD"], cwd=repo, check=True)
            (repo / "new.txt").write_text("new\n", encoding="utf-8")
            self.assertEqual(build_release.git_state(repo)[1], 1)

    def test_pe_architecture_is_checked(self):
        build_release.check_pe_architecture(pe(build_release.PE_X86), "x86.dll", build_release.PE_X86)
        build_release.check_pe_architecture(pe(build_release.PE_X64), "x64.exe", build_release.PE_X64)
        with self.assertRaisesRegex(ValueError, "Неверная архитектура"):
            build_release.check_pe_architecture(pe(build_release.PE_X86), "x64.exe", build_release.PE_X64)
        with self.assertRaisesRegex(ValueError, "Отсутствует заголовок DOS"):
            build_release.check_pe_architecture(b"XX", "bad.exe", build_release.PE_X64)
        with self.assertRaisesRegex(ValueError, "Усечён заголовок DOS"):
            build_release.check_pe_architecture(b"MZ" + bytes(10), "short.exe", build_release.PE_X64)
        bad_signature = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + b"XX\0\0" + build_release.PE_X64
        with self.assertRaisesRegex(ValueError, "Неверная подпись PE"):
            build_release.check_pe_architecture(bad_signature, "sig.exe", build_release.PE_X64)

    def test_read_info_rejects_malformed_duplicate_and_missing_fields(self):
        valid = (
            "name=ghostline\nversion=1.2.3\ndate=2026-12-15T00:00:00Z\n"
            "git_rev=abc\ngit_dirty=0\nmanifest=SHA256SUMS.txt\n"
            "manifest_sha256=00\nfiles=README.md\n"
        ).encode("utf-8")
        self.assertEqual(build_release.read_info(valid)["version"], "1.2.3")
        for bad, message in (
            (valid + b"name=other\n", "повторяется ключ"),
            (valid.replace(b"name=ghostline\n", b"broken\n"), "Повреждена строка"),
            (valid.replace(b"version=1.2.3\n", b""), "нет поля version"),
        ):
            with self.assertRaisesRegex(ValueError, message):
                build_release.read_info(bad)


class PackReleaseTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.kit = self.root / "kit"
        self.kit.mkdir()
        for name in build_release.MANIFEST_FILES:
            if name.endswith(".exe"):
                (self.kit / name).write_bytes(pe(build_release.PE_X64))
            else:
                (self.kit / name).write_text(name, encoding="utf-8")
        self.archive = self.root / "ghostline-1.0.10.zip"

    def metadata(self, version="1.0.10"):
        return {
            "name": "ghostline",
            "purpose": "test",
            "version": version,
            "date": "2026-12-15T00:00:00Z",
            "git_rev": "abc123",
            "git_dirty": 1,
            "rust_target_adapter": "i686-pc-windows-gnu",
            "rust_target_cli": "x86_64-pc-windows-gnu",
            "rust_target_launcher": "i686-pc-windows-gnu",
            "rust_target_agent": "x86_64-pc-windows-gnu",
            "windows_target": "x64 (Intel/AMD)",
            "embedded": build_release.EMBEDDED,
        }

    def test_pack_release_composition_manifest_and_hashes(self):
        manifest_sha = build_release.pack_release(self.kit, self.archive, self.metadata())
        root = "ghostline-1.0.10"
        with zipfile.ZipFile(self.archive) as archive:
            names = archive.namelist()
            self.assertEqual(len(names), len(set(names)))
            self.assertEqual(
                sorted(names),
                sorted([f"{root}/", *(f"{root}/{name}" for name in build_release.ALL_FILES)]),
            )
            manifest = archive.read(f"{root}/SHA256SUMS.txt")
            self.assertEqual(sha256(manifest), manifest_sha)
            lines = manifest.decode("ascii").splitlines()
            self.assertEqual(len(lines), len(build_release.MANIFEST_FILES))
            recorded = {}
            for line in lines:
                digest, name = line.split("  ", 1)
                recorded[name] = digest
            self.assertEqual(set(recorded), set(build_release.MANIFEST_FILES))
            for name, digest in recorded.items():
                self.assertEqual(sha256(archive.read(f"{root}/{name}")), digest)
            info = build_release.read_info(archive.read(f"{root}/BUILD-INFO.txt"))
            self.assertEqual(info["manifest_sha256"], manifest_sha)
            self.assertEqual(
                info["manifest_files"].split(","),
                list(build_release.MANIFEST_FILES),
            )
            self.assertEqual(info["files"].split(","), list(build_release.ALL_FILES))
            self.assertEqual(info["version"], "1.0.10")
        self.assertFalse((self.kit / "extra.txt").exists())

    def test_pack_release_rejects_bad_composition_without_creating_archive(self):
        extra = self.kit / "extra.txt"
        extra.write_text("extra", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "состав"):
            build_release.pack_release(self.kit, self.archive, self.metadata())
        self.assertFalse(self.archive.exists())
        extra.unlink()
        nested = self.kit / "nested"
        nested.mkdir()
        with self.assertRaisesRegex(ValueError, "обычные файлы"):
            build_release.pack_release(self.kit, self.archive, self.metadata())
        self.assertFalse(self.archive.exists())
        nested.rmdir()
        (self.kit / "ghostline.ini").unlink()
        with self.assertRaisesRegex(ValueError, "состав"):
            build_release.pack_release(self.kit, self.archive, self.metadata())
        self.assertFalse(self.archive.exists())

    def test_pack_release_rejects_symlink_entry(self):
        external = self.root / "external.ini"
        external.write_text("external", encoding="utf-8")
        target = self.kit / "ghostline.ini"
        target.unlink()
        try:
            target.symlink_to(external)
        except OSError as error:
            self.skipTest(f"Система не разрешила создать ссылку: {error}")
        with self.assertRaisesRegex(ValueError, "обычные файлы"):
            build_release.pack_release(self.kit, self.archive, self.metadata())
        self.assertFalse(self.archive.exists())

    def test_pack_release_rejects_invalid_metadata(self):
        for change in (
            {"version": "1.0"},
            {"name": "eidolon"},
            {"date": "bad"},
            {"purpose": ""},
            {"purpose": "line\nnext"},
        ):
            metadata = self.metadata()
            metadata.update(change)
            with self.assertRaises(ValueError):
                build_release.pack_release(self.kit, self.archive, metadata)
            self.assertFalse(self.archive.exists())

    def test_write_readme(self):
        build_release.write_readme(
            self.kit, "1.2.3", "2026-12-15T01:02:03Z", "abc123", 1,
            "x86_64-pc-windows-gnu", "i686-pc-windows-gnu",
        )
        text = (self.kit / "README.md").read_text(encoding="utf-8")
        for fragment in (
            "Релиз ghostline 1.2.3",
            "2026-12-15T01:02:03Z",
            "ghostline-launcher.exe",
            "меню",
            "abc123",
            "dirty=1",
            "`x86_64-pc-windows-gnu`",
            "`i686-pc-windows-gnu`",
            "`C:\\L2CAT\\system`",
            "`\\\\.\\pipe\\ghostline-agent`",
        ):
            self.assertIn(fragment, text)


if __name__ == "__main__":
    unittest.main()
