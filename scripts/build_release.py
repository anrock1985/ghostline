"""Собирает самостоятельный Windows-релиз Ghostline в builds/ghostline-<версия>.zip."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
BUILDS = ROOT / "builds"
LOCK_NAME = ".ghostline-release.lock"

RELEASE_NAME = re.compile(r"ghostline-([0-9]+)\.([0-9]+)\.([0-9]+)\.zip")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
PE_X86 = b"\x4c\x01"
PE_X64 = b"\x64\x86"

MANIFEST = "SHA256SUMS.txt"
INFO = "BUILD-INFO.txt"
MANIFEST_FILES = tuple(sorted((
    "ghostline-agent.exe",
    "ghostline-launcher.exe",
    "INSTRUCTIONS.md",
    "error-catalog.md",
    "ghostline.ini",
    "README.md",
)))
ALL_FILES = tuple(sorted((*MANIFEST_FILES, INFO, MANIFEST)))
EMBEDDED = "ghostline_adapter_x86.dll,ghostline-loader-x86.exe,ghostline-ctl.exe,ghostline-probe.exe"

README_TEMPLATE = """# Релиз ghostline {version}

Готовый Windows-релиз для управления игровым клиентом `l2.exe`:
высокоуровневый агент для внешних приложений и ручной лаунчер для проверки.
Подробная пошаговая инструкция — в `INSTRUCTIONS.md`.

| Поле | Значение |
|---|---|
| Назначение | Управление `l2.exe` и наблюдение потока: агент по каналу, лаунчер вручную (backend `engine_packet`) |
| Причина создания | Внешний высокоуровневый интерфейс (запуск, вход, команды, мир, ошибки) и проверка снятия plaintext L2 |
| Дата подготовки | {timestamp} |
| Версия релиза | {version} |
| Состояние проверки | Не проверен на Windows: приёмочный прогон выполняет владелец релиза |

## Состав релиза

| Файл | Назначение |
|---|---|
| `ghostline-agent.exe` | **Высокоуровневый агент.** Запускает клиентов, выполняет вход/релогин, команды, отдаёт состояние мира по именованному каналу |
| `ghostline-launcher.exe` | Ручной запуск: само поднимает UAC, показывает меню, инжектирует адаптер, запускает наблюдение/расшифровку |
| `ghostline.ini` | Настройки ручного лаунчера: путь к игре (`game_path`), длительность наблюдения, кадр эхо-теста (`send_hex`); по умолчанию `C:\\L2CAT\\system` |
| `INSTRUCTIONS.md` | Подробная пошаговая инструкция |
| `error-catalog.md` | Справочник кодов `ERR-GL-*`: значение, влияние, причина и действия |
| `BUILD-INFO.txt` | Машиночитаемые сведения о сборке |
| `SHA256SUMS.txt` | Контрольные суммы файлов |

Вспомогательные компоненты (`ghostline-ctl.exe`, `ghostline-probe.exe`,
`ghostline-loader-x86.exe`, `ghostline_adapter_x86.dll`) **встроены внутрь**
`ghostline-agent.exe` и `ghostline-launcher.exe` и раскладываются в приватный
временный каталог при запуске — отдельно их класть и запускать не нужно.

## Запуск

Внешнее приложение (например, бот) запускает `ghostline-agent.exe`,
подключается к именованному каналу `\\\\.\\pipe\\ghostline-agent` и работает по
управляющему протоколу: запуск клиента, вход персонажа, релогин, команды,
снимки и события мира, ошибки. Контракт и примеры — в документации
`ghostline`.

Для ручной проверки: двойной щелчок по `ghostline-launcher.exe` (UAC
запрашивается автоматически). При необходимости лаунчер сам запускает
`l2.exe` (**с правами администратора** — требование сервера) и сразу после
появления процесса подключает адаптер — до ввода логина, без ручного Enter.
Затем — меню необязательных режимов: очистка клиента (снять хуки) и затем
стандартный запуск; режим «Расшифровать» (криптоанализ снятого дампа); режим
«Калибровка входа» (длинное окно наблюдения с паузами). Без выбора через 3
секунды выполняется стандартный запуск. Путь к игре задаётся ключом `game_path`
в `ghostline.ini`, флагом `--game <path>` или переменной `GHOSTLINE_L2_PATH`.
Эхо-тест `SendPacket` задаётся ключом `send_hex` в `ghostline.ini`. Журналы
пишутся в `logs\\`. Подробности — в `INSTRUCTIONS.md`.

## Сборка

Собрано из ревизии `{git_rev}` (dirty={git_dirty}). Адаптер — `i686-pc-windows-gnu`,
CLI и агент — `{cli_target}`, лаунчер — `{launcher_target}`.
"""


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    checksum = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def write_text(path, text):
    Path(path).write_bytes(text.encode("utf-8"))


def validate_segment(label, value):
    if (
        value in ("", ".", "..")
        or "/" in value
        or "\\" in value
        or ":" in value
        or Path(value).is_absolute()
    ):
        raise ValueError(
            f"Недопустимое значение {label}: '{value}'. "
            "Разрешён только один сегмент пути внутри builds."
        )


def validate_release_directory(root, version):
    builds = Path(root) / "builds"
    if builds.is_symlink():
        raise ValueError(f"Для сборки нужен обычный каталог: {builds} (обнаружена ссылка)")
    if builds.exists() and not builds.is_dir():
        raise ValueError(f"Для сборки нужен обычный каталог: {builds}")
    if builds.is_mount():
        raise ValueError(f"Для сборки нужен обычный каталог: {builds} (обнаружена точка монтирования)")
    if builds.is_dir():
        release_version = tuple(map(int, version.split(".")))
        for path in builds.iterdir():
            match = RELEASE_NAME.fullmatch(path.name)
            if match and path.is_file() and tuple(map(int, match.groups())) >= release_version:
                raise FileExistsError(f"Уже опубликован релиз той же или более новой версии: {path}")


@contextmanager
def release_directory(root, version):
    root = Path(root)
    builds = root / "builds"
    lock = root / LOCK_NAME
    try:
        lock.mkdir()
    except FileExistsError as error:
        raise FileExistsError(f"Каталог сборки уже занят: {lock}") from error
    try:
        validate_release_directory(root, version)
        if builds.exists():
            print(f"Очистка каталога релизов: {builds}", flush=True)
            shutil.rmtree(builds)
        builds.mkdir()
        yield builds
    finally:
        try:
            lock.rmdir()
        except FileNotFoundError:
            pass


def read_info(data, label=INFO):
    fields = {}
    for line in data.decode("utf-8").splitlines():
        key, separator, value = line.partition("=")
        if not separator or not key or key in fields:
            raise ValueError(f"Повреждена строка или повторяется ключ в {label}")
        fields[key] = value
    for key in ("name", "version", "date", "git_rev", "git_dirty", "manifest", "manifest_sha256", "files"):
        if not fields.get(key):
            raise ValueError(f"В {label} нет поля {key}")
    return fields


def version_from_cargo(root=ROOT):
    output = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"],
        cwd=root,
        text=True,
    )
    metadata = json.loads(output)
    members = set(metadata.get("workspace_members", []))
    packages = metadata.get("packages", [])
    if members:
        packages = [package for package in packages if package.get("id") in members]
    versions = {package.get("version") for package in packages}
    if len(versions) != 1:
        raise ValueError("Не удалось однозначно определить версию workspace из Cargo.toml")
    version = versions.pop()
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        raise ValueError(f"Версия в Cargo.toml должна быть в формате A.B.C, получено: '{version}'")
    validate_segment("version", version)
    return version


def git_state(root):
    rev_result = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
    )
    revision = rev_result.stdout.strip() if rev_result.returncode == 0 else ""
    if not revision:
        revision = "nogit"
    status_result = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain"],
        capture_output=True,
        text=True,
    )
    dirty = int(status_result.returncode == 0 and bool(status_result.stdout.strip()))
    return revision, dirty


def check_pe_architecture(data, name, expected):
    if data[:2] != b"MZ":
        raise ValueError(f"Отсутствует заголовок DOS в {name}")
    if len(data) < 0x40:
        raise ValueError(f"Усечён заголовок DOS в {name}")
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    if offset + 6 > len(data) or data[offset:offset + 4] != b"PE\0\0":
        raise ValueError(f"Неверная подпись PE в {name}")
    machine = data[offset + 4:offset + 6]
    if machine != expected:
        raise ValueError(
            f"Неверная архитектура {name}: {machine.hex()} (ожидалось {expected.hex()})"
        )


def is_windows_host():
    if sys.platform.startswith(("win", "msys", "cygwin")):
        return True
    return platform.system().startswith(("Windows", "MINGW", "MSYS", "CYGWIN"))


def compiler_names():
    return (
        os.environ.get("CC32", "i686-w64-mingw32-gcc"),
        os.environ.get("CC64", "x86_64-w64-mingw32-gcc"),
    )


def missing_tools(host_windows, cc32, cc64):
    required = ["cargo", "git", cc32]
    if not host_windows:
        required.append(cc64)
    return [tool for tool in required if shutil.which(tool) is None]


def check_tools(host_windows, cc32, cc64):
    missing = missing_tools(host_windows, cc32, cc64)
    if missing:
        raise ValueError(f"Не найдены обязательные инструменты: {', '.join(missing)}")


def write_readme(kit, version, timestamp, git_rev, git_dirty, cli_target, launcher_target):
    write_text(
        Path(kit) / "README.md",
        README_TEMPLATE.format(
            version=version,
            timestamp=timestamp,
            git_rev=git_rev,
            git_dirty=git_dirty,
            cli_target=cli_target,
            launcher_target=launcher_target,
        ),
    )


def pack_release(kit, archive, build_info):
    kit = Path(kit)
    archive = Path(archive)

    for entry in kit.iterdir():
        if entry.is_symlink() or not entry.is_file():
            raise ValueError(f"В комплекте ожидаются только обычные файлы: {entry.name}")
    if {entry.name for entry in kit.iterdir()} != set(MANIFEST_FILES):
        raise ValueError("Нарушен состав комплекта ghostline")

    version = build_info.get("version", "")
    if not VERSION.fullmatch(version):
        raise ValueError("В сведениях сборки неверная или отсутствует версия")
    if build_info.get("name") != "ghostline":
        raise ValueError("В сведениях сборки неверное имя проекта")
    try:
        datetime.strptime(build_info.get("date", ""), "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as error:
        raise ValueError("В сведениях сборки неверная или отсутствует дата") from error
    required = (
        "purpose", "git_rev", "git_dirty", "rust_target_adapter", "rust_target_cli",
        "rust_target_launcher", "rust_target_agent", "windows_target", "embedded",
    )
    for key in required:
        value = str(build_info.get(key, ""))
        if not value.strip() or "\n" in value or "\r" in value:
            raise ValueError(f"В сведениях сборки нет поля {key}")
    for key, value in build_info.items():
        if not key or any(character in key for character in "=\n\r"):
            raise ValueError("Повреждено имя поля BUILD-INFO.txt")
        if any(character in str(value) for character in "\n\r"):
            raise ValueError(f"Повреждено значение поля {key} в BUILD-INFO.txt")

    contents = {name: sha256((kit / name).read_bytes()) for name in MANIFEST_FILES}
    manifest = "".join(
        f"{contents[name]}  {name}\n" for name in MANIFEST_FILES
    ).encode("ascii")
    (kit / MANIFEST).write_bytes(manifest)
    manifest_sha = sha256(manifest)

    info = dict(build_info)
    info["manifest"] = MANIFEST
    info["manifest_sha256"] = manifest_sha
    info["manifest_files"] = ",".join(MANIFEST_FILES)
    info["files"] = ",".join(ALL_FILES)
    info_bytes = "".join(f"{key}={value}\n" for key, value in info.items()).encode("utf-8")
    (kit / INFO).write_bytes(info_bytes)

    actual_entries = sorted(entry.name for entry in kit.iterdir())
    if actual_entries != list(ALL_FILES):
        raise ValueError("Состав комплекта не совпадает с ожидаемым")

    root = f"ghostline-{version}"
    expected_hashes = dict(contents)
    expected_hashes[MANIFEST] = manifest_sha
    expected_hashes[INFO] = sha256(info_bytes)
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as output:
        output.writestr(f"{root}/", b"")
        for name in ALL_FILES:
            output.write(kit / name, f"{root}/{name}")

    expected_members = {f"{root}/", *(f"{root}/{name}" for name in ALL_FILES)}
    with zipfile.ZipFile(archive) as check:
        if check.testzip() is not None:
            raise ValueError("Повреждён ZIP релиза")
        members = check.namelist()
        if len(members) != len(set(members)) or set(members) != expected_members:
            raise ValueError("Состав ZIP расходится с ожидаемым")
        for name in ALL_FILES:
            if sha256(check.read(f"{root}/{name}")) != expected_hashes[name]:
                raise ValueError(f"Неверная контрольная сумма файла в ZIP: {name}")
        stored_info = read_info(check.read(f"{root}/{INFO}"))
        if stored_info["manifest_sha256"] != manifest_sha:
            raise ValueError("SHA-256 манифеста в ZIP не совпадает с BUILD-INFO.txt")
    return manifest_sha


def build_release(root=ROOT):
    root = Path(root).resolve()
    cc32, cc64 = compiler_names()
    host_windows = is_windows_host()
    check_tools(host_windows, cc32, cc64)
    version = version_from_cargo(root)

    if host_windows:
        cli_args = []
        cli_target_name = "host"
        cli_dir = root / "target" / "release"
    else:
        cli_args = ["--target", "x86_64-pc-windows-gnu"]
        cli_target_name = "x86_64-pc-windows-gnu"
        cli_dir = root / "target" / "x86_64-pc-windows-gnu" / "release"
    launcher_target_name = "i686-pc-windows-gnu"
    launcher_dir = root / "target" / "i686-pc-windows-gnu" / "release"
    kit_name = f"ghostline-{version}"

    with release_directory(root, version) as builds:
        print("Очистка артефактов Cargo", flush=True)
        subprocess.run(["cargo", "clean"], cwd=root, check=True)
        print("Тесты workspace и сборка релиза", flush=True)
        subprocess.run(
            ["cargo", "test", "--workspace", "--locked", "--offline", "--quiet"],
            cwd=root,
            check=True,
        )

        with tempfile.TemporaryDirectory(prefix=".bundle-", dir=builds) as temporary:
            work = Path(temporary)
            kit = work / kit_name
            kit.mkdir()
            tools = work / "tools"
            tools.mkdir()

            rust_x86_rustflags = f"-C linker={cc32} -C panic=abort"
            probe_c = work / "unwind_probe.c"
            write_text(
                probe_c,
                "extern void _Unwind_Resume(void *exc);\n"
                "int main(void) { return (int)(long long)&_Unwind_Resume; }\n",
            )
            probe = subprocess.run(
                [cc32, "-O2", str(probe_c), "-lgcc_eh", "-o", str(work / "unwind_probe.exe")],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if probe.returncode != 0:
                stub_c = work / "unwind_stub.c"
                write_text(
                    stub_c,
                    "void _Unwind_Resume(void *exc) { (void)exc; __builtin_trap(); }\n",
                )
                stub_o = work / "unwind_stub.o"
                subprocess.run([cc32, "-c", "-O2", str(stub_c), "-o", str(stub_o)], check=True)
                rust_x86_rustflags = f"{rust_x86_rustflags} -C link-arg={stub_o}"

            print("Сборка ghostline-adapter (i686-pc-windows-gnu)...", flush=True)
            adapter_env = os.environ.copy()
            adapter_env["CARGO_TARGET_I686_PC_WINDOWS_GNU_LINKER"] = cc32
            adapter_env["RUSTFLAGS"] = rust_x86_rustflags
            subprocess.run(
                [
                    "cargo", "build", "--release", "--locked", "--offline",
                    "-p", "ghostline-adapter", "--target", "i686-pc-windows-gnu",
                ],
                cwd=root,
                env=adapter_env,
                check=True,
            )
            shutil.copyfile(
                root / "target" / "i686-pc-windows-gnu" / "release" / "ghostline_adapter.dll",
                tools / "ghostline_adapter_x86.dll",
            )

            print("Сборка ghostline-loader-x86.exe...", flush=True)
            subprocess.run(
                [
                    cc32, "-O2", "-s", "-municode",
                    str(root / "native" / "loader_x86.c"),
                    "-o", str(tools / "ghostline-loader-x86.exe"),
                ],
                cwd=root,
                check=True,
            )

            cli_env = os.environ.copy()
            if not host_windows:
                cli_env["CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER"] = cc64
            for package, filename in (
                ("ghostline-ctl", "ghostline-ctl.exe"),
                ("ghostline-probe", "ghostline-probe.exe"),
            ):
                print(f"Сборка {package}...", flush=True)
                subprocess.run(
                    ["cargo", "build", "--release", "--locked", "--offline", "-p", package, *cli_args],
                    cwd=root,
                    env=cli_env,
                    check=True,
                )
                shutil.copyfile(cli_dir / filename, tools / filename)

            print("Сборка ghostline-launcher (встраивает ctl/probe/loader/adapter)...", flush=True)
            launcher_env = os.environ.copy()
            launcher_env["CARGO_TARGET_I686_PC_WINDOWS_GNU_LINKER"] = cc32
            launcher_env["RUSTFLAGS"] = rust_x86_rustflags
            launcher_env["GHOSTLINE_EMBED_CTL"] = str(tools / "ghostline-ctl.exe")
            launcher_env["GHOSTLINE_EMBED_PROBE"] = str(tools / "ghostline-probe.exe")
            launcher_env["GHOSTLINE_EMBED_LOADER"] = str(tools / "ghostline-loader-x86.exe")
            launcher_env["GHOSTLINE_EMBED_ADAPTER"] = str(tools / "ghostline_adapter_x86.dll")
            subprocess.run(
                [
                    "cargo", "build", "--release", "--locked", "--offline",
                    "-p", "ghostline-launcher", "--target", "i686-pc-windows-gnu",
                ],
                cwd=root,
                env=launcher_env,
                check=True,
            )
            shutil.copyfile(
                launcher_dir / "ghostline-launcher.exe",
                kit / "ghostline-launcher.exe",
            )

            print("Сборка ghostline-agent (встраивает ctl/loader/adapter)...", flush=True)
            agent_env = os.environ.copy()
            if not host_windows:
                agent_env["CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER"] = cc64
            agent_env["GHOSTLINE_EMBED_CTL"] = str(tools / "ghostline-ctl.exe")
            agent_env["GHOSTLINE_EMBED_LOADER"] = str(tools / "ghostline-loader-x86.exe")
            agent_env["GHOSTLINE_EMBED_ADAPTER"] = str(tools / "ghostline_adapter_x86.dll")
            subprocess.run(
                ["cargo", "build", "--release", "--locked", "--offline", "-p", "ghostline-agent", *cli_args],
                cwd=root,
                env=agent_env,
                check=True,
            )
            shutil.copyfile(cli_dir / "ghostline-agent.exe", kit / "ghostline-agent.exe")

            for path, expected in (
                (tools / "ghostline_adapter_x86.dll", PE_X86),
                (tools / "ghostline-loader-x86.exe", PE_X86),
                (tools / "ghostline-ctl.exe", PE_X64),
                (tools / "ghostline-probe.exe", PE_X64),
                (kit / "ghostline-launcher.exe", PE_X86),
                (kit / "ghostline-agent.exe", PE_X64),
            ):
                check_pe_architecture(path.read_bytes(), path.name, expected)

            shutil.copyfile(root / "docs" / "ghostline" / "INSTRUCTIONS.md", kit / "INSTRUCTIONS.md")
            shutil.copyfile(root / "packaging" / "ghostline.ini", kit / "ghostline.ini")
            shutil.copyfile(root / "docs" / "error-catalog.md", kit / "error-catalog.md")

            timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            git_rev, git_dirty = git_state(root)
            write_readme(
                kit, version, timestamp, git_rev, git_dirty,
                cli_target_name, launcher_target_name,
            )
            build_info = {
                "name": "ghostline",
                "purpose": "Высокоуровневое управление l2.exe и наблюдение потока (backend engine_packet)",
                "version": version,
                "date": timestamp,
                "git_rev": git_rev,
                "git_dirty": git_dirty,
                "rust_target_adapter": "i686-pc-windows-gnu",
                "rust_target_cli": cli_target_name,
                "rust_target_launcher": launcher_target_name,
                "rust_target_agent": cli_target_name,
                "windows_target": "x64 (Intel/AMD)",
                "embedded": EMBEDDED,
            }
            archive = work / f"{kit_name}.zip"
            pack_release(kit, archive, build_info)
            destination = builds / archive.name
            os.replace(archive, destination)

        remaining = list(builds.iterdir())
        if remaining != [destination]:
            raise ValueError("После публикации в builds/ должен оставаться только ZIP")
        return destination


def check_ready(root=ROOT):
    cc32, cc64 = compiler_names()
    host_windows = is_windows_host()
    check_tools(host_windows, cc32, cc64)
    version = version_from_cargo(root)
    validate_release_directory(root, version)
    return version


def run_self_test():
    script_dir = Path(__file__).resolve().parent
    result = subprocess.run(
        [
            sys.executable, "-B", "-m", "unittest", "discover",
            "-s", str(script_dir), "-p", "test_build_release.py",
        ],
        cwd=script_dir.parent,
    )
    return result.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check", action="store_true",
        help="проверить инструменты, версию и отсутствие конфликта в builds/ без изменений",
    )
    mode.add_argument(
        "--self-test", action="store_true",
        help="запустить автотесты сборщика на временных каталогах",
    )
    args = parser.parse_args()

    if args.self_test:
        raise SystemExit(run_self_test())
    try:
        if args.check:
            version = check_ready(ROOT)
            print(
                f"Проверка готова: инструменты на месте, версия {version} читается, "
                "конфликтов в builds/ нет."
            )
            return
        destination = build_release(ROOT)
        with zipfile.ZipFile(destination) as archive:
            fields = read_info(archive.read(f"{destination.stem}/{INFO}"))
        print(f"Релиз собран: {destination}")
        print("В builds/ опубликован только ZIP; распакованного каталога нет.")
        print(f"SHA-256 архива:    {sha256_file(destination)}")
        print(f"SHA-256 манифеста: {fields['manifest_sha256']}")
    except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        print(f"Релиз не собран: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
