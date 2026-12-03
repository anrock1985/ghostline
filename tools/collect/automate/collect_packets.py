"""Collect Lineage 2 packet buffers through the x64dbg Automate client.

The script attaches to an already running l2.exe, sets a breakpoint on a
network function, and on every hit reads the buffer pointer and length from
the stack:

    [esp]    return address
    [esp+4]  socket
    [esp+8]  buffer pointer
    [esp+C]  length

Each buffer is written to its own file, and a JSONL summary records the
length, the return address and the RVA inside Engine.dll.

This is a read-only collector: it never modifies the debuggee. Stopping on
every network call slows the client down, so prefer --stop-on-len once the
length of the interesting packet is known.

Requires Windows with x64dbg running and the x64dbg-automate plugin loaded.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

try:
    from x64dbg_automate import X64DbgClient
    from x64dbg_automate.events import EventType
except ImportError:  # pragma: no cover - пакет нужен только для живого прогона
    # Импорт не должен мешать хостовым тестам чистой классификации исхода
    # (шаг 9 плана 12). Живой сбор без пакета всё равно невозможен.
    X64DbgClient = None
    EventType = None


def exit_code_for(outcome: str, captured: int, requested: int, cleanup_failed: bool) -> int:
    """Код возврата по исходу сбора.

    Ноль выдаётся только при полном сборе с успешной очисткой. Истечение
    времени, прерывание, ошибка и сбой очистки дают ненулевой код, чтобы
    частичный результат не выдавался за готовый (шаг 9 плана 12).
    """
    if outcome == "complete" and captured >= requested and not cleanup_failed:
        return 0
    if outcome == "interrupted":
        return 130
    return 1


def parse_length(value: str) -> int:
    return int(value, 16) if value.lower().startswith("0x") else int(value)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Collect packet buffers via x64dbg Automate")
    parser.add_argument("--pid", type=int, required=True, help="PID of the running l2.exe")
    parser.add_argument("--x64dbg", required=True, help="Path to x32dbg.exe")
    parser.add_argument("--out", default=r"C:\ghostline-data\packets", help="Parent directory for collection runs")
    parser.add_argument("--symbol", default="ws2_32.send", help="Breakpoint symbol (send or recv)")
    parser.add_argument("--count", type=int, default=50, help="How many hits to capture")
    parser.add_argument("--timeout", type=float, default=120.0, help="Overall wait limit in seconds")
    parser.add_argument(
        "--stop-on-len",
        type=parse_length,
        help="Only stop on packets of this length, decimal or 0x-prefixed hex",
    )
    return parser.parse_args()


def module_base_for_return_address(memmap, return_address: int):
    """Return (module_name, base_address) of the module containing the address."""
    for page in memmap:
        start = page.allocation_base
        end = start + page.region_size
        if start <= return_address < end:
            return page.info, start
    return None, None


def write_log(client: X64DbgClient, out_dir: Path) -> None:
    try:
        result = client.get_log()
    except Exception as error:  # noqa: BLE001 - log dumping must never abort the run
        print(f"[!] cannot read debugger log: {error}", file=sys.stderr)
        return

    messages = result[1] if isinstance(result, tuple) else result
    path = out_dir / "x64dbg-log.txt"
    path.write_text("\n".join(str(line) for line in messages), encoding="utf-8")
    print(f"[+] log saved to {path}")


def main() -> int:
    args = parse_args()

    results_root = Path(args.out)
    results_root.mkdir(parents=True, exist_ok=True)
    run_prefix = datetime.now().strftime("run-%Y%m%d-%H%M%S-")
    out_dir = Path(tempfile.mkdtemp(prefix=run_prefix, dir=results_root))
    print(f"[+] Каталог результатов: {out_dir}", flush=True)
    file_prefix = re.sub(r"[^A-Za-z0-9_-]", "-", args.symbol)
    summary_path = out_dir / "packets.jsonl"

    client = X64DbgClient(x64dbg_path=args.x64dbg)
    attached = False
    collecting = False
    captured = 0
    requested = args.count
    outcome = "error"
    summary_lines = []

    # Каждый исход различается, чтобы частичный результат не выдавался за полный
    # (шаг 9 плана 12). Код 0 предназначен только для полного результата.
    try:
        client.start_session_attach(args.pid)
        attached = True

        if not client.wait_until_stopped():
            raise RuntimeError("Debugger did not stop after attach")
        if not client.set_breakpoint(args.symbol):
            raise RuntimeError(f"Cannot set breakpoint: {args.symbol}")

        if args.stop_on_len is not None:
            expected = args.stop_on_len
            if not client.cmd_sync(f'SetBreakpointCondition {args.symbol}, "[esp+C]=={expected:X}"'):
                raise RuntimeError("Cannot set the breakpoint condition")
            print(f"[+] stopping only on length {expected} (0x{expected:X})")

        memmap = client.memmap()
        if not client.go():
            raise RuntimeError("Debugger did not resume the process")

        collecting = True
        deadline = time.monotonic() + args.timeout
        while captured < requested and time.monotonic() < deadline:
            event = client.wait_for_debug_event(EventType.EVENT_BREAKPOINT, timeout=5)
            if event is None:
                continue

            esp = client.get_reg("esp")
            buffer_pointer = client.read_dword(esp + 0x08)
            size = client.read_dword(esp + 0x0C)

            if size <= 0 or size > 0x10000 or not client.check_valid_read_ptr(buffer_pointer):
                client.go()
                continue

            data = client.read_memory(buffer_pointer, size)
            return_address = client.read_dword(esp)

            module_name, module_base = module_base_for_return_address(memmap, return_address)
            rva = return_address - module_base if module_base is not None else None

            file_name = f"{file_prefix}-{captured:03d}-len{size}.bin"
            file_path = out_dir / file_name
            file_path.write_bytes(data)

            summary_lines.append(
                {
                    "index": captured,
                    "file": file_name,
                    "len": size,
                    "ret": f"0x{return_address:08X}",
                    "module": module_name,
                    "rva": f"0x{rva:08X}" if rva is not None else None,
                    "hex_prefix": data[:32].hex(" "),
                }
            )
            rva_text = f" rva=0x{rva:08X}" if rva is not None else ""
            print(f"[+] {file_name} ret=0x{return_address:08X}{rva_text}")

            captured += 1
            client.go()

        outcome = "complete" if captured >= requested else "timeout"
    except KeyboardInterrupt:
        outcome = "interrupted"
        print("[!] interrupted by user", file=sys.stderr)
    except Exception as error:  # noqa: BLE001 - исход должен быть записан
        outcome = "error"
        print(f"[!] сбор прерван ошибкой: {error}", file=sys.stderr)
    finally:
        # Ошибка очистки/записи суммарной сводки не должна затирать первичный
        # исход: сохраняем частичную сводку и сообщаем о сбое очистки отдельно.
        cleanup_failed = False
        try:
            if collecting:
                summary_path.write_text(
                    "\n".join(json.dumps(line, ensure_ascii=False) for line in summary_lines),
                    encoding="utf-8",
                )
                write_log(client, out_dir)
        except Exception as error:  # noqa: BLE001
            cleanup_failed = True
            print(f"[!] не удалось сохранить частичную сводку: {error}", file=sys.stderr)
        finally:
            try:
                if attached and not client.detach():
                    cleanup_failed = True
                    print("[!] debugger did not detach", file=sys.stderr)
            except Exception as error:  # noqa: BLE001 - detaching is best effort
                cleanup_failed = True
                print(f"[!] detach failed: {error}", file=sys.stderr)

            try:
                client.detach_session()
            except Exception as error:  # noqa: BLE001
                cleanup_failed = True
                print(f"[!] session detach failed: {error}", file=sys.stderr)

        result_path = out_dir / "result.txt"
        try:
            result_path.write_text(
                f"outcome={outcome}\ncaptured={captured}\nrequested={requested}\n"
                f"timeout_s={args.timeout}\ncleanup_failed={int(cleanup_failed)}\n",
                encoding="utf-8",
            )
        except OSError as error:  # noqa: BLE001
            print(f"[!] не удалось записать result.txt: {error}", file=sys.stderr)

        print(
            f"[+] Итог: outcome={outcome} captured={captured}/{requested}, сводка: {summary_path}",
            flush=True,
        )

    # Успех — только полный сбор с успешной очисткой. Всё остальное (timeout,
    # error, interrupted, сбой detach/сводки) даёт ненулевой код, чтобы .cmd не
    # выдал частичный результат за готовый (шаг 9 плана 12).
    return exit_code_for(outcome, captured, requested, cleanup_failed)


if __name__ == "__main__":
    raise SystemExit(main())
