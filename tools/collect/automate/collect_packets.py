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
import sys
import time
from pathlib import Path

from x64dbg_automate import X64DbgClient
from x64dbg_automate.events import EventType

MODULE_NAME = "engine.dll"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Collect packet buffers via x64dbg Automate")
    parser.add_argument("--pid", type=int, required=True, help="PID of the running l2.exe")
    parser.add_argument("--x64dbg", required=True, help="Path to x32dbg.exe")
    parser.add_argument("--out", default=r"C:\ghostline-data\packets", help="Directory for .bin files")
    parser.add_argument("--symbol", default="ws2_32.send", help="Breakpoint symbol (send or recv)")
    parser.add_argument("--count", type=int, default=50, help="How many hits to capture")
    parser.add_argument("--timeout", type=float, default=120.0, help="Overall wait limit in seconds")
    parser.add_argument(
        "--stop-on-len",
        default=None,
        help="Only stop on packets of this length, decimal or 0x-prefixed hex",
    )
    return parser.parse_args()


def parse_length(value: str) -> int:
    return int(value, 16) if value.lower().startswith("0x") else int(value)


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

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    summary_path = out_dir / "packets.jsonl"

    client = X64DbgClient(x64dbg_path=args.x64dbg)
    client.start_session_attach(args.pid)
    client.wait_until_stopped()

    client.set_breakpoint(args.symbol)

    if args.stop_on_len is not None:
        expected = parse_length(args.stop_on_len)
        client.cmd_sync(f'SetBreakpointCondition {args.symbol}, "[esp+C]=={expected:X}"')
        print(f"[+] stopping only on length {expected} (0x{expected:X})")

    memmap = client.memmap()
    client.go()

    deadline = time.monotonic() + args.timeout
    captured = 0
    summary_lines = []

    try:
        while captured < args.count and time.monotonic() < deadline:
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

            file_name = f"{args.symbol.replace('.', '-')}-{captured:03d}-len{size}.bin"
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
    except KeyboardInterrupt:
        print("[!] interrupted by user", file=sys.stderr)
    finally:
        summary_path.write_text(
            "\n".join(json.dumps(line, ensure_ascii=False) for line in summary_lines),
            encoding="utf-8",
        )
        write_log(client, out_dir)

        try:
            client.detach()
        except Exception as error:  # noqa: BLE001 - detaching is best effort
            print(f"[!] detach failed: {error}", file=sys.stderr)

        try:
            client.detach_session()
        except Exception as error:  # noqa: BLE001
            print(f"[!] session detach failed: {error}", file=sys.stderr)

    print(f"[+] captured {captured} packet(s), summary: {summary_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
