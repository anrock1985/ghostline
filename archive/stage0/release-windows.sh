#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || ! $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo 'Usage: bash ig/stage0/release-windows.sh vMAJOR.MINOR.PATCH' >&2
    exit 2
fi

version=$1
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo=$(git -C "$source_dir" rev-parse --show-toplevel)
destination="$repo/builds/stage0-windows/$version"
archive="stage0-windows11-$version.zip"
if [[ -e "$destination/$archive" || -e "$destination/SHA256SUMS" ]]; then
    echo "Release already exists: $destination" >&2
    exit 2
fi

# Каталог публикации создаётся на том же томе, что и конечное место: тогда
# перенос проверенного комплекта в конечный каталог — это одна атомарная
# операция переименования. Два выпуска одной версии не могут оставить
# несогласованный ZIP и SHA256SUMS (шаг 11 плана 12).
destination_parent="$repo/builds/stage0-windows"
mkdir -p -- "$destination_parent"
publish_stage="$(mktemp -d "$destination_parent/.stage.XXXXXXXX")"
trap 'rm -rf -- "$publish_stage"' EXIT

# Комплект собирается из рабочего дерева: незакоммиченные изменения должны
# попадать в артефакты. Ревизия и состояние дерева фиксируются в BUILD-INFO.
source_revision=$(git -C "$repo" rev-parse HEAD)
if [[ -n $(git -C "$repo" status --porcelain) ]]; then
    source_state=dirty
else
    source_state=clean
fi

staging=$(mktemp -d)
trap 'rm -rf -- "$staging" "$publish_stage"' EXIT
bundle="$staging/bundle"
mkdir -- "$bundle"

# 1. Сборка x64 для стенда (import/runtime)
bash "$source_dir/build-go.sh" "$bundle/go"
bash "$source_dir/build-rust.sh" "$bundle/rust"

# 2. Сборка LS-Preflight.exe (x64)
(
    cd -- "$repo/ig/go"
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
        go build -trimpath -o "$bundle/LS-Preflight.exe" .
)

# 3. Сборка x86 для внедрения в l2.exe
mkdir -p "$bundle/x86-injection/go" "$bundle/x86-injection/rust"
cc32=${STAGE0_CC32:-i686-w64-mingw32-gcc}

# Go x86
(
    cd -- "$source_dir/go"
    GOOS=windows GOARCH=386 CGO_ENABLED=1 CC="$cc32" \
        go build -trimpath -buildmode=c-shared -o "$bundle/x86-injection/go/stage0_adapter_go_x86.dll" .
    GOOS=windows GOARCH=386 CGO_ENABLED=0 \
        go build -trimpath -o "$bundle/x86-injection/go/stage0-ig_x86.exe" ./ig
    if [[ -f "$bundle/x86-injection/go/stage0_adapter_go_x86.h" ]]; then
        mv "$bundle/x86-injection/go/stage0_adapter_go_x86.h" "$bundle/x86-injection/go/adapter.h"
    fi
    rm -f "$bundle/x86-injection/go/stage0_adapter_go_x86.dll.a"
)

# Rust x86. На части сборок MinGW (например, с SJLJ вместо DWARF2) в libgcc_eh
# нет _Unwind_Resume, и компоновка i686-pc-windows-gnu падает на неразрешённом
# символе. На MinGW с DWARF2 символ уже есть в libgcc_eh, и безусловная заглушка
# даёт конфликт определений; поэтому подключаем её только если проба не нашла символ.
rust_x86_link_args=()
cat > "$staging/unwind_probe.c" <<'EOF'
extern void _Unwind_Resume(void *);
int main(void) { _Unwind_Resume(0); return 0; }
EOF
if ! "$cc32" "$staging/unwind_probe.c" -lgcc_eh -o "$staging/unwind_probe.exe" >/dev/null 2>&1; then
    cat > "$staging/unwind_stub.c" <<'EOF'
#include <stdlib.h>
void _Unwind_Resume(void *exception) { (void)exception; abort(); }
EOF
    "$cc32" -c -O2 "$staging/unwind_stub.c" -o "$staging/unwind_stub.o"
    rust_x86_link_args=(-C "link-arg=$staging/unwind_stub.o")
fi
(
    cd -- "$source_dir/rust"
    rustc --edition 2024 --target i686-pc-windows-gnu --crate-type cdylib \
        -C opt-level=3 -C panic=abort -C linker="$cc32" \
        ${rust_x86_link_args[@]+"${rust_x86_link_args[@]}"} \
        adapter.rs -o "$bundle/x86-injection/rust/stage0_adapter_rust_x86.dll"
    rm -f "$bundle/x86-injection/rust/libstage0_adapter_rust_x86.dll.a"
    rustc --edition 2024 --target i686-pc-windows-gnu \
        -C opt-level=3 -C panic=abort -C linker="$cc32" \
        ${rust_x86_link_args[@]+"${rust_x86_link_args[@]}"} \
        ig.rs -o "$bundle/x86-injection/rust/stage0-ig_x86.exe"
)

# 4. Сборка инжектора (x86)
cat > "$staging/injector.c" <<'EOF'
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef struct {
    DWORD pid;
    HWND hwnd;
    long long best_area;
} EnumData;

static BOOL CALLBACK EnumWindowsProc(HWND hwnd, LPARAM lParam)
{
    EnumData *data = (EnumData *)lParam;
    DWORD pid;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != data->pid || !IsWindowVisible(hwnd)) {
        return TRUE;
    }
    wchar_t title[512];
    if (GetWindowTextW(hwnd, title, ARRAYSIZE(title)) == 0) {
        return TRUE;
    }
    RECT rect;
    if (!GetWindowRect(hwnd, &rect)) {
        return TRUE;
    }
    const long long area = (long long)(rect.right - rect.left) * (rect.bottom - rect.top);
    if (area > data->best_area) {
        data->best_area = area;
        data->hwnd = hwnd;
    }
    return TRUE;
}

static void print_utf8(const wchar_t *text)
{
    char buffer[1024];
    const int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, buffer, sizeof(buffer), NULL, NULL);
    if (size > 0) {
        printf("%s", buffer);
    }
}

static BOOL is_64bit_os(void)
{
    SYSTEM_INFO info;
    GetNativeSystemInfo(&info);
    return info.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64
        || info.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64;
}

static const char *process_architecture(HANDLE process)
{
    BOOL wow64 = FALSE;
    if (!IsWow64Process(process, &wow64)) {
        return "unknown";
    }
    if (wow64) {
        return "x86";
    }
    return is_64bit_os() ? "x64" : "x86";
}

static BOOL find_remote_adapter(
    DWORD pid,
    const wchar_t *target_name,
    DWORD *same_base,
    wchar_t *conflict_name,
    size_t conflict_cap)
{
    *same_base = 0;
    conflict_name[0] = L'\0';
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return FALSE;
    }
    MODULEENTRY32W entry;
    entry.dwSize = sizeof(entry);
    if (Module32FirstW(snapshot, &entry)) {
        do {
            if (_wcsicmp(entry.szModule, target_name) == 0) {
                *same_base = (DWORD)(uintptr_t)entry.modBaseAddr;
            } else if (_wcsnicmp(entry.szModule, L"stage0_adapter", 14) == 0) {
                wcsncpy(conflict_name, entry.szModule, conflict_cap - 1);
                conflict_name[conflict_cap - 1] = L'\0';
            }
        } while (Module32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return TRUE;
}

int wmain(int argc, wchar_t **argv)
{
    if (argc != 3) {
        printf("Usage: stage0-injector.exe <PID> <DLL_PATH>\n");
        return 2;
    }
    wchar_t *end = NULL;
    const DWORD pid = wcstoul(argv[1], &end, 10);
    if (pid == 0 || end == argv[1] || *end != L'\0') {
        printf("Invalid PID\n");
        return 2;
    }
    wchar_t abs_path[MAX_PATH];
    if (GetFullPathNameW(argv[2], MAX_PATH, abs_path, NULL) == 0) {
        printf("GetFullPathNameW failed: %lu\n", GetLastError());
        return 1;
    }

    const DWORD access = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION
        | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ;
    HANDLE process = OpenProcess(access, FALSE, pid);
    if (process == NULL) {
        printf("OpenProcess failed: %lu (run PowerShell as administrator)\n", GetLastError());
        return 1;
    }
    const char *arch = process_architecture(process);
    printf("target_pid=%lu architecture=%s dll=", pid, arch);
    print_utf8(abs_path);
    printf("\n");
    if (strcmp(arch, "x86") != 0) {
        printf("Target process is not 32-bit; x86 injection refused\n");
        CloseHandle(process);
        return 3;
    }

    const wchar_t *dll_name = wcsrchr(abs_path, L'\\');
    dll_name = dll_name == NULL ? abs_path : dll_name + 1;

    DWORD remote_base = 0;
    wchar_t conflict_name[MAX_MODULE_NAME32 + 1];
    if (find_remote_adapter(pid, dll_name, &remote_base, conflict_name, ARRAYSIZE(conflict_name))) {
        if (conflict_name[0] != L'\0') {
            printf("ERR-STAGE0-070 conflicting adapter already loaded: ");
            print_utf8(conflict_name);
            printf(" (restart target process before switching adapter language)\n");
            CloseHandle(process);
            return 4;
        }
    }

    if (remote_base != 0) {
        printf("adapter_already_loaded=1 base=0x%08lx\n", remote_base);
    } else {
        const size_t path_bytes = (wcslen(abs_path) + 1) * sizeof(wchar_t);
        void *remote_path = VirtualAllocEx(process, NULL, path_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (remote_path == NULL) {
            printf("VirtualAllocEx failed: %lu\n", GetLastError());
            CloseHandle(process);
            return 1;
        }
        if (!WriteProcessMemory(process, remote_path, abs_path, path_bytes, NULL)) {
            printf("WriteProcessMemory failed: %lu\n", GetLastError());
            VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
            CloseHandle(process);
            return 1;
        }

        HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
        LPTHREAD_START_ROUTINE load_library =
            (LPTHREAD_START_ROUTINE)GetProcAddress(kernel32, "LoadLibraryW");
        HANDLE thread = CreateRemoteThread(process, NULL, 0, load_library, remote_path, 0, NULL);
        if (thread == NULL) {
            printf("CreateRemoteThread (LoadLibraryW) failed: %lu\n", GetLastError());
            VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
            CloseHandle(process);
            return 1;
        }
        const DWORD wait_rc = WaitForSingleObject(thread, 15000);
        DWORD remote_module = 0;
        GetExitCodeThread(thread, &remote_module);
        CloseHandle(thread);
        VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
        if (wait_rc != WAIT_OBJECT_0) {
            printf("LoadLibraryW thread wait failed: %lu\n", wait_rc);
            CloseHandle(process);
            return 1;
        }
        if (remote_module == 0) {
            printf("Remote LoadLibraryW returned NULL\n");
            CloseHandle(process);
            return 1;
        }
        remote_base = remote_module;
    }

    EnumData window = {pid, NULL, 0};
    for (int attempt = 0; attempt < 50 && window.hwnd == NULL; ++attempt) {
        EnumWindows(EnumWindowsProc, (LPARAM)&window);
        if (window.hwnd == NULL) {
            Sleep(100);
        }
    }
    if (window.hwnd == NULL) {
        printf("Window not found\n");
        CloseHandle(process);
        return 1;
    }
    wchar_t title[512];
    GetWindowTextW(window.hwnd, title, ARRAYSIZE(title));
    printf("window hwnd=%p title=", (void *)window.hwnd);
    print_utf8(title);
    printf("\n");

    // DONT_RESOLVE_DLL_REFERENCES позволяет вычислить RVA экспорта без
    // запуска DllMain Go/Rust рантайма внутри самого инжектора.
    HMODULE local_module = LoadLibraryExW(abs_path, NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (local_module == NULL) {
        printf("Local LoadLibraryExW failed: %lu\n", GetLastError());
        CloseHandle(process);
        return 1;
    }
    FARPROC local_init = GetProcAddress(local_module, "Stage0Init");
    if (local_init == NULL) {
        printf("Stage0Init not found locally\n");
        FreeLibrary(local_module);
        CloseHandle(process);
        return 1;
    }
    const DWORD init_rva = (DWORD)((BYTE *)local_init - (BYTE *)local_module);
    FreeLibrary(local_module);

    if (remote_base == 0) {
        find_remote_adapter(pid, dll_name, &remote_base, conflict_name, ARRAYSIZE(conflict_name));
    }
    if (remote_base == 0) {
        printf("Remote DLL module not found: ");
        print_utf8(dll_name);
        printf("\n");
        CloseHandle(process);
        return 1;
    }

    const DWORD remote_init = remote_base + init_rva;
    HANDLE init_thread = CreateRemoteThread(process, NULL, 0,
        (LPTHREAD_START_ROUTINE)(uintptr_t)remote_init, (LPVOID)(uintptr_t)window.hwnd, 0, NULL);
    if (init_thread == NULL) {
        printf("CreateRemoteThread (Stage0Init) failed: %lu\n", GetLastError());
        CloseHandle(process);
        return 1;
    }
    const DWORD init_wait = WaitForSingleObject(init_thread, 15000);
    DWORD init_exit = 0;
    GetExitCodeThread(init_thread, &init_exit);
    CloseHandle(init_thread);
    if (init_wait != WAIT_OBJECT_0 || init_exit != 0) {
        printf("Stage0Init failed wait=%lu exit=%lu\n", init_wait, init_exit);
        CloseHandle(process);
        return 1;
    }

    printf("Injection successful pid=%lu hwnd=%p base=0x%08lx\n", pid, (void *)window.hwnd, remote_base);
    CloseHandle(process);
    return 0;
}
EOF

"$cc32" -O2 -s -municode "$staging/injector.c" -o "$bundle/x86-injection/stage0-injector.exe"
cp -- "$source_dir/run-inject.ps1" "$bundle/x86-injection/run-inject.ps1"

# 5. Копирование общих файлов, генерация лаунчеров, README и BUILD-INFO
cp -- "$source_dir/run-matrix.ps1" "$bundle/run-matrix.ps1"

python3 - "$bundle" <<'PY'
from pathlib import Path
import sys

bundle = Path(sys.argv[1])

def write_cmd(name: str, lines: list[str]) -> None:
    (bundle / name).write_bytes(("\r\n".join(lines) + "\r\n").encode("ascii"))

def make_simple_launcher(ps_rel_path: str, args: str) -> list[str]:
    return [
        "@echo off",
        "setlocal",
        f'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0{ps_rel_path}" {args}',
        'set "EXIT_CODE=%ERRORLEVEL%"',
        "echo.",
        'if "%EXIT_CODE%"=="0" (',
        "    echo Done (exit code 0^).",
        ") else (",
        "    echo Failed (exit code %EXIT_CODE%^).",
        ")",
        'powershell.exe -NoProfile -Command "if ([Console]::IsInputRedirected) { exit 1 } else { exit 0 }" >nul 2>&1',
        "if not errorlevel 1 pause",
        "exit /b %EXIT_CODE%",
    ]

def make_inject_launcher(lang: str, destructive: bool) -> list[str]:
    destructive_flag = " -DestructiveKill" if destructive else ""
    ps_cmd = (
        "$targetPid = 0; "
        "if ($env:STAGE0_PID) { "
        "if ($env:STAGE0_PID -notmatch '^\\d+$') { Write-Host 'Invalid PID argument.'; exit 2 }; "
        "$targetPid = [int]$env:STAGE0_PID "
        "} else { "
        "$procs = @(Get-Process -Name 'l2' -ErrorAction SilentlyContinue); "
        "if ($procs.Count -eq 1) { "
        "$targetPid = $procs[0].Id; Write-Host ('Found l2.exe (PID: ' + $targetPid + ')') "
        "} else { "
        "if ($procs.Count -gt 1) { "
        "Write-Host 'Multiple l2.exe processes found:'; "
        "foreach ($p in $procs) { Write-Host ('  PID ' + $p.Id + '  Title: ' + $p.MainWindowTitle) } "
        "} else { "
        "Write-Host 'Process l2.exe not found. Start l2.exe or enter PID manually.' "
        "}; "
        "$raw = Read-Host 'Enter TargetPid (or press Enter to cancel)'; "
        "if ($null -eq $raw) { exit 1 }; "
        "$raw = $raw.Trim(); "
        "if (-not $raw) { exit 1 }; "
        "if ($raw -notmatch '^\\d+$') { Write-Host 'Invalid PID.'; exit 2 }; "
        "$targetPid = [int]$raw "
        "} "
        "}; "
        "& $env:STAGE0_SCRIPT -TargetPid $targetPid -Lang $env:STAGE0_LANG -AutoWindowEvents" + destructive_flag + "; "
        "exit $LASTEXITCODE"
    )
    return [
        "@echo off",
        "setlocal",
        'set "STAGE0_SELF=%~f0"',
        'set "STAGE0_SCRIPT=%~dp0x86-injection\\run-inject.ps1"',
        f'set "STAGE0_LANG={lang}"',
        'set "STAGE0_PID=%~1"',
        "",
        "net session >nul 2>&1",
        "if errorlevel 1 (",
        "    echo Requesting Administrator privileges...",
        '    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$q = [char]34; $a = $q + $env:STAGE0_SELF + $q; if ($env:STAGE0_PID) { $a += \' \' + $env:STAGE0_PID }; Start-Process -FilePath \'cmd.exe\' -ArgumentList \'/c\', ($q + $a + $q) -Verb RunAs"',
        "    exit /b %ERRORLEVEL%",
        ")",
        "",
        f'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "{ps_cmd}"',
        'set "EXIT_CODE=%ERRORLEVEL%"',
        "echo.",
        'if "%EXIT_CODE%"=="0" (',
        "    echo Done (exit code 0^).",
        ") else (",
        "    echo Failed (exit code %EXIT_CODE%^).",
        ")",
        'powershell.exe -NoProfile -Command "if ([Console]::IsInputRedirected) { exit 1 } else { exit 0 }" >nul 2>&1',
        "if not errorlevel 1 pause",
        "exit /b %EXIT_CODE%",
    ]

write_cmd("1-run-single.cmd", make_simple_launcher(r"go\import\run.ps1", "-Samples 100"))
write_cmd("2-run-watch.cmd", make_simple_launcher(r"go\import\run.ps1", "-Samples 100 -Watch"))
write_cmd("3-run-acceptance.cmd", make_simple_launcher(r"go\import\run-acceptance.ps1", "-Samples 100 -AutoWindowEvents"))
write_cmd("4-run-matrix.cmd", make_simple_launcher("run-matrix.ps1", "-Samples 100"))
write_cmd("5-inject-l2-go.cmd", make_inject_launcher("go", False))
write_cmd("6-inject-l2-rust.cmd", make_inject_launcher("rust", False))
write_cmd("7-kill-l2-go.cmd", make_inject_launcher("go", True))
write_cmd("8-kill-l2-rust.cmd", make_inject_launcher("rust", True))
PY

{
    printf 'version=%s\nsource_revision=%s\nsource_state=%s\n' \
        "$version" "$source_revision" "$source_state"
    go version
    rustc --version
    "${STAGE0_CC:-x86_64-w64-mingw32-gcc}" -dumpfullversion
    "$cc32" -dumpfullversion
} > "$bundle/BUILD-INFO.txt"

cat > "$bundle/README.md" <<'EOF'
# Стенд этапа 0 (Windows x64 / x86)

Архив содержит две независимые части:
1. **Стендовый режим (x64)** — проверка собственного оконного хоста.
2. **Режим внедрения (x86)** — проверка на реальном `l2.exe`.

Распакуйте архив в папку с правом записи. В корне архива лежат готовые файлы запуска (`.cmd`) со всеми нужными параметрами — достаточно запустить их двойным кликом в Проводнике (или из терминала):

| Файл | Назначение |
|---|---|
| `1-run-single.cmd` | Одиночный прогон x64 (`go\import\run.ps1 -Samples 100`) |
| `2-run-watch.cmd` | События окна вручную x64 (`go\import\run.ps1 -Samples 100 -Watch`) |
| `3-run-acceptance.cmd` | Полная приёмка отказов x64 (`go\import\run-acceptance.ps1 -Samples 100 -AutoWindowEvents`) |
| `4-run-matrix.cmd` | Матрица 16 прогонов x64 (`run-matrix.ps1 -Samples 100`) |
| `5-inject-l2-go.cmd` | Внедрение в `l2.exe` x86 (Go), без завершения клиента: сам запрашивает права администратора и находит PID `l2.exe` |
| `6-inject-l2-rust.cmd` | Внедрение в `l2.exe` x86 (Rust), без завершения клиента |
| `7-kill-l2-go.cmd` | Внедрение (Go) **и завершение клиента**: разрушительный режим, только для одноразового `l2.exe` |
| `8-kill-l2-rust.cmd` | Внедрение (Rust) **и завершение клиента**: разрушительный режим, только для одноразового `l2.exe` |

При запуске двойным кликом окно останется открытым после завершения, чтобы можно было увидеть итог и путь к отчёту.

Если нужен ручной запуск из терминала (например, с дополнительными флагами), откройте его в корне архива:
- **Git Bash (Warp)** — основной вариант.
- **PowerShell** — второй вариант.

Каждую команду ниже можно копировать и вставлять целиком — политика выполнения обходится автоматически, переходить в подпапки не нужно.

---

## Часть 1. Стендовый режим (x64)

В папках `go\import`, `go\runtime`, `rust\import`, `rust\runtime` лежат готовые хосты.

### 1.1. Одиночный прогон
Быстрый запуск: двойной клик по `1-run-single.cmd`.

Git Bash (Warp):
```bash
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ./go/import/run.ps1 -Samples 100
```

PowerShell:
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\go\import\run.ps1 -Samples 100
```
Ожидается `Report: ...debug.log` и `result=True`.

### 1.2. События окна вручную
Быстрый запуск: двойной клик по `2-run-watch.cmd`.

Git Bash (Warp):
```bash
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ./go/import/run.ps1 -Samples 100 -Watch
```

PowerShell:
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\go\import\run.ps1 -Samples 100 -Watch
```
Дождитесь приглашения, проверьте заголовок `PID <PID> | Marker 731`, сверните и восстановите окно. В журнале появятся `ig event=window_state` с `sequence=1 minimized=1` и `sequence=2 minimized=0`.

### 1.3. Полная приёмка отказов
Быстрый запуск: двойной клик по `3-run-acceptance.cmd`.

Git Bash (Warp):
```bash
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ./go/import/run-acceptance.ps1 -Samples 100 -AutoWindowEvents
```

PowerShell:
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\go\import\run-acceptance.ps1 -Samples 100 -AutoWindowEvents
```
Скрипт последовательно проверяет: базовый обмен, видимую метку и снимок окна, события окна, перезапуск панели, потерю хоста при ожидающем запросе, отсутствующую и несовместимую DLL, неполный и слишком большой кадр, медленного получателя, изоляцию двух окон и повторный прогон без остаточных процессов. Без `-AutoWindowEvents` шаг событий окна ждёт ручного сворачивания и восстановления.

Каждый прогон создаёт `runs\<ID>\debug.log` (в общей папке `runs\` в корне архива), снимки `*.png`, журналы `*.stdout.log` и `*.stderr.log`. Для отладочных прогонов доступны `-SkipFaults` и `-SkipIsolation`.

### 1.4. Матрица
Быстрый запуск: двойной клик по `4-run-matrix.cmd`.

Git Bash (Warp):
```bash
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ./run-matrix.ps1 -Samples 100
```

PowerShell:
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\run-matrix.ps1 -Samples 100
```
16 запусков, в конце `Failed runs: 0`.

---

## Часть 2. Внедрение в `l2.exe` (x86)

Нужны права администратора (запустите Warp или PowerShell от имени администратора), оконный режим клиента и запущенный клиент до окна игры.

### 2.1. Полная приёмка на целевом клиенте
Быстрый запуск: запустите `l2.exe` и дважды кликните по `5-inject-l2-go.cmd` (для Go) или `6-inject-l2-rust.cmd` (для Rust). Файл сам запросит права администратора и найдёт PID запущенного `l2.exe` (если запущено несколько окон или процесс называется иначе — попросит ввести PID).

Ручной запуск (PID процесса `l2.exe` определяется автоматически):

Git Bash (Warp):
```bash
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ./x86-injection/run-inject.ps1 -Lang go -AutoWindowEvents
```

PowerShell:
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\x86-injection\run-inject.ps1 -Lang go -AutoWindowEvents
```
Для Rust замените `-Lang go` на `-Lang rust`.

Если запущено несколько окон `l2.exe` или процесс называется иначе, узнайте нужный PID одним из способов:
- **Диспетчер задач** (`Ctrl+Shift+Esc`) → вкладка **Подробности** → найдите `l2.exe`, столбец **ИД процесса (PID)**;
- **Git Bash (Warp)**:
  ```bash
  tasklist | grep -i l2.exe
  ```
- **PowerShell**:
  ```powershell
  Get-Process -Name l2 | Select-Object Id, MainWindowTitle
  ```
И передайте найденный PID через `-TargetPid <PID>` (например, `-TargetPid 12345`):
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\x86-injection\run-inject.ps1 -TargetPid 12345 -Lang go -AutoWindowEvents
```

Скрипт фиксирует PID, путь, SHA-256 и версию клиента, архитектуру процесса, HWND и заголовок окна, хеши адаптера и IG. Затем:
1. внедряет `stage0_adapter_<lang>_x86.dll` и проверяет контракт `protocol=2`, `adapter_abi=1` и язык отвечающей DLL `lang=<lang>`;
2. ставит уникальную метку, снимает окно в `marker-<значение>.png` и текстовый `marker-<значение>.txt`, затем сбрасывает метку;
3. ждёт самостоятельные события сворачивания и восстановления;
4. дважды перезапускает IG при живом клиенте и проверяет смену `session`;
5. дважды повторяет автоматический обмен и проверяет четыре разных `session` без повторных событий;
6. **только в разрушительном режиме** (`7-kill-l2-*.cmd` или `-DestructiveKill`): завершает клиент при ожидающем запросе `HOLD_REQUEST` и ожидает исход `unknown` с кодом 22.

Без `-AutoWindowEvents` шаг событий окна ждёт ручного сворачивания и восстановления. Шаг завершения клиента выполняется **только** при явном `-DestructiveKill` (пусковые файлы `7-kill-l2-go.cmd` и `8-kill-l2-rust.cmd`); обычные `5-inject-l2-go.cmd` и `6-inject-l2-rust.cmd` клиент не завершают. Разрушительный режим предназначен только для одноразового `l2.exe`, созданного тестом. Если DLL уже внедрена, добавьте `-SkipInjection`.

### 2.2. Где результаты
Все логи всех сценариев сохраняются в общую папку `runs\` в корне архива: для внедрения это `runs\<timestamp>-inject-<go|rust>-<id>\debug.log` и файлы рядом (снимок метки, журналы IG, копия журнала адаптера `adapter-<PID>-*.log`). Исходный журнал адаптера создаётся в `%TEMP%\lineage2-stage0-adapter-<PID>.log`.

---

## Что проверить в журналах

1. `client_summary` содержит PID, путь, SHA-256, версию и архитектуру клиента, `protocol=2`, `adapter_abi=1`.
2. `visible-marker`: `ig phase=marker_visible`, `ig phase=marker_snapshot`, `ig phase=marker_cleared`; в `marker-<значение>.txt` заголовок содержит `Marker <значение>`.
3. `watch-events`: ровно `sequence=1 minimized=1` и `sequence=2 minimized=0`.
4. `panel-restart`: две разные `ig phase=session`, обе метки сброшены.
5. `repeat-clean`: четыре разные `session`, ни одной строки `sequence=` из прошлого прогона.
6. `client-termination`: `ig phase=request_outcome=unknown` и код 22.
7. В конце `result=True` и нет процессов `stage0-ig_x86`.

## Коды ошибок

| Код | Значение |
|---|---|
| 2 | Неверные аргументы или неподдерживаемый режим |
| 21 | Запрос не отправлен или нарушен протокол |
| 22 | Запрос отправлен, исход неизвестен |
| 23 | Медленный получатель потерял сессию |

## Если что-то упало

Все запуски (стенд, приёмка, матрица, внедрение в `l2.exe`, `LS-Preflight.exe`) пишут журналы в общую папку `runs\` в корне архива. Пришлите каталог `runs\<ID>` целиком: `debug.log`, `*.stdout.log`, `*.stderr.log`, снимки и журнал адаптера. Не удаляйте исходные файлы прогона.
EOF

# 6. Упаковка и проверка (артефакты сразу в каталоге публикации)
python3 - "$bundle" "$publish_stage/$archive" <<'PY'
import hashlib
from pathlib import Path
import sys
import zipfile

bundle, archive = map(Path, sys.argv[1:])
expected = {
    "README.md", "BUILD-INFO.txt", "run-matrix.ps1", "LS-Preflight.exe",
    "1-run-single.cmd", "2-run-watch.cmd", "3-run-acceptance.cmd",
    "4-run-matrix.cmd", "5-inject-l2-go.cmd", "6-inject-l2-rust.cmd",
    "7-kill-l2-go.cmd", "8-kill-l2-rust.cmd",
    "x86-injection/stage0-injector.exe", "x86-injection/run-inject.ps1",
    "x86-injection/go/stage0_adapter_go_x86.dll", "x86-injection/go/stage0-ig_x86.exe",
    "x86-injection/go/adapter.h",
    "x86-injection/rust/stage0_adapter_rust_x86.dll", "x86-injection/rust/stage0-ig_x86.exe",
}
for language in ("go", "rust"):
    for mode in ("import", "runtime"):
        for name in ("stage0.exe", "stage0-ig.exe", "stage0_adapter.dll", "stage0-fault.exe",
                     "stage0_bad_abi.dll", "run.ps1", "run-acceptance.ps1", "loader.txt"):
            expected.add(f"{language}/{mode}/{name}")
    for name in ("stage0_adapter.dll", "stage0-ig.exe"):
        assert (bundle / language / "import" / name).read_bytes() == (
            bundle / language / "runtime" / name
        ).read_bytes(), name

actual = {path.relative_to(bundle).as_posix() for path in bundle.rglob("*") if path.is_file()}
if actual != expected:
    sys.exit(f"Unexpected bundle contents: {sorted(actual ^ expected)}")

manifest = []
with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as target:
    for name in sorted(expected):
        payload = (bundle / name).read_bytes()
        if name.endswith((".exe", ".dll")):
            offset = int.from_bytes(payload[60:64], "little")
            if payload[:2] != b"MZ" or payload[offset:offset + 4] != b"PE\0\0":
                sys.exit(f"Expected PE file: {name}")
            machine = int.from_bytes(payload[offset + 4:offset + 6], "little")
            if name.startswith("x86-injection"):
                if machine != 0x014c:
                    sys.exit(f"Expected x86 PE file: {name}")
            else:
                if machine != 0x8664:
                    sys.exit(f"Expected x64 PE file: {name}")
        manifest.append(f"{hashlib.sha256(payload).hexdigest()}  {name}\n")
        target.writestr(name, payload)
    target.writestr("SHA256SUMS", "".join(manifest))

with zipfile.ZipFile(archive) as target:
    if target.testzip() is not None:
        sys.exit("Archive integrity check failed")
    for line in manifest:
        checksum, name = line.rstrip("\n").split("  ", 1)
        if hashlib.sha256(target.read(name)).hexdigest() != checksum:
            sys.exit(f"Archive checksum mismatch: {name}")

checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
archive.with_name("SHA256SUMS").write_text(f"{checksum}  {archive.name}\n", encoding="ascii")
PY

# 7. Публикация: занять каталог версии, перенести проверенный комплект целиком.
# Расходный каталог `.stage.*` гарантирует, что финальный каталог появляется
# только с полным ZIP и соответствующим ему SHA256SUMS. Оставшийся от
# прерванной сборки пустой каталог блокировки снимается вручную.
publish_lock="$destination.lock"
if ! mkdir -- "$publish_lock" 2>/dev/null; then
    echo "Не удалось занять каталог публикации: $publish_lock" >&2
    echo "Если он остался после прерванного выпуска, убедитесь, что сборка закончилась, и удалите пустой каталог блокировки." >&2
    exit 1
fi
trap 'rmdir -- "$publish_lock" 2>/dev/null; rm -rf -- "$staging" "$publish_stage"' EXIT
if [[ -e "$destination" ]]; then
    echo "Release already exists: $destination" >&2
    exit 2
fi
mv -- "$publish_stage" "$destination"
printf '%s\n' "$destination/$archive"
