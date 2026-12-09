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
    wchar_t class_name[256];
    wchar_t title[512];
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
        GetClassNameW(hwnd, data->class_name, ARRAYSIZE(data->class_name));
        wcsncpy(data->title, title, ARRAYSIZE(data->title) - 1);
        data->title[ARRAYSIZE(data->title) - 1] = L'\0';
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
            } else if (_wcsnicmp(entry.szModule, L"ghostline_adapter", 17) == 0) {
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
    if (argc < 3 || argc > 7) {
        printf("Usage: ghostline-loader-x86.exe <PID> <DLL_PATH> [BACKEND_MODE] [LOG_DIR] [DEBUG_ENABLED] [DEBUG_LEVEL]\n");
        return 2;
    }
    wchar_t *end = NULL;
    const DWORD pid = wcstoul(argv[1], &end, 10);
    if (pid == 0 || end == argv[1] || *end != L'\0') {
        printf("Invalid PID\n");
        return 2;
    }
    DWORD backend_mode = 0;
    if (argc >= 4) {
        backend_mode = wcstoul(argv[3], &end, 10);
        if (end == argv[3] || *end != L'\0') {
            printf("Invalid backend mode\n");
            return 2;
        }
    }
    const wchar_t *log_dir = argc >= 5 ? argv[4] : NULL;
    // DEBUG_ENABLED (argv[5]): 0/1, DEBUG_LEVEL (argv[6]): 0=Trace..4=Error
    DWORD debug_enabled = argc >= 6 ? wcstoul(argv[5], &end, 10) : 0;
    DWORD debug_level = argc >= 7 ? wcstoul(argv[6], &end, 10) : 1; // default Debug
    wchar_t abs_path[MAX_PATH];
    if (GetFullPathNameW(argv[2], MAX_PATH, abs_path, NULL) == 0) {
        printf("GetFullPathNameW failed: %lu\n", GetLastError());
        return 1;
    }

    const DWORD access = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION
        | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ;
    HANDLE process = OpenProcess(access, FALSE, pid);
    if (process == NULL) {
        const DWORD err = GetLastError();
        printf("OpenProcess failed: %lu (run as administrator)\n", err);
        return err == ERROR_ACCESS_DENIED ? 5 : 1;
    }
    const char *arch = process_architecture(process);
    printf("target_pid=%lu architecture=%s dll=", pid, arch);
    print_utf8(abs_path);
    printf("\n");
    if (strcmp(arch, "x86") != 0) {
        printf("Target process is not 32-bit; x86 attach refused\n");
        CloseHandle(process);
        return 3;
    }

    const wchar_t *dll_name = wcsrchr(abs_path, L'\\');
    dll_name = dll_name == NULL ? abs_path : dll_name + 1;

    DWORD remote_base = 0;
    wchar_t conflict_name[MAX_MODULE_NAME32 + 1];
    if (find_remote_adapter(pid, dll_name, &remote_base, conflict_name, ARRAYSIZE(conflict_name))) {
        if (conflict_name[0] != L'\0') {
            printf("ERR-GL-022 conflicting adapter already loaded: ");
            print_utf8(conflict_name);
            printf("\n");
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
            (LPTHREAD_START_ROUTINE)(void *)GetProcAddress(kernel32, "LoadLibraryW");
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
        if (wait_rc != WAIT_OBJECT_0 || remote_module == 0) {
            printf("Remote LoadLibraryW failed wait=%lu module=0x%08lx\n", wait_rc, remote_module);
            CloseHandle(process);
            return 1;
        }
        remote_base = remote_module;
    }

    EnumData window;
    memset(&window, 0, sizeof(window));
    window.pid = pid;
    // Ранний запуск: главное окно может появиться позже инъекции. Ждём до 30 с
    // (300 × 100 мс), чтобы не отказывать клиенту, который ещё показывает
    // заставку. Класс и заголовок выбранного окна печатаются для S2-ER-02.
    for (int attempt = 0; attempt < 300 && window.hwnd == NULL; ++attempt) {
        EnumWindows(EnumWindowsProc, (LPARAM)&window);
        if (window.hwnd == NULL) {
            Sleep(100);
        }
    }
    if (window.hwnd == NULL) {
        printf("ERR-GL-023 Window not found\n");
        CloseHandle(process);
        return 1;
    }
    printf("window_class=");
    print_utf8(window.class_name);
    printf(" window_title=");
    print_utf8(window.title);
    printf("\n");

    HMODULE local_module = LoadLibraryExW(abs_path, NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (local_module == NULL) {
        printf("Local LoadLibraryExW failed: %lu\n", GetLastError());
        CloseHandle(process);
        return 1;
    }
    FARPROC local_init = GetProcAddress(local_module, "GhostlineInit");
    if (local_init == NULL) {
        printf("GhostlineInit not found locally\n");
        FreeLibrary(local_module);
        CloseHandle(process);
        return 1;
    }
    FARPROC local_set_backend = GetProcAddress(local_module, "GhostlineSetBackend");
    FARPROC local_set_log_dir = GetProcAddress(local_module, "GhostlineSetLogDir");
    FARPROC local_set_debug = GetProcAddress(local_module, "GhostlineSetDebug");
    FARPROC local_running_mode = GetProcAddress(local_module, "GhostlineRunningMode");
    const DWORD init_rva = (DWORD)((BYTE *)local_init - (BYTE *)local_module);
    const DWORD set_backend_rva = local_set_backend != NULL
        ? (DWORD)((BYTE *)local_set_backend - (BYTE *)local_module)
        : 0;
    const DWORD set_log_dir_rva = local_set_log_dir != NULL
        ? (DWORD)((BYTE *)local_set_log_dir - (BYTE *)local_module)
        : 0;
    const DWORD set_debug_rva = local_set_debug != NULL
        ? (DWORD)((BYTE *)local_set_debug - (BYTE *)local_module)
        : 0;
    const DWORD running_mode_rva = local_running_mode != NULL
        ? (DWORD)((BYTE *)local_running_mode - (BYTE *)local_module)
        : 0;
    FreeLibrary(local_module);

    // Передать каталог логов до GhostlineInit: адаптер пишет туда
    // ghostline-adapter-<pid>.log рядом с комплектом. Строка в UTF-16.
    if (log_dir != NULL && set_log_dir_rva != 0) {
        const size_t dir_bytes = (wcslen(log_dir) + 1) * sizeof(wchar_t);
        void *remote_dir = VirtualAllocEx(process, NULL, dir_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (remote_dir != NULL) {
            if (WriteProcessMemory(process, remote_dir, log_dir, dir_bytes, NULL)) {
                const DWORD remote_set_log_dir = remote_base + set_log_dir_rva;
                HANDLE dir_thread = CreateRemoteThread(process, NULL, 0,
                    (LPTHREAD_START_ROUTINE)(uintptr_t)remote_set_log_dir,
                    remote_dir, 0, NULL);
                if (dir_thread != NULL) {
                    WaitForSingleObject(dir_thread, 15000);
                    CloseHandle(dir_thread);
                }
            }
            VirtualFreeEx(process, remote_dir, 0, MEM_RELEASE);
        }
    }

    // Передать конфигурацию дебаг-логгера до GhostlineInit.
    // Упаковываем enabled (low 16 bits) и level (high 16 bits) в один DWORD.
    if (set_debug_rva != 0) {
        const DWORD remote_set_debug = remote_base + set_debug_rva;
        DWORD packed_args = (debug_level << 16) | (debug_enabled & 0xFFFF);
        HANDLE debug_thread = CreateRemoteThread(process, NULL, 0,
            (LPTHREAD_START_ROUTINE)(uintptr_t)remote_set_debug,
            (LPVOID)(uintptr_t)packed_args, 0, NULL);
        if (debug_thread != NULL) {
            WaitForSingleObject(debug_thread, 5000);
            CloseHandle(debug_thread);
        }
    }

    // Передать режим бэкенда до GhostlineInit (03 §3.3): переменная окружения
    // внутри уже запущенного l2.exe недоступна.
    if (argc >= 4 && set_backend_rva != 0) {
        const DWORD remote_set_backend = remote_base + set_backend_rva;
        HANDLE set_thread = CreateRemoteThread(process, NULL, 0,
            (LPTHREAD_START_ROUTINE)(uintptr_t)remote_set_backend,
            (LPVOID)(uintptr_t)backend_mode, 0, NULL);
        if (set_thread == NULL) {
            printf("CreateRemoteThread (GhostlineSetBackend) failed: %lu\n", GetLastError());
            CloseHandle(process);
            return 1;
        }
        const DWORD set_wait = WaitForSingleObject(set_thread, 15000);
        DWORD set_exit = 0;
        GetExitCodeThread(set_thread, &set_exit);
        CloseHandle(set_thread);
        if (set_wait != WAIT_OBJECT_0) {
            printf("GhostlineSetBackend did not finish wait=%lu\n", set_wait);
            CloseHandle(process);
            return 1;
        }
        printf("backend_mode=%lu set_result=%lu\n", backend_mode, set_exit);
    }

    const DWORD remote_init = remote_base + init_rva;
    HANDLE init_thread = CreateRemoteThread(process, NULL, 0,
        (LPTHREAD_START_ROUTINE)(uintptr_t)remote_init, (LPVOID)(uintptr_t)window.hwnd, 0, NULL);
    if (init_thread == NULL) {
        printf("CreateRemoteThread (GhostlineInit) failed: %lu\n", GetLastError());
        CloseHandle(process);
        return 1;
    }
    const DWORD init_wait = WaitForSingleObject(init_thread, 15000);
    DWORD init_exit = 0;
    GetExitCodeThread(init_thread, &init_exit);
    CloseHandle(init_thread);
    if (init_wait != WAIT_OBJECT_0 || init_exit != 0) {
        if (init_exit == 4) {
            printf("ERR-GL-021 init refused: conflicting backend mode (exit=%lu)\n", init_exit);
        } else if (init_exit == 6) {
            printf("ERR-GL-021 init refused: incompatible adapter version (exit=%lu)\n", init_exit);
        } else {
            printf("GhostlineInit failed wait=%lu exit=%lu\n", init_wait, init_exit);
        }
        CloseHandle(process);
        return 1;
    }

    // Доказанный фактический режим действующего сервера: печатаем результат
    // адаптера, а не аргумент запуска (шаг 8.3 плана 12). Значение 0xffffffff
    // означает «режим не подтверждён».
    if (running_mode_rva != 0) {
        const DWORD remote_running_mode = remote_base + running_mode_rva;
        HANDLE mode_thread = CreateRemoteThread(process, NULL, 0,
            (LPTHREAD_START_ROUTINE)(uintptr_t)remote_running_mode, NULL, 0, NULL);
        if (mode_thread != NULL) {
            WaitForSingleObject(mode_thread, 15000);
            DWORD proven_mode = 0xFFFFFFFF;
            GetExitCodeThread(mode_thread, &proven_mode);
            CloseHandle(mode_thread);
            if (proven_mode == 0xFFFFFFFF) {
                printf("proven_backend_mode=не подтверждён\n");
            } else {
                printf("proven_backend_mode=%lu\n", proven_mode);
            }
        }
    }

    printf("Attach successful pid=%lu hwnd=%p class=", pid, (void *)window.hwnd);
    print_utf8(window.class_name);
    printf(" base=0x%08lx\n", remote_base);
    CloseHandle(process);
    return 0;
}
