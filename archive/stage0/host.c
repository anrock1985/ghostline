#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <wchar.h>
#include "adapter.h"

#define MARKER_CONTROL 100
#define PIPE_TIMER 1
#define MAX_HOLD_MS 60000
#define PIPE_OUT_BUFFER 256

enum message_kind {
    HELLO = 1,
    SET_MARKER,
    SNAPSHOT,
    GET_WINDOW_STATE,
    SESSION_INFO,
    HOLD_REQUEST,
    VERSION_INFO,
    ADAPTER_INFO,
    RESPONSE = 100,
    WINDOW_EVENT,
    ERROR_RESPONSE
};

typedef struct {
    uint32_t version;
    uint32_t kind;
    uint32_t id;
    uint32_t value;
} pipe_message;

_Static_assert(sizeof(pipe_message) == 16, "Unexpected wire size");

typedef uint32_t (*ReadAdapter)(void);
typedef uint32_t (*WriteAdapter)(uint32_t);

static ReadAdapter adapter_version;
static ReadAdapter adapter_lang;
static ReadAdapter adapter_snapshot;
static ReadAdapter adapter_marker;
static WriteAdapter adapter_set_marker;
static WriteAdapter adapter_observe_window;
static HWND marker_output;
static HWND state_output;
static uint32_t marker_number;
static BOOL adapter_ready;
static HANDLE pipe_handle = INVALID_HANDLE_VALUE;
static BOOL pipe_connected;
static BOOL handshake_complete;
static uint32_t event_sequence;
static uint32_t window_minimized;
static uint32_t session_id;
static uint32_t session_counter;

static uint32_t new_session_id(void)
{
    const uint32_t id = (uint32_t)(GetTickCount64() ^ ((uint64_t)GetCurrentProcessId() << 16) ^ ++session_counter);
    return id ? id : 1;
}

static void reset_pipe(void)
{
    if (pipe_connected) {
        printf("host phase=pipe_disconnected session=%08x tick_ms=%llu\n", session_id, GetTickCount64());
    }
    if (pipe_handle != INVALID_HANDLE_VALUE) {
        DisconnectNamedPipe(pipe_handle);
    }
    pipe_connected = FALSE;
    handshake_complete = FALSE;
    event_sequence = 0;
    session_id = 0;
}

static void send_message(uint32_t kind, uint32_t id, uint32_t value)
{
    const pipe_message response = {STAGE0_PROTOCOL_VERSION, kind, id, value};
    DWORD size;
    const BOOL written = WriteFile(pipe_handle, &response, sizeof(response), &size, NULL);
    if (!written || size != sizeof(response)) {
        // В неблокирующем режиме WriteFile для переполненного буфера
        // возвращает успех с нулевым числом записанных байт.
        const DWORD error = written ? ERROR_INSUFFICIENT_BUFFER : GetLastError();
        fprintf(stderr, "ERR-STAGE0-014 pipe_write id=%u win32=%lu tick_ms=%llu\n",
            id, error, GetTickCount64());
        reset_pipe();
    } else if (kind == ERROR_RESPONSE) {
        fprintf(stderr, "ERR-STAGE0-%03u rejected_request id=%u tick_ms=%llu\n", value, id, GetTickCount64());
    }
}

static BOOL start_pipe(HWND window)
{
    wchar_t name[96];
    swprintf(name, ARRAYSIZE(name), L"\\\\.\\pipe\\lineage2-stage0-%lu", GetCurrentProcessId());
    PSECURITY_DESCRIPTOR descriptor;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;;GA;;;OW)(A;;GA;;;SY)", SDDL_REVISION_1, &descriptor, NULL)) {
        return FALSE;
    }
    SECURITY_ATTRIBUTES security = {sizeof(security), descriptor, FALSE};
    pipe_handle = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, PIPE_OUT_BUFFER, 4096, 0, &security);
    const DWORD error = GetLastError();
    LocalFree(descriptor);
    if (pipe_handle == INVALID_HANDLE_VALUE) {
        SetLastError(error);
        return FALSE;
    }
    return SetTimer(window, PIPE_TIMER, 10, NULL) != 0;
}

static BOOL accept_pipe(void)
{
    if (ConnectNamedPipe(pipe_handle, NULL)) {
        return TRUE;
    }
    const DWORD error = GetLastError();
    if (error == ERROR_PIPE_CONNECTED) {
        return TRUE;
    }
    if (error == ERROR_NO_DATA) {
        reset_pipe();
    }
    return FALSE;
}

static BOOL bind_adapter(void)
{
#if defined(STAGE0_IMPORT)
    adapter_version = Stage0Version;
    adapter_snapshot = Stage0Snapshot;
    adapter_marker = Stage0Marker;
    adapter_set_marker = Stage0SetMarker;
    adapter_observe_window = Stage0ObserveWindow;
    {
        HMODULE module = GetModuleHandleW(L"stage0_adapter.dll");
        adapter_lang = module ? (ReadAdapter)GetProcAddress(module, "Stage0Lang") : NULL;
    }
#elif defined(STAGE0_RUNTIME)
    HMODULE module = LoadLibraryExW(
        L"stage0_adapter.dll", NULL, LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (module == NULL) {
        return FALSE;
    }
    adapter_version = (ReadAdapter)GetProcAddress(module, "Stage0Version");
    adapter_lang = (ReadAdapter)GetProcAddress(module, "Stage0Lang");
    adapter_snapshot = (ReadAdapter)GetProcAddress(module, "Stage0Snapshot");
    adapter_marker = (ReadAdapter)GetProcAddress(module, "Stage0Marker");
    adapter_set_marker = (WriteAdapter)GetProcAddress(module, "Stage0SetMarker");
    adapter_observe_window = (WriteAdapter)GetProcAddress(module, "Stage0ObserveWindow");
#else
#error Select STAGE0_IMPORT or STAGE0_RUNTIME
#endif
    return adapter_version && adapter_snapshot && adapter_marker && adapter_set_marker
        && adapter_observe_window;
}

static BOOL show_marker(HWND window, uint32_t marker)
{
    wchar_t expected[96];
    wchar_t observed[96];
    if (marker == 0) {
        swprintf(expected, ARRAYSIZE(expected), L"PID %lu | Marker cleared", GetCurrentProcessId());
    } else {
        swprintf(expected, ARRAYSIZE(expected), L"PID %lu | Marker %u", GetCurrentProcessId(), marker);
    }
    const uint32_t previous = adapter_marker();
    if (adapter_set_marker(marker) != previous || adapter_marker() != marker) {
        return FALSE;
    }
    if (!SetWindowTextW(marker_output, expected) || !SetWindowTextW(window, expected)) {
        return FALSE;
    }
    return GetWindowTextW(marker_output, observed, ARRAYSIZE(observed)) > 0
        && wcscmp(observed, expected) == 0;
}

static void poll_pipe(HWND window)
{
    if (!pipe_connected) {
        if (!accept_pipe()) {
            return;
        }
        pipe_connected = TRUE;
        handshake_complete = FALSE;
        event_sequence = 0;
        session_id = new_session_id();
        printf("host phase=pipe_connected session=%08x tick_ms=%llu\n", session_id, GetTickCount64());
    }

    for (unsigned count = 0; count < 32 && pipe_connected; ++count) {
        pipe_message request;
        DWORD size;
        if (!ReadFile(pipe_handle, &request, sizeof(request), &size, NULL)) {
            const DWORD error = GetLastError();
            if (error == ERROR_NO_DATA) {
                return;
            }
            if (error == ERROR_MORE_DATA) {
                fputs("ERR-STAGE0-012 frame_oversize\n", stderr);
            } else {
                fprintf(stderr, "host phase=pipe_disconnected win32=%lu tick_ms=%llu\n",
                    error, GetTickCount64());
            }
            reset_pipe();
            return;
        }
        if (size != sizeof(request)) {
            fprintf(stderr, "ERR-STAGE0-011 frame_size actual=%lu\n", size);
            reset_pipe();
            return;
        }
        if (request.version != STAGE0_PROTOCOL_VERSION || (!handshake_complete && request.kind != HELLO)) {
            send_message(ERROR_RESPONSE, request.id, 12);
            continue;
        }
        if (request.kind == HELLO) {
            handshake_complete = TRUE;
            send_message(RESPONSE, request.id, GetCurrentProcessId());
        } else if (request.kind == SNAPSHOT) {
            send_message(RESPONSE, request.id, adapter_marker());
        } else if (request.kind == GET_WINDOW_STATE) {
            send_message(RESPONSE, request.id, adapter_snapshot());
        } else if (request.kind == SESSION_INFO) {
            send_message(RESPONSE, request.id, session_id);
        } else if (request.kind == VERSION_INFO) {
            send_message(RESPONSE, request.id,
                ((uint32_t)STAGE0_PROTOCOL_VERSION << 16) | (uint32_t)STAGE0_ABI_VERSION);
        } else if (request.kind == ADAPTER_INFO) {
            send_message(RESPONSE, request.id, adapter_lang ? adapter_lang() : 0);
        } else if (request.kind == HOLD_REQUEST) {
            uint32_t hold_ms = request.value;
            if (hold_ms == 0) {
                hold_ms = 1;
            } else if (hold_ms > MAX_HOLD_MS) {
                hold_ms = MAX_HOLD_MS;
            }
            printf("host phase=hold_begin id=%u ms=%u tick_ms=%llu\n",
                request.id, hold_ms, GetTickCount64());
            Sleep(hold_ms);
            printf("host phase=hold_end id=%u tick_ms=%llu\n", request.id, GetTickCount64());
            send_message(RESPONSE, request.id, hold_ms);
        } else if (request.kind == SET_MARKER && show_marker(window, request.value)) {
            send_message(RESPONSE, request.id, adapter_marker());
        } else {
            send_message(ERROR_RESPONSE, request.id, request.kind == SET_MARKER ? 3 : 13);
        }
    }
}

static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM parameter, LPARAM data)
{
    switch (message) {
        case WM_COMMAND:
            if (adapter_ready && LOWORD(parameter) == MARKER_CONTROL && HIWORD(parameter) == BN_CLICKED
                && !show_marker(window, ++marker_number)) {
                SetWindowTextW(state_output, L"ERR-STAGE0-003: marker verification failed");
            }
            return 0;
        case WM_SIZE:
            if (adapter_ready) {
                const uint32_t minimized = parameter == SIZE_MINIMIZED;
                if (adapter_observe_window(minimized) != minimized || adapter_snapshot() != minimized) {
                    SetWindowTextW(state_output, L"ERR-STAGE0-004: window state mismatch");
                } else {
                    SetWindowTextW(state_output, minimized ? L"Adapter: minimized" : L"Adapter: visible");
                    if (minimized != window_minimized) {
                        window_minimized = minimized;
                        printf("host phase=window_state minimized=%u tick_ms=%llu\n",
                            minimized, GetTickCount64());
                        if (handshake_complete) {
                            send_message(WINDOW_EVENT, ++event_sequence, minimized);
                        }
                    }
                }
            }
            return 0;
        case WM_TIMER:
            if (parameter == PIPE_TIMER) {
                poll_pipe(window);
            }
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(window, message, parameter, data);
    }
}

int wmain(int argc, wchar_t **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("host phase=start pid=%lu protocol=%u abi=%u tick_ms=%llu\n",
        GetCurrentProcessId(), STAGE0_PROTOCOL_VERSION, STAGE0_ABI_VERSION, GetTickCount64());
    const BOOL smoke = argc == 2 && wcscmp(argv[1], L"--smoke") == 0;
    HINSTANCE instance = GetModuleHandleW(NULL);
    WNDCLASSW window_class = {0};
    window_class.lpfnWndProc = window_proc;
    window_class.hInstance = instance;
    window_class.lpszClassName = L"Stage0TestHost";
    window_class.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    window_class.hCursor = LoadCursorW(NULL, IDC_ARROW);
    if (!RegisterClassW(&window_class)) {
        fputs("ERR-STAGE0-001: window registration failed\n", stderr);
        return 1;
    }

    HWND window = CreateWindowW(window_class.lpszClassName, L"IG stage 0 test host",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 445, 195, NULL, NULL, instance, NULL);
    if (!window) {
        fputs("ERR-STAGE0-001: window creation failed\n", stderr);
        return 1;
    }
    HWND button = CreateWindowW(L"BUTTON", L"Set diagnostic marker", WS_CHILD | WS_VISIBLE,
        16, 16, 200, 32, window, (HMENU)(INT_PTR)MARKER_CONTROL, instance, NULL);
    marker_output = CreateWindowW(L"STATIC", L"Waiting for adapter", WS_CHILD | WS_VISIBLE,
        16, 60, 390, 24, window, NULL, instance, NULL);
    state_output = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE,
        16, 92, 390, 24, window, NULL, instance, NULL);
    if (!button || !marker_output || !state_output) {
        fputs("ERR-STAGE0-001: window controls unavailable\n", stderr);
        return 1;
    }
    ShowWindow(window, SW_SHOW);
    printf("host phase=window_shown tick_ms=%llu\n", GetTickCount64());
    adapter_ready = bind_adapter() && adapter_version() == STAGE0_ABI_VERSION;
    if (!adapter_ready) {
        fputs("ERR-STAGE0-002: adapter unavailable or ABI mismatch\n", stderr);
        SetWindowTextW(state_output, L"ERR-STAGE0-002: adapter unavailable or ABI mismatch");
        EnableWindow(button, FALSE);
        if (smoke) {
            return 2;
        }
    } else {
        printf("host phase=adapter_ready abi=%u tick_ms=%llu\n", adapter_version(), GetTickCount64());
        // The first ShowWindow may deliver WM_SIZE before binding the adapter.
        SendMessageW(window, WM_SIZE, IsIconic(window) ? SIZE_MINIMIZED : SIZE_RESTORED, 0);
        if (smoke) {
            ShowWindow(window, SW_MINIMIZE);
            const BOOL minimized = adapter_snapshot() == 1;
            ShowWindow(window, SW_RESTORE);
            const BOOL restored = adapter_snapshot() == 0;
            if (!minimized || !restored || !show_marker(window, 731)) {
                fputs("ERR-STAGE0-005: adapter smoke check failed\n", stderr);
                return 5;
            }
            printf("stage0 probe passed: pid=%lu abi=%u\n", GetCurrentProcessId(), adapter_version());
            return 0;
        }
        if (!start_pipe(window)) {
            fprintf(stderr, "ERR-STAGE0-010 pipe_start win32=%lu\n", GetLastError());
            return 10;
        }
        printf("host phase=pipe_ready tick_ms=%llu\n", GetTickCount64());
    }
    MSG message;
    BOOL result;
    while ((result = GetMessageW(&message, NULL, 0, 0)) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    if (pipe_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(pipe_handle);
    }
    if (result == -1) {
        fputs("ERR-STAGE0-006: window message loop failed\n", stderr);
        return 6;
    }
    return 0;
}
