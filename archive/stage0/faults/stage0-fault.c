#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <wchar.h>

#define PARTIAL_BYTES 8
#define OVERSIZE_BYTES 32

int wmain(int argc, wchar_t **argv)
{
    if (argc != 3) {
        fputs("Usage: stage0-fault.exe partial|oversize HOST_PID\n", stderr);
        return 2;
    }
    const BOOL partial = wcscmp(argv[1], L"partial") == 0;
    const BOOL oversize = wcscmp(argv[1], L"oversize") == 0;
    if (!partial && !oversize) {
        fputs("ERR-STAGE0-040 unknown fault mode\n", stderr);
        return 2;
    }
    wchar_t *end = NULL;
    const unsigned long pid = wcstoul(argv[2], &end, 10);
    if (pid == 0 || end == argv[2] || *end != L'\0') {
        fputs("ERR-STAGE0-040 invalid PID\n", stderr);
        return 2;
    }

    wchar_t name[96];
    swprintf(name, ARRAYSIZE(name), L"\\\\.\\pipe\\lineage2-stage0-%lu", pid);
    HANDLE pipe = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (pipe == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "ERR-STAGE0-041 pipe_open win32=%lu\n", GetLastError());
        return 1;
    }

    BYTE frame[OVERSIZE_BYTES] = {0};
    const DWORD size = partial ? PARTIAL_BYTES : OVERSIZE_BYTES;
    DWORD written = 0;
    const BOOL result = WriteFile(pipe, frame, size, &written, NULL);
    const DWORD error = GetLastError();
    printf("fault mode=%s pid=%lu bytes=%lu written=%lu ok=%d win32=%lu\n",
        partial ? "partial" : "oversize", pid, size, written, result, error);
    // Даём хосту (таймер опроса 10 мс) успеть принять подключение и прочитать
    // дефектный кадр до закрытия клиентского конца канала.
    if (result) {
        Sleep(100);
    }
    CloseHandle(pipe);
    return result && written == size ? 0 : 1;
}
