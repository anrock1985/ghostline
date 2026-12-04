#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PATH_LEN 4096

static int file_exists(const wchar_t *path) {
    DWORD attr = GetFileAttributesW(path);
    int exists = attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
    fwprintf(stderr, L"[launcher] file_exists(%s): %d\n", path, exists);
    return exists;
}

static int is_admin(void) {
    BOOL is_admin = FALSE;
    HANDLE token = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION elevation;
        DWORD size;
        if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size)) {
            is_admin = elevation.TokenIsElevated;
        }
        CloseHandle(token);
    }
    fprintf(stderr, "[launcher] is_admin: %d\n", is_admin);
    return is_admin;
}

int wmain(int argc, wchar_t **argv) {
    fprintf(stderr, "[launcher] Starting...\n");
    
    wchar_t exe_dir[MAX_PATH_LEN];
    GetModuleFileNameW(NULL, exe_dir, MAX_PATH_LEN);
    wchar_t *last_slash = wcsrchr(exe_dir, L'\\');
    if (last_slash) *(last_slash + 1) = L'\0';
    fwprintf(stderr, L"[launcher] exe_dir: %s\n", exe_dir);

    // Declare all variables at the top
    wchar_t send_recon_file_path[MAX_PATH_LEN];
    swprintf(send_recon_file_path, MAX_PATH_LEN, L"%ssend_recon.txt", exe_dir);

    if (!is_admin()) {
        wchar_t cmdline[8192];
        wchar_t *p = cmdline;
        p += swprintf(p, 8192, L"-NoProfile -ExecutionPolicy Bypass -File \"%s\\run-stage1.ps1\"", exe_dir);

        if (file_exists(send_recon_file_path)) {
            p += swprintf(p, cmdline + 8192 - p, L" --send-recon-file \"%s\"", send_recon_file_path);
        }

        fwprintf(stderr, L"[launcher] Launching PowerShell with args: %s\n", cmdline);

        SHELLEXECUTEINFOW sei = {0};
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = L"runas";
        sei.lpFile = L"powershell.exe";
        sei.lpParameters = cmdline;
        sei.nShow = SW_SHOW;
        if (!ShellExecuteExW(&sei)) {
            DWORD err = GetLastError();
            if (err == ERROR_CANCELLED) {
                fprintf(stderr, "UAC elevation cancelled by user\n");
            } else {
                fprintf(stderr, "Failed to elevate: %lu\n", err);
            }
            return 1;
        }
        fprintf(stderr, "[launcher] Elevated process started, waiting...\n");
        WaitForSingleObject(sei.hProcess, INFINITE);
        DWORD exit_code;
        GetExitCodeProcess(sei.hProcess, &exit_code);
        CloseHandle(sei.hProcess);
        fprintf(stderr, "[launcher] Elevated process exited with code: %lu\n", exit_code);
        return (int)exit_code;
    }

    // Already admin: run PowerShell script directly
    wchar_t cmdline[8192];
    swprintf(cmdline, 8192, L"powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%s\\run-stage1.ps1\"", exe_dir);
    if (file_exists(send_recon_file_path)) {
        wcscat_s(cmdline, 8192, L" --send-recon-file \"");
        wcscat_s(cmdline, 8192, send_recon_file_path);
        wcscat_s(cmdline, 8192, L"\"");
    }

    fwprintf(stderr, L"[launcher] Running as admin, cmdline: %s\n", cmdline);

    STARTUPINFOW si = {0};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {0};
    if (!CreateProcessW(NULL, cmdline, NULL, NULL, FALSE, 0, NULL, NULL, NULL, NULL)) {
        fprintf(stderr, "Failed to start PowerShell: %lu\n", GetLastError());
        return 1;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    return (int)exit_code;
}