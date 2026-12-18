// anika-ping.exe: the Windows ping worker. One batch of servers per process:
// loads anikacore.dll from its own folder, reads the ping config (Xray JSON, holds keys) from stdin,
// calls AnikaPingBatch and prints "<tag> <ms>" lines or "error: <text>". Arguments: <test url> <timeout ms>.
// The app starts up to 4 at once. Build: ..\build-windows.ps1 (llvm-mingw).
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

typedef char *(*PingFn)(const char *config, const char *url, int timeoutMs);
typedef void (*FreeFn)(char *s);

int main(int argc, char **argv) {
    if (argc < 3) {
        fputs("error: usage anika-ping <url> <timeout ms> < config\n", stdout);
        return 2;
    }
    wchar_t path[MAX_PATH + 32];
    DWORD n = GetModuleFileNameW(NULL, path, MAX_PATH);
    wchar_t *slash = (n > 0 && n < MAX_PATH) ? wcsrchr(path, L'\\') : NULL;
    if (slash == NULL) {
        fputs("error: own path\n", stdout);
        return 3;
    }
    wcscpy(slash + 1, L"anikacore.dll");
    // the DLL's own dependencies only from System32 or its folder
    HMODULE dll = LoadLibraryExW(path, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (dll == NULL) {
        printf("error: load anikacore.dll (%lu)\n", GetLastError());
        return 3;
    }
    // the config holds one outbound per server ("ping-<n>"), all measured at once (AnikaPingBatch)
    PingFn ping = (PingFn)GetProcAddress(dll, "AnikaPingBatch");
    FreeFn freeStr = (FreeFn)GetProcAddress(dll, "AnikaFreeString");
    if (ping == NULL || freeStr == NULL) {
        fputs("error: old anikacore.dll\n", stdout);
        return 3;
    }

    _setmode(_fileno(stdin), _O_BINARY);
    size_t cap = 64 * 1024, len = 0;
    char *buf = malloc(cap);
    for (;;) {
        if (buf == NULL) {
            fputs("error: memory\n", stdout);
            return 4;
        }
        size_t got = fread(buf + len, 1, cap - len - 1, stdin);
        len += got;
        if (got == 0) break;
        if (len + 1 >= cap) {
            if (cap >= 16 * 1024 * 1024) break;
            cap *= 2;
            buf = realloc(buf, cap);
        }
    }
    buf[len] = 0;

    // a UTF-8 BOM (PowerShell pipes add one) is not JSON
    const char *json = (len >= 3 && (unsigned char)buf[0] == 0xEF && (unsigned char)buf[1] == 0xBB && (unsigned char)buf[2] == 0xBF) ? buf + 3 : buf;
    char *result = ping(json, argv[1], atoi(argv[2]));
    SecureZeroMemory(buf, len);
    free(buf);
    fputs(result != NULL ? result : "error: no result", stdout);
    fputs("\n", stdout);
    fflush(stdout);
    if (result != NULL) freeStr(result);
    return 0;
}
