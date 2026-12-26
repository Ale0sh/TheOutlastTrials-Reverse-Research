/* FNamePool structural probe.
 * Reads the pool RVA from GNFINDER_POOL_RVA (hex), validates the header and
 * decodes the first entries of Blocks[0]. Log is written next to the DLL.
 * Build: x64 C++ (cl /LD /O2 gnfinder.cpp)
 */
#include <windows.h>
#include <stdint.h>

static HANDLE g_log = INVALID_HANDLE_VALUE;

static void Out(const char* s, DWORD n) { DWORD w = 0; if (g_log != INVALID_HANDLE_VALUE) WriteFile(g_log, s, n, &w, NULL); }
static void Str(const char* s) { DWORD n = 0; while (s[n]) ++n; Out(s, n); Out("\r\n", 2); }

static void Hex(const char* p, uintptr_t v)
{
    char b[96]; int i = 0;
    while (p[i]) { b[i] = p[i]; ++i; }
    b[i++] = '0'; b[i++] = 'x';
    char t[20]; int k = 0;
    if (!v) t[k++] = '0';
    while (v) { t[k++] = "0123456789ABCDEF"[v & 0xF]; v >>= 4; }
    while (k) b[i++] = t[--k];
    b[i] = 0; Str(b);
}

static int Readable(uintptr_t a, size_t n)
{
    MEMORY_BASIC_INFORMATION m;
    if (!VirtualQuery((LPCVOID)a, &m, sizeof(m))) return 0;
    if (m.State != MEM_COMMIT) return 0;
    if (m.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return 0;
    return a + n <= (uintptr_t)m.BaseAddress + m.RegionSize;
}

/* Entry header schemes: new build (len << 6) | hash6, classic (len << 1) | wide. */
static void DumpEntries(uint8_t* blk, int shift, const char* tag)
{
    Str(tag);
    for (int e = 0; e < 16; e++)
    {
        uint8_t* p = blk + e * 2;
        uint16_t hdr = *(uint16_t*)p;
        int len = hdr >> shift;
        if (len <= 0 || len > 0x200) continue;
        char buf[300] = { 0 };
        for (int i = 0; i < len && i < 299; i++) buf[i] = (char)p[2 + i];
        Str(buf);
    }
}

static void Scan(void)
{
    char log_path[MAX_PATH] = { 0 };
    GetModuleFileNameA((HMODULE)&Scan, log_path, MAX_PATH);
    char* slash = log_path;
    for (char* c = log_path; *c; ++c) if (*c == '\\' || *c == '/') slash = c;
    lstrcpyA(slash + 1, "gnfinder.log");
    g_log = CreateFileA(log_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_log == INVALID_HANDLE_VALUE) return;

    char rva_buf[32] = { 0 };
    DWORD n = GetEnvironmentVariableA("GNFINDER_POOL_RVA", rva_buf, sizeof(rva_buf));
    if (!n) { Str("GNFINDER_POOL_RVA not set"); CloseHandle(g_log); g_log = INVALID_HANDLE_VALUE; return; }
    uintptr_t rva = (uintptr_t)strtoull(rva_buf, NULL, 16);

    Str("=== FNamePool verify ===");
    uint8_t* base = (uint8_t*)GetModuleHandleA(NULL);
    uint8_t* pool = base + rva;
    Hex("pool ", (uintptr_t)pool);

    int32_t cb = *(int32_t*)(pool + 0x08);
    uint16_t cc = *(uint16_t*)(pool + 0x0C);
    Hex("current_block ", (uintptr_t)cb);
    Hex("byte_cursor ", (uintptr_t)cc);

    uint8_t* blk0 = *(uint8_t**)(pool + 0x10);
    Hex("blocks[0] ", (uintptr_t)blk0);
    if (!Readable((uintptr_t)blk0, 0x2000)) { Str("blocks[0] unreadable"); CloseHandle(g_log); g_log = INVALID_HANDLE_VALUE; return; }

    DumpEntries(blk0, 6, "--- entries (len << 6 | hash6) ---");
    DumpEntries(blk0, 1, "--- entries (len << 1 | wide) ---");

    CloseHandle(g_log); g_log = INVALID_HANDLE_VALUE;
}

static DWORD WINAPI TP(LPVOID) { Scan(); return 0; }

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(inst);
        HANDLE t = CreateThread(NULL, 0, TP, NULL, 0, NULL);
        if (t) CloseHandle(t);
    }
    return TRUE;
}