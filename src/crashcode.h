// SKEV Fix crash code: on a crash the game cannot survive, append one short block (crashfmt.h) to
// skevfix_crashreport.txt next to the game, so a player can paste it into a bug report.
//
// How it stays safe inside a dying process:
//  - It hooks the LAST-chance path (SetUnhandledExceptionFilter), so crashes the game handles itself are never
//    reported. The filter is re-armed from the frame tick; if something else installed its own filter, that one is
//    remembered and called afterwards, and its answer is returned, so the game behaves exactly as without the fix.
//  - The crashing thread allocates nothing and opens no file: it formats into a static buffer and wakes a writer
//    thread that was created at start-up, then waits at most 1.5 s. If the writer hangs (a broken heap), the game
//    simply dies as it would have.
//  - Nothing is created until a crash happens. Some crashes cannot be caught at all (for example 0xC0000409
//    security-check failures end the process without calling any filter).
#pragma once
#include <windows.h>
#include <intrin.h>
#include <string.h>
#include "crashfmt.h"

namespace crashcode {

static wchar_t s_path[MAX_PATH];
static wchar_t s_winDir[MAX_PATH];        // e.g. C:\Windows\  (system DLLs and drivers live below it)
static wchar_t s_gameDir[MAX_PATH];       // folder of the game (and of this DLL)
static int s_winDirLen, s_gameDirLen;
static CrashInputs s_in;
static char s_buf[1024];
static volatile size_t s_len;
static HANDLE s_go, s_done;
static volatile LONG s_fired;
static volatile LONG s_armed;
static LPTOP_LEVEL_EXCEPTION_FILTER volatile s_chain;
static uint64_t s_exeBase, s_exeSize, s_stubBase, s_stubSize;
static __declspec(thread) int t_inFilter;

static wchar_t Lower(wchar_t c) { return (c >= L'A' && c <= L'Z') ? (wchar_t)(c + 32) : c; }

static bool HasPrefix(const wchar_t* s, int slen, const wchar_t* pre, int plen)
{
    if (plen <= 0 || slen < plen) return false;
    for (int i = 0; i < plen; i++) {
        wchar_t a = Lower(s[i] == L'/' ? L'\\' : s[i]), b = Lower(pre[i] == L'/' ? L'\\' : pre[i]);
        if (a != b) return false;
    }
    return true;
}

// Loader-list walk (read-only, no loader lock). Returns false if the address is in no module.
static bool FindModuleFull(uint64_t addr, uint64_t* base, const wchar_t** full, int* fullLen, const wchar_t** name,
                           int* nameLen)
{
    uint8_t* peb = (uint8_t*)__readgsqword(0x60);
    uint8_t* ldr = *(uint8_t**)(peb + 0x18);
    LIST_ENTRY* head = (LIST_ENTRY*)(ldr + 0x10);              // InLoadOrderModuleList
    int guard = 0;
    for (LIST_ENTRY* e = head->Flink; e != head && guard < 1024; e = e->Flink, guard++) {
        uint8_t* ent = (uint8_t*)e;
        uint64_t b = *(uint64_t*)(ent + 0x30);                   // DllBase
        uint32_t sz = *(uint32_t*)(ent + 0x40);                  // SizeOfImage
        if (addr >= b && addr < b + sz) {
            *base = b;
            *fullLen = *(uint16_t*)(ent + 0x48) / 2;             // FullDllName
            *full = *(const wchar_t**)(ent + 0x50);
            *nameLen = *(uint16_t*)(ent + 0x58) / 2;             // BaseDllName
            *name = *(const wchar_t**)(ent + 0x60);
            return true;
        }
    }
    return false;
}

static bool AfterCall(uint64_t a)
{
    const uint8_t* p = (const uint8_t*)a;
    if (p[-5] == 0xE8) return true;                                       // call rel32
    if (p[-6] == 0xFF && (p[-5] & 0x38) == 0x10) return true;             // call [rip+x] / [reg+d32]
    if (p[-2] == 0xFF && (p[-1] & 0x38) == 0x10) return true;             // call reg / [reg]
    if (p[-3] == 0xFF && (p[-2] & 0x38) == 0x10) return true;             // call [reg+d8]
    if (p[-7] == 0xFF && (p[-6] & 0x38) == 0x10) return true;             // call [reg+sib+d32]
    if (p[-4] == 0xFF && (p[-3] & 0x38) == 0x10) return true;             // call [reg+sib+d8]
    return false;
}

static void Fill(EXCEPTION_POINTERS* ep)
{
    CrashInputs& in = s_in;
    SYSTEMTIME t;
    GetSystemTime(&t);                                                    // UTC
    in.year = t.wYear; in.month = t.wMonth; in.day = t.wDay;
    in.hour = t.wHour; in.minute = t.wMinute; in.second = t.wSecond;
    EXCEPTION_RECORD* er = ep->ExceptionRecord;
    in.code = er->ExceptionCode;
    in.nparams = er->NumberParameters;
    in.param0 = er->NumberParameters >= 1 ? er->ExceptionInformation[0] : 0;
    in.param1 = er->NumberParameters >= 2 ? er->ExceptionInformation[1] : 0;
    uint64_t rip = (uint64_t)er->ExceptionAddress;
    in.where = CW_ANON;
    in.offset = 0;
    in.modName = 0;
    in.modNameLen = 0;
    if (s_exeBase && rip >= s_exeBase && rip < s_exeBase + s_exeSize) { in.where = CW_EXE; in.offset = rip - s_exeBase; }
    else if (s_stubBase && rip >= s_stubBase && rip < s_stubBase + s_stubSize) { in.where = CW_STUB; in.offset = rip - s_stubBase; }
    else {
        uint64_t b; const wchar_t *full, *name; int fl, nl;
        if (FindModuleFull(rip, &b, &full, &fl, &name, &nl)) {
            // Only Windows' own files (incl. graphics drivers) and the game's own folder are named; any other
            // module could tell something about the player's PC, so it is just "other".
            if (HasPrefix(full, fl, s_winDir, s_winDirLen) || HasPrefix(full, fl, s_gameDir, s_gameDirLen)) {
                in.where = CW_MODULE; in.offset = rip - b; in.modName = name; in.modNameLen = nl;
            } else in.where = CW_OTHER;
        }
    }
    in.nframes = 0;
    in.moreFrames = 0;
    __try {
        uint64_t lo = ep->ContextRecord->Rsp, hi = __readgsqword(0x08);  // NT_TIB.StackBase
        for (uint64_t p = lo; p + 8 <= hi && p < lo + 8 * 1024; p += 8) {
            uint64_t v = *(uint64_t*)p;
            if (v > s_exeBase + 0x1000 && v < s_exeBase + s_exeSize && AfterCall(v)) {
                if (in.nframes < CRASH_MAX_FRAMES) in.frames[in.nframes++] = (uint32_t)(v - s_exeBase);
                else { in.moreFrames = 1; break; }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

static LONG WINAPI Filter(EXCEPTION_POINTERS* ep)
{
    if (t_inFilter) return EXCEPTION_CONTINUE_SEARCH;   // a chained filter called back into us
    t_inFilter = 1;
    if (InterlockedExchange(&s_fired, 1) == 0) {
        size_t n = 0;
        __try { Fill(ep); n = FormatCrashBlock(s_buf, sizeof s_buf, s_in); } __except (EXCEPTION_EXECUTE_HANDLER) { n = 0; }
        s_len = n;
        if (n) { SetEvent(s_go); WaitForSingleObject(s_done, 1500); }
    } else {
        WaitForSingleObject(s_done, 1500);              // another thread is already writing; give it time
    }
    LONG r = EXCEPTION_CONTINUE_SEARCH;
    LPTOP_LEVEL_EXCEPTION_FILTER c = s_chain;
    if (c && c != Filter) {
        __try { r = c(ep); } __except (EXCEPTION_EXECUTE_HANDLER) { r = EXCEPTION_CONTINUE_SEARCH; }
    }
    t_inFilter = 0;
    return r;
}

static DWORD WINAPI Writer(void*)
{
    WaitForSingleObject(s_go, INFINITE);
    HANDLE h = CreateFileW(s_path, FILE_APPEND_DATA | SYNCHRONIZE, FILE_SHARE_READ, NULL, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(h, s_buf, (DWORD)s_len, &w, NULL);
        FlushFileBuffers(h);
        CloseHandle(h);
    }
    SetEvent(s_done);
    return 0;
}

// Keep the file small: if it is over 32 KB, keep only the last 20 blocks. Start-up only (safe context).
static void Trim()
{
    HANDLE h = CreateFileW(s_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    LARGE_INTEGER sz = {};
    GetFileSizeEx(h, &sz);
    if (sz.QuadPart <= 32 * 1024 || sz.QuadPart > 4 * 1024 * 1024) { CloseHandle(h); return; }
    DWORD n = (DWORD)sz.QuadPart, r = 0;
    char* buf = (char*)HeapAlloc(GetProcessHeap(), 0, n);
    bool ok = buf && ReadFile(h, buf, n, &r, NULL) && r == n;
    CloseHandle(h);
    if (ok) {
        int blocks = 0;
        DWORD keep = 0;
        for (LONG k = (LONG)n - 9; k >= 0; k--) {       // block starts are "SKEV Fix " at the start of a line
            if ((k == 0 || buf[k - 1] == '\n') && !memcmp(buf + k, "SKEV Fix ", 9)) {
                keep = (DWORD)k;
                if (++blocks == 20) break;
            }
        }
        if (blocks) {
            HANDLE o = CreateFileW(s_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (o != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(o, buf + keep, n - keep, &w, NULL); CloseHandle(o); }
        }
    }
    if (buf) HeapFree(GetProcessHeap(), 0, buf);
}

// Install (or re-install) the filter. Called at start-up and every few seconds from the frame tick.
static void Arm()
{
    if (!s_armed) return;
    LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(Filter);
    if (prev != Filter) s_chain = prev;                 // first call, or someone replaced us: remember theirs
}

// gameDir ends with a backslash. header: the start-up fields of s_in (copied).
static bool Init(const wchar_t* gameDir, const CrashInputs& header, uint64_t exeBase, uint64_t exeSize,
                 uint64_t stubBase, uint64_t stubSize)
{
    s_in = header;
    s_exeBase = exeBase; s_exeSize = exeSize; s_stubBase = stubBase; s_stubSize = stubSize;
    lstrcpynW(s_gameDir, gameDir, MAX_PATH);
    s_gameDirLen = lstrlenW(s_gameDir);
    UINT wl = GetWindowsDirectoryW(s_winDir, MAX_PATH - 2);
    if (wl && wl < MAX_PATH - 2) {
        if (s_winDir[wl - 1] != L'\\') { s_winDir[wl++] = L'\\'; s_winDir[wl] = 0; }
        s_winDirLen = (int)wl;
    }
    if (lstrlenW(gameDir) + 26 >= MAX_PATH) return false;
    lstrcpyW(s_path, gameDir);
    lstrcatW(s_path, L"skevfix_crashreport.txt");
    Trim();
    s_go = CreateEventW(NULL, FALSE, FALSE, NULL);
    s_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!s_go || !s_done) return false;
    HANDLE th = CreateThread(NULL, 64 * 1024, Writer, NULL, 0, NULL);
    if (!th) return false;
    CloseHandle(th);
    s_armed = 1;
    Arm();
    return true;
}

}  // namespace crashcode
