// SKEV Fix - dinput8.dll proxy for SENRAN KAGURA ESTIVAL VERSUS (Steam app 502800), unofficial fan fix.
// The game loads this file as dinput8.dll; on the game's first DirectInput8Create call it checks the exe and
// changes a few small parts of the game's code in memory (see patches_gen.h, generated and checked by
// tools/verify_patches.py). Every call is then forwarded to Windows' own dinput8.dll. No third-party code.
// No CRT stdio or allocation in the exception handlers.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <bcrypt.h>
#include <intrin.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include "version.h"
#include "patches_gen.h"
#include "default_ini.h"
#include "crashcode.h"

#define SKEV_VERSION SKEV_VER_STR

// ------------------------------------------------------------------ globals
static HMODULE g_self;
static uint8_t* g_base;               // exe image base
static wchar_t g_dir[MAX_PATH];        // folder of this DLL (= game folder)
static wchar_t g_iniPath[MAX_PATH], g_logPath[MAX_PATH], g_oldLogPath[MAX_PATH], g_bootPath[MAX_PATH];
static HANDLE g_log = INVALID_HANDLE_VALUE;
static SRWLOCK g_logLock = SRWLOCK_INIT;
static volatile LONG64 g_logBytes;
static LARGE_INTEGER g_qpf;

static int g_cfgEnabled = 1, g_cfgCrashLogger = 1, g_cfgTimeout = 10;
static uint8_t* g_stubPage;
static size_t g_stubPageSize;
static int g_fixOn[FIX_COUNT];         // ini value per fix
static int g_fixApplied[FIX_COUNT];    // 1 = applied
static int g_diagOn;

__declspec(align(16)) static uint8_t g_dummyFlags[0x10000];   // CG_B redirect target for flag-slot pointers
__declspec(align(16)) static uint8_t g_dummyModel[0x10000];   // CG_B (+0xC0 loads) and CG_C redirect target
static volatile LONG g_hits[HIT_COUNT];
static volatile uint64_t g_lastq[HIT_COUNT];
static volatile uint8_t g_p8a21Proceed;
static volatile LONG g_freezeCalls;

struct Regs { uint64_t rax, rcx, rdx, rbx, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15, rflags; };

// ------------------------------------------------------------------ log
static void LogWrite(const char* s, DWORD n)
{
    AcquireSRWLockShared(&g_logLock);
    if (g_log != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(g_log, s, n, &w, NULL);
        InterlockedAdd64(&g_logBytes, w);
    }
    ReleaseSRWLockShared(&g_logLock);
}

static void LogOpen(bool rotateIfBig)
{
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (rotateIfBig && GetFileAttributesExW(g_logPath, GetFileExInfoStandard, &fa) && fa.nFileSizeLow > 1024 * 1024)
        MoveFileExW(g_logPath, g_oldLogPath, MOVEFILE_REPLACE_EXISTING);
    g_log = CreateFileW(g_logPath, FILE_APPEND_DATA | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    LARGE_INTEGER sz = {};
    if (g_log != INVALID_HANDLE_VALUE)
        GetFileSizeEx(g_log, &sz);
    g_logBytes = sz.QuadPart;
}

static void LogRotateIfNeeded()          // main thread only (frame tick); never from the VEH
{
    if (g_logBytes < 1024 * 1024)
        return;
    AcquireSRWLockExclusive(&g_logLock);
    if (g_logBytes >= 1024 * 1024) {
        if (g_log != INVALID_HANDLE_VALUE)
            CloseHandle(g_log);
        g_log = INVALID_HANDLE_VALUE;
        LogOpen(true);
    }
    ReleaseSRWLockExclusive(&g_logLock);
}

static void Logf(const char* fmt, ...)
{
    char buf[1400];
    SYSTEMTIME t;
    GetLocalTime(&t);
    int n = _snprintf_s(buf, sizeof buf, _TRUNCATE, "%04u-%02u-%02u %02u:%02u:%02u.%03u ", t.wYear, t.wMonth, t.wDay,
                        t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
    va_list ap;
    va_start(ap, fmt);
    int m = _vsnprintf_s(buf + n, sizeof buf - n - 2, _TRUNCATE, fmt, ap);
    va_end(ap);
    n += (m < 0) ? (int)strlen(buf + n) : m;
    buf[n++] = '\r';
    buf[n++] = '\n';
    LogWrite(buf, (DWORD)n);
}

static double NowSec()
{
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)g_qpf.QuadPart;
}

// ------------------------------------------------------------------ allocation-free formatting (VEH)
struct Fmt {
    char b[1600];
    int n = 0;
    void s(const char* x) { while (*x && n < (int)sizeof b - 3) b[n++] = *x++; }
    void w(const wchar_t* x, int len) { for (int i = 0; i < len && n < (int)sizeof b - 3; i++) b[n++] = (x[i] < 128) ? (char)x[i] : '?'; }
    void h(uint64_t v) {
        char t[20]; int k = 0;
        do { t[k++] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v);
        s("0x"); while (k && n < (int)sizeof b - 3) b[n++] = t[--k];
    }
    void d(uint64_t v) {
        char t[24]; int k = 0;
        do { t[k++] = (char)('0' + v % 10); v /= 10; } while (v);
        while (k && n < (int)sizeof b - 3) b[n++] = t[--k];
    }
};

// module lookup by walking the loader list (no loader lock; read-only; caller holds __try)
static bool FindModule(uint64_t addr, uint64_t* base, const wchar_t** name, int* nameLen)
{
    uint8_t* peb = (uint8_t*)__readgsqword(0x60);
    uint8_t* ldr = *(uint8_t**)(peb + 0x18);
    LIST_ENTRY* head = (LIST_ENTRY*)(ldr + 0x10);              // InLoadOrderModuleList
    int guard = 0;
    for (LIST_ENTRY* e = head->Flink; e != head && guard < 1024; e = e->Flink, guard++) {
        uint8_t* ent = (uint8_t*)e;
        uint64_t b = *(uint64_t*)(ent + 0x30);
        uint32_t sz = *(uint32_t*)(ent + 0x40);
        if (addr >= b && addr < b + sz) {
            *base = b;
            *nameLen = *(uint16_t*)(ent + 0x58) / 2;
            *name = *(const wchar_t**)(ent + 0x60);
            return true;
        }
    }
    return false;
}

// ------------------------------------------------------------------ crash logger (first-chance, rate-limited, allocation-free)
static __declspec(thread) int t_inVeh;
static volatile LONG g_vehTotal;
static volatile LONG64 g_vehSite[64];
static volatile LONG g_vehSiteCount[64];
static uint64_t g_exeSize;

using crashcode::AfterCall;

static void VehLog(EXCEPTION_POINTERS* ep)
{
    CONTEXT* c = ep->ContextRecord;
    EXCEPTION_RECORD* er = ep->ExceptionRecord;
    uint64_t rip = (uint64_t)er->ExceptionAddress;
    // per-site rate limit: 3 per distinct site, 50 per run
    int slot = -1;
    for (int i = 0; i < 64; i++) {
        LONG64 v = g_vehSite[i];
        if (v == (LONG64)rip) { slot = i; break; }
        if (v == 0 && InterlockedCompareExchange64(&g_vehSite[i], (LONG64)rip, 0) == 0) { slot = i; break; }
        if (g_vehSite[i] == (LONG64)rip) { slot = i; break; }
    }
    if (slot < 0) return;
    if (InterlockedIncrement(&g_vehSiteCount[slot]) > 3) return;
    if (InterlockedIncrement(&g_vehTotal) > 50) return;

    Fmt f;
    SYSTEMTIME t;
    GetLocalTime(&t);
    f.d(t.wYear); f.s("-"); if (t.wMonth < 10) f.s("0"); f.d(t.wMonth); f.s("-"); if (t.wDay < 10) f.s("0"); f.d(t.wDay);
    f.s(" "); if (t.wHour < 10) f.s("0"); f.d(t.wHour); f.s(":"); if (t.wMinute < 10) f.s("0"); f.d(t.wMinute);
    f.s(":"); if (t.wSecond < 10) f.s("0"); f.d(t.wSecond);
    f.s(" CRASH-LOG first-chance code="); f.h(er->ExceptionCode); f.s(" at ");
    uint64_t mb = 0; const wchar_t* mn = 0; int ml = 0;
    if (FindModule(rip, &mb, &mn, &ml)) { f.w(mn, ml); f.s("+"); f.h(rip - mb); }
    else f.h(rip);
    if ((uint64_t)g_base && rip >= (uint64_t)g_base && rip < (uint64_t)g_base + g_exeSize) { f.s(" (exe RVA "); f.h(rip - (uint64_t)g_base); f.s(")"); }
    if (er->ExceptionCode == 0xC0000005 && er->NumberParameters >= 2) {
        f.s(er->ExceptionInformation[0] == 0 ? " read " : er->ExceptionInformation[0] == 1 ? " write " : " exec ");
        f.h(er->ExceptionInformation[1]);
    }
    f.s(" tid="); f.d(GetCurrentThreadId());
    f.s(" | rax="); f.h(c->Rax); f.s(" rbx="); f.h(c->Rbx); f.s(" rcx="); f.h(c->Rcx); f.s(" rdx="); f.h(c->Rdx);
    f.s(" rsi="); f.h(c->Rsi); f.s(" rdi="); f.h(c->Rdi); f.s(" rbp="); f.h(c->Rbp); f.s(" rsp="); f.h(c->Rsp);
    f.s(" r8="); f.h(c->R8); f.s(" r9="); f.h(c->R9); f.s(" r10="); f.h(c->R10); f.s(" r11="); f.h(c->R11);
    f.s(" r12="); f.h(c->R12); f.s(" r13="); f.h(c->R13); f.s(" r14="); f.h(c->R14); f.s(" r15="); f.h(c->R15);
    // exe return addresses on the stack (bounded by the TEB stack range)
    f.s(" | exe stack:");
    uint64_t lo = c->Rsp, hi = __readgsqword(0x08);                       // NT_TIB.StackBase
    int found = 0;
    __try {
        for (uint64_t p = lo; p + 8 <= hi && p < lo + 8 * 512 && found < 16; p += 8) {
            uint64_t v = *(uint64_t*)p;
            if (g_base && v > (uint64_t)g_base + 0x1000 && v < (uint64_t)g_base + g_exeSize && AfterCall(v)) {
                f.s(" "); f.h(v - (uint64_t)g_base); found++;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { f.s(" (scan stopped)"); }
    f.s("\r\n");
    // shared lock only if free (never block or rotate in here)
    if (TryAcquireSRWLockShared(&g_logLock)) {
        if (g_log != INVALID_HANDLE_VALUE) {
            DWORD w;
            WriteFile(g_log, f.b, (DWORD)f.n, &w, NULL);
            FlushFileBuffers(g_log);
        }
        ReleaseSRWLockShared(&g_logLock);
    }
}

static LONG CALLBACK CrashVeh(EXCEPTION_POINTERS* ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != 0xC0000005 && code != 0xC000001D)
        return EXCEPTION_CONTINUE_SEARCH;
    if (t_inVeh)
        return EXCEPTION_CONTINUE_SEARCH;
    t_inVeh = 1;
    __try { VehLog(ep); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    t_inVeh = 0;
    return EXCEPTION_CONTINUE_SEARCH;
}

// ------------------------------------------------------------------ P8A (Shinobi Dojo)
struct WaitClock { double elapsed, last; bool on; };
static WaitClock g_w2, g_w21;
static bool g_p8aLoggedFound, g_p8a21Logged;

static void ClockStart(WaitClock* w) { w->elapsed = 0; w->last = NowSec(); w->on = true; }
static void ClockTick(WaitClock* w)    // stall-robust: each call adds at most 0.25 s
{
    double now = NowSec();
    if (!w->on) { ClockStart(w); return; }
    double d = now - w->last;
    if (d < 0) d = 0;
    if (d > 0.25) d = 0.25;
    w->elapsed += d;
    w->last = now;
}

static const char* BoardName(uint64_t handleAddr, char* tmp, size_t tn)
{
    uint64_t rva = handleAddr - (uint64_t)g_base;
    if (rva == 0xE50318 || rva == 0xE50580) return "TotalPoint";
    if (rva >= 0xE48E60 && rva < 0xE48E60 + 8 * 0x20 && (rva - 0xE48E60) % 0x20 == 0) {
        uint64_t p = *(uint64_t*)(g_base + 0x5D7280 + 8 * ((rva - 0xE48E60) / 0x20));
        if (p > (uint64_t)g_base && p < (uint64_t)g_base + g_exeSize) return (const char*)p;
    }
    _snprintf_s(tmp, tn, _TRUNCATE, "board at RVA 0x%llx", (unsigned long long)rva);
    return tmp;
}

extern "C" void hk_p8a_case0(Regs*)
{
    __try {
        ClockStart(&g_w2);
        g_p8aLoggedFound = false;
        Logf("P8A: Dojo own-rank lookup started (TotalPoint); timeout %d s", g_cfgTimeout);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

extern "C" void hk_p8a_case1(Regs* r)
{
    __try {
        uint8_t* hub = (uint8_t*)r->rbx;
        uint8_t* lb = g_base + 0xE50318;
        if (*(uint64_t*)lb != 0) {
            *(int32_t*)(hub + 0x208) = 2;                                     // original behaviour
            if (!g_p8aLoggedFound) { Logf("P8A: TotalPoint found after %.1f s -> normal path", g_w2.elapsed); g_p8aLoggedFound = true; }
            return;
        }
        ClockTick(&g_w2);
        uint8_t* blk = *(uint8_t**)(lb + 8);
        uint64_t pending = blk ? *(uint64_t*)(blk + 0x18) : 0;
        const char* why = NULL;
        if (!pending)
            why = "no lookup pending (Steam refused the call, or the result said failed/not found)";
        else if (g_w2.elapsed >= g_cfgTimeout) {
            *(uint64_t*)(blk + 0x18) = 0;                                    // gave up: a late result is ignored by Run()
            why = "timeout; a late result will be ignored";
        }
        if (why) {
            *(int32_t*)(hub + 0x208) = 4;                                     // game's own "no profile" path
            Logf("P8A: Dojo own-rank lookup gave up after %.1f s: %s -> empty profile, menu continues", g_w2.elapsed, why);
            g_w2.on = false;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

extern "C" void hk_p8a_findfail(Regs* r)
{
    __try {
        char tmp[64];
        uint64_t hv = *(uint64_t*)r->rcx;                                     // m_pObj -> &handle
        int io = (int)(r->r8 & 0xFF);
        int found = io ? -1 : *(uint8_t*)(r->rdx + 8);
        Logf("P8A: LeaderboardFindResult '%s': io_failure=%d found=%d", BoardName(hv, tmp, sizeof tmp), io, found);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

extern "C" void hk_p8a21_start(Regs*)
{
    __try {
        ClockStart(&g_w21);
        g_p8a21Proceed = 0;
        g_p8a21Logged = false;
        Logf("P8A: ranking screen lookups started (8 boards); timeout %d s", g_cfgTimeout);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

extern "C" void hk_p8a21_wait(Regs*)
{
    __try {
        if (g_p8a21Proceed) return;
        ClockTick(&g_w21);
        int missing = 0, pending = 0;
        for (int i = 0; i < 8; i++) {
            uint8_t* h = g_base + 0xE48E60 + 0x20 * i;
            if (*(uint64_t*)h) continue;
            missing++;
            uint8_t* blk = *(uint8_t**)(h + 8);
            if (blk && *(uint64_t*)(blk + 0x18)) pending++;
        }
        bool timeout = pending && g_w21.elapsed >= g_cfgTimeout;
        if (pending && !timeout) return;
        if (timeout) {
            for (int i = 0; i < 8; i++) {
                uint8_t* h = g_base + 0xE48E60 + 0x20 * i;
                uint8_t* blk = *(uint8_t**)(h + 8);
                if (!*(uint64_t*)h && blk) *(uint64_t*)(blk + 0x18) = 0;
            }
        }
        g_p8a21Proceed = 1;
        if (!g_p8a21Logged) {
            Logf("P8A: ranking screen continues after %.1f s with %d of 8 boards missing (%s)", g_w21.elapsed, missing,
                 timeout ? "timeout; late results ignored" : "lookups failed");
            g_p8a21Logged = true;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

// ------------------------------------------------------------------ frame tick: guard counters, online room, DIAG_P5
static LONG g_hitsLogged[HIT_COUNT];
static int g_hitLines[HIT_COUNT];
static double g_hitSummaryAt[HIT_COUNT];
static int g_inRoom = -1;
struct P5State { uint32_t flags, t40, t48, t74, t78, fps; int dclass; };
static P5State g_p5;          // last logged state
static P5State g_p5Cand;      // current candidate state (logged once stable for P5_STABLE_SEC)
static bool g_p5Init;
static int g_p5Lines, g_p5Hitches, g_p5Suppressed, g_p5Flickers;
static double g_p5WindowStart, g_p5CandSince;
static const double P5_STABLE_SEC = 0.5;
static LONG g_freezeLogged;

static const char* HitName(int i, uint32_t* rva)
{
    switch (i) {
    case HIT_CGA: *rva = 0xF1F02; return "CG_A skipped unloaded resource entry";
    case HIT_CGA2: *rva = 0xF1F3E; return "CG_A bad node-array pointer treated as NULL";
    case HIT_CGC1: *rva = 0xEA929; return "CG_C CreateParts NULL model -> dummy";
    case HIT_CGC2: *rva = 0xEA32A; return "CG_C size calc NULL model -> dummy";
    }
    for (int f = 0; f < FIX_COUNT; f++)
        if (!strcmp(g_fixes[f].key, "CG_B") && i - HIT_CGB0 < g_fixes[f].nsites) { *rva = g_fixes[f].sites[i - HIT_CGB0].rva; break; }
    return "CG_B NULL slot pointer -> dummy";
}

static void DrainHits(double now)
{
    for (int i = 0; i < HIT_COUNT; i++) {
        LONG v = g_hits[i];
        if (v == g_hitsLogged[i]) continue;
        uint32_t rva = 0;
        const char* nm = HitName(i, &rva);
        uint64_t q = g_lastq[i];
        if (g_hitLines[i] < 20 || now - g_hitSummaryAt[i] > 300) {
            if ((i == HIT_CGC1 || i == HIT_CGC2) && q > (uint64_t)g_base && q < (uint64_t)g_base + g_exeSize)
                Logf("GUARD %s at RVA 0x%x: total %ld, caller RVA 0x%llx", nm, rva, v, (unsigned long long)(q - (uint64_t)g_base));
            else if (i == HIT_CGA)
                Logf("GUARD %s at RVA 0x%x: total %ld, last resource id 0x%llx", nm, rva, v, (unsigned long long)(q & 0xFFFFFFFF));
            else if (i == HIT_CGA2)
                Logf("GUARD %s at RVA 0x%x: total %ld, last pointer 0x%llx", nm, rva, v, (unsigned long long)q);
            else
                Logf("GUARD %s at RVA 0x%x: total %ld", nm, rva, v);
            g_hitLines[i]++;
            g_hitSummaryAt[i] = now;
            g_hitsLogged[i] = v;
        }
    }
}

static int DeltaClass(float d)
{
    if (!(d == d)) return 9;
    if (d < 0.75f) return 0;
    if (d < 1.5f) return 1;
    if (d < 2.5f) return 2;
    if (d <= 4.0f) return 3;
    return 4;
}
static const char* g_dclassName[] = {"<0.75", "~1 (60fps)", "~2 (30fps)", "2.5-4", ">4 (hitch)", "", "", "", "", "NaN"};

static void DiagP5(double now)
{
    P5State s;
    s.flags = *(uint32_t*)(g_base + 0xD0FEFC);
    s.t40 = *(uint32_t*)(g_base + 0xE43E90 + 0x40);
    s.t48 = *(uint32_t*)(g_base + 0xE43E90 + 0x48);
    s.t74 = *(uint32_t*)(g_base + 0xE43E90 + 0x74);
    s.t78 = *(uint32_t*)(g_base + 0xE43E90 + 0x78);
    s.fps = *(uint32_t*)(g_base + 0x60FC14);
    float delta = *(float*)(g_base + 0x60FC00);                       // previous frame's delta (tick runs before limiter)
    s.dclass = DeltaClass(delta);
    if (now - g_p5WindowStart > 600) {                                // at most 200 P5 lines per 10 minutes
        if (g_p5Suppressed) Logf("P5: %d state changes not logged in the last 10 min (rate limit)", g_p5Suppressed);
        if (g_p5Flickers) Logf("P5: %d short-lived state changes (< %.1f s) in the last 10 min, not logged", g_p5Flickers, P5_STABLE_SEC);
        g_p5WindowStart = now; g_p5Lines = 0; g_p5Suppressed = 0; g_p5Flickers = 0;
    }
    if (s.dclass == 4 && g_p5Hitches < 20) { Logf("P5: hitch frame delta %.2f (1.0 = 1/60 s)", delta); g_p5Hitches++; }
    LONG fc = g_freezeCalls;
    if (fc != g_freezeLogged) {
        if (g_p5Lines < 200) { Logf("P5: popup world-freeze routine called (total %ld)", fc); g_p5Lines++; } else g_p5Suppressed++;
        g_freezeLogged = fc;
    }
    // Log a state only after it has held for P5_STABLE_SEC: at the title screen flags bit 0x20 toggles for single
    // frames several times a second (smoke test 1), which flooded the log. Those flips are counted instead.
    if (!g_p5Init || memcmp(&s, &g_p5Cand, sizeof s)) {
        if (g_p5Init && memcmp(&g_p5Cand, &g_p5, sizeof s)) g_p5Flickers++;   // candidate died before it was logged
        g_p5Cand = s;
        g_p5CandSince = now;
    }
    if (!g_p5Init || (memcmp(&g_p5Cand, &g_p5, sizeof s) && now - g_p5CandSince >= P5_STABLE_SEC)) {
        s = g_p5Cand;
        if (g_p5Lines < 200) {
            Logf("P5: flags=%08x tut40=%08x tut48=%08x tut74=%08x tut78=%08x targetFps=%u delta=%s",
                 s.flags, s.t40, s.t48, s.t74, s.t78, s.fps, g_dclassName[s.dclass]);
            g_p5Lines++;
        } else g_p5Suppressed++;
        g_p5 = s;
        g_p5Init = true;
    }
}

static double g_rearmAt;

extern "C" void hk_frame_tick(Regs*)
{
    __try {
        double now = NowSec();
        DrainHits(now);
        if (now - g_rearmAt > 5.0) { crashcode::Arm(); g_rearmAt = now; }   // keep the crash-code filter installed
        int room = *(uint8_t*)(g_base + 0xE47840 + 0xC) ? 1 : 0;        // game's own "in an online room" flag
        if (room != g_inRoom) {
            if (g_inRoom != -1 || room)
                Logf("ONLINE: %s an online room (fixes stay as they were set at start-up)", room ? "entered" : "left");
            g_inRoom = room;
        }
        if (g_diagOn) DiagP5(now);
        LogRotateIfNeeded();
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

extern "C" void hk_freeze_enter(Regs*) { InterlockedIncrement(&g_freezeCalls); }

// ------------------------------------------------------------------ ini (defaults: default_ini.h)
static int IniSwitch(const wchar_t* sec, const wchar_t* key, int def, char* report, size_t rn)
{
    wchar_t v[32];
    GetPrivateProfileStringW(sec, key, L"\x01", v, 32, g_iniPath);
    int out = def;
    const char* note = "";
    if (v[0] == 1) note = "(missing, default)";
    else if (!wcscmp(v, L"0")) out = 0;
    else if (!wcscmp(v, L"1")) out = 1;
    else note = "(bad value, default)";
    size_t l = strlen(report);
    _snprintf_s(report + l, rn - l, _TRUNCATE, " %ls=%d%s", key, out, note);
    return out;
}

static void ReadIni(char* report, size_t rn)
{
    if (GetFileAttributesW(g_iniPath) == INVALID_FILE_ATTRIBUTES) {
        HANDLE h = CreateFileW(g_iniPath, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD w;
            WriteFile(h, kDefaultIni, (DWORD)strlen(kDefaultIni), &w, NULL);
            CloseHandle(h);
            strcat_s(report, rn, " [ini created with defaults]");
        } else strcat_s(report, rn, " [ini missing and could not be created; defaults]");
    }
    g_cfgEnabled = IniSwitch(L"General", L"Enabled", 1, report, rn);
    g_cfgCrashLogger = IniSwitch(L"General", L"CrashLogger", 1, report, rn);
    for (int f = 0; f < FIX_COUNT; f++) {
        if (!g_fixes[f].ini) { g_fixOn[f] = 1; continue; }
        wchar_t key[64];
        MultiByteToWideChar(CP_ACP, 0, g_fixes[f].ini, -1, key, 64);
        g_fixOn[f] = IniSwitch(L"Fixes", key, g_fixes[f].def, report, rn);
    }
    wchar_t v[32];
    GetPrivateProfileStringW(L"P8A", L"TimeoutSeconds", L"10", v, 32, g_iniPath);
    wchar_t* end = NULL;
    long t = wcstol(v, &end, 10);
    const char* note = "";
    if (end == v || *end) { t = 10; note = "(bad value, default)"; }
    if (t < 3) { t = 3; note = "(clamped)"; }
    if (t > 120) { t = 120; note = "(clamped)"; }
    g_cfgTimeout = (int)t;
    size_t l = strlen(report);
    _snprintf_s(report + l, rn - l, _TRUNCATE, " TimeoutSeconds=%d%s", g_cfgTimeout, note);
}

// ------------------------------------------------------------------ patch engine (all-or-nothing per fix, other threads suspended)
static void* g_syms[SYM_COUNT];

static uint8_t* AllocNear(uint8_t* base, size_t img, size_t need)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    uintptr_t gran = si.dwAllocationGranularity;
    uintptr_t b = (uintptr_t)base, e = b + img;
    const uintptr_t span = 0x7FF00000;                       // keep every rel32 between stub and exe inside +-2 GB
    uintptr_t hiLimit = b + span - need, loLimit = (e > span) ? e - span : gran;
    MEMORY_BASIC_INFORMATION mbi;
    for (uintptr_t p = (e + gran - 1) & ~(gran - 1); p < hiLimit;) {      // upward
        if (!VirtualQuery((void*)p, &mbi, sizeof mbi)) break;
        if (mbi.State == MEM_FREE && (uintptr_t)mbi.BaseAddress + mbi.RegionSize - p >= need) {
            void* r = VirtualAlloc((void*)p, need, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (r) return (uint8_t*)r;
        }
        uintptr_t nx = ((uintptr_t)mbi.BaseAddress + mbi.RegionSize + gran - 1) & ~(gran - 1);
        p = nx > p ? nx : p + gran;
    }
    for (uintptr_t p = ((b - need) & ~(gran - 1)); p > loLimit && p < b; p -= gran) {   // downward
        if (!VirtualQuery((void*)p, &mbi, sizeof mbi)) break;
        if (mbi.State == MEM_FREE && (uintptr_t)mbi.BaseAddress + mbi.RegionSize - p >= need) {
            void* r = VirtualAlloc((void*)p, need, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (r) return (uint8_t*)r;
        }
    }
    return NULL;
}

struct Write { uint8_t* at; uint8_t bytes[32]; int len; int fix; };
static Write g_writes[256];
static int g_nwrites;

static bool RipInWrites(uint64_t rip)
{
    for (int i = 0; i < g_nwrites; i++)
        if (rip >= (uint64_t)g_writes[i].at && rip < (uint64_t)g_writes[i].at + g_writes[i].len) return true;
    return false;
}

// Suspend all other threads, check none is inside a range we rewrite, then write. Returns false if it gave up.
static bool WriteAllSuspended(int* busyRetries)
{
    DWORD me = GetCurrentThreadId(), pid = GetCurrentProcessId();
    for (int attempt = 0; attempt < 50; attempt++) {
        HANDLE ths[512];
        int n = 0;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) return false;
        THREADENTRY32 te;
        te.dwSize = sizeof te;
        for (BOOL ok = Thread32First(snap, &te); ok && n < 512; ok = Thread32Next(snap, &te)) {
            if (te.th32OwnerProcessID != pid || te.th32ThreadID == me) continue;
            HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
            if (h) ths[n++] = h;
        }
        CloseHandle(snap);
        int susp = 0;
        bool busy = false;
        for (int i = 0; i < n; i++) {
            if (SuspendThread(ths[i]) == (DWORD)-1) { CloseHandle(ths[i]); ths[i] = NULL; continue; }
            susp++;
            CONTEXT c;
            c.ContextFlags = CONTEXT_CONTROL;
            if (GetThreadContext(ths[i], &c) && RipInWrites(c.Rip)) busy = true;
        }
        if (!busy) {
            for (int w = 0; w < g_nwrites; w++) {
                DWORD old, tmp;
                if (VirtualProtect(g_writes[w].at, g_writes[w].len, PAGE_EXECUTE_READWRITE, &old)) {
                    memcpy(g_writes[w].at, g_writes[w].bytes, g_writes[w].len);
                    VirtualProtect(g_writes[w].at, g_writes[w].len, old, &tmp);
                    FlushInstructionCache(GetCurrentProcess(), g_writes[w].at, g_writes[w].len);
                } else g_writes[w].len = -g_writes[w].len;                    // mark failed
            }
        }
        for (int i = 0; i < n; i++) if (ths[i]) { ResumeThread(ths[i]); CloseHandle(ths[i]); }
        if (!busy) return true;
        (*busyRetries)++;
        Sleep(2);
    }
    return false;
}

static void ApplyPatches()
{
    char why[FIX_COUNT][96] = {};
    bool ok[FIX_COUNT];
    size_t stubBytes = 0;
    for (int f = 0; f < FIX_COUNT; f++) {
        ok[f] = g_fixOn[f] != 0;
        if (!ok[f]) { strcpy_s(why[f], "disabled by ini"); continue; }
        if (!strcmp(g_fixes[f].key, "DIAG_P5")) g_diagOn = 1;
        for (int s = 0; s < g_fixes[f].nsites && ok[f]; s++) {
            const PSite& st = g_fixes[f].sites[s];
            if (memcmp(g_base + st.rva, st.expect, st.len)) {
                ok[f] = false;
                _snprintf_s(why[f], sizeof why[f], _TRUNCATE, "skipped: mismatch at RVA 0x%X", st.rva);
            } else if (st.kind) stubBytes += (g_stubs[st.stub].len + 15) & ~15;
        }
    }
    uint8_t* page = NULL;
    size_t pageSize = (stubBytes + 0xFFFF) & ~(size_t)0xFFFF;
    if (stubBytes) {
        page = AllocNear(g_base, SKEV_SIZE_OF_IMAGE, pageSize);
        if (!page) Logf("patch: could not allocate stub memory within 2 GB of the exe; fixes that need stubs are skipped");
    }
    // write stubs (RW), fixups, then RX
    size_t at = 0;
    g_nwrites = 0;
    for (int f = 0; f < FIX_COUNT; f++) {
        if (!ok[f]) continue;
        int first = g_nwrites;
        for (int s = 0; s < g_fixes[f].nsites && ok[f]; s++) {
            const PSite& st = g_fixes[f].sites[s];
            Write& w = g_writes[g_nwrites];
            w.at = g_base + st.rva;
            w.len = st.len;
            w.fix = f;
            if (st.kind == 0) {
                memcpy(w.bytes, st.repl, st.len);
            } else {
                if (!page) { ok[f] = false; strcpy_s(why[f], "skipped: no stub memory"); break; }
                const PStub& sb = g_stubs[st.stub];
                uint8_t* code = page + at;
                memcpy(code, sb.code, sb.len);
                for (int k = 0; k < sb.nfix; k++) {
                    const PFixup& fx = sb.fix[k];
                    if (fx.kind == 1) {
                        int64_t d = (int64_t)(g_base + fx.arg) - (int64_t)(code + fx.off + 4);
                        if (d != (int32_t)d) { ok[f] = false; strcpy_s(why[f], "skipped: stub out of rel32 range"); }
                        int32_t d32 = (int32_t)d;
                        memcpy(code + fx.off, &d32, 4);
                    } else {
                        uint64_t v = (uint64_t)g_syms[fx.arg] + fx.addend;
                        memcpy(code + fx.off, &v, 8);
                    }
                }
                at += (sb.len + 15) & ~15;
                int64_t d = (int64_t)code - (int64_t)(w.at + 5);
                if (d != (int32_t)d) { ok[f] = false; strcpy_s(why[f], "skipped: site out of rel32 range"); break; }
                int32_t d32 = (int32_t)d;
                w.bytes[0] = st.kind == 1 ? 0xE9 : 0xE8;
                memcpy(w.bytes + 1, &d32, 4);
                for (int k = 5; k < st.len; k++) w.bytes[k] = 0x90;
            }
            g_nwrites++;
        }
        if (!ok[f]) g_nwrites = first;                     // all-or-nothing per fix
    }
    if (page) {
        DWORD old;
        VirtualProtect(page, pageSize, PAGE_EXECUTE_READ, &old);
        FlushInstructionCache(GetCurrentProcess(), page, pageSize);
        g_stubPage = page;
        g_stubPageSize = pageSize;
    }
    int busy = 0;
    bool wrote = g_nwrites ? WriteAllSuspended(&busy) : true;
    for (int f = 0; f < FIX_COUNT; f++) {
        if (!ok[f]) continue;
        bool all = wrote;
        for (int w = 0; w < g_nwrites; w++) if (g_writes[w].fix == f && g_writes[w].len < 0) all = false;
        g_fixApplied[f] = all;
        if (!all) strcpy_s(why[f], wrote ? "failed: VirtualProtect" : "skipped: another thread was inside a patch site");
    }
    Logf("patch: stub memory %s, %d site writes, %d busy retries", page ? "near exe OK" : "not needed/none", g_nwrites, busy);
    for (int f = 0; f < FIX_COUNT; f++)
        Logf("fix %-8s %-26s %s (%d site%s)", g_fixes[f].key, g_fixes[f].ini ? g_fixes[f].ini : "(core)",
             g_fixApplied[f] ? "applied" : why[f], g_fixes[f].nsites, g_fixes[f].nsites == 1 ? "" : "s");
    for (int f = 0; f < FIX_COUNT; f++)
        if (!strcmp(g_fixes[f].key, "DIAG_P5") && !g_fixApplied[f]) g_diagOn = 0;
}

// ------------------------------------------------------------------ init
// SHA-256 of a file as 64 hex digits ("unknown" if it cannot be read). Start-up only.
static void HashFile(const wchar_t* path, char* out, size_t on)
{
    strcpy_s(out, on, "unknown");
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hh = NULL;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0 &&
        BCryptCreateHash(alg, &hh, NULL, 0, NULL, 0, 0) == 0) {
        static uint8_t buf[65536];
        DWORD r;
        while (ReadFile(h, buf, sizeof buf, &r, NULL) && r) BCryptHashData(hh, buf, r, 0);
        uint8_t d[32];
        if (BCryptFinishHash(hh, d, 32, 0) == 0)
            for (int i = 0; i < 32; i++) _snprintf_s(out + 2 * i, on - 2 * i, _TRUNCATE, "%02x", d[i]);
    }
    if (hh) BCryptDestroyHash(hh);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(h);
}

static void SetPaths()
{
    GetModuleFileNameW(g_self, g_dir, MAX_PATH);
    wchar_t* slash = wcsrchr(g_dir, L'\\');
    if (slash) slash[1] = 0;
    _snwprintf_s(g_iniPath, MAX_PATH, _TRUNCATE, L"%lsskevfix.ini", g_dir);
    _snwprintf_s(g_logPath, MAX_PATH, _TRUNCATE, L"%lsskevfix.log", g_dir);
    _snwprintf_s(g_oldLogPath, MAX_PATH, _TRUNCATE, L"%lsskevfix.old.log", g_dir);
    _snwprintf_s(g_bootPath, MAX_PATH, _TRUNCATE, L"%lsskevfix.boot", g_dir);
}

static void FillSyms()
{
    void* syms[SYM_COUNT] = {};
    syms[SYM_DUMMY_FLAGS] = g_dummyFlags;
    syms[SYM_DUMMY_MODEL] = g_dummyModel;
    syms[SYM_HITS] = (void*)g_hits;
    syms[SYM_LASTQ] = (void*)g_lastq;
    syms[SYM_P8A21_PROCEED] = (void*)&g_p8a21Proceed;
    syms[FN_P8A_CASE0] = (void*)hk_p8a_case0;
    syms[FN_P8A_CASE1] = (void*)hk_p8a_case1;
    syms[FN_P8A_FINDFAIL] = (void*)hk_p8a_findfail;
    syms[FN_P8A21_START] = (void*)hk_p8a21_start;
    syms[FN_P8A21_WAIT] = (void*)hk_p8a21_wait;
    syms[FN_FRAME_TICK] = (void*)hk_frame_tick;
    syms[FN_FREEZE_ENTER] = (void*)hk_freeze_enter;
    memcpy(g_syms, syms, sizeof syms);
}

// crash-code start-up fields (the strings must outlive Init)
static char g_hash8[9];
static char g_fixList[128];

static void StartCrashCode(const IMAGE_NT_HEADERS64* nt, int exeFile)
{
    CrashInputs in = {};
    in.version = SKEV_VERSION;
    in.dllHash8 = g_hash8;
    in.winBuild = *(volatile ULONG*)0x7FFE0260 & 0x0FFFFFFF;            // KUSER_SHARED_DATA.NtBuildNumber
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    in.isWine = ntdll && GetProcAddress(ntdll, "wine_get_version") ? 1 : 0;
    in.exeOk = 1;
    in.sizeOfImage = nt->OptionalHeader.SizeOfImage;
    in.timeDateStamp = nt->FileHeader.TimeDateStamp;
    in.exeFile = exeFile;
    g_fixList[0] = 0;
    for (int f = 0; f < FIX_COUNT; f++) {
        if (!g_fixApplied[f] || !g_fixes[f].ini) continue;           // core parts (TICK) are not listed
        if (g_fixList[0]) strcat_s(g_fixList, " ");
        strcat_s(g_fixList, g_fixes[f].key);
    }
    in.fixes = g_fixList;
    bool ok = crashcode::Init(g_dir, in, (uint64_t)g_base, g_exeSize, (uint64_t)g_stubPage, g_stubPageSize);
    Logf("crash code: %s", ok ? "on (after a crash the game cannot survive, a short block is added to skevfix_crashreport.txt)"
                              : "could not start; no crash code this session");
}

static void Init()
{
    QueryPerformanceFrequency(&g_qpf);
    double t0 = NowSec();
    SetPaths();
    LogOpen(true);
    char hash[80];
    wchar_t self[MAX_PATH];
    if (GetModuleFileNameW(g_self, self, MAX_PATH)) HashFile(self, hash, sizeof hash);
    else strcpy_s(hash, "unknown");
    memcpy(g_hash8, hash, 8);
    g_hash8[8] = 0;
    g_base = (uint8_t*)GetModuleHandleW(NULL);
    wchar_t exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    Logf("==== SKEV Fix %s session start pid=%lu build sha256=%s", SKEV_VERSION, GetCurrentProcessId(), hash);
    const wchar_t* exeName = wcsrchr(exe, L'\\');             // file name only: no full paths in the log
    Logf("exe: %ls", exeName ? exeName + 1 : exe);
    static char report[2048];
    report[0] = 0;
    ReadIni(report, sizeof report);
    Logf("ini:%s", report);

    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)g_base;
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(g_base + dos->e_lfanew);
    g_exeSize = nt->OptionalHeader.SizeOfImage;
    const wchar_t* nm = wcsrchr(exe, L'\\');
    bool exeOk = nm && !_wcsicmp(nm + 1, L"SKEstivalVersus.exe") && nt->OptionalHeader.SizeOfImage == SKEV_SIZE_OF_IMAGE &&
                 nt->FileHeader.TimeDateStamp == SKEV_TIMESTAMP;
    Logf("exe check: %s (SizeOfImage 0x%lx, TimeDateStamp 0x%lx, base %p); patch table verify=%d", exeOk ? "OK" : "UNKNOWN EXE",
         nt->OptionalHeader.SizeOfImage, nt->FileHeader.TimeDateStamp, g_base, SKEV_VERIFY_OK);
    if (!exeOk || !SKEV_VERIFY_OK) { Logf("pass-through: unknown exe or unverified patch table; nothing applied"); return; }
    // Whole-file hash: tells "the Steam file" from "changed by another tool". Information only: each fix still
    // checks every byte it changes and is skipped on any mismatch.
    char exeHash[80];
    HashFile(exe, exeHash, sizeof exeHash);
    int exeFile = !strcmp(exeHash, "unknown") ? 0 : !strcmp(exeHash, SKEV_EXE_SHA256) ? 1 : 2;
    Logf("exe file: %s", exeFile == 1 ? "original Steam file"
                         : exeFile == 2 ? "changed by another tool (each fix still checks the bytes it changes)"
                                        : "could not be read");
    if (!g_cfgEnabled) { Logf("pass-through: Enabled=0 in skevfix.ini; nothing applied"); return; }
    if (GetFileAttributesW(g_bootPath) != INVALID_FILE_ATTRIBUTES) {
        Logf("pass-through: skevfix.boot exists, so the previous start died while patching; nothing applied. "
             "Delete skevfix.boot to try again.");
        return;
    }
    if (g_cfgCrashLogger) {
        Logf("crash logger: on (first-chance access violations; the game may handle some itself; /GS failures 0xC0000409 bypass it)");
        AddVectoredExceptionHandler(1, CrashVeh);
    }
    HANDLE b = CreateFileW(g_bootPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (b != INVALID_HANDLE_VALUE) CloseHandle(b);
    FillSyms();
    ApplyPatches();
    HMODULE pin;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)&Init, &pin);
    DeleteFileW(g_bootPath);
    if (g_cfgCrashLogger) StartCrashCode(nt, exeFile);
    Logf("DirectInput8Create -> patched; init done in %.1f ms (DLL pinned)", (NowSec() - t0) * 1000.0);
}

static INIT_ONCE g_initOnce = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK InitOnceFn(PINIT_ONCE, PVOID, PVOID*)
{
    __try { Init(); }
    __except (EXCEPTION_EXECUTE_HANDLER) { Logf("init: exception 0x%08lx; continuing without (further) fixes", GetExceptionCode()); }
    return TRUE;
}

// ------------------------------------------------------------------ real dinput8 forwarding (System32 copy, loaded on first use)
static HMODULE g_real;
static INIT_ONCE g_realOnce = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK LoadRealFn(PINIT_ONCE, PVOID, PVOID*)
{
    wchar_t p[MAX_PATH];
    UINT n = GetSystemDirectoryW(p, MAX_PATH);
    if (n && n < MAX_PATH - 16) {
        wcscat_s(p, L"\\dinput8.dll");
        g_real = LoadLibraryW(p);
    }
    return TRUE;
}
static FARPROC Real(const char* name)
{
    InitOnceExecuteOnce(&g_realOnce, LoadRealFn, NULL, NULL);
    return g_real ? GetProcAddress(g_real, name) : NULL;
}

typedef HRESULT(WINAPI* PFN_DI8C)(HINSTANCE, DWORD, const IID*, void**, void*);
extern "C" HRESULT WINAPI SKEV_DirectInput8Create(HINSTANCE h, DWORD v, const IID* riid, void** out, void* outer)
{
    InitOnceExecuteOnce(&g_initOnce, InitOnceFn, NULL, NULL);
    PFN_DI8C fn = (PFN_DI8C)Real("DirectInput8Create");
    if (!fn) {
        Logf("forward: System32 dinput8.dll or DirectInput8Create not found; returning DIERR_GENERIC");
        return E_FAIL;
    }
    return fn(h, v, riid, out, outer);
}
extern "C" HRESULT WINAPI SKEV_DllCanUnloadNow()
{
    typedef HRESULT(WINAPI * F)();
    F fn = g_real ? (F)GetProcAddress(g_real, "DllCanUnloadNow") : NULL;
    return fn ? fn() : S_FALSE;
}
extern "C" HRESULT WINAPI SKEV_DllGetClassObject(const IID* c, const IID* i, void** o)
{
    typedef HRESULT(WINAPI * F)(const IID*, const IID*, void**);
    F fn = (F)Real("DllGetClassObject");
    return fn ? fn(c, i, o) : CLASS_E_CLASSNOTAVAILABLE;
}
extern "C" HRESULT WINAPI SKEV_DllRegisterServer()
{
    typedef HRESULT(WINAPI * F)();
    F fn = (F)Real("DllRegisterServer");
    return fn ? fn() : E_FAIL;
}
extern "C" HRESULT WINAPI SKEV_DllUnregisterServer()
{
    typedef HRESULT(WINAPI * F)();
    F fn = (F)Real("DllUnregisterServer");
    return fn ? fn() : E_FAIL;
}
extern "C" const void* WINAPI SKEV_GetdfDIJoystick()
{
    typedef const void*(WINAPI * F)();
    F fn = (F)Real("GetdfDIJoystick");
    return fn ? fn() : NULL;
}
extern "C" const char* WINAPI SKEVFix_Marker() { return "SKEV Fix proxy " SKEV_VERSION; }


BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = h;
        DisableThreadLibraryCalls(h);
    }
    return TRUE;
}
