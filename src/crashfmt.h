// SKEV Fix crash code: the text block written to skevfix_crashreport.txt when the game crashes.
// A pure function of its inputs (no Windows calls, no allocation, no CRT), so tests/unit_tests.cpp can feed it
// fake records. Everything printed is either a fixed word, a number, or a sanitised module base name: no paths,
// no user names, no absolute addresses.
#pragma once
#include <stddef.h>
#include <stdint.h>

enum CrashWhere { CW_ANON = 0, CW_EXE = 1, CW_STUB = 2, CW_MODULE = 3, CW_OTHER = 4 };
enum { CRASH_MAX_FRAMES = 6 };

struct CrashInputs {
    // filled once at start-up
    const char* version;        // "0.1.0-beta"
    const char* dllHash8;       // first 8 hex digits of this DLL's SHA-256
    uint32_t winBuild;          // Windows build number (KUSER_SHARED_DATA)
    int isWine;                 // 1 under Wine / Proton
    int exeOk;                  // exe check passed
    uint32_t sizeOfImage, timeDateStamp;
    int exeFile;                // 0 = not checked, 1 = original file, 2 = changed by another tool
    const char* fixes;          // applied fixes, space separated ("HEAP CG_A ...")
    // filled at crash time
    uint16_t year, month, day, hour, minute, second;   // UTC
    uint32_t code;              // exception code
    uint32_t nparams;
    uint64_t param0, param1;    // ExceptionInformation[0..1]
    int where;                  // CrashWhere of the faulting address
    uint64_t offset;            // offset inside exe / stub page / module (unused for CW_ANON, CW_OTHER)
    const wchar_t* modName;     // module base name (CW_MODULE only), not NUL-terminated
    int modNameLen;             // in wchar_t
    uint32_t frames[CRASH_MAX_FRAMES];   // exe return-address RVAs, innermost first
    int nframes;
    int moreFrames;             // 1 if the scan found more than CRASH_MAX_FRAMES
};

struct CrashOut {
    char* p;
    size_t cap, n;              // n never exceeds cap - 1; p[n] is always 0
    void c(char ch) { if (n + 1 < cap) { p[n++] = ch; p[n] = 0; } }
    void nl() { c(13); c(10); }
    void s(const char* x, size_t maxlen = 64) {
        if (!x) return;
        for (size_t i = 0; x[i] && i < maxlen; i++) {
            char ch = x[i];
            c((ch >= 32 && ch < 127) ? ch : '?');
        }
    }
    void h(uint64_t v) {
        char t[16]; int k = 0;
        do { t[k++] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v && k < 16);
        c('0'); c('x');
        while (k) c(t[--k]);
    }
    void d(uint64_t v, int width = 0) {
        char t[20]; int k = 0;
        do { t[k++] = (char)('0' + v % 10); v /= 10; } while (v && k < 20);
        while (k < width && k < 20) t[k++] = '0';
        while (k) c(t[--k]);
    }
};

// Module base names: printable ASCII only (anything else becomes '?'), at most 40 characters.
static inline void CrashPutModName(CrashOut& o, const wchar_t* w, int len)
{
    if (!w || len <= 0) { o.s("module"); return; }
    if (len > 40) len = 40;
    for (int i = 0; i < len; i++) o.c((w[i] >= 32 && w[i] < 127) ? (char)w[i] : '?');
}

// Writes the block (at most 6 lines plus one empty line) and returns its length. Never writes more than cap bytes;
// the output is always NUL-terminated when cap > 0.
static inline size_t FormatCrashBlock(char* out, size_t cap, const CrashInputs& in)
{
    if (!out || cap == 0) return 0;
    CrashOut o = {out, cap, 0};
    out[0] = 0;
    o.s("SKEV Fix "); o.s(in.version, 24); o.s(" crash code (fatal)"); o.nl();

    o.s("time "); o.d(in.year, 4); o.c('-'); o.d(in.month, 2); o.c('-'); o.d(in.day, 2); o.c(' ');
    o.d(in.hour, 2); o.c(':'); o.d(in.minute, 2); o.c(':'); o.d(in.second, 2); o.s("Z | win "); o.d(in.winBuild);
    if (in.isWine) o.s(" wine");
    o.s(" | dll "); o.s(in.dllHash8, 8); o.nl();

    o.s(in.exeOk ? "exe OK" : "exe UNKNOWN"); o.s(" size="); o.h(in.sizeOfImage); o.s(" ts="); o.h(in.timeDateStamp);
    o.s(in.exeFile == 1 ? " file=original" : in.exeFile == 2 ? " file=changed" : "");
    o.s(" | fixes "); o.s(in.fixes && in.fixes[0] ? in.fixes : "none", 80); o.nl();

    o.s("code "); o.h(in.code);
    if (in.code == 0xC0000005u && in.nparams >= 2) {
        o.s(in.param0 == 0 ? " read " : in.param0 == 1 ? " write " : in.param0 == 8 ? " exec " : " access ");
        if (in.param1 < 0x10000) { o.s("null+"); o.h(in.param1); }
        else if (in.param1 > 0x7FFFFFFFFFFFull) o.s("bad-ptr");
        else o.s("ptr");
    }
    o.s(" | at ");
    switch (in.where) {
    case CW_EXE: o.s("exe+"); o.h(in.offset); break;
    case CW_STUB: o.s("stub+"); o.h(in.offset); break;
    case CW_MODULE: CrashPutModName(o, in.modName, in.modNameLen); o.c('+'); o.h(in.offset); break;
    case CW_OTHER: o.s("other"); break;
    default: o.s("anon"); break;
    }
    o.nl();

    o.s("stack");
    int nf = in.nframes < 0 ? 0 : in.nframes > CRASH_MAX_FRAMES ? CRASH_MAX_FRAMES : in.nframes;
    if (nf == 0) o.s(" (no exe frames)");
    for (int i = 0; i < nf; i++) { o.s(" exe+"); o.h(in.frames[i]); }
    if (in.moreFrames) o.s(" ...");
    o.nl(); o.nl();
    return o.n;
}
