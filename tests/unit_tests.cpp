// SKEV Fix unit tests (not shipped). Built and run by build.cmd from the repo folder:
//   build\unit_tests.exe            -> runs everything, prints PASS/FAIL, exit code 0 only if all pass
// Covers: the crash-code formatter (crashfmt.h), the shipped skevfix.ini = the DLL's built-in default, and the
// real crash path (crashcode.h) in a child process: last-chance filter, writer thread, chaining to a filter that
// was installed later, file trimming, and "no file when nothing crashed".
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "../src/version.h"
#include "../src/default_ini.h"
#include "../src/crashcode.h"

static int g_fail, g_pass;
#define CHECK(cond, what)                                                       \
    do {                                                                        \
        if (cond) g_pass++;                                                     \
        else { g_fail++; printf("FAIL: %s (line %d)\n", what, __LINE__); }      \
    } while (0)

static CrashInputs Base()
{
    CrashInputs in = {};
    in.version = "0.1.0-beta";
    in.dllHash8 = "1a2b3c4d";
    in.winBuild = 19045;
    in.exeOk = 1;
    in.sizeOfImage = 0x1067000;
    in.timeDateStamp = 0x58F075F7;
    in.exeFile = 1;
    in.fixes = "HEAP P8A CG_A CG_B CG_C";
    in.year = 2026; in.month = 12; in.day = 6; in.hour = 1; in.minute = 2; in.second = 3;
    in.code = 0xC0000005;
    in.nparams = 2;
    in.param0 = 0;
    in.param1 = 0x10;
    in.where = CW_EXE;
    in.offset = 0xE9A97;
    in.frames[0] = 0xE9A5F; in.frames[1] = 0x123456;
    in.nframes = 2;
    return in;
}

static int CountLines(const char* s) { int n = 0; for (; *s; s++) n += *s == '\n'; return n; }

static void TestFormatter()
{
    char buf[1024];
    CrashInputs in = Base();
    size_t n = FormatCrashBlock(buf, sizeof buf, in);
    const char* want =
        "SKEV Fix 0.1.0-beta crash code (fatal)\r\n"
        "time 2026-12-06 01:02:03Z | win 19045 | dll 1a2b3c4d\r\n"
        "exe OK size=0x1067000 ts=0x58f075f7 file=original | fixes HEAP P8A CG_A CG_B CG_C\r\n"
        "code 0xc0000005 read null+0x10 | at exe+0xe9a97\r\n"
        "stack exe+0xe9a5f exe+0x123456\r\n"
        "\r\n";
    CHECK(n == strlen(want) && !strcmp(buf, want), "formatter: normal block is exactly as documented");
    if (strcmp(buf, want)) printf("got:\n%s", buf);

    // variants
    in.isWine = 1; in.exeFile = 2; in.param0 = 1; in.param1 = 0x7ff600001000ull;
    FormatCrashBlock(buf, sizeof buf, in);
    CHECK(strstr(buf, "| win 19045 wine |") != NULL, "formatter: wine tag");
    CHECK(strstr(buf, "file=changed") != NULL, "formatter: changed exe");
    CHECK(strstr(buf, "write ptr |") != NULL, "formatter: no absolute data address");
    in.param0 = 8; in.param1 = 0xFFFFFFFFFFFFFFFFull;
    FormatCrashBlock(buf, sizeof buf, in);
    CHECK(strstr(buf, "exec bad-ptr") != NULL, "formatter: non-canonical pointer");
    in = Base(); in.code = 0xC00000FD; in.nparams = 2;
    FormatCrashBlock(buf, sizeof buf, in);
    CHECK(strstr(buf, "code 0xc00000fd | at exe+") != NULL, "formatter: other exception code");
    in = Base(); in.where = CW_ANON;
    FormatCrashBlock(buf, sizeof buf, in);
    CHECK(strstr(buf, "| at anon\r\n") != NULL, "formatter: address outside any module");
    in.where = CW_OTHER;
    FormatCrashBlock(buf, sizeof buf, in);
    CHECK(strstr(buf, "| at other\r\n") != NULL, "formatter: non-system module hidden");
    in.where = CW_STUB; in.offset = 0x1a0;
    FormatCrashBlock(buf, sizeof buf, in);
    CHECK(strstr(buf, "| at stub+0x1a0\r\n") != NULL, "formatter: stub page");
    in.nframes = 0;
    FormatCrashBlock(buf, sizeof buf, in);
    CHECK(strstr(buf, "stack (no exe frames)") != NULL, "formatter: no frames");

    // module names: UTF-16 with non-ASCII characters, too long
    static const wchar_t uname[] = L"d3d11\x00e9\x4e2d.dll";
    in = Base(); in.where = CW_MODULE; in.modName = uname; in.modNameLen = (int)wcslen(uname); in.offset = 0x3c950;
    FormatCrashBlock(buf, sizeof buf, in);
    CHECK(strstr(buf, "| at d3d11??.dll+0x3c950") != NULL, "formatter: non-ASCII module name becomes ?");
    static const wchar_t lname[] = L"aaaaaaaaaabbbbbbbbbbccccccccccddddddddddeeeeeeeeee.dll";
    in.modName = lname; in.modNameLen = (int)wcslen(lname);
    FormatCrashBlock(buf, sizeof buf, in);
    CHECK(strstr(buf, "| at aaaaaaaaaabbbbbbbbbbccccccccccdddddddddd+0x3c950") != NULL, "formatter: module name clamped to 40");

    // every field too long; 6 frames and more
    static char longv[300], longf[300];
    memset(longv, 'v', 299); memset(longf, 'F', 299);
    in = Base(); in.version = longv; in.fixes = longf; in.dllHash8 = "0123456789abcdef";
    for (int i = 0; i < CRASH_MAX_FRAMES; i++) in.frames[i] = 0xFFFFFFFF;
    in.nframes = 99; in.moreFrames = 1;
    n = FormatCrashBlock(buf, sizeof buf, in);
    CHECK(n < 600, "formatter: long inputs are clamped");
    CHECK(CountLines(buf) <= 10, "formatter: at most 10 lines");
    CHECK(strstr(buf, "dll 01234567 |") == NULL && strstr(buf, "dll 01234567\r\n") != NULL, "formatter: hash prefix only");
    CHECK(strstr(buf, " ...\r\n") != NULL, "formatter: more frames marker");
    CHECK(strchr(buf, '\\') == NULL && strchr(buf, ':') != NULL, "formatter: no backslash (no paths)");

    // small buffers: never overflow, always terminated
    for (size_t cap = 0; cap < 80; cap++) {
        char small[100];
        memset(small, 'X', sizeof small);
        in = Base();
        size_t m = FormatCrashBlock(small, cap, in);
        bool ok = cap == 0 ? (m == 0 && small[0] == 'X') : (m < cap && small[m] == 0);
        for (size_t k = cap; k < sizeof small; k++) ok = ok && small[k] == 'X';
        CHECK(ok, "formatter: small buffer");
    }
}

static void TestIni(const char* path)
{
    FILE* f = NULL;
    fopen_s(&f, path, "rb");
    CHECK(f != NULL, "ini: shipped skevfix.ini found");
    if (!f) return;
    static char data[8192];
    size_t n = fread(data, 1, sizeof data, f);
    fclose(f);
    CHECK(n == strlen(kDefaultIni) && !memcmp(data, kDefaultIni, n), "ini: shipped skevfix.ini == built-in default");
    CHECK(strstr(kDefaultIni, "DIAG_P5_FreezeLog=0") != NULL, "ini: DIAG_P5 default off");
}

// ---------------------------------------------------------------- child processes
static LONG WINAPI LaterFilter(EXCEPTION_POINTERS*)   // stands in for a filter the game installs after us
{
    TerminateProcess(GetCurrentProcess(), 0x5EF1);
    return EXCEPTION_EXECUTE_HANDLER;
}

static CrashInputs ChildHeader()
{
    CrashInputs in = {};
    in.version = SKEV_VER_STR;
    in.dllHash8 = "testtest";
    in.winBuild = *(volatile ULONG*)0x7FFE0260 & 0x0FFFFFFF;
    in.exeOk = 1;
    in.fixes = "TEST";
    return in;
}

__declspec(noinline) static void Boom() { *(volatile int*)0x10 = 1; }
static DWORD WINAPI CrashThread(void*) { Boom(); return 0; }

static int Child(const char* mode, const wchar_t* dir)
{
    uint8_t* base = (uint8_t*)GetModuleHandleW(NULL);
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
    if (!crashcode::Init(dir, ChildHeader(), (uint64_t)base, nt->OptionalHeader.SizeOfImage, 0, 0)) return 2;
    if (!strcmp(mode, "crash")) {
        SetUnhandledExceptionFilter(LaterFilter);         // someone replaces our filter...
        crashcode::Arm();                                 // ...the frame tick takes it back and chains to theirs
        HANDLE t = CreateThread(NULL, 0, CrashThread, NULL, 0, NULL);
        WaitForSingleObject(t, 10000);
        return 3;                                         // not reached
    }
    return 0;                                             // "quiet": normal exit
}

static DWORD RunChild(const char* mode, const wchar_t* dir)
{
    wchar_t exe[MAX_PATH], cmd[2 * MAX_PATH + 64], d[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wcscpy_s(d, dir);
    size_t dl = wcslen(d);
    if (dl && d[dl - 1] == L'\\') d[dl - 1] = 0;           // a trailing backslash would escape the quote
    _snwprintf_s(cmd, _TRUNCATE, L"\"%ls\" --child %hs \"%ls\"", exe, mode, d);
    STARTUPINFOW si = {sizeof si};
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0xFFFFFFFF;
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD code = 0xFFFFFFFE;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

static size_t ReadAll(const wchar_t* path, char* buf, size_t cap)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return (size_t)-1;
    DWORD r = 0;
    ReadFile(h, buf, (DWORD)cap - 1, &r, NULL);
    CloseHandle(h);
    buf[r] = 0;
    return r;
}

static void TestCrashPath()
{
    wchar_t tmp[MAX_PATH], dir[MAX_PATH], file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf_s(dir, _TRUNCATE, L"%lsskevfix_test_%lu\\", tmp, GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    _snwprintf_s(file, _TRUNCATE, L"%lsskevfix_crashreport.txt", dir);
    static char buf[256 * 1024];

    // 1. no crash -> no file
    DeleteFileW(file);
    DWORD code = RunChild("quiet", dir);
    CHECK(code == 0, "crash path: quiet child exits normally");
    CHECK(GetFileAttributesW(file) == INVALID_FILE_ATTRIBUTES, "crash path: no file when nothing crashed");

    // 2. real access violation in a second thread
    code = RunChild("crash", dir);
    CHECK(code == 0x5EF1, "crash path: the filter installed later was still called (chaining)");
    size_t n = ReadAll(file, buf, sizeof buf);
    CHECK(n != (size_t)-1 && n > 0, "crash path: crash report written");
    if (n != (size_t)-1) {
        CHECK(!strncmp(buf, "SKEV Fix " SKEV_VER_STR " crash code (fatal)\r\n", 9 + strlen(SKEV_VER_STR) + 21), "crash path: header line");
        CHECK(strstr(buf, "code 0xc0000005 write null+0x10 | at exe+") != NULL, "crash path: code, access and location");
        CHECK(strstr(buf, "stack (no exe frames)") == NULL, "crash path: exe return addresses found");
        CHECK(CountLines(buf) <= 10, "crash path: at most 10 lines");
        CHECK(strchr(buf, '\\') == NULL, "crash path: no paths");
        printf("--- crash block written by the child:\n%s", buf);
    }

    // 3. trimming: over 32 KB -> last 20 blocks kept, at the next start
    HANDLE h = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    for (int i = 0; i < 200; i++) {
        char blk[400];
        int m = _snprintf_s(blk, _TRUNCATE, "SKEV Fix test crash code (fatal)\r\nblock %03d\r\n%s\r\n%s\r\n\r\n", i,
                            "filler filler filler filler filler filler filler filler filler filler filler filler",
                            "filler filler filler filler filler filler filler filler filler filler filler filler");
        DWORD w;
        WriteFile(h, blk, (DWORD)m, &w, NULL);
    }
    CloseHandle(h);
    code = RunChild("quiet", dir);
    n = ReadAll(file, buf, sizeof buf);
    int blocks = 0;
    for (const char* p = buf; (p = strstr(p, "SKEV Fix ")) != NULL; p++) blocks++;
    CHECK(code == 0 && blocks == 20, "crash path: file trimmed to the last 20 blocks");
    CHECK(!strncmp(buf, "SKEV Fix ", 9) && strstr(buf, "block 199") && !strstr(buf, "block 179"), "crash path: newest blocks kept");

    DeleteFileW(file);
    RemoveDirectoryW(dir);
}

int main(int argc, char** argv)
{
    if (argc == 4 && !strcmp(argv[1], "--child")) {
        wchar_t dir[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, argv[3], -1, dir, MAX_PATH - 1);
        wcscat_s(dir, L"\\");
        return Child(argv[2], dir);
    }
    SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
    TestFormatter();
    TestIni(argc > 1 ? argv[1] : "skevfix.ini");
    TestCrashPath();
    printf("%d passed, %d failed\n", g_pass, g_fail);
    printf(g_fail ? "UNIT TESTS FAILED\n" : "UNIT TESTS PASSED\n");
    return g_fail ? 1 : 0;
}
