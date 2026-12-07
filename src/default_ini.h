// Default skevfix.ini, written by the DLL when the file is missing. The shipped skevfix.ini must be byte-identical:
// tests/unit_tests.cpp checks that.
#pragma once
static const char kDefaultIni[] =
    "; SKEV Fix settings. 1 = on, 0 = off. Read once when the game starts.\r\n"
    "; To switch everything off: set Enabled=0.\r\n"
    "; To remove the fix completely: delete dinput8.dll (and skevfix.ini) from the game folder.\r\n"
    "[General]\r\n"
    "Enabled=1\r\n"
    "; crash logger: notes crashes in skevfix.log and writes skevfix_crashreport.txt after a crash\r\n"
    "CrashLogger=1\r\n"
    "\r\n"
    "[Fixes]\r\n"
    "; crash fix: the game's memory manager could place new data on top of old data\r\n"
    "HeapFix=1\r\n"
    "; Shinobi Dojo menu: stop waiting for a leaderboard that never answers\r\n"
    "P8A_DojoLeaderboardTimeout=1\r\n"
    "; crash guards (second line of defence)\r\n"
    "CG_A_ResourceLookupGuard=1\r\n"
    "CG_B_ZakoNullGuard=1\r\n"
    "CG_C_CreatePartsGuard=1\r\n"
    "; 60 FPS tutorial freeze: extra log lines only, changes nothing. Makes the log big; only turn on if asked\r\n"
    "DIAG_P5_FreezeLog=0\r\n"
    "\r\n"
    "[P8A]\r\n"
    "; seconds to wait for the leaderboard (3-120)\r\n"
    "TimeoutSeconds=10\r\n";
