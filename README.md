# SKEV Fix 0.1.0-beta

An **unofficial fan fix** for **SENRAN KAGURA ESTIVAL VERSUS** (Steam). It is a **beta**: please read
"What it does not fix yet" and "How to report a crash" below.

Download: the **Releases** page of this repository (`SKEV-Fix-0.1.0-beta.zip`).

## What it fixes

- **Random crashes** (error 0xC0000005) **at mission start, in the tutorial and during missions.** We found the cause
  in five crash recordings: the game's memory manager can put new data on top of data that is still in use. Whether
  it happens depends on where Windows places the game's memory, which is why some PCs crash a lot and others never,
  and why "fixes" like compatibility mode seemed to help for a while. The fix makes that memory check correct.
  One tester has played a lot since without a crash. This is a beta, so it may not catch every crash.
- **Cutscenes and the text-only story scenes** use the same memory manager, so crashes there that have this cause
  should be fixed too. We could not test this on a PC that crashes there: if you had "crashes every time in the story
  scenes", please try it and tell us.
- **Shinobi Dojo menu stays empty** (waiting forever for the online leaderboard): the menu now gives up after 10
  seconds and continues. This was built and checked, but it has only been seen working when Steam answered normally.
  If your Dojo menu used to stay empty, please tell us whether it works now.
- Extra **crash guards** (second line of defence) and a **crash code** file that helps us find any crash that is left.

## What it does not fix yet

- **Crashes while starting the game** (before the title screen) may still happen. Please report them with the crash
  code (see below).
- **The game closing or crashing on the title screen or in the first menus** (for example after being idle there for
  a while) may still happen. Please report it.
- **Online room list / lobby crashes**: not part of this fix. Use Callum Carmicheal's patch for those (see Credits).
- **The tutorial freeze at 60 FPS** (buttons stop working during tutorial pop-ups): not fixed yet.
- **A rare freeze (not a crash) during still-image story scenes**: not fixed yet.
- **Crashes when the online connection drops**: not investigated yet.

## What it touches

It does not edit SKEstivalVersus.exe, any other game file, or your save files. While the game runs, it changes small
parts of the game's code in memory only; closing the game undoes that. It creates a few files of its own next to the
game: `skevfix.ini`, `skevfix.log`, `skevfix.old.log`, `skevfix.boot` and, only after a crash,
`skevfix_crashreport.txt`.

Online: none of the fixes is meant to change any message the game sends to Steam or to other players. The crash
guards can change something on your own PC just before it would have crashed, and in an online match that can end up
shared with others; the alternative is a crash. Fixes switch on when the game starts and never while you are in a
room. It is not for cheating and does not change any gameplay values.

Use it at your own risk (see "Licence"). Unofficial and not made by the game's makers.

## Requirements

- The **current Steam version** of the game. If the game is ever updated and its exe changes, the fix notices, writes
  `UNKNOWN EXE` in `skevfix.log` and does nothing; the game runs normally without it.
- Windows, 64-bit. Tested on one Windows 10 PC. Windows 11 should work but has not been tested yet. Windows 7 and 8 are
  not supported.
- Nothing else to install. The fix needs no Visual C++ or DirectX package of its own.
- **Steam Deck / Linux (Proton): untested.** It should work like other `dinput8.dll` mods: copy the files into
  `~/.local/share/Steam/steamapps/common/Senran Kagura Estival Versus` (Desktop mode: Steam > right-click the game >
  Manage > Browse local files), then in the game's Properties > Launch Options enter:
  `WINEDLLOVERRIDES="dinput8=n,b" %command%`. Please tell us if it works.

## Install

1. Download `SKEV-Fix-0.1.0-beta.zip` from the Releases page.
2. Right-click the zip > **Extract All** > Extract.
3. In Steam: right-click **SENRAN KAGURA ESTIVAL VERSUS** > **Manage** > **Browse local files**. A folder opens that
   contains `SKEstivalVersus.exe`.
4. **If that folder already has a file called `dinput8.dll`** (ReShade and some other mods use that name): stop, do
   not overwrite it. This fix cannot share that name yet. Ask in the Steam thread.
5. Copy `dinput8.dll` and `skevfix.ini` from the extracted folder into the game folder.
6. Start the game from Steam as usual. A file `skevfix.log` appears next to the game; that means the fix loaded.

Updating to a newer version later: replace `dinput8.dll`. Keep your `skevfix.ini` (it holds your choices) unless the
new version says otherwise.

## Uninstall

Delete these files from the game folder: `dinput8.dll`, `skevfix.ini`, `skevfix.log`, `skevfix.old.log`,
`skevfix.boot` (if there) and `skevfix_crashreport.txt` (if there). Steam's "Verify integrity of game files" does
**not** remove them (they are not game files).

## Settings (`skevfix.ini`)

Open it with Notepad. `1` = on, `0` = off. Read once when the game starts.

- `Enabled=0` switches the whole fix off (the game runs as if it were not there).
- `[Fixes]` has one line per fix, for example `HeapFix=1` (the crash fix). Turn one off only if asked.
- `DIAG_P5_FreezeLog` is off by default; it writes extra log lines for the 60 FPS tutorial freeze. Only turn it on if
  asked.
- `TimeoutSeconds` (3 to 120) is how long the Shinobi Dojo menu waits for the leaderboard.

If the game ever dies while the fix is starting, the file `skevfix.boot` stays behind and the fix switches itself off
at the next start (the log says so). Delete `skevfix.boot` to try again.

## How to report a crash

1. After a crash, open the game folder (Steam > right-click the game > Manage > Browse local files).
2. Open `skevfix_crashreport.txt` with Notepad.
3. Copy the **last block** (5 lines starting with `SKEV Fix 0.1.0-beta crash code (fatal)`).
4. Post it in the **Issues** tab of this page, or in the Steam thread linked on the release page, and say what you
   were doing (for example "story mode, day 7, right after the cutscene").

The block contains only the fix version, Windows build number, the time (UTC), where in the game's code the crash
happened and a few numbers. No names, no folders, no Steam ID.

Some crashes cannot be caught (the game is ended by Windows without asking anyone). If no
`skevfix_crashreport.txt` appears, just tell us what you were doing when it happened.

## Antivirus / SmartScreen

`dinput8.dll` is not signed and changes another program's code in memory, which is exactly what some antivirus
programs look for, so a warning is possible. The source code is in this repository, and the DLL can be rebuilt from it
bit for bit (see "Building"). VirusTotal page for this `dinput8.dll` (shows a result once the file has been uploaded
there):
https://www.virustotal.com/gui/file/94479c5f4d1702cdfc6db4f66270d419663101d3b02ea146edab73618905fa59

SHA-256 of `dinput8.dll` 0.1.0-beta: `94479c5f4d1702cdfc6db4f66270d419663101d3b02ea146edab73618905fa59`

## Game won't start at all?

These problems are not caused by this fix. Windows checks them before the game (or the fix) runs, so the fix cannot
repair them. The fix itself needs none of these packages and never creates `steam_appid.txt`.

- **"MSVCP110.dll" or "MSVCR110.dll" is missing**: install Microsoft's official **Visual C++ Redistributable for
  Visual Studio 2012 Update 4 (x64)**. It is in the game's `_CommonRedist` folder, or (since a Steam change) under
  `Steam\steamapps\common\Steamworks Shared\_CommonRedist`, or on Microsoft's website. If it is already installed, run
  it and choose **Repair**.
  **Never download single DLL files from "DLL download" websites** (malware risk, and they don't work). If you already
  copied DLL files into `System32` or `SysWOW64` by hand, removing those copies may be what fixes it.
- **Error 0xc000007b**, or **"d3dx11_43.dll" / "xinput1_3.dll" is missing**: install the **DirectX End-User Runtime
  (June 2010)** from Microsoft. A wrong `xinput1_3.dll` copied into a Windows system folder by another game or guide can
  also cause 0xc000007b.
- If a file named **`steam_appid.txt`** is in the game folder (left by old tools), delete it. An old game version
  refused to start with it.

## Works with Callum's lobby patch?

Checked against Callum's patch bytes: no byte of our fixes overlaps his patch, and the fix accepts an exe that has his
patch applied. Not play-tested together yet. If the game crashes right after you install both, remove SKEV Fix first
and tell us.

## Building (optional)

Needs Visual Studio Build Tools with "Desktop development with C++". Run `build.cmd`. It builds `build\dinput8.dll`,
runs the unit tests and prints the SHA-256. The build is reproducible: the same source gives the same DLL, byte for
byte, in any folder.

### Checking the patch table (optional, needs Python 3)

`src\patches_gen.h` holds every change the fix makes, with the original bytes it expects at each place. To check it
against your own copy of the game (the exe is only read):

```
pip install -r tools\requirements.txt
python tools\verify_patches.py --exe "<game folder>\SKEstivalVersus.exe"
```

For an exe changed by another tool (for example Callum's patch), add `--compat-only`.

## Credits

- **Callum Carmicheal** for his research and patch for the online lobby crashes. His report also pointed us at the
  game code area one of our crash guards covers. His patch: https://gist.github.com/CallumCarmicheal/b41afbb868ceed638be20cebe387b80c
  Thank you!
- Fix by Donburi.

## Trademarks

SENRAN KAGURA and ESTIVAL VERSUS belong to their owners (Marvelous Inc.; published on Steam by XSEED Games / Marvelous
USA; developed by Tamsoft). Steam is a trademark of Valve Corporation. This project is not affiliated with or endorsed
by any of them. It contains no game files, art or music; the source holds only short byte patterns of the game's code
that the fix checks before changing anything. If a rights holder asks for removal, I will comply.

## Licence

MIT (see `LICENSE`). Provided as is, without warranty of any kind. The licence covers this fix's own code only, not
the game or its names.
