@echo off
rem SKEV Fix build: makes build\dinput8.dll (64-bit) and runs the unit tests.
rem Needs: Visual Studio Build Tools with "Desktop development with C++". Python is NOT needed to build.
rem Optional: check the patch table against your own game exe, see README.md ("Checking the patch table").
setlocal
cd /d "%~dp0"
where cl >nul 2>&1 && goto have_cl
set "VSW=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSW%" goto no_vs
set "VSROOT="
for /f "usebackq delims=" %%I in (`"%VSW%" -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSROOT=%%I"
if not defined VSROOT goto no_vs
call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (echo vcvars64.bat failed & exit /b 1)
:have_cl
if not exist build mkdir build
rem /pathmap + deterministic: the build folder is not recorded, so any folder gives the same DLL
set "HERE=%~dp0"
set "HERE=%HERE:~0,-1%"
set "CLFLAGS=/nologo /O2 /MT /GS /W4 /EHs-c- /GR- /DUNICODE /D_UNICODE /Brepro /experimental:deterministic /pathmap:"%HERE%"=."
cl %CLFLAGS% /c src\skevfix.cpp /Fobuild\skevfix.obj || exit /b 1
rc /nologo /fo build\skevfix.res src\skevfix.rc || exit /b 1
rem a PDB left from an earlier build would be updated, not rewritten, and change the result
if exist build\dinput8.pdb del /q build\dinput8.pdb
link /nologo /DLL /MACHINE:X64 /DEF:src\skevfix.def /OUT:build\dinput8.dll /PDB:build\dinput8.pdb /PDBALTPATH:dinput8.pdb /Brepro /experimental:deterministic /pathmap:"%HERE%"=. /DEBUG /OPT:REF /OPT:ICF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT build\skevfix.obj build\skevfix.res kernel32.lib bcrypt.lib || exit /b 1
cl %CLFLAGS% tests\unit_tests.cpp /Fobuild\unit_tests.obj /Febuild\unit_tests.exe /link kernel32.lib || exit /b 1
.\build\unit_tests.exe skevfix.ini
if errorlevel 1 (echo UNIT TESTS FAILED & exit /b 1)
certutil -hashfile build\dinput8.dll SHA256 | find /v "CertUtil"
echo BUILD OK
exit /b 0
:no_vs
echo Visual Studio Build Tools with the C++ x64 tools were not found. Install "Desktop development with C++".
exit /b 1
