@echo off
setlocal
echo ============================================================
echo   Aria Engine - Visual Studio x64 Native Components Build
echo ============================================================

where cl.exe >nul 2>&1
if errorlevel 1 (
    echo [ERROR] cl.exe not found. Open "x64 Native Tools Command Prompt for VS 2022" first!
    exit /b 1
)

if not exist build mkdir build
copy /Y assets\aria_engine.ico src\aria_engine.ico >nul

echo [1/3] Compiling aria_engine.rc (Aria Icon + VersionInfo)...
rc /nologo /fo build\aria_engine.res src\aria_engine.rc
if errorlevel 1 exit /b 1

echo [2/3] Compiling AriaDecryptionPlugin_x64.dll (CE / Aria Native Plugin)...
cl /nologo /O2 /std:c++20 /LD /EHsc /W3 ^
   src\aria_ce_plugin.cpp ^
   /Fe:build\AriaDecryptionPlugin_x64.dll ^
   user32.lib
if errorlevel 1 exit /b 1

echo [3/3] Compiling AriaEngine_x64.exe (Early-Attach Helper)...
cl /nologo /O2 /std:c++20 /EHsc /W3 /DUNICODE /D_UNICODE ^
   src\aria_engine_x64.cpp build\aria_engine.res ^
   /Fe:build\AriaEngine_x64.exe ^
   user32.lib advapi32.lib
if errorlevel 1 exit /b 1

del /Q *.obj 2>nul
echo.
echo [SUCCESS] Visual Studio x64 build complete!
echo Next step: run ce_patch\apply_aria_upgrade.ps1 against your cloned Cheat Engine folder,
echo then compile AriaEngine-x86_64.exe with Lazarus (lazbuild).
endlocal
