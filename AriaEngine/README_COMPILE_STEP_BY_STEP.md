# Step-by-Step: Build Cheat Engine Upgraded to Aria Engine

## Tools to Get (Prerequisites)
1. **Visual Studio 2022** (you already have **x64 Native Tools Command Prompt for VS**) with **Desktop development with C++** + **Windows 10/11 SDK**.
2. **Git for Windows** — https://git-scm.com/download/win
3. **Lazarus IDE + Free Pascal (64-bit Windows)** — https://www.lazarus-ide.org/
   - Install **Lazarus 3.x (x86_64-win64)** (or 2.2.6+ matching the CE branch).
   - Make sure `lazbuild.exe` is installed (typically `C:\lazarus\lazbuild.exe`).

---

## Step 1: Clone Cheat Engine
Open a command prompt and clone the official repository:
```bat
git clone https://github.com/cheat-engine/cheat-engine.git C:\cheat-engine
```

## Step 2: Build Aria Engine Native C++ Plugin & Early-Attach Helper (VS x64 CMD)
1. Extract `aria-engine-vs-x64-kit.zip` to `C:\AriaEngine`.
2. Open **x64 Native Tools Command Prompt for VS 2022**.
3. Run:
   ```bat
   cd C:\AriaEngine
   build_vs_x64.bat
   ```
   This builds `build\AriaDecryptionPlugin_x64.dll` and `build\AriaEngine_x64.exe` with your custom icon.

## Step 3: Patch Cheat Engine -> Aria Engine
Run the PowerShell upgrader (still in `C:\AriaEngine`):
```powershell
powershell -ExecutionPolicy Bypass -File .\ce_patch\apply_aria_upgrade.ps1 -CheatEngineRepoPath C:\cheat-engine
```
This automatically:
- Renames UI captions, dialogs, manifests, and output target to **Aria Engine**
- Replaces `cheatengine.ico` with your custom **aria_engine.ico**
- Installs `bin\autorun\aria_decryption_detector.lua` (Function decryption inline detector, Locked-page snapshot retention window, Launch & Immediate Attach)
- Installs `bin\plugins\AriaDecryptionPlugin_x64.dll`

## Step 4: Compile AriaEngine-x86_64.exe with Lazarus
Either via command line:
```bat
"C:\lazarus\lazbuild.exe" --build-mode="Release 64-Bit" "C:\cheat-engine\Cheat Engine\cheatengine.lpi"
```
Or in **Lazarus IDE** (Run as Administrator):
1. **Project -> Open Project** -> `C:\cheat-engine\Cheat Engine\cheatengine.lpi`
2. **Project -> Project Options -> Compiler Options -> Build Modes** -> select **Release 64-Bit**
3. **Run -> Build** (`Shift + F9`)

Your upgraded executable is created in `C:\cheat-engine\Cheat Engine\bin\AriaEngine-x86_64.exe` with your custom icon and all Aria decryption detectors enabled!
