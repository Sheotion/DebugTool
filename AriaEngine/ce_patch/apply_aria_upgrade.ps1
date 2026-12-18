param(
    [Parameter(Mandatory=$true)]
    [string]$CheatEngineRepoPath
)

$ErrorActionPreference = "Stop"
$ceDir = Join-Path $CheatEngineRepoPath "Cheat Engine"

if (!(Test-Path $ceDir)) {
    throw "Could not find 'Cheat Engine' folder inside '$CheatEngineRepoPath'. Clone https://github.com/cheat-engine/cheat-engine.git first."
}

$kitRoot = Split-Path -Parent $PSScriptRoot
$icoSource = Join-Path $kitRoot "assets\aria_engine.ico"
if (!(Test-Path $icoSource)) {
    throw "Missing assets\aria_engine.ico in kit directory."
}

Write-Host "[1/6] Installing custom Aria Engine icon..."
Copy-Item -Force $icoSource (Join-Path $ceDir "cheatengine.ico")
Copy-Item -Force $icoSource (Join-Path $ceDir "aria_engine.ico")

$binDir = Join-Path $ceDir "bin"
if (!(Test-Path $binDir)) { New-Item -ItemType Directory -Path $binDir | Out-Null }
Copy-Item -Force $icoSource (Join-Path $binDir "aria_engine.ico")

Write-Host "[2/6] Rebranding all Cheat Engine UI captions, strings, manifests, and resources to Aria Engine..."
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$utf8Strict = New-Object System.Text.UTF8Encoding($false, $true)
$cp1252 = [System.Text.Encoding]::GetEncoding(1252)
$hasLazAvl = (Get-ChildItem -Path "C:\lazarus\components\lazutils" -Filter "laz_avl_tree.*" -Recurse -ErrorAction SilentlyContinue | Measure-Object).Count -gt 0
$validExts = @('.lfm', '.pas', '.lpr', '.rc', '.manifest', '.po')
$textTargets = Get-ChildItem -Path $ceDir -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $validExts -contains $_.Extension.ToLower() }
$rebrandedCount = 0
$avlPatchedCount = 0
foreach ($file in $textTargets) {
    $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
    $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
    $raw = $null
    try {
        $raw = $utf8Strict.GetString($bytes)
    } catch {
        $raw = $cp1252.GetString($bytes)
    }
    if ($hasBom) { $raw = $raw.TrimStart([char]0xFEFF) }
    # Replace every user-facing "Cheat Engine" (with optional version like 7.5 / 7.6)
    # without altering Pascal identifiers or filenames like cheatengine.lpr
    $updated = $raw -replace "(?i)Cheat Engine(\s+[0-9]+(\.[0-9]+)*)?", "Aria Engine"

    if ($file.Extension.ToLower() -eq '.pas' -or $file.Extension.ToLower() -eq '.lpr') {
        if ($hasLazAvl) {
            # Lazarus 2.2.x detected: keep native Laz_AVL_Tree & TVirtualStringTree, and heal any prior 3.x/4.x patches
            if ($updated -match "(?i)\bAVL_Tree\b") {
                $updated = $updated -replace "(?i)\bAVL_Tree\b", "Laz_AVL_Tree"
                $avlPatchedCount++
            }
            if ((($updated -match "(?i)\blaz\.VirtualTrees\b") -or ($file.Name -ieq "luavirtualstringtree.pas")) -and ($updated -match "(?i)\bTLazVirtualStringTree\b")) {
                $updated = $updated -replace "(?i)\bTLazVirtualStringTree\b", "TVirtualStringTree"
            }
        } else {
            # Lazarus 3.x/4.x compatibility: laz_avl_Tree was removed from LazUtils in favor of FPC AVL_Tree
            if ($updated -match "(?i)\blaz_avl_Tree\b") {
                $updated = $updated -replace "(?i)\blaz_avl_Tree\b", "AVL_Tree"
                $avlPatchedCount++
            }
            # Heal duplicate LazFileUtils if inserted twice across earlier runs
            if ($updated -match "(?si)\buses\b[^;]*\bLazFileUtils\b[^;]*\bFileUtil,\s*LazFileUtils\b") {
                $updated = $updated -replace "(?i)\bFileUtil,\s*LazFileUtils\b", "FileUtil"
            }
            if (($updated -match "(?i)\bExtractFileNameWithoutExt\b") -and ($updated -notmatch "(?im)^\s*(?:uses\s+)?[^\{\}/]*\bLazFileUtils\b")) {
                if ($updated -match "(?i)\bFileUtil(\s*[;,])") {
                    $updated = $updated -replace "(?i)\bFileUtil(\s*[;,])", 'FileUtil, LazFileUtils$1'
                } else {
                    $usesRegex = [regex]::new('(?im)^(\s*uses)(\s+)')
                    $updated = $usesRegex.Replace($updated, '$1$2LazFileUtils, ', 1)
                }
            }
            # Lazarus 3.x/4.x compatibility: laz.VirtualTrees exports TLazVirtualStringTree
            if ((($updated -match "(?i)\blaz\.VirtualTrees\b") -or ($file.Name -ieq "luavirtualstringtree.pas")) -and ($updated -match "(?i)\bTVirtualStringTree\b") -and ($updated -notmatch "(?i)\bTVirtualStringTree\s*=")) {
                $updated = $updated -replace "(?i)\bTVirtualStringTree\b", "TLazVirtualStringTree"
            }
        }
    }

    if ($updated -ne $raw -or $hasBom) {
        [System.IO.File]::WriteAllText($file.FullName, $updated, $utf8NoBom)
        $rebrandedCount++
    }
}
Write-Host "      Rebranded/normalized $rebrandedCount source/UI/resource files (UTF-8 no BOM)."
if ($avlPatchedCount -gt 0) {
    if ($hasLazAvl) {
        Write-Host "      Lazarus 2.2.x detected: restored native Laz_AVL_Tree in $avlPatchedCount files."
    } else {
        Write-Host "      Applied Lazarus 3.x/4.x compatibility patch (laz_avl_Tree -> AVL_Tree) in $avlPatchedCount files."
    }
}

Write-Host "[3/6] Updating cheatengine.lpi output target name to AriaEngine (keeping cheatengine.lpr intact)..."
$lpiPath = Join-Path $ceDir "cheatengine.lpi"
if (Test-Path $lpiPath) {
    $lpi = [System.IO.File]::ReadAllText($lpiPath, [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
    # Heal if an earlier patch renamed cheatengine.lpr -> AriaEngine.lpr
    $lpi = $lpi -replace '<Filename Value="AriaEngine\.lpr"/>', '<Filename Value="cheatengine.lpr"/>'
    $lpi = $lpi -replace 'AriaEngine\.lpr', 'cheatengine.lpr'
    $lpi = $lpi -replace '<Title Value="Cheat Engine[^"]*"/>', '<Title Value="Aria Engine"/>'
    $lpi = $lpi -replace '(?i)Cheat Engine(\s+[0-9]+(\.[0-9]+)*)?', 'Aria Engine'
    # Rename compiled binary output in bin without touching input .lpr source name
    $lpi = $lpi -replace '<Filename Value="bin\\cheatengine', '<Filename Value="bin\AriaEngine'
    [System.IO.File]::WriteAllText($lpiPath, $lpi, $utf8NoBom)
}

Write-Host "[4/6] Installing Aria Decryption & Page Retention Lua extension into bin\autorun..."
$autorunDir = Join-Path $binDir "autorun"
if (!(Test-Path $autorunDir)) { New-Item -ItemType Directory -Path $autorunDir | Out-Null }
Copy-Item -Force (Join-Path $PSScriptRoot "aria_decryption_detector.lua") (Join-Path $autorunDir "aria_decryption_detector.lua")

Write-Host "[5/6] Installing Visual Studio x64 Native Plugin & Early-Attach Helper..."
$pluginsDir = Join-Path $binDir "plugins"
if (!(Test-Path $pluginsDir)) { New-Item -ItemType Directory -Path $pluginsDir | Out-Null }
$builtPlugin = Join-Path $kitRoot "build\AriaDecryptionPlugin_x64.dll"
if (Test-Path $builtPlugin) {
    Copy-Item -Force $builtPlugin (Join-Path $pluginsDir "AriaDecryptionPlugin_x64.dll")
    Write-Host "      Installed build\AriaDecryptionPlugin_x64.dll -> bin\plugins\"
} else {
    Write-Warning "build\AriaDecryptionPlugin_x64.dll not built yet. Run build_vs_x64.bat in VS x64 CMD first."
}

$builtHelper = Join-Path $kitRoot "build\AriaEngine_x64.exe"
if (Test-Path $builtHelper) {
    Copy-Item -Force $builtHelper (Join-Path $binDir "AriaEarlyAttach_x64.exe")
}

Write-Host "[6/6] Upgrade applied! Next, compile Cheat Engine (now Aria Engine) with Lazarus:"
Write-Host "      lazbuild --build-mode="Release 64-Bit" "$lpiPath""
