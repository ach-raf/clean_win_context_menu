<#
.SYNOPSIS
  Build the Windows NSIS installer: src-tauri\target\release\bundle\nsis\Context Menu Manager_<version>_x64-setup.exe
.DESCRIPTION
  Uses @tauri-apps/cli v2 via npx (no package.json or node_modules in the repo)
  to build the release binary with embedded ui/ assets and package it as a
  per-user NSIS installer (no admin rights required to install or run).
  The installer is unsigned (SmartScreen: "More info" -> "Run anyway").
.NOTES
  PowerShell 5.1 compatible. Run from any prompt:
    powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1
#>

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$SrcTauri = Join-Path $Root 'src-tauri'

function Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Run($exe, [string[]]$argv, $cwd) {
    Push-Location $cwd
    try {
        & $exe @argv
        if ($LASTEXITCODE -ne 0) { throw "$exe $($argv -join ' ') failed (exit $LASTEXITCODE)" }
    } finally { Pop-Location }
}

Step 'tauri build (release binary + NSIS installer)'
Run 'npx.cmd' @('--yes', '@tauri-apps/cli@2', 'build', '--bundles', 'nsis') $SrcTauri

$NsisDir = Join-Path $SrcTauri 'target\release\bundle\nsis'
$Setup = Get-ChildItem $NsisDir -Filter '*-setup.exe' |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $Setup) { throw "no *-setup.exe under $NsisDir" }
Step ("installer: {0} ({1:N1} MB)" -f $Setup.FullName, ($Setup.Length / 1MB))
