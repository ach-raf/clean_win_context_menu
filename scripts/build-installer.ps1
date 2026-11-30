<#
.SYNOPSIS
  Build Windows release artifacts into src-tauri\target\release\bundle\dist\:
    - Context-Menu-Manager_<version>_x64-setup.exe    (per-user NSIS installer)
    - Context-Menu-Manager_<version>_x64-portable.zip (standalone Context Menu Manager.exe)
.DESCRIPTION
  Uses @tauri-apps/cli v2 via npx (no package.json or node_modules in the repo).
  Builds the unpatched release binary first for the portable zip, then packages
  the per-user NSIS installer (no admin rights required to install or run).
  Artifacts are unsigned (SmartScreen: "More info" -> "Run anyway").
.NOTES
  PowerShell 5.1 compatible. Run from any prompt:
    powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1
#>

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$SrcTauri = Join-Path $Root 'src-tauri'
$Conf = Get-Content (Join-Path $SrcTauri 'tauri.conf.json') -Raw | ConvertFrom-Json
$Version = $Conf.version
if (-not $Version) { throw 'version missing in src-tauri/tauri.conf.json' }

function Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Run($exe, [string[]]$argv, $cwd) {
    Push-Location $cwd
    try {
        & $exe @argv
        if ($LASTEXITCODE -ne 0) { throw "$exe $($argv -join ' ') failed (exit $LASTEXITCODE)" }
    } finally { Pop-Location }
}

Step "tauri build --no-bundle (v$Version release binary)"
Run 'npx.cmd' @('--yes', '@tauri-apps/cli@2', 'build', '--no-bundle') $SrcTauri

$ReleaseExe = Join-Path $SrcTauri 'target\release\clean-context-menu.exe'
if (-not (Test-Path $ReleaseExe)) { throw "missing release binary: $ReleaseExe" }

$DistDir = Join-Path $SrcTauri 'target\release\bundle\dist'
if (Test-Path $DistDir) { Remove-Item $DistDir -Recurse -Force }
New-Item -ItemType Directory -Force $DistDir | Out-Null

$StageDir = Join-Path $SrcTauri 'target\release\bundle\portable-stage'
if (Test-Path $StageDir) { Remove-Item $StageDir -Recurse -Force }
New-Item -ItemType Directory -Force $StageDir | Out-Null

$PortableExe = Join-Path $StageDir 'Context Menu Manager.exe'
$PortableZip = Join-Path $DistDir "Context-Menu-Manager_${Version}_x64-portable.zip"
try {
    Step "package portable zip (v$Version)"
    Copy-Item $ReleaseExe $PortableExe -Force
    Compress-Archive -Path $PortableExe -DestinationPath $PortableZip -Force

    Step "tauri build --bundles nsis (v$Version installer)"
    Run 'npx.cmd' @('--yes', '@tauri-apps/cli@2', 'build', '--bundles', 'nsis') $SrcTauri

    # Restore unpatched binary so repeated local runs keep clean portable builds.
    Copy-Item $PortableExe $ReleaseExe -Force
} finally {
    if (Test-Path $StageDir) { Remove-Item $StageDir -Recurse -Force }
}

$NsisDir = Join-Path $SrcTauri 'target\release\bundle\nsis'
$RawSetup = Get-ChildItem $NsisDir -Filter "*_${Version}_x64-setup.exe" |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $RawSetup) { throw "no *_${Version}_x64-setup.exe under $NsisDir" }

$SetupDest = Join-Path $DistDir "Context-Menu-Manager_${Version}_x64-setup.exe"
Copy-Item $RawSetup.FullName $SetupDest -Force

$SetupItem = Get-Item $SetupDest
$PortableItem = Get-Item $PortableZip
Step ("installer: {0} ({1:N2} MB)" -f $SetupItem.FullName, ($SetupItem.Length / 1MB))
Step ("portable:  {0} ({1:N2} MB)" -f $PortableItem.FullName, ($PortableItem.Length / 1MB))
