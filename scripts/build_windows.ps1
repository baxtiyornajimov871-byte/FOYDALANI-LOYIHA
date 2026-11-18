[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

if ($env:OS -ne "Windows_NT") {
    throw "INTEGRIX release builds must run on Windows."
}

if ($SkipTests -and -not $SkipInstaller) {
    throw "-SkipTests faqat -SkipInstaller bilan ishlatiladi. Testsiz build Setup.exe release sifatida yaratilmaydi."
}

Write-Host "[0/5] Checking Windows build prerequisites..." -ForegroundColor Cyan
$PreflightArgs = @{}
if (-not $SkipInstaller) { $PreflightArgs.RequireInstaller = $true }
& (Join-Path $PSScriptRoot "check_windows_build.ps1") @PreflightArgs
# Terminating errors from the preflight script stop this parent script. LASTEXITCODE
# belongs to native processes and may otherwise contain an unrelated stale value.

$Python = Get-Command python -ErrorAction SilentlyContinue
if (-not $Python) {
    throw "Python 3.13 was not found. Install 64-bit Python 3.13 and retry."
}
$PythonInfo = & python -c "import struct,sys; print(f'{sys.version_info.major}.{sys.version_info.minor}|{struct.calcsize(chr(80))*8}')"
$PythonParts = $PythonInfo -split '\|'
$PythonVersion = $PythonParts[0]
$PythonBits = $PythonParts[1]
if ($PythonVersion -ne "3.13" -or $PythonBits -ne "64") {
    throw "64-bit Python 3.13 is required for the supported Windows release build; found $PythonInfo."
}

$VenvPath = Join-Path $ProjectRoot ".venv"
$BuildPython = Join-Path $VenvPath "Scripts\python.exe"
if (-not (Test-Path $BuildPython)) {
    & python -m venv $VenvPath
    if ($LASTEXITCODE -ne 0) { throw "Could not create the isolated release virtual environment." }
    if (-not (Test-Path $BuildPython)) { throw "Release virtual environment Python was not created." }
}
$BuildPythonInfo = & $BuildPython -c "import struct,sys; print(f'{sys.version_info.major}.{sys.version_info.minor}|{struct.calcsize(chr(80))*8}')"
$BuildPythonParts = $BuildPythonInfo -split '\|'
if ($BuildPythonParts[0] -ne "3.13" -or $BuildPythonParts[1] -ne "64") {
    throw "The .venv environment must use 64-bit Python 3.13; found $BuildPythonInfo. Remove .venv and recreate it."
}

Write-Host "[1/5] Installing build and test dependencies in .venv..." -ForegroundColor Cyan
& $BuildPython -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed." }
& $BuildPython -m pip install -e ".[dev]"
if ($LASTEXITCODE -ne 0) { throw "INTEGRIX dependencies could not be installed." }

# Preserve previous release evidence instead of deleting user artifacts.
# A failed build must not destroy the last usable EXE/Setup or its checksums.
$DistDir = Join-Path $ProjectRoot "dist"
$ExePath = Join-Path $DistDir "INTEGRIX.exe"
$InstallerPath = Join-Path $DistDir "installer\INTEGRIX-Setup-0.7.0.exe"
$ManifestPath = Join-Path $DistDir "RELEASE-MANIFEST.json"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
$PreviousArtifacts = @(
    $ExePath, "$ExePath.sha256", $InstallerPath, "$InstallerPath.sha256",
    $ManifestPath, (Join-Path $DistDir "RELEASE-EVIDENCE.json"),
    (Join-Path $DistDir "pytest-results.xml")
) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }
if ($PreviousArtifacts.Count -gt 0) {
    $BackupDir = Join-Path $DistDir ("previous-build-" + (Get-Date -Format "yyyyMMdd-HHmmss-fff"))
    New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
    foreach ($Artifact in $PreviousArtifacts) {
        $RelativePath = $Artifact.Substring($DistDir.Length).TrimStart([char[]]@(92, 47))
        $PreservedPath = Join-Path $BackupDir $RelativePath
        $PreservedParent = Split-Path -Parent $PreservedPath
        New-Item -ItemType Directory -Force -Path $PreservedParent | Out-Null
        Move-Item -LiteralPath $Artifact -Destination $PreservedPath
    }
    Write-Host "Oldingi build dalillari saqlandi: $BackupDir" -ForegroundColor Yellow
}

if (-not $SkipTests) {
    Write-Host "[2/5] Running the complete test suite..." -ForegroundColor Cyan
    $env:PYTHONPATH = "src"
    & $BuildPython -m pytest -q --junitxml (Join-Path $DistDir "pytest-results.xml")
    if ($LASTEXITCODE -ne 0) { throw "Tests failed. No release artifact was produced." }
} else {
    Write-Warning "Tests were explicitly skipped; release is NOT verified."
}

Write-Host "[3/5] Creating the INTEGRIX application icon..." -ForegroundColor Cyan
$BuildDir = Join-Path $ProjectRoot "build"
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null
Add-Type -AssemblyName System.Drawing
$Bitmap = [System.Drawing.Bitmap]::new(256, 256)
$Graphics = [System.Drawing.Graphics]::FromImage($Bitmap)
$Graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$Graphics.Clear([System.Drawing.Color]::FromArgb(11, 18, 32))
$Circle = [System.Drawing.Rectangle]::new(12, 12, 232, 232)
$Brush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(18, 59, 56))
$Graphics.FillEllipse($Brush, $Circle)
$Font = [System.Drawing.Font]::new("Segoe UI", 142, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
$TextBrush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(54, 199, 160))
$Format = [System.Drawing.StringFormat]::new()
$Format.Alignment = [System.Drawing.StringAlignment]::Center
$Format.LineAlignment = [System.Drawing.StringAlignment]::Center
$Graphics.DrawString("I", $Font, $TextBrush, [System.Drawing.RectangleF]::new(0, -4, 256, 256), $Format)
$IconHandle = $Bitmap.GetHicon()
$Icon = [System.Drawing.Icon]::FromHandle($IconHandle)
$IconPath = Join-Path $BuildDir "INTEGRIX.ico"
$IconStream = [System.IO.File]::Create($IconPath)
try { $Icon.Save($IconStream) } finally { $IconStream.Dispose() }
$Icon.Dispose()
$Graphics.Dispose()
$Bitmap.Dispose()
$Brush.Dispose()
$Font.Dispose()
$TextBrush.Dispose()
$Format.Dispose()
if (-not ("INTEGRIXNativeIcon" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class INTEGRIXNativeIcon {
    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool DestroyIcon(IntPtr hIcon);
}
"@
}
[INTEGRIXNativeIcon]::DestroyIcon($IconHandle) | Out-Null

Write-Host "[4/5] Building the standalone INTEGRIX executable..." -ForegroundColor Cyan
$DistDir = Join-Path $ProjectRoot "dist"
$ExePath = Join-Path $DistDir "INTEGRIX.exe"
$InstallerPath = Join-Path $DistDir "installer\INTEGRIX-Setup-0.7.0.exe"
$ManifestPath = Join-Path $DistDir "RELEASE-MANIFEST.json"
& $BuildPython -m PyInstaller --clean --noconfirm INTEGRIX.spec
if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed." }
if (-not (Test-Path $ExePath -PathType Leaf)) { throw "Expected executable was not created: $ExePath" }
$Exe = Get-Item -LiteralPath $ExePath
if ($Exe.Length -lt 5MB) { throw "Executable is unexpectedly small; refusing to package it." }
if (-not (Test-Path (Join-Path $BuildDir "INTEGRIX.ico") -PathType Leaf)) {
    throw "Application icon is missing; refusing to create an installer."
}

if (-not $SkipInstaller) {
    Write-Host "[5/5] Building the per-user Windows installer..." -ForegroundColor Cyan
    $ISCC = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if (-not $ISCC) {
        $ProgramFilesX86 = [Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
        $Candidates = @(
            "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
            $(if ($ProgramFilesX86) { Join-Path $ProgramFilesX86 "Inno Setup 6\ISCC.exe" }),
            "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
        )
        $ISCCPath = $Candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    } else {
        $ISCCPath = $ISCC.Source
    }
    if ($ISCCPath) {
        & $ISCCPath "installer\INTEGRIX.iss"
        if ($LASTEXITCODE -ne 0) { throw "Inno Setup installer build failed." }
        if (-not (Test-Path $InstallerPath -PathType Leaf)) { throw "Inno Setup reported success but did not create the expected installer." }
        if ((Get-Item -LiteralPath $InstallerPath).Length -lt 1MB) {
            throw "Installer is unexpectedly small; refusing to publish it."
        }
    } else {
        throw "Inno Setup 6 was not found. The portable EXE may exist, but the required submission installer was not created. Install Inno Setup 6 or explicitly use -SkipInstaller for a portable-only development build."
    }
}

$ExeHash = (Get-FileHash -LiteralPath $ExePath -Algorithm SHA256).Hash.ToLowerInvariant()
$ChecksumPath = "$ExePath.sha256"
Set-Content -LiteralPath $ChecksumPath -Value "$ExeHash  INTEGRIX.exe" -Encoding ascii
Write-Host "SHA-256: $ExeHash"
Write-Host "Checksum: $ChecksumPath"
$ManifestArgs = @(
    "scripts/create_release_manifest.py",
    "--exe", $ExePath,
    "--output", $ManifestPath
)
if (-not $SkipTests) {
    $ManifestArgs += "--tests-passed"
}
if (Test-Path $InstallerPath) {
    $InstallerHash = (Get-FileHash -LiteralPath $InstallerPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $InstallerChecksumPath = "$InstallerPath.sha256"
    Set-Content -LiteralPath $InstallerChecksumPath -Value "$InstallerHash  INTEGRIX-Setup-0.7.0.exe" -Encoding ascii
    Write-Host "Installer: $InstallerPath"
    Write-Host "Installer SHA-256: $InstallerHash"
    $ManifestArgs += @("--installer", $InstallerPath)
}
& $BuildPython @ManifestArgs
if ($LASTEXITCODE -ne 0) { throw "Release manifest generation failed." }
& $BuildPython scripts/create_release_manifest.py --output $ManifestPath --verify
if ($LASTEXITCODE -ne 0) { throw "Release manifest verification failed." }
if ($SkipInstaller) {
    & (Join-Path $PSScriptRoot "verify_release.ps1") -PythonPath $BuildPython
} else {
    & (Join-Path $PSScriptRoot "verify_release.ps1") -RequireInstaller -PythonPath $BuildPython
}
# verify_release.ps1 uses terminating errors; native LASTEXITCODE is not applicable here.

if (-not $SkipTests -and -not $SkipInstaller) {
    & (Join-Path $PSScriptRoot "collect_release_evidence.ps1") -PythonPath $BuildPython
    # Collector errors are terminating PowerShell errors; do not inspect stale native exit codes.
} else {
    Write-Warning "Portable/debug build: RELEASE-EVIDENCE.json yaratilmadi. Bu to‘liq topshirish release'i emas."
}

Write-Host ""
if (-not $SkipTests -and -not $SkipInstaller) {
    Write-Host "INTEGRIX to‘liq release build muvaffaqiyatli yakunlandi." -ForegroundColor Green
} else {
    Write-Host "INTEGRIX portable/debug build yakunlandi (topshirish release'i emas)." -ForegroundColor Yellow
}
Write-Host "Portable EXE: $ExePath"
