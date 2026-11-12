[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

if (-not $IsWindows -and $env:OS -ne "Windows_NT") {
    throw "INTEGRIX release builds must run on Windows."
}

$Python = Get-Command python -ErrorAction SilentlyContinue
if (-not $Python) {
    throw "Python 3.13 was not found. Install 64-bit Python 3.13 and retry."
}
$PythonVersion = & python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
if ($PythonVersion -ne "3.13") {
    throw "Python 3.13 is required for the supported Windows release build; found $PythonVersion."
}

Write-Host "[1/5] Installing build and test dependencies..." -ForegroundColor Cyan
& python -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed." }
& python -m pip install -e ".[dev]"
if ($LASTEXITCODE -ne 0) { throw "INTEGRIX dependencies could not be installed." }

if (-not $SkipTests) {
    Write-Host "[2/5] Running the complete test suite..." -ForegroundColor Cyan
    $env:PYTHONPATH = "src"
    & python -m pytest -q
    if ($LASTEXITCODE -ne 0) { throw "Tests failed. No release artifact was produced." }
} else {
    Write-Warning "Tests were explicitly skipped; release is NOT verified."
}

Write-Host "[3/5] Creating the INTEGRIX application icon..." -ForegroundColor Cyan
$BuildDir = Join-Path $ProjectRoot "build"
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null
Add-Type -AssemblyName System.Drawing
$Bitmap = New-Object System.Drawing.Bitmap 256, 256
$Graphics = [System.Drawing.Graphics]::FromImage($Bitmap)
$Graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$Graphics.Clear([System.Drawing.Color]::FromArgb(11, 18, 32))
$Rectangle = New-Object System.Drawing.Rectangle 12, 12, 232, 232
$Brush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(18, 59, 56))
$Rounded = New-Object System.Drawing.Drawing2D.GraphicsPath
$Diameter = 44
$Arc = New-Object System.Drawing.Rectangle 12, 12, $Diameter, $Diameter
$Rounded.AddArc($Arc, 180, 90)
$Arc.X = 200; $Arc.Y = 12
$Rounded.AddArc($Arc, 270, 90)
$Arc.X = 200; $Arc.Y = 200
$Rounded.AddArc($Arc, 0, 90)
$Arc.X = 12; $Arc.Y = 200
$Rounded.AddArc($Arc, 90, 90)
$Rounded.CloseFigure()
$Graphics.FillPath($Brush, $Rounded)
$Font = New-Object System.Drawing.Font "Segoe UI", 142, ([System.Drawing.FontStyle]::Bold), ([System.Drawing.GraphicsUnit]::Pixel)
$TextBrush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(54, 199, 160))
$Format = New-Object System.Drawing.StringFormat
$Format.Alignment = [System.Drawing.StringAlignment]::Center
$Format.LineAlignment = [System.Drawing.StringAlignment]::Center
$Graphics.DrawString("I", $Font, $TextBrush, (New-Object System.Drawing.RectangleF 0, -4, 256, 256), $Format)
$IconHandle = $Bitmap.GetHicon()
$Icon = [System.Drawing.Icon]::FromHandle($IconHandle)
$IconPath = Join-Path $BuildDir "INTEGRIX.ico"
$IconStream = [System.IO.File]::Create($IconPath)
$Icon.Save($IconStream)
$IconStream.Dispose()
$Icon.Dispose()
$Graphics.Dispose()
$Bitmap.Dispose()
$Brush.Dispose()
$Font.Dispose()
$TextBrush.Dispose()
$Format.Dispose()
$Rounded.Dispose()

Write-Host "[4/5] Building the standalone INTEGRIX executable..." -ForegroundColor Cyan
& python -m PyInstaller --clean --noconfirm INTEGRIX.spec
if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed." }
$ExePath = Join-Path $ProjectRoot "dist\INTEGRIX.exe"
if (-not (Test-Path $ExePath)) { throw "Expected executable was not created: $ExePath" }
$Exe = Get-Item $ExePath
if ($Exe.Length -lt 5MB) { throw "Executable is unexpectedly small; refusing to package it." }

if (-not $SkipInstaller) {
    Write-Host "[5/5] Building the per-user Windows installer..." -ForegroundColor Cyan
    $ISCC = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if (-not $ISCC) {
        $Candidates = @(
            "$env:ProgramFiles(x86)\Inno Setup 6\ISCC.exe",
            "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
        )
        $ISCCPath = $Candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    } else {
        $ISCCPath = $ISCC.Source
    }
    if ($ISCCPath) {
        & $ISCCPath "installer\INTEGRIX.iss"
        if ($LASTEXITCODE -ne 0) { throw "Inno Setup installer build failed." }
    } else {
        Write-Warning "Inno Setup 6 was not found. The portable EXE is ready; install Inno Setup 6 to create Setup.exe."
    }
}

Write-Host ""
Write-Host "INTEGRIX build completed." -ForegroundColor Green
Write-Host "Portable EXE: $ExePath"
if (Test-Path (Join-Path $ProjectRoot "dist\installer\INTEGRIX-Setup-0.6.0.exe")) {
    Write-Host "Installer: $(Join-Path $ProjectRoot 'dist\installer\INTEGRIX-Setup-0.6.0.exe')"
}
