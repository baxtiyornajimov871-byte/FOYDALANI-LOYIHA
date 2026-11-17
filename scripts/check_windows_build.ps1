[CmdletBinding()]
param([switch]$RequireInstaller)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot

if ($env:OS -ne "Windows_NT") {
    throw "INTEGRIX Windows build faqat Windows tizimida bajariladi."
}

$RequiredFiles = @(
    "pyproject.toml",
    "run.py",
    "INTEGRIX.spec",
    "static/ui_contract.json",
    "installer/INTEGRIX.iss",
    "scripts/create_release_manifest.py",
    "scripts/verify_release.ps1",
    "scripts/collect_release_evidence.ps1",
    "build/version_info.txt"
)
foreach ($RelativePath in $RequiredFiles) {
    $Candidate = Join-Path $ProjectRoot $RelativePath
    if (-not (Test-Path -LiteralPath $Candidate -PathType Leaf)) {
        throw "Build uchun zarur fayl topilmadi: $RelativePath"
    }
}

$Python = Get-Command python -ErrorAction SilentlyContinue
if (-not $Python) {
    throw "Python topilmadi. 64-bit Python 3.13 o‘rnating."
}
$PythonInfo = & $Python.Source -c "import struct,sys; print(f'{sys.version_info.major}.{sys.version_info.minor}|{struct.calcsize(chr(80))*8}')"
if ($LASTEXITCODE -ne 0) {
    throw "Python muhitini tekshirib bo‘lmadi."
}
$Parts = $PythonInfo -split '\|'
if ($Parts.Count -ne 2 -or $Parts[0] -ne "3.13" -or $Parts[1] -ne "64") {
    throw "64-bit Python 3.13 talab qilinadi; topildi: $PythonInfo"
}

$DriveRoot = [IO.Path]::GetPathRoot($ProjectRoot)
$DriveName = $DriveRoot.TrimEnd('\')
$Drive = Get-PSDrive -Name $DriveName.TrimEnd(':') -ErrorAction Stop
$FreeBytes = [int64]$Drive.Free
$MinimumFreeBytes = 3GB
if ($FreeBytes -lt $MinimumFreeBytes) {
    throw ("Build uchun kamida 3 GB bo‘sh joy kerak. Mavjud: {0:N2} GB" -f ($FreeBytes / 1GB))
}

if ($RequireInstaller) {
    $ISCC = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    $Candidates = @(
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
        (([Environment]::GetEnvironmentVariable("ProgramFiles(x86)") + "\Inno Setup 6\ISCC.exe")),
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
    )
    $ISCCPath = if ($ISCC) { $ISCC.Source } else { $Candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1 }
    if (-not $ISCCPath) {
        throw "To‘liq topshirish uchun Inno Setup 6 (ISCC.exe) o‘rnatilishi kerak."
    }
}

Write-Host "INTEGRIX build oldi tekshiruvi muvaffaqiyatli." -ForegroundColor Green
Write-Host "Python: $PythonInfo | Bo‘sh joy: $([math]::Round($FreeBytes / 1GB, 2)) GB"
