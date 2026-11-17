[CmdletBinding()]
param(
    [switch]$RequireInstaller,
    [string]$PythonPath = "python"
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

$ExePath = Join-Path $ProjectRoot "dist\INTEGRIX.exe"
$InstallerPath = Join-Path $ProjectRoot "dist\installer\INTEGRIX-Setup-0.7.0.exe"
$ManifestPath = Join-Path $ProjectRoot "dist\RELEASE-MANIFEST.json"

function Assert-Checksum([string]$Path) {
    $ChecksumPath = "$Path.sha256"
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Release fayli topilmadi: $Path"
    }
    if (-not (Test-Path -LiteralPath $ChecksumPath -PathType Leaf)) {
        throw "SHA-256 checksum fayli topilmadi: $ChecksumPath"
    }
    $Expected = ((Get-Content -LiteralPath $ChecksumPath -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
    $Actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Expected -notmatch '^[0-9a-f]{64}$' -or $Expected -ne $Actual) {
        throw "SHA-256 checksum mos kelmadi: $Path"
    }
    Write-Host "SHA-256 tasdiqlandi: $([IO.Path]::GetFileName($Path))" -ForegroundColor Green
}

if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
    throw "Release manifest topilmadi: $ManifestPath"
}
Assert-Checksum $ExePath
if (Test-Path -LiteralPath $InstallerPath -PathType Leaf) {
    Assert-Checksum $InstallerPath
} elseif ($RequireInstaller) {
    throw "Topshirish uchun zarur Setup.exe mavjud emas."
} else {
    Write-Warning "Setup.exe yo‘q; faqat portable EXE tekshirildi."
}

if (-not (Test-Path -LiteralPath $PythonPath -PathType Leaf) -and $PythonPath -eq "python") {
    $Python = Get-Command python -ErrorAction SilentlyContinue
    if (-not $Python) { throw "Manifest tekshiruvi uchun Python topilmadi." }
}
& $PythonPath scripts/create_release_manifest.py --output $ManifestPath --verify
if ($LASTEXITCODE -ne 0) { throw "Release manifest tekshiruvi muvaffaqiyatsiz." }

Write-Host "INTEGRIX release artefaktlari tekshiruvdan o‘tdi." -ForegroundColor Green
