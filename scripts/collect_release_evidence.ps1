[CmdletBinding()]
param(
    [string]$PythonPath = ".venv\Scripts\python.exe",
    [string]$OutputPath = "dist\RELEASE-EVIDENCE.json"
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

$ExePath = Join-Path $ProjectRoot "dist\INTEGRIX.exe"
$InstallerPath = Join-Path $ProjectRoot "dist\installer\INTEGRIX-Setup-0.7.0.exe"
$ManifestPath = Join-Path $ProjectRoot "dist\RELEASE-MANIFEST.json"
$PytestReportPath = Join-Path $ProjectRoot "dist\pytest-results.xml"
foreach ($Path in @($ExePath, $InstallerPath, $ManifestPath, "$ExePath.sha256", "$InstallerPath.sha256", $PytestReportPath)) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Dalil yig‘ish uchun release fayli topilmadi: $Path"
    }
}

if (-not (Test-Path -LiteralPath $PythonPath -PathType Leaf)) {
    $PythonCommand = Get-Command python -ErrorAction SilentlyContinue
    if (-not $PythonCommand) { throw "Manifestni tekshirish uchun Python topilmadi." }
    $PythonPath = $PythonCommand.Source
}
& $PythonPath "scripts/create_release_manifest.py" --output $ManifestPath --verify
if ($LASTEXITCODE -ne 0) { throw "Manifest tekshiruvdan o‘tmadi; dalil hisoboti yaratilmaydi." }

$Manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
if ($Manifest.tests_passed -ne $true) {
    throw "To‘liq pytest natijasi manifestda tasdiqlanmagan; topshirish dalili yaratilmaydi."
}

[xml]$PytestXml = Get-Content -LiteralPath $PytestReportPath -Raw
$TestSuites = @($PytestXml.testsuites.testsuite)
if ($TestSuites.Count -eq 0) {
    throw "Pytest XML hisobotida test to‘plami topilmadi."
}
$TestCount = [int](($TestSuites | ForEach-Object { [int]$_.tests } | Measure-Object -Sum).Sum)
$FailureCount = [int](($TestSuites | ForEach-Object { [int]$_.failures } | Measure-Object -Sum).Sum)
$ErrorCount = [int](($TestSuites | ForEach-Object { [int]$_.errors } | Measure-Object -Sum).Sum)
$SkippedCount = [int](($TestSuites | ForEach-Object { [int]$_.skipped } | Measure-Object -Sum).Sum)
if ($TestCount -lt 1 -or $FailureCount -ne 0 -or $ErrorCount -ne 0) {
    throw "Pytest XML natijasi to‘liq muvaffaqiyatli emas; dalil hisoboti yaratilmaydi."
}

function Get-VerifiedHash([string]$Path) {
    $Actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    $Expected = ((Get-Content -LiteralPath "$Path.sha256" -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
    if ($Expected -notmatch '^[0-9a-f]{64}$' -or $Expected -ne $Actual) {
        throw "Checksum mos kelmadi: $Path"
    }
    return $Actual
}

$OperatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem
$Exe = Get-Item -LiteralPath $ExePath
$Installer = Get-Item -LiteralPath $InstallerPath
$Signature = Get-AuthenticodeSignature -FilePath $ExePath
$InstallerSignature = Get-AuthenticodeSignature -FilePath $InstallerPath
$GitCommit = (& git rev-parse HEAD 2>$null)
if ($LASTEXITCODE -ne 0) { $GitCommit = "ANIQLANMADI" }

$Evidence = [ordered]@{
    product = "INTEGRIX"
    version = "0.7.0"
    collected_utc = [DateTime]::UtcNow.ToString("o")
    source_commit = "$GitCommit".Trim()
    operating_system = $OperatingSystem.Caption
    windows_version = $OperatingSystem.Version
    windows_build = $OperatingSystem.BuildNumber
    os_architecture = $OperatingSystem.OSArchitecture
    powershell_version = $PSVersionTable.PSVersion.ToString()
    python_executable = $PythonPath
    manifest_verified = $true
    tests_passed_in_manifest = $true
    pytest = [ordered]@{
        report = "pytest-results.xml"
        report_sha256 = (Get-FileHash -LiteralPath $PytestReportPath -Algorithm SHA256).Hash.ToLowerInvariant()
        total = $TestCount
        failures = $FailureCount
        errors = $ErrorCount
        skipped = $SkippedCount
        result = "PASSED"
    }
    artifacts = @(
        [ordered]@{
            file = "INTEGRIX.exe"
            size_bytes = $Exe.Length
            sha256 = (Get-VerifiedHash $ExePath)
            file_version = $Exe.VersionInfo.FileVersion
            product_version = $Exe.VersionInfo.ProductVersion
            authenticode_status = "$($Signature.Status)"
        },
        [ordered]@{
            file = "installer/INTEGRIX-Setup-0.7.0.exe"
            size_bytes = $Installer.Length
            sha256 = (Get-VerifiedHash $InstallerPath)
            authenticode_status = "$($InstallerSignature.Status)"
        }
    )
    manual_validation = [ordered]@{
        installer_install_uninstall = "NOT_RECORDED"
        windows_11_dpi_and_permissions = "NOT_RECORDED"
        backup_restore_and_rollback = "NOT_RECORDED"
        real_device_smoke_test = "NOT_RECORDED"
    }
    note = "Ushbu hisobot manifest va fayl xeshlarini qayd etadi. Qo‘lda bajariladigan Windows sinovlari alohida hisobot bilan tasdiqlanadi."
}

$Destination = Join-Path $ProjectRoot $OutputPath
$Directory = Split-Path -Parent $Destination
New-Item -ItemType Directory -Force -Path $Directory | Out-Null
$Temporary = "$Destination.tmp"
$Evidence | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Temporary -Encoding utf8
Move-Item -LiteralPath $Temporary -Destination $Destination -Force
Write-Host "Release dalillari yozildi: $Destination" -ForegroundColor Green
Write-Host "Eslatma: o‘rnatish, DPI va xavfsizlik sinovlari qo‘lda tasdiqlanishi kerak." -ForegroundColor Yellow
