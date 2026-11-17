"""Windows build va installer konfiguratsiyasi kontrakt testlari."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_pyinstaller_spec_is_windowed_and_never_requests_uac():
    spec = (ROOT / "INTEGRIX.spec").read_text(encoding="utf-8")
    assert 'name="INTEGRIX"' in spec
    assert "console=False" in spec
    assert "uac_admin=False" in spec
    assert '("static/ui_contract.json", "static")' in spec


def test_inno_setup_is_per_user_and_x64_only():
    installer = (ROOT / "installer" / "INTEGRIX.iss").read_text(encoding="utf-8")
    assert "PrivilegesRequired=lowest" in installer
    assert "ArchitecturesAllowed=x64" in installer
    assert "DefaultDirName={localappdata}\\Programs\\INTEGRIX" in installer
    assert "OutputBaseFilename=INTEGRIX-Setup-0.7.0" in installer


def test_windows_build_requires_tests_and_creates_verified_manifest():
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    assert "64-bit Python 3.13 is required" in build
    assert "& $BuildPython -m pytest -q" in build
    assert "if ($LASTEXITCODE -ne 0) { throw \"Tests failed." in build
    assert "scripts/create_release_manifest.py" in build
    assert "verify_release.ps1" in build
    assert "Inno Setup 6 was not found" in build


def test_release_verifier_checks_both_hashes_and_requires_installer_option():
    verify = (ROOT / "scripts" / "verify_release.ps1").read_text(encoding="utf-8")
    assert "Get-FileHash" in verify
    assert "Assert-Checksum $ExePath" in verify
    assert "Assert-Checksum $InstallerPath" in verify
    assert "RequireInstaller" in verify


def test_manifest_generator_is_included_in_dev_build_contract():
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    script = ROOT / "scripts" / "create_release_manifest.py"
    assert script.is_file()
    assert 'version = "0.7.0"' in project

def test_untested_build_cannot_create_submission_installer():
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    assert "$SkipTests -and -not $SkipInstaller" in build
    assert "Testsiz build Setup.exe release sifatida yaratilmaydi" in build


def test_release_verifier_requires_manifest_to_list_installer():
    verify = (ROOT / "scripts" / "verify_release.ps1").read_text(encoding="utf-8")
    assert 'ManifestFiles -notcontains "INTEGRIX.exe"' in verify
    assert 'ManifestFiles -notcontains "installer/INTEGRIX-Setup-0.7.0.exe"' in verify
    assert '$Manifest.architecture_bits -ne 64' in verify

def test_release_manifest_records_full_test_suite_status():
    manifest = (ROOT / "scripts" / "create_release_manifest.py").read_text(encoding="utf-8")
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    verify = (ROOT / "scripts" / "verify_release.ps1").read_text(encoding="utf-8")
    assert '"tests_passed": bool(args.tests_passed)' in manifest
    assert '$ManifestArgs += "--tests-passed"' in build
    assert '$Manifest.tests_passed -ne $true' in verify

def test_windows_executable_embeds_uzbek_product_version_metadata():
    spec = (ROOT / "INTEGRIX.spec").read_text(encoding="utf-8")
    version = (ROOT / "build" / "version_info.txt").read_text(encoding="utf-8")
    assert 'version="build/version_info.txt"' in spec
    assert "FileVersion', '0.7.0.0'" in version
    assert "ProductVersion', '0.7.0.0'" in version
    assert "044304B0" in version

def test_windows_build_runs_preflight_before_installing_dependencies():
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    preflight = ROOT / "scripts" / "check_windows_build.ps1"
    assert preflight.is_file()
    assert "check_windows_build.ps1" in build
    assert build.index("check_windows_build.ps1") < build.index("pip install --upgrade pip")


def test_windows_preflight_checks_python_disk_space_and_installer():
    preflight = (ROOT / "scripts" / "check_windows_build.ps1").read_text(encoding="utf-8")
    assert "3.13" in preflight and "64" in preflight
    assert "3GB" in preflight
    assert "ISCC.exe" in preflight
    assert "static/ui_contract.json" in preflight
    assert "INTEGRIX.spec" in preflight


def test_release_build_preserves_previous_artifacts_before_packaging():
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    assert "previous-build-" in build
    assert "Move-Item -LiteralPath $Artifact -Destination $PreservedPath" in build
    assert "RELEASE-MANIFEST.json" in build
    assert 'Remove-Item -LiteralPath $_ -Force -ErrorAction SilentlyContinue' not in build

def test_submission_documents_are_linked_from_readme():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for name in (
        "TAQDIMOT_REJASI.md",
        "TOPSHIRISH_PAKETI_TARKIBI.md",
        "NAMOYISH_SENARIYSI.md",
        "SINOV_NATIJALARI_SHABLONI.md",
    ):
        assert name in readme


def test_release_checklist_requires_preflight_and_real_evidence():
    checklist = (ROOT / "docs" / "RELEASE_CHECKLIST.md").read_text(encoding="utf-8")
    assert "check_windows_build.ps1 -RequireInstaller" in checklist
    assert "TOPSHIRISH_PAKETI_TARKIBI.md" in checklist
    assert "TAQDIMOT_REJASI.md" in checklist


def test_submission_guide_does_not_claim_unperformed_windows_tests():
    guide = (ROOT / "docs" / "TOPSHIRISH_YORIQNOMASI.md").read_text(encoding="utf-8")
    report = (ROOT / "docs" / "SINOV_NATIJALARI_SHABLONI.md").read_text(encoding="utf-8")
    assert "Bajarilmagan testni bajarildi deb ko‘rsatmang" in guide
    assert "Bajarilmadi" in report

def test_previous_release_outputs_are_preserved_before_pytest():
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    preservation = build.index("$PreviousArtifacts = @(")
    move = build.index("Move-Item -LiteralPath $Artifact -Destination $PreservedPath")
    tests = build.index("& $BuildPython -m pytest -q")
    assert preservation < move < tests
    assert "previous-build-" in build[:tests]
    assert "RELEASE-EVIDENCE.json" in build[:tests]
    assert "pytest-results.xml" in build[:tests]


def test_release_evidence_requires_verified_manifest_and_both_checksums():
    evidence = ROOT / "scripts" / "collect_release_evidence.ps1"
    assert evidence.is_file()
    source = evidence.read_text(encoding="utf-8")
    assert "create_release_manifest.py" in source and "--verify" in source
    assert "tests_passed" in source
    assert "Get-FileHash" in source
    assert "$ExePath.sha256" in source
    assert "NOT_RECORDED" in source
    assert "Get-AuthenticodeSignature" in source


def test_build_collects_evidence_only_after_release_verification():
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    verify = build.index("verify_release.ps1")
    evidence = build.index("collect_release_evidence.ps1")
    assert verify < evidence


def test_submission_package_documents_generated_evidence_file():
    guide = (ROOT / "docs" / "TOPSHIRISH_PAKETI_TARKIBI.md").read_text(encoding="utf-8")
    build_doc = (ROOT / "docs" / "BUILD_WINDOWS.md").read_text(encoding="utf-8")
    assert "RELEASE-EVIDENCE.json" in guide
    assert "RELEASE-EVIDENCE.json" in build_doc


def test_portable_debug_build_does_not_require_full_release_evidence():
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    assert "if (-not $SkipTests -and -not $SkipInstaller)" in build
    assert "RELEASE-EVIDENCE.json yaratilmadi" in build
    evidence_call = build.index("collect_release_evidence.ps1")
    evidence_gate = build.rfind("if (-not $SkipTests -and -not $SkipInstaller)", 0, evidence_call)
    assert evidence_gate >= 0


def test_full_release_evidence_is_not_collected_for_skipped_tests():
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    assert "if ($SkipTests -and -not $SkipInstaller)" in build
    assert "if (-not $SkipTests -and -not $SkipInstaller)" in build


def test_preflight_and_powershell_scripts_use_terminating_error_flow():
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    assert 'check_windows_build.ps1") @PreflightArgs' in build
    assert 'if ($LASTEXITCODE -ne 0) { throw "Windows build oldi tekshiruvi' not in build
    assert 'verify_release.ps1") -RequireInstaller' in build
    assert 'collect_release_evidence.ps1") -PythonPath' in build
    verify_call = build.index('verify_release.ps1") -RequireInstaller')
    evidence_call = build.index('collect_release_evidence.ps1") -PythonPath')
    assert "$LASTEXITCODE -ne 0" not in build[verify_call:evidence_call]


def test_preflight_requires_release_evidence_collector_script():
    preflight = (ROOT / "scripts" / "check_windows_build.ps1").read_text(encoding="utf-8")
    assert "scripts/collect_release_evidence.ps1" in preflight


def test_release_build_writes_fresh_pytest_junit_report():
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    assert "--junitxml" in build
    assert "pytest-results.xml" in build
    cleanup = build.index("pytest-results.xml")
    pytest = build.index("& $BuildPython -m pytest -q")
    assert cleanup < pytest


def test_release_evidence_records_actual_pytest_counts_and_report_hash():
    evidence = (ROOT / "scripts" / "collect_release_evidence.ps1").read_text(encoding="utf-8")
    assert "pytest-results.xml" in evidence
    assert "[xml]$PytestXml" in evidence
    assert "$TestCount" in evidence
    assert "$FailureCount" in evidence
    assert "$ErrorCount" in evidence
    assert "report_sha256" in evidence
    assert 'result = "PASSED"' in evidence


def test_build_success_banner_is_emitted_only_after_release_verification():
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    success = build.index("INTEGRIX to‘liq release build muvaffaqiyatli yakunlandi.")
    verify = build.index("verify_release.ps1")
    evidence = build.index("collect_release_evidence.ps1")
    assert success > verify and success > evidence

def test_windows_icon_is_generated_before_pyinstaller_and_optional_in_spec():
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    spec = (ROOT / "INTEGRIX.spec").read_text(encoding="utf-8")
    icon_step = build.index("Creating the INTEGRIX application icon")
    pyinstaller_step = build.index("Building the standalone INTEGRIX executable")
    assert icon_step < pyinstaller_step
    assert 'icon_path = Path("build/INTEGRIX.ico")' in spec
    assert "if icon_path.is_file():" in spec
    assert 'icon=str(icon_path) if icon_path.is_file() else None' in spec


def test_inno_installer_is_utf8_uzbek_and_preserves_local_fim_data():
    installer = (ROOT / "installer" / "INTEGRIX.iss").read_text(encoding="utf-8")
    assert installer.startswith("#pragma code_page = 65001")
    assert "PrivilegesRequired=lowest" in installer
    assert "INTEGRIX dasturini o‘rnatish ustasiga xush kelibsiz" in installer
    assert "DefaultDirName={localappdata}\\Programs\\INTEGRIX" in installer
    assert "[UninstallDelete]" not in installer
    assert "%LOCALAPPDATA%\\FIM" not in installer


def test_windows_build_uses_portable_program_files_x86_lookup():
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    preflight = (ROOT / "scripts" / "check_windows_build.ps1").read_text(encoding="utf-8")
    assert 'GetEnvironmentVariable("ProgramFiles(x86)")' in build
    assert 'GetEnvironmentVariable("ProgramFiles(x86)")' in preflight
    assert '$env:ProgramFiles(x86)' not in build
    assert '$env:ProgramFiles(x86)' not in preflight

def test_build_preflight_and_dependency_setup_do_not_move_previous_release():
    build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    preflight = build.index("check_windows_build.ps1")
    dependency_install = build.index('pip install -e ".[dev]"')
    preservation = build.index("$PreviousArtifacts = @(")
    tests = build.index("& $BuildPython -m pytest -q")
    assert preflight < dependency_install < preservation < tests

def test_inno_uninstaller_removes_current_and_legacy_logon_tasks():
    installer = (ROOT / "installer" / "INTEGRIX.iss").read_text(encoding="utf-8")
    assert "[UninstallRun]" in installer
    for task_name in (
        "INTEGRIX Fon Kuzatuvi",
        "FIM Fon Kuzatuvi",
        "FIM Background Monitor",
    ):
        assert f'/TN ""{task_name}"" /F' in installer
    assert "RemoveINTEGRIXLogonTask" in installer
    assert "RemoveLegacyFIMLogonTask" in installer
    assert "RemoveLegacyFIMBackgroundTask" in installer
