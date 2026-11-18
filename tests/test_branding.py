from fim_app.config.settings import APP_NAME, APP_VERSION


def test_application_identity_is_integrx():
    assert APP_NAME.startswith("INTEGRIX")
    assert APP_VERSION == "0.7.0"

from fim_app import __version__


def test_package_version_matches_release_version():
    assert __version__ == APP_VERSION


def test_installer_version_and_language_match_application():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    installer = (root / "installer" / "INTEGRIX.iss").read_text(encoding="utf-8")
    assert '#define MyAppVersion "0.7.0"' in installer
    assert 'Name: "uzbek"; MessagesFile: "compiler:Default.isl"' in installer
    assert "WelcomeLabel1=INTEGRIX dasturini o‘rnatish ustasiga xush kelibsiz" in installer


def test_windows_build_script_finds_per_user_inno_setup():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    script = (root / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    assert '"$env:LOCALAPPDATA\\Programs\\Inno Setup 6\\ISCC.exe"' in script
    assert 'GetEnvironmentVariable("ProgramFiles(x86)")' in script
    assert '$env:ProgramFiles(x86)' not in script
    assert '"$env:ProgramFiles\\Inno Setup 6\\ISCC.exe"' in script


def test_windows_release_build_does_not_silently_skip_required_installer():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    script = (root / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    assert "required submission installer was not created" in script
    assert "explicitly use -SkipInstaller" in script
