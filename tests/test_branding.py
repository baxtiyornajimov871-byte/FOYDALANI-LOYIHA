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
