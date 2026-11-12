from fim_app.config.settings import APP_NAME, APP_VERSION


def test_application_identity_is_integrx():
    assert APP_NAME.startswith("INTEGRIX")
    assert APP_VERSION == "0.6.0"
