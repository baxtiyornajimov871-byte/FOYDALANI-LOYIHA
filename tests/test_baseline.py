from pathlib import Path

from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database


def test_hmac_detects_baseline_tampering(tmp_path: Path) -> None:
    integrity = BaselineIntegrity(tmp_path / "secret.key")
    signature = tmp_path / "baseline.sig"
    records = [{"path": "C:/data/a.txt", "sha256": "a" * 64}]
    integrity.sign(records, signature)
    assert integrity.verify(records, signature)
    changed = [{"path": "C:/data/a.txt", "sha256": "b" * 64}]
    assert not integrity.verify(changed, signature)


def test_database_rejects_invalid_baseline_signature(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.set_baseline("sample.txt", "a" * 64)
    assert database.verify_baseline_integrity()
    database.signature_path.write_text("tampered", encoding="ascii")
    assert not database.verify_baseline_integrity()
