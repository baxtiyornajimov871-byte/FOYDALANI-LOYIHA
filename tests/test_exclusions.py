from pathlib import Path

import pytest

from fim_app.core.exclusions import ExclusionPolicy, is_path_excluded
from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database
from fim_app.core.scanner import scan_directory_detailed


def test_exclusion_policy_validates_and_deduplicates_patterns(tmp_path: Path):
    integrity = BaselineIntegrity(tmp_path / "security.key")
    integrity.ensure_key()
    policy = ExclusionPolicy(tmp_path / "settings" / "exclusions.json", integrity)
    saved = policy.save(["*.tmp", "Cache/", "*.tmp", "# comment", "reports/draft.docx"])
    assert saved == ("*.tmp", "Cache/", "reports/draft.docx")
    assert policy.load() == saved


@pytest.mark.parametrize("pattern", ["../outside", "/absolute/path", "C:/outside", "a/../../b", r"nested\\..\\outside"])
def test_exclusion_policy_rejects_paths_outside_root(tmp_path: Path, pattern: str):
    with pytest.raises(ValueError):
        ExclusionPolicy(
            tmp_path / "exclusions.json", BaselineIntegrity(tmp_path / "security.key")
        ).save([pattern])


def test_exclusion_matching_supports_names_directories_and_relative_paths():
    patterns = ("*.tmp", "Cache/", "reports/draft.docx", "build/**")
    assert is_path_excluded("notes.tmp", patterns)
    assert is_path_excluded("nested/notes.tmp", patterns)
    assert is_path_excluded("Cache", patterns, is_directory=True)
    assert not is_path_excluded("Cache", patterns, is_directory=False)
    assert is_path_excluded("Cache/data.bin", patterns)
    assert is_path_excluded("cache/data.bin", patterns)
    assert is_path_excluded("CACHE", ("cache/",), is_directory=True)
    assert not is_path_excluded("Cache.txt", patterns)
    assert is_path_excluded("reports/draft.docx", patterns)
    assert is_path_excluded("build/output/app.exe", patterns)
    assert not is_path_excluded("reports/final.docx", patterns)
    assert not is_path_excluded("important.tmpx", patterns)
    assert is_path_excluded(r"Cache\\data.bin", patterns)
    assert is_path_excluded("build", patterns, is_directory=True)


def test_scanner_skips_excluded_files_and_subdirectories(tmp_path: Path):
    root = tmp_path / "watched"
    (root / "Cache").mkdir(parents=True)
    (root / "documents").mkdir()
    (root / "Cache" / "temporary.bin").write_text("temporary", encoding="utf-8")
    (root / "documents" / "draft.tmp").write_text("temporary", encoding="utf-8")
    (root / "documents" / "final.txt").write_text("keep", encoding="utf-8")
    result, errors = scan_directory_detailed(
        root, excluded_patterns=("Cache/", "*.tmp")
    )
    assert errors == []
    assert len(result) == 1
    assert next(iter(result)).endswith("final.txt")


def test_exclusion_policy_rejects_tampered_settings(tmp_path: Path):
    integrity = BaselineIntegrity(tmp_path / "security.key")
    integrity.ensure_key()
    path = tmp_path / "exclusions.json"
    policy = ExclusionPolicy(path, integrity)
    policy.save(["*.tmp"])
    data = path.read_text(encoding="utf-8").replace("*.tmp", "*.exe")
    path.write_text(data, encoding="utf-8")
    with pytest.raises(PermissionError, match="HMAC"):
        policy.load()




def test_baseline_signature_binds_exact_exclusion_policy(tmp_path: Path):
    watched = tmp_path / "watched"
    watched.mkdir()
    integrity = BaselineIntegrity(tmp_path / "security.key")
    database = Database(tmp_path / "fim.db", integrity)
    database.initialize()
    database.replace_baseline([], root=watched, exclusions=("Cache/", "*.tmp"))
    assert database.verify_baseline_integrity()
    assert database.verify_baseline_exclusions(("Cache/", "*.tmp"))
    assert not database.verify_baseline_exclusions(())
    assert not database.verify_baseline_exclusions(("Cache/",))


@pytest.mark.parametrize("pattern", [None, 123, object(), "unsafe\\x00rule", "line\\nfeed"])
def test_exclusion_policy_rejects_non_text_and_control_characters(tmp_path: Path, pattern):
    policy = ExclusionPolicy(
        tmp_path / "exclusions.json",
        BaselineIntegrity(tmp_path / "security.key"),
    )
    with pytest.raises((TypeError, ValueError)):
        policy.save([pattern])
