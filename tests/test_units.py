"""Risk scoring, redaction, configuration and passwords."""
import stat

import pytest
from cryptography.fernet import Fernet

from nexus.api.auth import hash_password, verify_password
from nexus.audit.redaction import REDACTED, contains_sensitive, redact, redact_text
from nexus.config import ConfigError, Settings
from nexus.crypto import decrypt_json, encrypt_json
from nexus.risk.engine import assess, classify_operation


# ---------------------------------------------------------------- risk --
@pytest.mark.parametrize(("name", "expected"), [
    ("get_file", "read"), ("searchCode", "read"), ("create_issue", "write"), ("delete_repository", "destructive"),
    ("deleteRepository", "destructive"), ("get_deleted_items", "read"), ("frobnicate", "write"), ("get_and_delete", "destructive"),
])
def test_operation_is_inferred_from_whole_words(name, expected):
    assert classify_operation(name) == expected


def test_untrusted_annotations_can_only_raise_the_class():
    assert classify_operation("delete_all", {"readOnlyHint": True}) == "destructive"
    assert classify_operation("get_file", {"destructiveHint": True}) == "destructive"
    assert classify_operation("delete_draft", {"readOnlyHint": False, "destructiveHint": False}, trusted=True) == "write"


def test_scores_add_up_and_explain_themselves():
    r = assess(tool_name="execute", environment="production", sensitive_resource=True, arguments={"password": "x"}, anomalies=["burst"])
    assert r.score == 100 and r.level == "critical" and len(r.factors) == 5
    assert assess(tool_name="get_file").level == "low"
    assert assess(tool_name="merge_pull_request").needs_approval
    assert not assess(tool_name="create_issue").needs_approval


# ----------------------------------------------------------- redaction --
@pytest.mark.parametrize("secret", [
    "Bearer abc.def-ghi", "sk_live_abcdef1234567890abcd", "sk-ant-" + "a" * 30, "nexus_" + "a" * 43,
    "ghp_" + "a" * 36, "AKIAIOSFODNN7EXAMPLE", "123-45-6789", "4111 1111 1111 1111",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----",
])
def test_secret_formats_are_masked(secret):
    assert secret not in redact_text(f"before {secret} after") and REDACTED in redact_text(secret)


def test_connection_string_keeps_everything_but_the_password():
    assert redact_text("postgresql://app:hunter2@db/prod") == f"postgresql://app:{REDACTED}@db/prod"


def test_ordinary_data_survives():
    data = {"author": "Asha", "authors": ["B"], "order_id": "1234567890123456", "ts": 1735550000123, "note": "tokenise it"}
    assert redact(data) == data and not contains_sensitive(data)


def test_sensitive_keys_are_masked_at_any_depth():
    out = redact({"a": [{"api_key": "x", "db": {"Password": "y"}}], "auth": "z", "authorization": "q"})
    assert out == {"a": [{"api_key": REDACTED, "db": {"Password": REDACTED}}], "auth": REDACTED, "authorization": REDACTED}


# ------------------------------------------------------- configuration --
GOOD = dict(env="production", database_url="postgresql+psycopg://h/db", audit_key="a" * 40, allowed_origins=["https://nexus.example"])


def test_defaults_are_closed(monkeypatch, tmp_path):
    for name in ("NEXUS_DEMO_MODE", "NEXUS_ALLOW_DYNAMIC_SERVERS", "NEXUS_ALLOW_RAW_COMMANDS", "NEXUS_ADMIN_API_KEY", "DATABASE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NEXUS_DATA_DIR", str(tmp_path))
    s = Settings.from_env()
    assert not (s.demo_mode or s.allow_dynamic_servers or s.allow_raw_commands) and s.admin_api_key is None
    assert stat.S_IMODE((tmp_path / "dev-secrets.json").stat().st_mode) == 0o600
    assert Settings.from_env().encryption_keys == s.encryption_keys


@pytest.mark.parametrize("bad", [
    {"demo_mode": True}, {"allow_raw_commands": True}, {"allowed_origins": ["*"]}, {"encryption_keys": []}, {"audit_key": "short"},
    {"database_url": "sqlite:///x.db"}, {"admin_api_key": "short"},
])
def test_production_refuses_insecure_settings(bad, tmp_path):
    base = {**GOOD, "encryption_keys": [Fernet.generate_key().decode()], "data_dir": tmp_path}
    Settings(**base).finalise()
    with pytest.raises(ConfigError, match="refusing to start"):
        Settings(**{**base, **bad}).finalise()


def test_secrets_can_come_from_files(monkeypatch, tmp_path):
    (tmp_path / "key").write_text("from-a-file\n")
    monkeypatch.setenv("NEXUS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("NEXUS_ADMIN_API_KEY_FILE", str(tmp_path / "key"))
    assert Settings.from_env().admin_api_key == "from-a-file"


def test_encryption_key_rotation(monkeypatch):
    old, new = Fernet.generate_key().decode(), Fernet.generate_key().decode()
    keys = Settings(encryption_keys=[old])
    monkeypatch.setattr("nexus.crypto.get_settings", lambda: keys)
    token = encrypt_json({"a": 1})
    keys.encryption_keys = [new, old]
    assert decrypt_json(token) == {"a": 1}
    keys.encryption_keys = [new]
    with pytest.raises(RuntimeError, match="cannot be decrypted"):
        decrypt_json(token)


def test_passwords():
    stored = hash_password("correct horse battery")
    assert verify_password("correct horse battery", stored)
    assert not verify_password("wrong", stored) and not verify_password("anything", None)
