import pytest
from cryptoguard import crypto_core as core

def test_declared_size_is_checked_before_key_derivation(monkeypatch):
    envelope = core.encrypt_envelope(b"hello", "test password")
    envelope["size"] += 1
    def unexpected(*args):
        pytest.fail("invalid size reached expensive key derivation")
    monkeypatch.setattr(core, "_derive_key", unexpected)
    with pytest.raises(ValueError, match="size"):
        core.decrypt_envelope(envelope, "test password")
