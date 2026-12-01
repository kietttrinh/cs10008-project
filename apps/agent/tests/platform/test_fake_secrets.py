"""The secret store port and its fake (F5).

Owner: SV-Client · Task: T-053
"""

from __future__ import annotations

import pytest
from ogk_agent.platform.fake.secrets import FakeSecretStore


def test_f5_fake_secret_store_saves_loads_and_deletes() -> None:
    store = FakeSecretStore()
    assert store.load("refresh_token") is None
    store.save("refresh_token", b"first")
    store.save("refresh_token", b"second")
    assert store.load("refresh_token") == b"second"
    store.delete("refresh_token")
    store.delete("refresh_token")  # deleting what is not there is fine
    assert store.load("refresh_token") is None


@pytest.mark.parametrize("name", ["", "Refresh", "a b", "..", "a/b", "x" * 33])
def test_f5_secret_names_are_short_fixed_codes(name: str) -> None:
    with pytest.raises(ValueError, match="secret_name"):
        FakeSecretStore().save(name, b"value")


def test_f5_secret_store_repr_shows_no_value() -> None:
    store = FakeSecretStore()
    store.save("device_key", b"very-private-bytes")
    assert "very-private" not in repr(store)
