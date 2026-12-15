"""Fake `SecretStore` that keeps secrets in memory.

Owner: SV-Client · Task: T-053
"""

from __future__ import annotations

from ogk_agent.platform.ports import check_secret_name


class FakeSecretStore:
    """In-memory secrets for tests and for machines without Windows."""

    def __init__(self) -> None:
        self._values: dict[str, bytes] = {}

    def load(self, name: str) -> bytes | None:
        return self._values.get(check_secret_name(name))

    def save(self, name: str, value: bytes) -> None:
        self._values[check_secret_name(name)] = bytes(value)

    def delete(self, name: str) -> None:
        self._values.pop(check_secret_name(name), None)

    def __repr__(self) -> str:
        return f"FakeSecretStore(count={len(self._values)})"
