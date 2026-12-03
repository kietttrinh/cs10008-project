"""Fake file-owner reader for tests: answers from a table, so no Windows is needed.

Owner: SV-Client · Task: T-030
"""

from __future__ import annotations

from collections.abc import Mapping


class FakeFileOwners:
    """Return the owner SID text of a path: from the table, else the default.

    `default=None` models a lookup that fails (access denied, file gone).
    """

    def __init__(self, owners: Mapping[str, str | None], default: str | None = None) -> None:
        self._owners = dict(owners)
        self._default = default
        self.asked: list[str] = []

    def __call__(self, path: str) -> str | None:
        self.asked.append(path)
        return self._owners.get(path, self._default)
