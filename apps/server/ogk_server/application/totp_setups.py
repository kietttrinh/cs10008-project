"""TOTP secrets shown to a parent but not confirmed yet (spec T-099 §3.3).

In RAM only, one per dashboard session, for 10 minutes: an abandoned setup leaves nothing in the
database, and "a secret is stored" keeps meaning "TOTP is on". One Uvicorn worker (02 §2); after a
restart the parent scans a new QR code.

Owner: SV-Server · Task: T-099
"""

from __future__ import annotations

from ogk_core.domain.clock import Clock

SETUP_TTL_SEC = 600


class TotpSetups:
    """Keyed by the session's ``id_hash``; expired entries are dropped whenever one is added."""

    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._pending: dict[str, tuple[str, float]] = {}

    def __repr__(self) -> str:
        return f"TotpSetups({len(self._pending)} pending)"  # never a secret

    def put(self, session_key: str, secret: str) -> None:
        now = self._clock.monotonic()
        self._pending = {key: entry for key, entry in self._pending.items() if entry[1] > now}
        self._pending[session_key] = (secret, now + SETUP_TTL_SEC)

    def get(self, session_key: str) -> str | None:
        entry = self._pending.get(session_key)
        return entry[0] if entry is not None and entry[1] > self._clock.monotonic() else None

    def drop(self, session_key: str) -> None:
        self._pending.pop(session_key, None)
