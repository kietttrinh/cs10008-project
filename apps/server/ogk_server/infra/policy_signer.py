"""``PolicySigner`` adapter: Ed25519 over JCS(body) with the server's policy key.

Built once in ``main._wire`` from ``keys.policy`` only. The token key is never passed here, so a
policy can never be signed with it (04 §5.4). The ``kid`` is stored with the policy so agents (and
a later key rotation) know which pinned public key verifies it.

Owner: SV-Server · Task: T-020
"""

from __future__ import annotations

import base64
from typing import Any

from ogk_core.crypto.signing import sign

from ogk_server.settings import SigningKey


class Ed25519PolicySigner:
    def __init__(self, key: SigningKey) -> None:
        self._key = key
        self.kid = key.kid

    def sign(self, body: dict[str, Any]) -> bytes:
        """The 64 raw signature bytes, the form stored in ``policy.signature``."""
        return base64.b64decode(sign(self._key.private, body, self._key.kid).sig)
