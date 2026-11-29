"""Cache of the latest signed policy for offline operation.

The cache keeps the RAW signed envelope (body + kid + sig), not a parsed policy. That is on
purpose: at every start the agent re-verifies the signature, so someone who edits the file
with Notepad is caught instead of trusted.

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

import contextlib
import os
from pathlib import Path

from ogk_core.protocol.messages import SignedEnvelope
from pydantic import ValidationError

MAX_CACHE_BYTES = 2 * 1024 * 1024  # a real policy is a few KB; 2 MB stops a junk file from eating memory


class PolicyCacheCorrupt(Exception):
    """The cache file exists but cannot be trusted as an envelope (unreadable, not JSON, wrong shape, too big).

    Owner: SV-Client · Task: T-010
    """


class PolicyCache:
    """One JSON file holding the last good signed envelope.

    Owner: SV-Client · Task: T-010
    """

    def __init__(self, path: Path) -> None:
        self._path = path

    def save(self, envelope: SignedEnvelope) -> None:
        """Write the envelope atomically: temp file, flush to disk, then rename over the old file.

        Why not just `open(path, "w")`: that truncates the old file first, so a power cut in the
        middle leaves a half-written policy. `os.replace` is atomic on the same volume, so after
        a crash the file is either the old policy or the new one, never a mix.

        Owner: SV-Client · Task: T-010
        """
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_name(self._path.name + ".tmp")  # same folder = same volume, so replace is atomic
        try:
            with tmp.open("wb") as handle:
                handle.write(envelope.model_dump_json().encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())  # force the bytes onto the disk before the rename
            os.replace(tmp, self._path)
        except BaseException:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)
            raise

    def load(self) -> SignedEnvelope | None:
        """Return the stored envelope, None if there is no file, or raise PolicyCacheCorrupt.

        It never returns a partly valid object: the file is parsed with the same strict model
        (`extra="forbid"`) that wraps every signed message.

        Owner: SV-Client · Task: T-010
        """
        try:
            size = self._path.stat().st_size
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise PolicyCacheCorrupt("unreadable") from exc
        if size > MAX_CACHE_BYTES:
            raise PolicyCacheCorrupt("too big")
        try:
            raw = self._path.read_bytes()
            return SignedEnvelope.model_validate_json(raw)
        except OSError as exc:
            raise PolicyCacheCorrupt("unreadable") from exc
        except (ValidationError, ValueError) as exc:  # bad JSON, bad UTF-8 and wrong shape all end up here
            raise PolicyCacheCorrupt("not a valid envelope") from exc
