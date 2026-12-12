"""The body of an urgent command, exactly as the agent accepts it (shared wire contract).

This model lives in the agent until SV-Server adds it to `ogk_core.protocol.messages`.
It is only ever applied to a body whose signature was already verified.

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Annotated

from pydantic import AfterValidator, BaseModel, BeforeValidator, ConfigDict, Field, field_validator, model_validator

MAX_MINUTES = 240
_NEEDS_MINUTES = frozenset({"add_minutes"})
_NO_MINUTES = frozenset({"lock", "refresh_policy", "purge"})
# Date, "T", time and a mandatory offset. `[0-9]` instead of `\d`, which also matches other digits.
_ISO_WITH_OFFSET = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})"
)


def _canonical_uuid(value: str) -> str:
    """Accept only the 36-character form, so one id cannot be spelled in several ways."""
    parsed = str(uuid.UUID(value))
    if parsed != value.lower():
        raise ValueError("uuid_not_canonical")
    return parsed


def _parse_time(value: object) -> datetime:
    """Only ISO 8601 text with an offset: a bare number or a local time would be a guess."""
    if not isinstance(value, str) or not _ISO_WITH_OFFSET.fullmatch(value):
        raise ValueError("time_not_iso_8601_with_offset")
    return datetime.fromisoformat(value)  # raises ValueError for month 13 or offset +99:00


_Uuid = Annotated[str, Field(max_length=36), AfterValidator(_canonical_uuid)]
_Time = Annotated[datetime, BeforeValidator(_parse_time)]


class CommandArgs(BaseModel):
    """The only argument any command takes today.

    Owner: SV-Client · Task: T-045
    """

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    minutes: int | None = Field(default=None, ge=1, le=MAX_MINUTES)

    @field_validator("minutes", mode="before")
    @classmethod
    def _no_explicit_null(cls, value: object) -> object:
        """Leaving the key out is allowed; sending `null` is not part of the contract."""
        if value is None:
            raise ValueError("minutes_null")
        return value


class CommandBody(BaseModel):
    """What the server signed. `strict` stops "15" or `true` from passing as a number.

    `kind` is any short lower-case word here, not a list of the five known names: an unknown
    but well-formed kind must reach the `unknown_kind` check and be reported as such.

    Owner: SV-Client · Task: T-045
    """

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    cmd_id: _Uuid
    device_id: _Uuid
    kind: str = Field(pattern=r"^[a-z_]{1,32}$")
    args: CommandArgs
    issued_at: _Time
    not_after: _Time

    @model_validator(mode="after")
    def _args_match_kind(self) -> CommandBody:
        if self.kind in _NEEDS_MINUTES and self.args.minutes is None:
            raise ValueError("minutes_required")
        if self.kind in _NO_MINUTES and self.args.minutes is not None:
            raise ValueError("minutes_not_allowed")
        return self
