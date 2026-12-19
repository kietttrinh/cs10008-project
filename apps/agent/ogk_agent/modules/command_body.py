"""The body of an urgent command, exactly as the agent accepts it.

The models live in `ogk_core.protocol.messages` (shared wire contract, T-044); this module keeps the
names the agent already imports. It is only ever applied to a body whose signature was verified.

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

from ogk_core.protocol.messages import MAX_COMMAND_MINUTES as MAX_MINUTES
from ogk_core.protocol.messages import CommandArgs, CommandBody

__all__ = ["MAX_MINUTES", "CommandArgs", "CommandBody"]
