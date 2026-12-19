"""``PolicyChange``: one kind of edit a parent can make, applied to a policy body (F1.1, F2.4).

A change is a pure value (no I/O). ``apply`` returns a **new** body with only the fields of this
change replaced; identity, version, times and ``set_by`` are stamped later by ``next_body``.
``PublishPolicy`` and ``PolicyBuilder`` take any ``PolicyChange``, so a new kind of edit never
needs a new use case.

Owner: SV-Server · Task: T-020, T-032
"""

from __future__ import annotations

from typing import Any, Protocol

JsonObject = dict[str, Any]
AuditChange = tuple[str, JsonObject | None, JsonObject]  # (action, old, new)


class RuleRejected(Exception):
    """A change the server refuses to sign (422). ``code`` is the problem code, e.g. ``nt6_protected``."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class RuleLimitReached(Exception):
    """The change would make the policy longer than the signed format allows (409 ``rule_limit_reached``).

    Carries no text of the input: the rules are what a family blocks.
    """

    code = "rule_limit_reached"


class PolicyChange(Protocol):
    def apply(self, body: JsonObject) -> JsonObject:
        """A new body with this change applied; ``body`` is never mutated. May raise ``RuleRejected``."""
        ...


def is_noop(change: PolicyChange, body: JsonObject) -> bool:
    """True if applying ``change`` leaves ``body`` as it is (nothing to publish).

    A change may define ``same_as(body)`` when "the same" is looser than equal bodies (``PolicyEdit``
    ignores the 7 schedule rows the agent never reads).
    """
    same_as = getattr(change, "same_as", None)
    if same_as is not None:
        return bool(same_as(body))
    return change.apply(body) == body
