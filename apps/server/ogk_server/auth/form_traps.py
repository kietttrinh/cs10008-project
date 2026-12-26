"""Honeypot field and time trap of the two forms that send mail (spec T-085 §3.18).

``/register`` and ``/forgot-password`` carry a hidden ``homepage`` field that people never fill,
and a pre-session token whose issue time is under the HMAC (``PreSessionCsrf.verify`` returns its
age). A filled field, or a submit less than 2 s after the page was served, gets the same 202 as a
real request but queues no job. Both checks run in the handler with no database work, so a trapped
request takes the same path and time. They stop generic bots only; the mail quotas are the real
limit. A hosted CAPTCHA would be a third party and is not used.

Logs: counters only, at most one WARNING ``mail_form_trap_hit`` per minute, never the field value,
the email or the IP.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import structlog
from ogk_core.domain.clock import Clock

MIN_FORM_AGE_SEC = 2
WARN_EVERY_SEC = 60.0

log = structlog.get_logger(__name__)


class MailFormTraps:
    """``tripped()`` says whether a request fell into a trap and counts it."""

    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._honeypot = 0
        self._too_fast = 0
        self._last_warning: float | None = None

    def tripped(self, *, honeypot: str, age: float) -> bool:
        if honeypot:
            self._honeypot += 1
        elif age < MIN_FORM_AGE_SEC:
            self._too_fast += 1
        else:
            return False
        self._maybe_warn()
        return True

    def _maybe_warn(self) -> None:
        now = self._clock.monotonic()
        if self._last_warning is not None and now - self._last_warning < WARN_EVERY_SEC:
            return
        log.warning("mail_form_trap_hit", honeypot=self._honeypot, too_fast=self._too_fast)
        self._honeypot = self._too_fast = 0
        self._last_warning = now
