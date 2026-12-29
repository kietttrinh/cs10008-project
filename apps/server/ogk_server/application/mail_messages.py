"""The mails of T-085, built from the shared catalog (spec T-085 §3b, §3.16).

Plain text, in the parent's locale (at signup, the locale of the request). The link host is
always ``OGK_PUBLIC_ORIGIN`` (built by the caller). The "password changed" mail has no link, so it
cannot be copied into a lookalike phishing mail, and gives the time with its offset and the
operator's contact. No child data and no IP address in any mail.

Owner: SV-Server · Task: T-085, T-099, T-125
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from ogk_core.i18n.translator import Translator

from ogk_server.application.ports import MailPurpose, OutgoingMail

TIME_PATTERN = "HH:mm dd/MM/yyyy"  # digits only: the same in VI and EN


class MailTexts:
    """Builds ``OutgoingMail`` values; one ``Translator`` (catalogs read once) for every mail."""

    def __init__(self, timezone: str, operator_contact: str, translator: Translator | None = None) -> None:
        self._zone = ZoneInfo(timezone)
        self._contact = operator_contact
        self._tr = translator or Translator()

    def signup(self, to: str, locale: str, link: str, *, minutes: int) -> OutgoingMail:
        return self._mail(to, locale, "signup", minutes=minutes, link=link)

    def reset(self, to: str, locale: str, link: str, *, minutes: int) -> OutgoingMail:
        return self._mail(to, locale, "reset", minutes=minutes, link=link)

    def password_changed(self, to: str, locale: str, when: datetime) -> OutgoingMail:
        return self._mail(to, locale, "password_changed", time=self._time(when), contact=self._contact)

    def totp_disabled(self, to: str, locale: str, when: datetime) -> OutgoingMail:
        """The operator turned the second step off (T-099); no link, like ``password_changed``."""
        return self._mail(to, locale, "totp_disabled", time=self._time(when), contact=self._contact)

    def account_deleted(self, to: str, locale: str, when: datetime) -> OutgoingMail:
        """The parent asked to delete the account (T-125); no link, like ``password_changed``."""
        return self._mail(to, locale, "account_deleted", time=self._time(when), contact=self._contact)

    def _mail(self, to: str, locale: str, purpose: MailPurpose, **params: Any) -> OutgoingMail:
        subject = self._tr.t(f"mail.{purpose}.subject", locale=locale)
        body = self._tr.t(f"mail.{purpose}.body", locale=locale, **params)
        return OutgoingMail(to=to, subject=subject, body=body, purpose=purpose)

    def _time(self, when: datetime) -> str:
        """e.g. "14:05 12/12/2026 (UTC+07:00)" in the mail time zone."""
        local = when.astimezone(self._zone)
        offset = local.strftime("%z")
        return f"{self._tr.dt(local, TIME_PATTERN)} (UTC{offset[:3]}:{offset[3:]})"
