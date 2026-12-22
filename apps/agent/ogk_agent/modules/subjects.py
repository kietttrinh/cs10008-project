"""Rules for the one thing a child may name in a request: a host name or an exe name (NT2, F2.7).

Why a shared file: the event recorder and the child-request service both look at a subject
that came from the tray. If each kept its own copy of the rule, one could accept text the
other refuses, and a free-text sentence could slip into the data we send. Putting the rule in
one place keeps them in step.

There are two layers on purpose:

* `normalize_domain` and `sanitize_app_name` are the LENIENT cleaners the recorder has always
  used (they lower-case, cut a trailing dot, drop odd characters). The recorder keeps using
  them so its recorded subjects do not change.
* `strict_host` and `strict_exe` are the STRICT validators for what a child may type into a
  request. They accept only text that is already clean: no case change, no repair.

Owner: SV-Client · Task: T-100 (the cleaners come from T-014)
"""

from __future__ import annotations

import re

from ogk_core.domain.policy import HOSTNAME_MAX_LENGTH, HOSTNAME_PATTERN
from ogk_core.domain.usage_buckets import SUBJECT_OTHER

_HOSTNAME = re.compile(HOSTNAME_PATTERN, re.ASCII)
_UNSAFE_SUBJECT = re.compile(r"[^A-Za-z0-9._ -]")
# A bare executable name: letters, digits, dot, dash, underscore; no space, no path, no stream.
_EXE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.exe", re.ASCII | re.IGNORECASE)
# The same limit as the stored subject (`StoredRequest.subject`), so a name that passes here always fits there.
_EXE_MAX_LENGTH = 253
SUBJECT_UNKNOWN = "unknown"  # metered time whose foreground program is not known or not a safe exe name
_MAX_USAGE_SUBJECT_LENGTH = 253  # the event schema limit; longer names become `unknown`, never truncated


def normalize_domain(name: str) -> str | None:
    """Lower-case a host name and drop one trailing dot; None when it is not a valid host name."""
    subject = name.lower().rstrip(".")
    if len(subject) <= HOSTNAME_MAX_LENGTH and _HOSTNAME.fullmatch(subject):
        return subject
    return None


def sanitize_app_name(name: str, *, truncate: bool = True) -> str | None:
    """Clean an exe name for a usage event; None when it looks like a path or a URL.

    `truncate=False` keeps the whole stem (used for usage rows, where a cut name could merge two programs).
    """
    # A path or URL could turn into a convincing label if its separators were stripped.
    if any(char in name for char in "/\\:?#@\0\r\n\t"):
        return None
    name = name.strip()
    if not name.lower().endswith((".exe", ".com")):
        return None
    stem = _UNSAFE_SUBJECT.sub("", name[:-4]).strip(" .")
    if truncate:
        stem = stem[:249].rstrip()  # leave room for the extension within the event schema's 253 characters
    return stem + name[-4:] if stem else None


def strict_host(value: str) -> str | None:
    """The host name unchanged, or None unless it is already a clean lower-case ASCII host.

    It needs at least one dot, so a bare word such as "localhost" or a sentence is refused.
    """
    # `isascii` first: some non-ASCII letters (the Kelvin sign) become plain ASCII when lower-cased.
    if not value.isascii() or "." not in value:
        return None
    return value if normalize_domain(value) == value else None


def strict_exe(value: str) -> str | None:
    """The exe name unchanged, or None unless it is a bare `name.exe` (no path, space or stream)."""
    if len(value) > _EXE_MAX_LENGTH or not value.isascii():
        return None
    return value if _EXE_NAME.fullmatch(value) else None


def fold_subject(value: str) -> str:
    """Lower-case what the child typed, but only plain ASCII.

    "GAME.EXE" and "game.exe" are the same subject, so the checks and the duplicate limit must see
    one spelling. Non-ASCII text is returned unchanged and is then refused by the strict checks:
    some non-ASCII letters (the Kelvin sign) would turn into plain ASCII when lower-cased.
    """
    return value.lower() if value.isascii() else value


def usage_subject(subject: str | None, *, allow_other: bool = False) -> str:
    """Return the same label for every spelling that belongs in one usage row (T-103).

    `other` is the overflow row that only `UsageBuckets` creates, so a raw foreground name of `other` must not pass
    before bucketing; the recorder passes `allow_other=True` for rows the buckets have already folded.
    """
    if subject is None:
        return SUBJECT_UNKNOWN
    if subject == SUBJECT_UNKNOWN or (allow_other and subject == SUBJECT_OTHER):
        return subject
    clean = sanitize_app_name(subject, truncate=False)
    # Reject long names so two different programs cannot end up sharing a truncated name.
    if clean is None or len(clean) > _MAX_USAGE_SUBJECT_LENGTH:
        return SUBJECT_UNKNOWN
    return clean.lower()
