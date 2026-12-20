"""Turn foreground names into safe event subjects.

Owner: SV-Client · Task: T-103
"""

from __future__ import annotations

import re

from ogk_core.domain.usage_buckets import SUBJECT_OTHER

SUBJECT_UNKNOWN = "unknown"
_UNSAFE_SUBJECT = re.compile(r"[^A-Za-z0-9._ -]")
_MAX_USAGE_SUBJECT_LENGTH = 253  # the event schema limit; longer names become `unknown`, never truncated


def app_subject(name: str, *, truncate: bool = True) -> str | None:
    """Keep a plain executable file name when it can be cleaned safely."""
    # A path or URL could turn into a convincing label if its separators were stripped.
    if any(char in name for char in "/\\:?#@\0\r\n\t"):
        return None
    name = name.strip()
    if not name.lower().endswith((".exe", ".com")):
        return None
    stem = _UNSAFE_SUBJECT.sub("", name[:-4]).strip(" .")
    if truncate:
        stem = stem[:249].rstrip()  # Leave room for the extension within the event schema's 253 characters.
    return stem + name[-4:] if stem else None


def usage_subject(subject: str | None, *, allow_other: bool = False) -> str:
    """Return the same label for every spelling that belongs in one usage row.

    `other` is the overflow row that only `UsageBuckets` creates, so a raw foreground name of `other` must not pass
    before bucketing; the recorder passes `allow_other=True` for rows the buckets have already folded.
    """
    if subject is None:
        return SUBJECT_UNKNOWN
    if subject == SUBJECT_UNKNOWN or (allow_other and subject == SUBJECT_OTHER):
        return subject
    clean = app_subject(subject, truncate=False)
    # Reject long names so two different programs cannot end up sharing a truncated name.
    if clean is None or len(clean) > _MAX_USAGE_SUBJECT_LENGTH:
        return SUBJECT_UNKNOWN
    return clean.lower()
