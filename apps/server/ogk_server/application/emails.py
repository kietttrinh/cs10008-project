"""The one email normalisation and shape check (spec T-085 §3.5), shared by every email flow.

Login (T-050), registration and password reset (T-085) and the HMAC lookup key (``EmailHasher``,
spec T-050 D2) all go through ``normalise_email``: two spellings a person sees as the same address
(``Lan@OGK.example``, full-width letters, a trailing space) must give the same account and the
same ``email_hash``. No DNS or MX lookup here: the server makes no outbound request to check an
address.

Owner: SV-Server · Task: T-050, T-085
"""

from __future__ import annotations

import re
import unicodedata

EMAIL_MAX_BYTES = 254  # RFC 5321 path limit, counted in UTF-8 bytes (not characters)
# Header syntax (display names, groups, lists, comments, quoting, literals): a mail must go to exactly
# the address that was checked and hashed, never to one parsed out of it (T-085 sec-review M1).
_HEADER_SYNTAX = frozenset('<>()[],;:"\\')
# An RFC 2047 encoded word (``=?utf-8?q?...?=``): the mail header registry decodes it, so the
# address in ``To`` would differ from the one hashed (review #145 B1).
_ENCODED_WORD = "=?"
# One DNS label: ASCII letters, digits and inner hyphens, 1 to 63 characters (RFC 1035 "LDH").
_LDH_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def normalise_email(value: str) -> str:
    """``NFKC(casefold(NFKC(value).strip()))``: the stored, compared and hashed form of an email.

    The second NFKC makes the function idempotent: ``casefold`` can leave a string that NFKC changes
    again (``ß`` + U+0301 → ``ss`` + U+0301 → ``sś``), and ``EmailHasher.hash`` normalises once more,
    so without it a flow that normalises before hashing would hash another string than login does
    (review #145 round 2). Every one code point followed by one combining mark was checked."""
    return unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", value).strip().casefold())


def is_valid_email(normalised: str) -> bool:
    """Shape only, on the output of ``normalise_email``: ≤ 254 UTF-8 bytes, one ``@``, a non-empty
    local part with no whitespace, control/format characters, header syntax (``<>()[],;:"\\``) or
    encoded word (``=?``), and a domain of ASCII LDH labels (no trailing dot, no IDN U-labels)."""
    if len(normalised.encode()) > EMAIL_MAX_BYTES or normalised.count("@") != 1:
        return False
    local, domain = normalised.split("@")
    if not local or _ENCODED_WORD in local:
        return False
    if any(ch.isspace() or ch in _HEADER_SYNTAX or unicodedata.category(ch) in ("Cc", "Cf") for ch in local):
        return False
    return all(_LDH_LABEL.fullmatch(label) for label in domain.split("."))
