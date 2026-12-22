"""The one email normalisation and shape check (spec T-085 §3.5), shared by every email flow.

Login (T-050), registration and password reset (T-085) and the HMAC lookup key (``EmailHasher``,
spec T-050 D2) all go through ``normalise_email``: two spellings a person sees as the same address
(``Lan@OGK.example``, full-width letters, a trailing space) must give the same account and the
same ``email_hash``. No DNS or MX lookup here: the server makes no outbound request to check an
address.

Owner: SV-Server · Task: T-050, T-085
"""

from __future__ import annotations

import unicodedata

EMAIL_MAX_BYTES = 254  # RFC 5321 path limit, counted in UTF-8 bytes (not characters)
# Header syntax (display names, groups, lists, comments, quoting, literals): a mail must go to exactly
# the address that was checked and hashed, never to one parsed out of it (T-085 sec-review M1).
_HEADER_SYNTAX = frozenset('<>()[],;:"\\')


def normalise_email(value: str) -> str:
    """``NFKC(value).strip().casefold()``: the stored, compared and hashed form of an email."""
    return unicodedata.normalize("NFKC", value).strip().casefold()


def is_valid_email(normalised: str) -> bool:
    """Shape only, on the output of ``normalise_email``: ≤ 254 UTF-8 bytes, one ``@``, both sides
    non-empty, no whitespace, control/format characters or header syntax (``<>()[],;:"\\``)."""
    if len(normalised.encode()) > EMAIL_MAX_BYTES or normalised.count("@") != 1:
        return False
    local, domain = normalised.split("@")
    if not local or not domain:
        return False
    return not any(
        ch.isspace() or ch in _HEADER_SYNTAX or unicodedata.category(ch) in ("Cc", "Cf") for ch in normalised
    )
