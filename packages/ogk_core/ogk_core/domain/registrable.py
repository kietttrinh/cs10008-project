"""Find registrable DNS names from public suffix rules. Owner: SV-Client · Task: T-103."""

from __future__ import annotations

import re
from dataclasses import dataclass
from ipaddress import ip_address

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


@dataclass(frozen=True, slots=True)
class PublicSuffixes:
    """Keep exact rules, wildcard parents and exceptions in separate immutable sets."""

    rules: frozenset[str]
    wildcards: frozenset[str]
    exceptions: frozenset[str]

    @classmethod
    def parse(cls, text: str) -> PublicSuffixes:
        """Read both sections of the list and put its Unicode rules into DNS wire form."""
        rules: set[str] = set()
        wildcards: set[str] = set()
        exceptions: set[str] = set()
        for line in text.splitlines():
            rule = line.partition("//")[0].strip()
            if not rule:
                continue
            target = rules
            if rule.startswith("!"):
                rule, target = rule[1:], exceptions
            elif rule.startswith("*."):
                rule, target = rule[2:], wildcards
            # Encode labels separately so an already encoded label needs no decoding.
            ascii_rule = ".".join(label.encode("idna").decode("ascii").lower() for label in rule.split("."))
            target.add(ascii_rule)
        return cls(frozenset(rules), frozenset(wildcards), frozenset(exceptions))


def registrable_domain(name: str, suffixes: PublicSuffixes) -> str | None:
    """Return one label above the prevailing suffix, if this DNS name has one."""
    name = name.removesuffix(".")
    if not 1 <= len(name) <= 253 or not name.isascii():
        return None
    labels = name.casefold().split(".")
    if len(labels) < 2 or any(not _LABEL.fullmatch(label) for label in labels):
        return None
    try:
        ip_address(name)
    except ValueError:
        pass
    else:
        return None

    start = _suffix_start(labels, suffixes)
    return ".".join(labels[start - 1 :]) if start is not None and start > 0 else None


def _suffix_start(labels: list[str], suffixes: PublicSuffixes) -> int | None:
    """Check longer candidates first, but let an exception override a matching rule."""
    start = None
    for index in range(len(labels)):
        tail = ".".join(labels[index:])
        if tail in suffixes.exceptions:
            return index + 1  # the exception's first label belongs to the registrable name
        if start is None:
            if index > 0 and tail in suffixes.wildcards:
                start = index - 1
            elif tail in suffixes.rules:
                start = index
    return start
