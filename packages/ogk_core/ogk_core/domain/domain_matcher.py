"""Domain suffix trie: blocks a domain and all its subdomains, the most specific rule wins (F2.3). Owner: SV-Client.

Like a router's longest prefix matching [4-18..20] but matching from right to left.
"""

from __future__ import annotations

from typing import Any


class SuffixTrie:
    def __init__(self) -> None:
        self.root: dict[str, Any] = {}

    def add(self, domain: str, value: Any) -> None:
        n = self.root
        for label in reversed(domain.lower().rstrip(".").split(".")):
            n = n.setdefault(label, {})
        n["$"] = value

    def longest_match(self, q: str) -> Any:
        match = self.longest_match_with_suffix(q)
        return None if match is None else match[1]

    def longest_match_with_suffix(self, q: str) -> tuple[str, Any] | None:
        """Return the winning suffix with its value so callers can discard the full query."""
        labels = q.lower().rstrip(".").split(".")
        node: dict[str, Any] | None = self.root
        best: tuple[str, Any] | None = None
        for index in range(len(labels) - 1, -1, -1):
            label = labels[index]
            node = node.get(label) if node is not None else None
            if node is None:
                break
            if "$" in node:
                best = (".".join(labels[index:]), node["$"])
        return best
