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
        node: dict[str, Any] | None = self.root
        best: Any = None
        for label in reversed(q.lower().rstrip(".").split(".")):
            node = node.get(label) if node is not None else None
            if node is None:
                break
            best = node.get("$", best)
        return best
