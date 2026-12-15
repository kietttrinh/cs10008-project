"""Return scripted port owners so tests can diagnose a conflict without binding.

Owner: SV-Client · Task: T-031
"""

from collections.abc import Sequence

from ogk_agent.platform.ports import PortOwner


class FakePortOwnerProbe:
    """Allow each test to script the process list and check the port that was queried."""

    def __init__(self, owners: Sequence[PortOwner] = ()) -> None:
        self.owners = list(owners)
        self.calls: list[tuple[str, int]] = []

    def owners_of(self, port: int) -> list[PortOwner]:
        self.calls.append(("owners_of", port))
        return self.owners.copy()
