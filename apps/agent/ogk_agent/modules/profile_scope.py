"""Which child a consumer is currently serving, and what it must ignore.

Why every consumer checks for itself: subscription order makes each of them drop the old
child before the new policy is announced, but an announcement or a budget of the old child
can still be on its way (a slow handler earlier in the list). Comparing `child_id` catches it.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

from ogk_agent.service.bus_messages import ActiveProfileChanged


class ProfileScope:
    """Track the active child from the bus.

    Until the first `ActiveProfileChanged` the consumer learns its child from the policy it
    accepts, so a PC with one child (or none) behaves as before.

    Owner: SV-Client · Task: T-084
    """

    def __init__(self) -> None:
        self.child: str | None = None
        self.epoch = 0  # grows on every switch, so work that was waiting can notice it
        self._told = False

    @property
    def told(self) -> bool:
        """Whether an `ActiveProfileChanged` has arrived."""
        return self._told

    def switch(self, event: ActiveProfileChanged) -> bool:
        """True when the old child's state must be dropped."""
        if event.child_id is not None and event.child_id == self.child:
            self._told = True
            return False
        self.child, self._told = event.child_id, True
        self.epoch += 1
        return True

    def accepts(self, child_id: str | None) -> bool:
        """Whether something made for `child_id` (None: for whoever is active) applies now."""
        if child_id is None or (not self._told and self.child is None):
            return True
        return child_id == self.child

    def learn(self, child_id: str) -> None:
        """Remember whose policy was accepted before any switch was announced."""
        if not self._told:
            self.child = child_id
