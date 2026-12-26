"""What the policy engine keeps for ONE child: verifier, cache, rollback floor and policy.

Why one object per child: two siblings' policies have unrelated version numbers (An is at v10,
Minh at v2). A shared floor or cache would refuse Minh's update or enforce An's rules on him.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

import structlog
from ogk_core.domain.policy import Policy
from ogk_core.domain.policy_parser import ParseResult, PolicyParseError
from ogk_core.protocol.messages import SignedEnvelope

from ogk_agent.modules.policy_verifier import PolicyVerifier, Rejected
from ogk_agent.store.policy_cache import MAX_CACHE_BYTES, PolicyCache, PolicyCacheCorrupt

log = structlog.get_logger()


@dataclass(eq=False)
class PolicySlot:
    """One child's trusted policy. `child_id` None is the single slot of a PC that was never paired.

    `policy` is only ever a verified, signed policy; None means "use the safe default".

    Owner: SV-Client · Task: T-084
    """

    child_id: str | None
    verifier: PolicyVerifier | None
    cache: PolicyCache
    exempt_domains: tuple[str, ...]
    parse: Callable[..., ParseResult]  # the engine hands in the parser it uses
    floor_seen: int = 0  # highest version this process has accepted; never lowered
    policy: Policy | None = None
    error: str | None = None
    rejection: Rejected | None = None  # a refused cache, reported when the child is next announced
    envelope_unsaved: bool = False  # the policy in force is not the one on disk
    floor_due: int = 0  # version of the saved policy whose floor could not be stored yet
    load_due: bool = False  # the saved policy could not be judged because the floor was held

    @property
    def version(self) -> int:
        return 0 if self.policy is None else self.policy.version

    @property
    def write_failed(self) -> bool:
        return self.envelope_unsaved or self.floor_due > 0

    def current_version(self, floor: int) -> int:
        """An incoming version must be above this one; `floor` is what the floor file says."""
        return max(self.version, max(self.floor_seen, floor) - 1)

    def load(self) -> None:
        """Re-verify the saved copy, refusing one older than the floor."""
        floor = self.cache.read_floor()
        self.load_due = floor is None
        if floor is None:
            self.policy = None  # not a refusal: `retry_load` tries again once it can be read
            return
        try:
            envelope = self.cache.load()
        except PolicyCacheCorrupt:
            self._refuse_cache(Rejected("malformed", None))
            return
        if envelope is None:  # a half-migrated cache also says so when a floor was held just now
            self.load_due = self.cache.read_floor() is None
        cached = None if envelope is None else self.check(envelope, max(self.floor_seen, floor) - 1)
        if isinstance(cached, Rejected):
            self._refuse_cache(cached)
            return
        self.policy, self.rejection, self.error = cached, None, None
        if cached is not None:
            # A policy placed on disk by hand or by the dev signer has no floor file yet:
            # write it now so a later older copy cannot roll the agent back.
            self.remember_floor(cached.version)

    def retry_load(self) -> bool:
        """Load again after a held floor; True when the floor could be read this time."""
        if not self.load_due:
            return False
        self.load()
        return not self.load_due

    def _refuse_cache(self, rejected: Rejected) -> None:
        self.policy, self.rejection, self.error = None, rejected, rejected.code

    def accepts_source(self, source: str) -> bool:
        """With an unknown floor only the server's answer is known to be current (T-084)."""
        return source == "server" or not self.cache.floor_unknown

    def check(self, envelope: SignedEnvelope, current_version: int) -> Policy | Rejected:
        """Read settings only after verification so unsigned values cannot affect enforcement."""
        if self.verifier is None:
            # With no pinned keys, every key identifier is unknown to this device.
            return Rejected("unknown_kid", None)
        version: int | None = None
        try:
            verified = self.verifier.check(envelope, current_version)
            version = verified.version if isinstance(verified, Rejected) else verified.body["version"]
            if version is not None and len(envelope.model_dump_json().encode("utf-8")) > MAX_CACHE_BYTES:
                return Rejected("malformed", version)
            if isinstance(verified, Rejected):
                return verified
            parsed = self.parse(verified.body, exempt_domains=self.exempt_domains)
        except PolicyParseError:
            return Rejected("malformed", version)
        except Exception:
            return Rejected("malformed", None)
        if parsed.dropped_exempt_rules:
            log.warning("nt6_rule_ignored", count=len(parsed.dropped_exempt_rules))
        return parsed.policy

    def save(self, envelope: SignedEnvelope, version: int) -> None:
        """Try to persist a verified policy while allowing enforcement if the disk is unavailable."""
        try:
            self.cache.save(envelope)
        except OSError:
            # The floor stays too: above the older copy on disk it would refuse that copy after a restart.
            self.envelope_unsaved = True
            log.warning("policy_cache_write_failed")
        else:
            self.envelope_unsaved = False
            self._store_floor(version)
        self.floor_seen = max(self.floor_seen, version)

    def remember_floor(self, version: int) -> None:
        """Keep the floor in memory and try to persist it (a failed write only sets the flag)."""
        self.floor_seen = max(self.floor_seen, version)
        floor = self.cache.read_floor()
        if floor is None or floor < version:
            self._store_floor(version)
        else:
            self.floor_due = 0

    def retry_floor(self) -> None:
        """Store a floor that could not be written when its policy was saved."""
        if self.floor_due:
            self.remember_floor(self.floor_due)

    def _store_floor(self, version: int) -> None:
        try:
            self.cache.save_floor(version)
        except OSError:
            self.floor_due = version
            log.warning("policy_cache_write_failed")
        else:
            self.floor_due = 0
