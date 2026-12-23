"""T-060: restore a browser policy value only when it still holds what OGK wrote."""

from ogk_agent.platform.fake.firewall import FakeDohBlocker
from ogk_agent.platform.windows.firewall import WindowsDohBlocker

from apps.agent.tests.platform.test_windows_doh_blocker import (
    CHROME,
    EDGE,
    ENDPOINTS,
    FakeRegistry,
    FakeRunner,
    MemoryBackup,
)


def test_t060_policy_restore_skips_changed_value() -> None:
    runner, backup = FakeRunner(), MemoryBackup()
    registry = FakeRegistry(backup)
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=registry, environ={})
    blocker.apply(ENDPOINTS)
    # An administrator changes one value after OGK wrote it. It is theirs now, not OGK's to undo.
    registry.values[EDGE, "DnsOverHttpsMode"] = ("secure", 1)

    blocker.restore()

    assert registry.values[EDGE, "DnsOverHttpsMode"] == ("secure", 1)  # left as the administrator set it
    assert blocker.unrestored_policies == ("Edge/DnsOverHttpsMode",)  # and reported
    assert registry.values[CHROME, "DnsOverHttpsMode"] == (b"original", 3)  # the unchanged ones are restored
    assert (CHROME, "BuiltInDnsClientEnabled") not in registry.values
    assert backup.get("browser_policies") is None


def test_t060_policy_restore_reports_nothing_when_nothing_changed() -> None:
    runner, backup = FakeRunner(), MemoryBackup()
    registry = FakeRegistry(backup)
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=registry, environ={})
    blocker.apply(ENDPOINTS)
    blocker.restore()
    assert blocker.unrestored_policies == ()


def test_t060_policy_restore_report_is_reset_by_the_next_restore() -> None:
    runner, backup = FakeRunner(), MemoryBackup()
    registry = FakeRegistry(backup)
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=registry, environ={})
    blocker.apply(ENDPOINTS)
    registry.values[EDGE, "DnsOverHttpsMode"] = ("secure", 1)
    blocker.restore()
    blocker.restore()  # nothing left to restore
    assert blocker.unrestored_policies == ()


def test_t060_fake_blocker_reports_scripted_changed_policies() -> None:
    fake = FakeDohBlocker()
    assert fake.unrestored_policies == ()
    fake.script_changed_policies("Edge/DnsOverHttpsMode")
    fake.restore()
    assert fake.unrestored_policies == ("Edge/DnsOverHttpsMode",)
