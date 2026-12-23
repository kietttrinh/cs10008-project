"""Verify `WindowsSetupHost` imports cleanly off Windows and obeys safety invariants (T-060).

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

from ogk_agent.platform.windows.setup_host import _REMOVE_FIREWALL_PS, WindowsSetupHost


def test_t060_windows_setup_host_imports_lazily_on_any_os() -> None:
    host = WindowsSetupHost()
    assert isinstance(host, WindowsSetupHost)


def test_t060_firewall_cleanup_filter_never_uses_broad_ogk_wildcard() -> None:
    assert "OGK-hard-*" in _REMOVE_FIREWALL_PS
    assert "OGK block *" in _REMOVE_FIREWALL_PS
    assert "'OGK *'" not in _REMOVE_FIREWALL_PS
    assert '"OGK *"' not in _REMOVE_FIREWALL_PS
