"""Write the wizard's temporary list of local child-account choices.

Owner: SV-Client · Task: T-116
"""

from __future__ import annotations

from contextlib import suppress
from pathlib import Path
from tempfile import NamedTemporaryFile
from unicodedata import category

from ogk_agent.platform.setup_ports import AccountRow, SetupHost, SetupHostError
from ogk_agent.setup.result import StepResult
from ogk_agent.store.atomic import replace_with_retry
from ogk_agent.store.profiles import ProfileStore, ProfileStoreCorrupt

FIRST_REGULAR_ACCOUNT_RID = 1000
_ADMINISTRATOR_RID = 500
_UNSAFE_TEXT_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _clean_field(text: str) -> str:
    """Remove control characters and separators that could break or disguise a row.

    Owner: SV-Client · Task: T-116
    """
    return "".join(char for char in text if category(char) not in _UNSAFE_TEXT_CATEGORIES)


def _account_state(host: SetupHost, row: AccountRow, mapped_sids: dict[str, str]) -> str | None:
    """Classify a readable account, skipping accounts that disappear during lookup.

    Owner: SV-Client · Task: T-116
    """
    if row.rid == _ADMINISTRATOR_RID:
        return "admin"
    try:
        status = host.child_account_status(row.name)
        if status == "admin":
            return "admin"
        if status == "standard":
            return "mapped" if host.account_sid(row.name) in mapped_sids else "standard"
    except Exception:
        # A group or SID lookup can fail for one account while the others still work.
        return None
    return None


def _account_lines(host: SetupHost, rows: list[AccountRow], profiles: ProfileStore) -> list[str]:
    """Build one tab-separated row per eligible account from one profile snapshot.

    Owner: SV-Client · Task: T-116
    """
    try:
        mapped_sids = profiles.load()
    except ProfileStoreCorrupt:
        mapped_sids = {}
    lines = []
    for row in sorted(rows, key=lambda account: account.name):
        if row.disabled or (row.rid < FIRST_REGULAR_ACCOUNT_RID and row.rid != _ADMINISTRATOR_RID):
            continue
        if not row.name or _clean_field(row.name) != row.name:
            continue
        if (state := _account_state(host, row, mapped_sids)) is not None:
            lines.append(f"{row.name}\t{_clean_field(row.full_name)}\t{state}\n")
    return lines


def _write_list(out: Path, content: bytes) -> None:
    """Publish the whole list at once without opening an existing file for writing.

    Owner: SV-Client · Task: T-116
    """
    out = out.absolute()
    if any(path.is_symlink() or path.is_junction() for path in (out, *out.parents)):
        raise OSError("linked_output")
    if not out.parent.is_dir():
        raise OSError("missing_output_folder")
    stream = NamedTemporaryFile(dir=out.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(content)
        replace_with_retry(temporary, out)
    finally:
        with suppress(OSError):
            temporary.unlink(missing_ok=True)


def run_accounts(*, host: SetupHost, out: Path, data_dir: Path) -> StepResult:
    """Write a UTF-8 list for the wizard and report failures using a fixed code.

    Owner: SV-Client · Task: T-116
    """
    try:
        rows = host.list_accounts()
        lines = _account_lines(host, rows, ProfileStore(data_dir / "profiles.json"))
        _write_list(out, "".join(lines).encode("utf-8"))
    except (SetupHostError, OSError, ValueError):
        return StepResult(1, "accounts_failed", "installer.accounts_failed")
    return StepResult(0, "ok", "installer.preflight_ok")
