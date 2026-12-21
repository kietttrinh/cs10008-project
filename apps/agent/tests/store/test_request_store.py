"""Check that the child-request file survives crashes and damage.

Owner: SV-Client · Task: T-100
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import pytest
from ogk_agent.store import request_store
from ogk_agent.store.request_store import MAX_ENTRIES, RequestStore, StoredRequest

NOW = datetime(2026, 12, 17, 9, tzinfo=UTC)
CHILD = str(UUID(int=2))


def entry(number: int = 1, **fields: object) -> StoredRequest:
    values: dict[str, object] = {
        "eid": str(UUID(int=number)),
        "child_id": CHILD,
        "kind": "more_time",
        "minutes": 15,
        "reason": "homework",
        "state": "queued",
        "created_at": NOW,
    }
    values.update(fields)
    return StoredRequest.model_validate(values)


def test_nt3_store_round_trips_every_field(tmp_path: Path) -> None:
    store = RequestStore(tmp_path / "requests.json")
    decided = entry(
        2,
        kind="wrong_block",
        subject="games.test",
        minutes=0,
        reason=None,
        state="decided",
        decision="approved",
        decided_at=NOW,
        offered_at=NOW,
        reason_code="",
    )
    store.save([entry(1), decided])
    assert RequestStore(tmp_path / "requests.json").load() == [entry(1), decided]


def test_nt3_store_missing_file_is_empty(tmp_path: Path) -> None:
    store = RequestStore(tmp_path / "requests.json")
    assert store.load() == []
    assert store.health_code == "ok"


def test_nt3_store_is_atomic_and_quarantines_corruption(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "requests.json"
    store = RequestStore(path)
    store.save([entry(1)])

    # A crash while replacing leaves the old file whole and no temporary file behind.
    def broken_replace(source: Path, destination: Path) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(request_store, "replace_with_retry", broken_replace)
    with pytest.raises(OSError):
        store.save([entry(1), entry(2)])
    monkeypatch.undo()
    assert store.load() == [entry(1)]
    assert [item.name for item in tmp_path.iterdir()] == ["requests.json"]

    # A damaged file is moved aside (kept for diagnosis) and the module starts empty.
    path.write_bytes(b"{not json")
    fresh = RequestStore(path)
    assert fresh.load() == []
    assert fresh.health_code == "requests_corrupt_recovered"
    assert not path.exists()
    assert len(list(tmp_path.glob("requests.json.corrupt-*"))) == 1


@pytest.mark.parametrize(
    "document",
    [
        {"v": 2, "requests": []},
        {"v": 1, "requests": [{"eid": "x"}]},
        {"v": 1, "requests": [], "extra": 1},
        {"v": 1, "requests": [entry(n).model_dump(mode="json") for n in range(1, MAX_ENTRIES + 2)]},
        {"v": 1, "requests": [{**entry(1).model_dump(mode="json"), "state": "decided"}]},  # no decision
    ],
)
def test_nt3_store_quarantines_invalid_documents(tmp_path: Path, document: dict[str, object]) -> None:
    path = tmp_path / "requests.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    store = RequestStore(path)
    assert store.load() == []
    assert store.health_code == "requests_corrupt_recovered"
    assert len(list(tmp_path.glob("requests.json.corrupt-*"))) == 1


def test_nt3_store_quarantines_an_oversize_file(tmp_path: Path) -> None:
    path = tmp_path / "requests.json"
    path.write_bytes(b" " * (request_store.MAX_FILE_BYTES + 1))
    store = RequestStore(path)
    assert store.load() == []
    assert not path.exists()


def test_nt3_store_keeps_only_the_newest_quarantine_files(tmp_path: Path) -> None:
    path = tmp_path / "requests.json"
    for _ in range(request_store.KEEP_QUARANTINED + 3):
        path.write_bytes(b"damaged")
        RequestStore(path).load()
    assert len(list(tmp_path.glob("requests.json.corrupt-*"))) == request_store.KEEP_QUARANTINED


def test_nt3_store_refuses_more_than_the_limit(tmp_path: Path) -> None:
    store = RequestStore(tmp_path / "requests.json")
    store.save([entry(n) for n in range(1, MAX_ENTRIES + 1)])
    with pytest.raises(ValueError):
        store.save([entry(n) for n in range(1, MAX_ENTRIES + 2)])
    assert len(store.load()) == MAX_ENTRIES
