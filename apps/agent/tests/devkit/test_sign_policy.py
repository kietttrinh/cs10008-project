"""The dev signer: its output must be accepted by the real loader and verifier, and only then.

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path

import pytest
from devkit import sign_policy
from devkit.sign_policy import DEV_CHILD_ID, main
from ogk_agent.modules.policy_verifier import PolicyVerifier, Rejected, Verified
from ogk_agent.store.pinned_keys import load_pinned_keys
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import SignedEnvelope

FIXED_ISSUED_AT = "2026-01-01T00:00:00Z"


def _envelope(out: Path) -> SignedEnvelope:
    return SignedEnvelope.model_validate_json((out / "policy.json").read_text(encoding="utf-8"))


def _verifier(out: Path, child_id: str = DEV_CHILD_ID) -> PolicyVerifier:
    return PolicyVerifier(load_pinned_keys(out / "keys.json"), child_id)


def test_files_are_written_and_one_line_is_printed_per_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "out"
    assert main(["--out", str(out), "--key-file", str(tmp_path / "dev.key")]) == 0
    assert (out / "keys.json").is_file() and (out / "policy.json").is_file()
    printed = capsys.readouterr().out
    assert "keys.json" in printed and "policy.json" in printed


def test_loader_and_verifier_accept_what_the_signer_produced(tmp_path: Path) -> None:
    out = tmp_path / "out"
    assert main(["--out", str(out), "--version", "5", "--key-file", str(tmp_path / "k")]) == 0
    result = _verifier(out).check(_envelope(out), current_version=4)
    assert isinstance(result, Verified)
    assert result.body["version"] == 5
    assert result.body["child_id"] == DEV_CHILD_ID


def test_body_follows_the_architecture_6_2_shape_and_defaults(tmp_path: Path) -> None:
    out = tmp_path / "out"
    main(["--out", str(out), "--key-file", str(tmp_path / "k"), "--issued-at", FIXED_ISSUED_AT])
    body = _envelope(out).body
    assert set(body) == {
        "policy_id", "child_id", "version", "issued_at", "expires_at", "tz", "quota_min", "schedule",
        "budgets", "apps", "domains", "category_verdicts", "safesearch", "set_by",
    }  # fmt: skip
    assert body["tz"] == "Asia/Ho_Chi_Minh"
    assert body["quota_min"] == {"weekday": 90, "weekend": 150}
    assert body["issued_at"] == "2026-01-01T00:00:00Z"
    assert body["expires_at"] == "2026-01-08T00:00:00Z"
    assert body["set_by"]["display"] == "Parent"
    assert body["schedule"] == {"weekday": Schedule.all_open().to_b64(), "weekend": Schedule.all_open().to_b64()}
    assert _envelope(out).kid == "dev-1"


def test_night_lock_flag_uses_the_night_lock_schedule(tmp_path: Path) -> None:
    out = tmp_path / "out"
    main(["--out", str(out), "--key-file", str(tmp_path / "k"), "--night-lock"])
    assert _envelope(out).body["schedule"]["weekday"] == Schedule.night_lock().to_b64()


def test_output_is_reproducible_for_the_same_key_and_arguments(tmp_path: Path) -> None:
    args = ["--key-file", str(tmp_path / "k"), "--issued-at", FIXED_ISSUED_AT]
    main(["--out", str(tmp_path / "a"), *args])
    main(["--out", str(tmp_path / "b"), *args])
    assert (tmp_path / "a" / "policy.json").read_text() == (tmp_path / "b" / "policy.json").read_text()


def test_repeated_options_appear_in_the_body(tmp_path: Path) -> None:
    out = tmp_path / "out"
    sha = "ab" * 32
    main(
        [
            "--out", str(out), "--key-file", str(tmp_path / "k"),
            "--block-domain", "blocked-1.example", "--block-domain", "blocked-2.test",
            "--allow-domain", "school.example",
            "--block-app", f"game.test:{sha}",
            "--budget", "games:45", "--budget", "education:unlimited",
            "--quota-weekday", "60", "--quota-weekend", "120", "--expires-in-days", "3",
            "--tz", "UTC", "--set-by", "Mum", "--child-id", "kid-9", "--kid", "dev-7",
            "--issued-at", FIXED_ISSUED_AT,
        ]
    )  # fmt: skip
    env = _envelope(out)
    body = env.body
    verdicts = {d["suffix"]: d["verdict"] for d in body["domains"]}
    assert verdicts == {"blocked-1.example": "block", "blocked-2.test": "block", "school.example": "allow"}
    assert body["apps"] == [{"sha256": sha, "name": "game.test", "category": "uncategorized", "verdict": "block"}]
    assert body["budgets"] == [{"category": "games", "minutes": 45}, {"category": "education", "minutes": None}]
    assert body["quota_min"] == {"weekday": 60, "weekend": 120}
    assert body["expires_at"] == "2026-01-04T00:00:00Z"
    assert (body["tz"], body["set_by"]["display"], body["child_id"], env.kid) == ("UTC", "Mum", "kid-9", "dev-7")
    assert isinstance(_verifier(out, "kid-9").check(env, 0), Verified)


def test_tamper_flag_produces_a_bad_signature_file(tmp_path: Path) -> None:
    clean, bad = tmp_path / "clean", tmp_path / "bad"
    args = ["--key-file", str(tmp_path / "k"), "--issued-at", FIXED_ISSUED_AT]
    main(["--out", str(clean), *args])
    main(["--out", str(bad), *args, "--tamper"])
    assert _envelope(clean).body != _envelope(bad).body
    assert set(_envelope(clean).body) == set(_envelope(bad).body)
    assert _envelope(clean).body | {"policy_id": _envelope(bad).body["policy_id"]} == _envelope(bad).body
    assert _verifier(bad).check(_envelope(bad), 0) == Rejected("bad_signature", None)
    assert isinstance(_verifier(clean).check(_envelope(clean), 0), Verified)


def test_same_key_file_gives_the_same_kid_and_public_key_twice(tmp_path: Path) -> None:
    key = str(tmp_path / "dev.key")
    main(["--out", str(tmp_path / "a"), "--key-file", key])
    main(["--out", str(tmp_path / "b"), "--key-file", key])
    assert (tmp_path / "a" / "keys.json").read_text() == (tmp_path / "b" / "keys.json").read_text()


def test_new_key_file_is_created_with_a_warning_and_reused_silently(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = tmp_path / "dev.key"
    main(["--out", str(tmp_path / "a"), "--key-file", str(key)])
    assert key.is_file()
    assert "development key" in capsys.readouterr().out.lower()


def test_without_key_file_each_run_gets_a_fresh_key(tmp_path: Path) -> None:
    main(["--out", str(tmp_path / "a")])
    main(["--out", str(tmp_path / "b")])
    ka = json.loads((tmp_path / "a" / "keys.json").read_text())
    kb = json.loads((tmp_path / "b" / "keys.json").read_text())
    assert ka["keys"][0]["public_key"] != kb["keys"][0]["public_key"]


def test_refuses_an_output_path_that_is_an_existing_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "a-file"
    target.write_text("keep me")
    assert main(["--out", str(target), "--key-file", str(tmp_path / "k")]) != 0
    assert target.read_text() == "keep me"
    assert "exists" in capsys.readouterr().err.lower()


@pytest.mark.parametrize(
    "bad_args",
    [
        ["--budget", "games"],
        ["--budget", "games:abc"],
        ["--block-app", "x.test:zz"],
        ["--issued-at", "yesterday"],
        ["--version", "0"],
    ],
)
def test_bad_arguments_are_refused_with_a_nonzero_exit(tmp_path: Path, bad_args: list[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--out", str(tmp_path / "o"), "--key-file", str(tmp_path / "k"), *bad_args])
    assert exc.value.code != 0
    assert not (tmp_path / "o" / "policy.json").exists()


@pytest.mark.parametrize("clock_args", [[], ["--now"]])
def test_policy_is_not_expired_when_signed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock_args: list[str]
) -> None:
    made_at = datetime(2026, 11, 29, 9, 30, tzinfo=UTC)

    class FixedClock(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            return made_at.astimezone(tz)

    monkeypatch.setattr(sign_policy, "datetime", FixedClock)
    assert main(["--out", str(tmp_path), *clock_args]) == 0
    body = _envelope(tmp_path).body
    assert datetime.fromisoformat(body["issued_at"]) == made_at
    expires_at = datetime.fromisoformat(body["expires_at"])
    assert expires_at == made_at + timedelta(days=7)


@pytest.mark.parametrize(
    "bad_args",
    [
        ["--block-domain", "https://blocked.example/path"],
        ["--block-domain", "bad-.example"],
        ["--allow-domain", "https://allowed.example/path"],
        ["--allow-domain", "bad..example"],
        ["--block-app", "https://app.example/game.exe:" + "ab" * 32],
        ["--kid", "bad kid"],
    ],
)
def test_invalid_policy_leaves_new_and_existing_outputs_untouched(tmp_path: Path, bad_args: list[str]) -> None:
    existing = tmp_path / "existing"
    existing_key = tmp_path / "existing.key"
    assert main(["--out", str(existing), "--key-file", str(existing_key)]) == 0
    originals = {path.name: path.read_bytes() for path in existing.iterdir()}
    original_key = existing_key.read_bytes()
    key = tmp_path / "unused.key"
    empty = tmp_path / "new"
    assert main(["--out", str(empty), "--key-file", str(key), *bad_args]) == 2
    assert main(["--out", str(existing), "--key-file", str(existing_key), *bad_args]) == 2
    assert not key.exists()
    assert not empty.exists()
    assert existing_key.read_bytes() == original_key
    assert {path.name: path.read_bytes() for path in existing.iterdir()} == originals


def test_foreign_keys_are_protected_unless_force_is_passed(tmp_path: Path) -> None:
    original_key, replacement = tmp_path / "original.key", tmp_path / "replacement.key"
    out = tmp_path / "out"
    assert main(["--out", str(out), "--key-file", str(original_key)]) == 0
    args = ["--out", str(out), "--version", "2"]
    assert main([*args, "--key-file", str(original_key)]) == 0
    originals = {path.name: path.read_bytes() for path in out.iterdir()}

    assert main([*args, "--key-file", str(replacement)]) == 2
    assert not replacement.exists()
    assert {path.name: path.read_bytes() for path in out.iterdir()} == originals

    assert main([*args, "--key-file", str(replacement), "--force"]) == 0
    assert (out / "keys.json").read_bytes() != originals["keys.json"]
    assert isinstance(_verifier(out).check(_envelope(out), current_version=1), Verified)


def test_key_file_parent_folders_are_created(tmp_path: Path) -> None:
    key = tmp_path / "keys" / "local" / "dev.key"
    out = tmp_path / "out"
    assert main(["--out", str(out), "--key-file", str(key)]) == 0
    assert key.is_file()
    assert isinstance(_verifier(out).check(_envelope(out), current_version=0), Verified)
