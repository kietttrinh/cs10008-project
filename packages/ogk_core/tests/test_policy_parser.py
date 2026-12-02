from base64 import b64encode
from datetime import UTC, datetime
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from ogk_core.domain import policy_parser as parser
from ogk_core.domain.policy import Decision, Policy, ProcessInfo, Verdict
from ogk_core.domain.schedule import Schedule


def policy_body():
    return {
        "policy_id": "policy-1",
        "child_id": "child-1",
        "version": 42,
        "issued_at": "2026-11-27T07:00:00+07:00",
        "expires_at": "2026-12-01T00:00:00Z",
        "tz": "Asia/Ho_Chi_Minh",
        "quota_min": {"weekday": 90, "weekend": 150},
        "schedule": {"weekday": Schedule.all_open().to_b64(), "weekend": Schedule.all_closed().to_b64()},
        "budgets": [{"category": "games", "minutes": 45}, {"category": "education", "minutes": None}],
        "apps": [{"sha256": "AB" * 32, "name": "notes.exe", "category": "tools", "verdict": "block"}],
        "domains": [{"suffix": "game.example", "category": "games", "verdict": "limit"}],
        "category_verdicts": {"uncategorized": "block"},
        "safesearch": "strict",
        "set_by": {"display": "Parent", "at": "2026-11-26T00:00:00Z"},
    }


def test_parses_the_signed_body_shape():
    body = policy_body()
    body["schema_version"] = 1
    body["apps"].append({"name": "learn.exe", "category": "education", "verdict": "allow"})
    body["domains"].append({"suffix": "example", "category": "education", "verdict": "allow"})
    policy = parser.parse_policy_body(body)
    assert policy.policy_id == "policy-1"
    assert policy.child_id == "child-1"
    assert policy.version == 42
    assert policy.issued_at == datetime(2026, 11, 27, tzinfo=UTC)
    assert policy.issued_at.tzinfo is UTC
    assert policy.expires_at == datetime(2026, 12, 1, tzinfo=UTC)
    assert policy.set_by_at == datetime(2026, 11, 26, tzinfo=UTC)
    assert policy.tz.key == "Asia/Ho_Chi_Minh"
    assert (policy.quota_min_weekday, policy.quota_min_weekend) == (90, 150)
    assert policy.schedule_weekday == Schedule.all_open()
    assert policy.schedule_weekend == Schedule.all_closed()
    assert policy.budgets == {"games": 45, "education": None}
    assert policy.category_verdicts["uncategorized"] is Verdict.BLOCK
    assert policy.safesearch == "strict"
    assert policy.set_by_display == "Parent"
    assert policy.app_rules[0].sha256 == "ab" * 32
    assert policy.evaluate_app(ProcessInfo("renamed.exe", "ab" * 32)) == Decision(
        Verdict.BLOCK, "app_blocked", "Parent", "policy-1", "tools"
    )
    assert policy.evaluate_app(ProcessInfo("LEARN.EXE", None)).verdict is Verdict.ALLOW
    assert policy.evaluate_domain("www.game.example").verdict is Verdict.LIMIT
    assert policy.evaluate_domain("other.example").category == "education"


def test_nt6_policy_cannot_block_exempt():
    body = policy_body()
    body["domains"] = [
        {"suffix": suffix, "category": "games", "verdict": verdict}
        for suffix, verdict in [
            ("safe.school.example", "block"),
            ("school.example", "block"),
            ("child.safe.school.example", "limit"),
            ("open.safe.school.example", "allow"),
            ("evilschool.example", "block"),
            ("different.test", "block"),
        ]
    ]
    report = parser.parse_policy_body_with_report(body, exempt_domains=iter(["SAFE.SCHOOL.EXAMPLE."]))
    assert report.dropped_exempt_rules == (
        "safe.school.example",
        "school.example",
        "child.safe.school.example",
        "open.safe.school.example",
    )
    assert tuple(rule.suffix for rule in report.policy.domain_rules) == ("evilschool.example", "different.test")
    assert report.policy.evaluate_domain("safe.school.example").verdict is Verdict.ALLOW
    assert report.policy.evaluate_domain("evilschool.example").verdict is Verdict.BLOCK
    assert parser.parse_policy_body(body, exempt_domains=["safe.school.example"]) == report.policy


def test_f4_3_parse_rejects_unknown_key():
    body = policy_body()
    body["extra"] = "unexpected"
    with pytest.raises(parser.PolicyParseError) as error:
        parser.parse_policy_body(body)
    assert error.value.code == "malformed"


@pytest.mark.parametrize(
    ("path", "value"),
    [
        pytest.param(("policy_id",), 123, id="wrong-type"),
        pytest.param(("child_id",), "", id="empty-child-id"),
        pytest.param(("version",), True, id="boolean-version"),
        pytest.param(("version",), "42", id="string-version"),
        pytest.param(("version",), 0, id="version-too-small"),
        pytest.param(("schema_version",), 2, id="unsupported-schema"),
        pytest.param(("schema_version",), "1", id="wrong-schema-type"),
        pytest.param(("schema_version",), 1.0, id="float-schema"),
        pytest.param(("issued_at",), "2026-11-27T00:00:00", id="naive-issue-time"),
        pytest.param(("issued_at",), 1795737600, id="numeric-timestamp"),
        pytest.param(("expires_at",), "2026-12-01T00:00:00", id="naive-expiry"),
        pytest.param(("expires_at",), "2026-11-27T00:00:00Z", id="expiry-equals-issue"),
        pytest.param(("expires_at",), "2026-11-26T00:00:00Z", id="expiry-before-issue"),
        pytest.param(("issued_at",), "0001-01-01T00:00:00+01:00", id="datetime-utc-overflow"),
        pytest.param(("tz",), "Unknown/Zone", id="unknown-timezone"),
        # On Windows these made ZoneInfo fail with PermissionError/OSError instead of "not found".
        pytest.param(("tz",), " ", id="timezone-blank"),
        pytest.param(("tz",), '"', id="timezone-quote"),
        pytest.param(("tz",), "..\\..\\secret", id="timezone-backslash-path"),
        pytest.param(("tz",), "../etc/passwd", id="timezone-dotdot-path"),
        pytest.param(("tz",), "A/B/C/D", id="timezone-too-many-parts"),
        pytest.param(("quota_min", "weekday"), -1, id="negative-quota"),
        pytest.param(("quota_min", "weekend"), 1441, id="large-quota"),
        pytest.param(("quota_min", "weekday"), 90.0, id="float-quota"),
        pytest.param(("schedule", "weekday"), "!" * 56, id="invalid-base64"),
        pytest.param(("schedule", "weekend"), b64encode(bytes(41)).decode(), id="wrong-schedule-byte-count"),
        pytest.param(("schedule", "holiday"), "unexpected", id="unknown-schedule-key"),
        pytest.param(
            ("apps",), [{"name": "a.exe", "category": "tools", "verdict": "allow"}] * 2001, id="too-many-apps"
        ),
        pytest.param(
            ("domains",),
            [{"suffix": "game.example", "category": "games", "verdict": "allow"}] * 20001,
            id="too-many-domains",
        ),
        pytest.param(
            ("budgets",), [{"category": f"budget_{i}", "minutes": None} for i in range(65)], id="too-many-budgets"
        ),
        pytest.param(("budgets", 0, "category"), "1games", id="invalid-budget-category"),
        pytest.param(("budgets", 0, "minutes"), 45.0, id="float-budget"),
        pytest.param(("budgets", 0, "minutes"), True, id="boolean-budget"),
        pytest.param(("budgets", 0, "minutes"), -1, id="negative-budget"),
        pytest.param(("budgets", 0, "minutes"), 1441, id="budget-exceeds-day"),
        pytest.param(("budgets", 1, "category"), "games", id="duplicate-budget-category"),
        pytest.param(("apps", 0, "category"), "Tools", id="uppercase-category"),
        pytest.param(("apps", 0, "name"), "bin/notes.exe", id="executable-path"),
        pytest.param(("domains", 0, "category"), "a" * 33, id="long-category"),
        pytest.param(("category_verdicts",), {"bad-category": "block"}, id="invalid-category-verdict-key"),
        pytest.param(("category_verdicts",), {"games": 1}, id="invalid-category-verdict"),
        pytest.param(("apps", 0, "sha256"), "a" * 63, id="short-hash"),
        pytest.param(("apps", 0, "sha256"), "g" * 64, id="non-hex-hash"),
        pytest.param(("apps", 0, "extra"), "unexpected", id="unknown-app-key"),
        pytest.param(("domains", 0, "suffix"), "GAME.example", id="uppercase-suffix"),
        pytest.param(("domains", 0, "suffix"), ".game.example", id="leading-dot"),
        pytest.param(("domains", 0, "suffix"), "game.example.", id="trailing-dot"),
        pytest.param(("domains", 0, "suffix"), "game.example\n", id="trailing-newline"),
        pytest.param(("domains", 0, "suffix"), "game..example", id="empty-label"),
        pytest.param(("domains", 0, "suffix"), "-game.example", id="leading-hyphen"),
        pytest.param(("domains", 0, "suffix"), "game-.example", id="trailing-hyphen"),
        pytest.param(("domains", 0, "suffix"), "game_site.example", id="invalid-label-character"),
        pytest.param(("domains", 0, "suffix"), "a" * 64 + ".example", id="long-label"),
        pytest.param(("domains", 0, "suffix"), ("a" * 63 + ".") * 4 + "example", id="long-hostname"),
        pytest.param(("safesearch",), "medium", id="invalid-safesearch"),
        pytest.param(("set_by", "display"), "", id="empty-display"),
        pytest.param(("set_by", "display"), " \t ", id="blank-display"),
        pytest.param(("set_by", "display"), "a" * 65, id="long-display"),
        pytest.param(("set_by", "at"), "2026-11-26T00:00:00", id="naive-set-by-time"),
    ],
)
def test_f4_3_parse_rejects_malformed_fields(path, value):
    body = policy_body()
    target = body
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    with pytest.raises(parser.PolicyParseError) as error:
        parser.parse_policy_body(body)
    assert error.value.code == "malformed"


@st.composite
def valid_policy_bodies(draw):
    categories = st.sampled_from(["games", "education", "uncategorized"])
    verdicts = st.sampled_from(["allow", "block", "limit"])
    minutes = st.integers(min_value=0, max_value=1440)
    label = st.text("abcdefghijklmnopqrstuvwxyz0123456789", min_size=1, max_size=12)
    hashes = st.none() | st.binary(min_size=32, max_size=32).map(bytes.hex)
    body = policy_body()
    body["version"] = draw(st.integers(min_value=1))
    body["tz"] = draw(st.sampled_from(["UTC", "Asia/Ho_Chi_Minh", "America/New_York"]))
    body["quota_min"] = {"weekday": draw(minutes), "weekend": draw(minutes)}
    body["schedule"]["weekday"] = b64encode(draw(st.binary(min_size=42, max_size=42))).decode()
    body["schedule"]["weekend"] = b64encode(draw(st.binary(min_size=42, max_size=42))).decode()
    body["category_verdicts"] = draw(st.dictionaries(categories, verdicts))
    body["safesearch"] = draw(st.sampled_from(["off", "moderate", "strict"]))
    body["set_by"]["display"] = draw(st.text("Parent 123", min_size=1, max_size=64).filter(str.strip))
    body["budgets"] = [
        {"category": category, "minutes": remaining}
        for category, remaining in draw(st.dictionaries(categories, st.none() | minutes)).items()
    ]
    body["apps"] = draw(
        st.lists(
            st.fixed_dictionaries(
                {
                    "name": label.map(lambda name: name + ".exe"),
                    "sha256": hashes,
                    "category": categories,
                    "verdict": verdicts,
                }
            ),
            max_size=6,
        )
    )
    body["domains"] = draw(
        st.lists(
            st.fixed_dictionaries(
                {
                    "suffix": label.map(lambda name: name + ".test"),
                    "category": categories,
                    "verdict": verdicts,
                }
            ),
            max_size=6,
        )
    )
    return body


@given(body=valid_policy_bodies())
def test_valid_policies_always_explain_restrictive_decisions(body):
    policy = parser.parse_policy_body(body)

    class ConfiguredBudgets:
        def is_exhausted(self, category):
            return self.minutes_left(category) == 0

        def minutes_left(self, category):
            return policy.budgets.get(category)

    budgets = ConfiguredBudgets()
    processes = [ProcessInfo("no-match.exe", None)]
    domains = ["no-match.example"]
    for app in body["apps"]:
        name = app["name"].upper() if app["sha256"] is None else "renamed.exe"
        processes.append(ProcessInfo(name, app["sha256"]))
    domains.extend("WWW." + rule["suffix"].upper() + "." for rule in body["domains"])

    for budget_view in (None, budgets):
        decisions = [policy.evaluate_app(process, budget_view) for process in processes]
        decisions.extend(policy.evaluate_domain(name, budget_view) for name in domains)
        for decision in decisions:
            assert decision.policy_id == body["policy_id"]
            if decision.verdict in (Verdict.BLOCK, Verdict.LIMIT):
                assert decision.reason_code.strip()
                assert decision.set_by.strip()


_json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False, allow_infinity=False) | st.text(),
    lambda items: st.lists(items, max_size=5) | st.dictionaries(st.text(), items, max_size=5),
    max_leaves=20,
)


@given(
    body=st.dictionaries(st.text(), _json_values, max_size=20)
    | st.tuples(st.sampled_from(tuple(policy_body())), _json_values).map(lambda field: policy_body() | dict([field]))
)
def test_arbitrary_json_policy_bodies_only_raise_parse_errors(body: dict[str, Any]) -> None:
    """Include almost-valid bodies so validation also reaches individual policy fields."""
    try:
        result = parser.parse_policy_body(body)
    except parser.PolicyParseError as exc:
        assert exc.code == "malformed"
    else:
        assert isinstance(result, Policy)


@pytest.mark.parametrize("error", [PermissionError(13, "denied"), OSError(22, "invalid argument")])
def test_a_filesystem_error_from_the_zone_database_is_a_parse_error(
    error: OSError, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows resolves a zone name like a file path; whatever it raises must stay a PolicyParseError."""

    def failing_zone(_name: str) -> None:
        raise error

    monkeypatch.setattr(parser, "ZoneInfo", failing_zone)
    with pytest.raises(parser.PolicyParseError) as raised:
        parser.parse_policy_body(policy_body())
    assert raised.value.code == "malformed"
