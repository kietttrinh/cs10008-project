"""Rule routes of the parent API: categories, domains, apps, SafeSearch and the age preset (F2.1-F2.5, F1.6).

Each route names **one** rule and applies it on the child's latest policy (no ``base_version``: two
tabs editing different rows never overwrite each other, spec T-032 Q3); only the preset, which touches
many keys, keeps ``base_version`` and its 409. Every route builds one ``PolicyChange`` and hands it to
``PublishPolicy``, which signs a new version, audits it and nudges the child's PCs. Answers 200
``{version, changed}``; ``changed: false`` means the value was already in force, nothing was written.

Path parameters are validated like bodies (a bad one is 422, never 404). The suffix is lower-cased
without its trailing dot, ASCII only (the dashboard sends punycode) and has at least two labels, so one
click can never block a whole TLD. Logs carry ids, the version and the kind of route only: never a
suffix, a file name, a hash or the parent's name (what a family blocks is private).

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

import re
import uuid
from typing import Annotated, Literal

import structlog
from fastapi import APIRouter, Depends, Path, Request
from ogk_core.domain.policy import HOSTNAME_MAX_LENGTH, HOSTNAME_PATTERN, ProcessInfo
from ogk_core.protocol.messages import INT32_MAX
from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from ogk_server.api.client_ip import client_ip
from ogk_server.api.limits import limited_before_the_body, parent_ip_rate_limit
from ogk_server.api.v1.parent import PublishResponse, get_publish_policy
from ogk_server.application.catalog import Verdict, normalise_suffix
from ogk_server.application.policy_changes import PolicyChange
from ogk_server.application.ports import Actor
from ogk_server.application.presets import PresetCatalog
from ogk_server.application.publish_policy import PublishPolicy
from ogk_server.application.rule_changes import (
    ApplyPreset,
    RemoveAppRule,
    RemoveDomainRule,
    SetAppRule,
    SetCategoryRule,
    SetDomainRule,
    SetSafeSearch,
)
from ogk_server.auth.deps import current_parent

log = structlog.get_logger(__name__)

router = APIRouter(route_class=limited_before_the_body(parent_ip_rate_limit))

CategoryName = Literal["education", "entertainment", "social", "games", "adult", "uncategorized"]
_HOSTNAME = re.compile(HOSTNAME_PATTERN)


def _suffix(value: str) -> str:
    name = normalise_suffix(value)
    if len(name) > HOSTNAME_MAX_LENGTH or not _HOSTNAME.fullmatch(name) or "." not in name:
        raise ValueError("invalid suffix")  # a single label (``com``) would block a whole TLD
    return name


def _exe(value: str) -> str:
    return str(ProcessInfo(value, None).exe_name)  # the agent's own file-name rule; ValueError → 422


Suffix = Annotated[str, Path(min_length=1, max_length=HOSTNAME_MAX_LENGTH + 1), AfterValidator(_suffix)]
Sha256 = Annotated[str, Path(pattern=r"^[0-9a-f]{64}$")]
ExePath = Annotated[str, Path(min_length=1, max_length=255), AfterValidator(_exe)]
ExeName = Annotated[str, Field(min_length=1, max_length=255), AfterValidator(_exe)]
Minutes = Annotated[int, Field(ge=0, le=1440)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class CategoryInput(_Strict):
    verdict: Verdict
    budget_min: Minutes | None


class RuleInput(_Strict):
    category: CategoryName
    verdict: Verdict


class AppByHashInput(RuleInput):
    name: ExeName


class SafeSearchInput(_Strict):
    level: Literal["strict", "moderate", "off"]


class PresetInput(_Strict):
    base_version: Annotated[int, Field(ge=0, le=INT32_MAX)]
    preset: Literal["6-11"]  # the only age preset with a table (spec T-032 §3)


def get_preset_catalog(request: Request) -> PresetCatalog:
    return request.app.state.preset_catalog  # type: ignore[no-any-return]


async def _publish(
    use_case: PublishPolicy,
    actor: Actor,
    child_id: uuid.UUID,
    change: PolicyChange,
    base_version: int | None,
    ip: str,
    kind: str,
) -> PublishResponse:
    result = await use_case(actor, child_id, change, base_version, ip)
    log.info("policy_published", child_id=str(child_id), version=result.version, changed=result.changed, kind=kind)
    return PublishResponse(version=result.version, changed=result.changed)


Parent = Annotated[Actor, Depends(current_parent)]
Ip = Annotated[str, Depends(client_ip)]
Publish = Annotated[PublishPolicy, Depends(get_publish_policy)]
Presets = Annotated[PresetCatalog, Depends(get_preset_catalog)]


@router.post("/children/{child_id}/preset", response_model=PublishResponse)
async def apply_preset(
    child_id: uuid.UUID, body: PresetInput, actor: Parent, ip: Ip, use_case: Publish, presets: Presets
) -> PublishResponse:
    """Apply the age preset; 409 ``policy_conflict`` if ``base_version`` is stale and something would change."""
    change = ApplyPreset(body.preset, presets)
    return await _publish(use_case, actor, child_id, change, body.base_version, ip, "preset")


@router.put("/children/{child_id}/categories/{category}", response_model=PublishResponse)
async def put_category(
    child_id: uuid.UUID, category: CategoryName, body: CategoryInput, actor: Parent, ip: Ip, use_case: Publish
) -> PublishResponse:
    change = SetCategoryRule(category, body.verdict, body.budget_min)
    return await _publish(use_case, actor, child_id, change, None, ip, "category")


@router.put("/children/{child_id}/domains/{suffix}", response_model=PublishResponse)
async def put_domain(
    child_id: uuid.UUID, suffix: Suffix, body: RuleInput, actor: Parent, ip: Ip, use_case: Publish, presets: Presets
) -> PublishResponse:
    """422 ``nt6_protected`` for ``block``/``limit`` on an NT6 domain or one under it."""
    change = SetDomainRule(suffix, body.category, body.verdict, presets.nt6, presets.domain_keys)
    return await _publish(use_case, actor, child_id, change, None, ip, "domain")


@router.delete("/children/{child_id}/domains/{suffix}", response_model=PublishResponse)
async def delete_domain(
    child_id: uuid.UUID, suffix: Suffix, actor: Parent, ip: Ip, use_case: Publish
) -> PublishResponse:
    return await _publish(use_case, actor, child_id, RemoveDomainRule(suffix), None, ip, "domain")


@router.put("/children/{child_id}/apps/by-hash/{sha256}", response_model=PublishResponse)
async def put_app_by_hash(
    child_id: uuid.UUID,
    sha256: Sha256,
    body: AppByHashInput,
    actor: Parent,
    ip: Ip,
    use_case: Publish,
    presets: Presets,
) -> PublishResponse:
    change = SetAppRule(sha256, body.name, body.category, body.verdict, presets.app_keys)
    return await _publish(use_case, actor, child_id, change, None, ip, "app")


@router.delete("/children/{child_id}/apps/by-hash/{sha256}", response_model=PublishResponse)
async def delete_app_by_hash(
    child_id: uuid.UUID, sha256: Sha256, actor: Parent, ip: Ip, use_case: Publish
) -> PublishResponse:
    return await _publish(use_case, actor, child_id, RemoveAppRule(sha256, ""), None, ip, "app")


@router.put("/children/{child_id}/apps/by-name/{exe}", response_model=PublishResponse)
async def put_app_by_name(
    child_id: uuid.UUID, exe: ExePath, body: RuleInput, actor: Parent, ip: Ip, use_case: Publish, presets: Presets
) -> PublishResponse:
    change = SetAppRule(None, exe, body.category, body.verdict, presets.app_keys)
    return await _publish(use_case, actor, child_id, change, None, ip, "app")


@router.delete("/children/{child_id}/apps/by-name/{exe}", response_model=PublishResponse)
async def delete_app_by_name(
    child_id: uuid.UUID, exe: ExePath, actor: Parent, ip: Ip, use_case: Publish
) -> PublishResponse:
    return await _publish(use_case, actor, child_id, RemoveAppRule(None, exe), None, ip, "app")


@router.put("/children/{child_id}/safesearch", response_model=PublishResponse)
async def put_safesearch(
    child_id: uuid.UUID, body: SafeSearchInput, actor: Parent, ip: Ip, use_case: Publish
) -> PublishResponse:
    return await _publish(use_case, actor, child_id, SetSafeSearch(body.level), None, ip, "safesearch")
