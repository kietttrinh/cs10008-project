"""`setup add-child` against the production agent and the development server (T-109 stage 2).

Owner: SV-Client · Task: T-109
"""

from __future__ import annotations

import asyncio
from uuid import UUID

from ogk_agent.modules.policy_engine import PolicyEngine
from ogk_agent.platform.fake.setup_host import FakeSetupHost
from ogk_agent.platform.setup_ports import ServiceInfo
from ogk_agent.service.bus_messages import SessionChanged
from ogk_agent.service.profile_requests import REQUEST_FILENAME, write_request
from ogk_agent.setup.add_child import run_add_child
from ogk_agent.setup.result import StepResult
from ogk_agent.store.profiles import ProfileStore
from structlog.testing import capture_logs

from apps.agent.tests.service.test_connected_wiring import policy_body
from apps.agent.tests.service.test_shared_pc import PARENT_SID, SIDS, eventually
from apps.agent.tests.service.test_shared_pc_connected import AN, MINH, Rig, rig

__all__ = ["rig"]  # fixture


def one_child(pc: Rig) -> None:
    """A PC as pairing leaves it: one account bound, one policy on the server."""
    ProfileStore(pc.data_dir / "profiles.json").bind(SIDS[AN], AN)
    pc.state.publish_policy(policy_body(UUID(AN), 3))


async def add_child(pc: Rig, child: str) -> StepResult:
    """Run the real setup step while the agent serves the request file."""
    code, _ = pc.state.issue_profile_code(UUID(child))
    code_file = pc.data_dir / "code.txt"
    code_file.write_text(code, encoding="utf-8")
    install = pc.data_dir / "install"
    host = FakeSetupHost(
        accounts={"minh": "standard"},
        account_sids={"minh": SIDS[MINH]},
        service=ServiceInfo(exists=True, state="RUNNING", bin_path=str(install / "ogk-service/ogk-service.exe")),
    )
    return await asyncio.to_thread(
        run_add_child,
        host=host,
        child_account="minh",
        install_dir=install,
        data_dir=pc.data_dir,
        code_file=code_file,
    )


async def test_f4_1_add_profile_keeps_the_first_child(rig: Rig) -> None:
    one_child(rig)
    rig.state.publish_policy(policy_body(UUID(MINH), 2))
    rig.build()
    async with rig.running():
        engine = rig.module(PolicyEngine)
        await rig.sit_down(AN, 1)
        await eventually(lambda: engine.policy_versions() == {AN: 3})
        first = (rig.data_dir / "policies" / f"{AN}.json").read_bytes()

        assert (await add_child(rig, MINH)).result_code == "ok"

        await eventually(lambda: engine.policy_versions() == {AN: 3, MINH: 2})
        assert (rig.data_dir / "policies" / f"{AN}.json").read_bytes() == first
        assert engine.active_policy is not None and engine.active_policy.child_id == AN
        await rig.sit_down(MINH, 2)
        assert engine.active_policy is not None and engine.active_policy.child_id == MINH
        assert engine.active_policy.version == 2
        await rig.sit_down(AN, 1)
        assert engine.active_policy.child_id == AN
        # The parent's account has neither child's rules.
        rig.sessions.set_sid(PARENT_SID)
        rig.sessions.set_active(3)
        await rig.agent.bus.publish(SessionChanged("console_connect", 3))
        await eventually(lambda: engine.active_child is None)
        assert engine.active_policy is None


async def test_a_lost_answer_is_reported_and_a_new_code_repairs_the_pc(rig: Rig) -> None:
    """The server binds, the PC stops before it does (a cut after the POST)."""
    one_child(rig)
    rig.build()
    async with rig.running():
        await rig.sit_down(AN, 1)
        await eventually(lambda: rig.module(PolicyEngine).policy_versions() == {AN: 3})
        bind = rig.state.bind_profile

        def bind_then_lose(*args: object) -> tuple[UUID, bool]:
            bind(*args)  # type: ignore[arg-type]
            raise RuntimeError("answer lost")

        rig.state.bind_profile = bind_then_lose  # type: ignore[method-assign]
        code, _ = rig.state.issue_profile_code(UUID(MINH))
        write_request(rig.data_dir, "c" * 32, SIDS[MINH], code.replace("-", ""))
        await eventually(lambda: not (rig.data_dir / REQUEST_FILENAME).exists())
        await eventually(lambda: rig.state.devices[rig.device_id].child_ids == [UUID(AN), UUID(MINH)])
    rig.state.bind_profile = bind  # type: ignore[method-assign]
    rig.state.publish_policy(policy_body(UUID(AN), 4))

    rig.build()  # the restart
    with capture_logs() as logs:
        async with rig.running():
            engine = rig.module(PolicyEngine)
            await rig.sit_down(AN, 1)
            # The first child still gets new rules, and nothing is enforced for the unknown one.
            await eventually(lambda: engine.policy_versions() == {AN: 4})
            reports = [log for log in logs if log["event"] == "sync_child_not_mapped"]
            assert [log["count"] for log in reports] == [1]
            assert MINH not in str(logs)

            assert (await add_child(rig, MINH)).result_code == "ok"
            await rig.sit_down(MINH, 2)
            assert engine.active_policy is not None and engine.active_policy.child_id == MINH
