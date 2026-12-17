"""The shim behind ``ProfileBindings`` until T-094 adds ``device_profile`` (spec T-084 §3.8).

Correct while every device has exactly one child: a revoked device is already refused by
``auth/deps.py``, and deleting a child deletes its device. So with this shim no device is ever
idle and none serves two children; those paths are proven with a fake in the use case tests.
T-094 replaces it with a query over ``device_profile`` and deletes this module.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

import uuid

from ogk_server.application.ports import DeviceRecord


class SingleChildBindings:
    async def bound_children(self, device: DeviceRecord) -> tuple[uuid.UUID, ...]:
        """The child the device was paired with; no database read, ``DeviceRecord`` already holds it."""
        return (device.child_id,)
