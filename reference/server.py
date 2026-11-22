"""Minimal reference server: idempotent ingest, anti-IDOR, policy signing, WS hub for urgent commands."""
from __future__ import annotations
import asyncio, base64, uuid
from datetime import datetime, timezone, timedelta
from typing import Literal
from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect, Header
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import String, Integer, DateTime, ForeignKey, select, Uuid
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from core import jcs

class Base(DeclarativeBase): pass
class ChildRow(Base):
    __tablename__ = "child"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    parent_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
class EventRow(Base):
    __tablename__ = "usage_event"
    eid: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    device_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    child_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("child.id"), index=True)
    type: Mapped[str] = mapped_column(String(32))
    subject: Mapped[str] = mapped_column(String(253))
    duration_sec: Mapped[int] = mapped_column(Integer)
    policy_id: Mapped[uuid.UUID] = mapped_column(Uuid)

EventType = Literal["app_start","app_stop","domain_query","blocked_app","blocked_domain",
                    "quota_warning","locked","unlock_request","override_granted"]
class UsageEventIn(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    eid: uuid.UUID                       # idempotency key (transport metadata)
    ts: datetime
    device_id: uuid.UUID
    child_id: uuid.UUID
    type: EventType
    subject: str = Field(max_length=253, pattern=r"^[A-Za-z0-9._\- ]{1,253}$")
    duration_sec: int = Field(ge=0, le=86400)
    policy_id: uuid.UUID
class EventBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[UsageEventIn] = Field(max_length=500)

class Actor(BaseModel):
    id: uuid.UUID; role: Literal["parent","child-view","admin","device"]
    child_id: uuid.UUID | None = None; device_id: uuid.UUID | None = None

engine = create_async_engine("sqlite+aiosqlite:///:memory:")
Session = async_sessionmaker(engine, expire_on_commit=False)
SIGNING_KEY = Ed25519PrivateKey.generate()
from contextlib import asynccontextmanager
@asynccontextmanager
async def lifespan(app):
    async with engine.begin() as c: await c.run_sync(Base.metadata.create_all)
    yield
app = FastAPI(lifespan=lifespan)

async def db():
    async with Session() as s: yield s
# Demo auth: header "X-Actor" = "role:id[:child]" — replace with a real cookie/JWT
async def actor(x_actor: str = Header()) -> Actor:
    role, i, *rest = x_actor.split(":")
    return Actor(id=uuid.UUID(i), role=role, child_id=uuid.UUID(rest[0]) if rest else None,
                 device_id=uuid.UUID(i) if role=="device" else None)

class ChildRepository:
    def __init__(self, s: AsyncSession): self.s = s
    async def get_owned(self, child_id: uuid.UUID, a: Actor) -> ChildRow:
        stmt = select(ChildRow).where(ChildRow.id == child_id)
        if a.role == "parent": stmt = stmt.where(ChildRow.parent_id == a.id)
        elif a.role in ("child-view","device"): stmt = stmt.where(ChildRow.id == a.child_id)
        elif a.role != "admin": raise HTTPException(404)
        row = (await self.s.execute(stmt)).scalar_one_or_none()
        if row is None: raise HTTPException(404)
        return row

@app.post("/api/v1/events:batch")
async def ingest(batch: EventBatch, a: Actor = Depends(actor), s: AsyncSession = Depends(db)):
    if a.role != "device": raise HTTPException(403)
    accepted, rejected = [], []
    for e in batch.events:
        if e.device_id != a.device_id or e.child_id != a.child_id: rejected.append(str(e.eid)); continue
        res = await s.execute(sqlite_insert(EventRow).values(**e.model_dump()).on_conflict_do_nothing(index_elements=["eid"]))
        (accepted if res.rowcount else rejected).append(str(e.eid))
    await s.commit()
    return {"accepted": accepted, "duplicate_or_rejected": rejected}

@app.get("/api/v1/children/{cid}/report")
async def report(cid: uuid.UUID, a: Actor = Depends(actor), s: AsyncSession = Depends(db)):
    await ChildRepository(s).get_owned(cid, a)
    rows = (await s.execute(select(EventRow.subject, EventRow.duration_sec).where(EventRow.child_id == cid))).all()
    agg: dict[str,int] = {}
    for subj, d in rows: agg[subj] = agg.get(subj, 0) + d
    return {"top": sorted(agg.items(), key=lambda kv: -kv[1])[:10]}

class Hub:
    """Registry of WS connections keyed by device_id (1 process). Several workers → Redis pub/sub needed."""
    def __init__(self): self.conns: dict[uuid.UUID, WebSocket] = {}
    async def push(self, device_id: uuid.UUID, cmd: dict) -> bool:
        ws = self.conns.get(device_id)
        if not ws: return False
        await ws.send_json(cmd); return True
hub = Hub()

def sign_command(device_id: uuid.UUID, kind: str, args: dict) -> dict:
    now = datetime.now(timezone.utc)
    body = {"cmd_id": str(uuid.uuid4()), "device_id": str(device_id), "kind": kind, "args": args,
            "issued_at": now.isoformat(), "not_after": (now + timedelta(minutes=5)).isoformat()}
    return {"body": body, "kid": "srv-1", "sig": base64.b64encode(SIGNING_KEY.sign(jcs(body))).decode()}

@app.post("/api/v1/devices/{did}/commands", status_code=202)
async def command(did: uuid.UUID, kind: Literal["lock","unlock","add_minutes"], minutes: int = 0,
                  a: Actor = Depends(actor)):
    if a.role != "parent": raise HTTPException(403)
    # (real version: check the device belongs to the parent's child via DeviceRepository.get_owned, write COMMAND + audit)
    cmd = sign_command(did, kind, {"minutes": minutes} if kind == "add_minutes" else {})
    delivered = await hub.push(did, cmd)
    return {"cmd_id": cmd["body"]["cmd_id"], "delivered_via_ws": delivered}

@app.websocket("/ws/agent")
async def ws_agent(ws: WebSocket):
    did = uuid.UUID(ws.headers["x-device-id"])   # real version: authenticate the access token before accept
    await ws.accept(); hub.conns[did] = ws
    try:
        while True: await ws.receive_text()      # the agent may send quick acks; ping/pong is handled by the ASGI server
    except WebSocketDisconnect:
        hub.conns.pop(did, None)

