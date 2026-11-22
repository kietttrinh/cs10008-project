import uuid, base64
from datetime import datetime, timezone
from fastapi.testclient import TestClient
import server
from core import jcs

P1,P2,C1,C2,D1=(uuid.uuid4() for _ in range(5))
def ev(**k):
    d=dict(eid=str(uuid.uuid4()),ts=datetime.now(timezone.utc).isoformat(),device_id=str(D1),child_id=str(C1),
           type="app_start",subject="notepad.exe",duration_sec=60,policy_id=str(uuid.uuid4())); d.update(k); return d

def test_all():
    with TestClient(server.app) as c:
        import asyncio
        async def seed():
            async with server.Session() as s:
                s.add_all([server.ChildRow(id=C1,parent_id=P1), server.ChildRow(id=C2,parent_id=P2)]); await s.commit()
        c.portal.call(seed)
        dev={"X-Actor":f"device:{D1}:{C1}"}
        e=ev()
        r=c.post("/api/v1/events:batch",json={"events":[e,ev(subject="youtube.com",type="domain_query",duration_sec=600)]},headers=dev)
        assert len(r.json()["accepted"])==2
        r=c.post("/api/v1/events:batch",json={"events":[e]},headers=dev)          # resend → no duplicate
        assert r.json()["accepted"]==[]
        r=c.post("/api/v1/events:batch",json={"events":[ev(window_title="x")]},headers=dev)  # unknown field
        assert r.status_code==422
        r=c.post("/api/v1/events:batch",json={"events":[ev(subject="<script>")]},headers=dev)
        assert r.status_code==422
        assert c.get(f"/api/v1/children/{C1}/report",headers={"X-Actor":f"parent:{P1}"}).json()["top"][0][0]=="youtube.com"
        assert c.get(f"/api/v1/children/{C1}/report",headers={"X-Actor":f"parent:{P2}"}).status_code==404  # IDOR
        with c.websocket_connect("/ws/agent",headers={"x-device-id":str(D1)}) as ws:
            r=c.post(f"/api/v1/devices/{D1}/commands?kind=add_minutes&minutes=15",headers={"X-Actor":f"parent:{P1}"})
            assert r.json()["delivered_via_ws"]
            cmd=ws.receive_json()
            server.SIGNING_KEY.public_key().verify(base64.b64decode(cmd["sig"]), jcs(cmd["body"]))
            assert cmd["body"]["args"]=={"minutes":15}
