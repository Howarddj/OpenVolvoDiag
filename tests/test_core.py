import collections
import time

import pytest
from fastapi.testclient import TestClient

from ovd import formula
from ovd.isotp import IsoTp
from ovd.protocols.d2 import D2Assembler, encode_request
from ovd.protocols.uds import sae_dtc
from ovd.server import create_app
from ovd.transport.base import CanFrame, Transport
from ovd.transport.elm327 import Elm327Transport


# ------------------------------------------------------------------ formulas
def test_formula_basic():
    assert formula.evaluate("(A*256+B)/4", bytes([0x1A, 0xF8])) == 1726
    assert formula.evaluate("A-40", b"\x82") == 90
    assert formula.evaluate("S", b"\xFF\xFE") == -2


def test_formula_rejects_code():
    with pytest.raises(ValueError):
        formula.evaluate("__import__('os')", b"\x00")


def test_sae_dtc():
    assert sae_dtc(0x01, 0x01) == "P0101"
    assert sae_dtc(0xC1, 0x55) == "U0155"
    assert sae_dtc(0x9A, 0x10) == "B1A10"


# --------------------------------------------------------------------- D2
def test_d2_single_and_multi_roundtrip():
    assert encode_request(0x7A, b"\xB9\xF0") == [b"\xCB\x7A\xB9\xF0"]
    msg = bytes([0x40]) + bytes(range(1, 20))
    frames = encode_request(0x40, msg[1:])
    asm = D2Assembler(0x40)
    out = None
    for f in frames:
        out = asm.feed(f) or out
    assert out == msg


# ------------------------------------------------------------------ ISO-TP
class Loop(Transport):
    """Echo ECU: answers any request with a 20-byte multi-frame response."""

    def __init__(self):
        self.q = collections.deque()
        self.cf = []

    def open(self, bus="hs", extended=False): ...
    def close(self): ...

    def send(self, f):
        if f.data[0] >> 4 == 3:
            self.q.extend(self.cf)
            return
        resp = bytes(range(20))
        self.q.append(CanFrame(0x7E8, bytes([0x10, 20]) + resp[:6]))
        self.cf = [CanFrame(0x7E8, bytes([0x21]) + resp[6:13]), CanFrame(0x7E8, bytes([0x22]) + resp[13:20])]

    def recv(self, timeout):
        return self.q.popleft() if self.q else None


def test_isotp_multiframe_with_flow_control():
    tp = IsoTp(Loop(), 0x7E0, 0x7E8)
    tp.send(b"\x22\xF1\x90")
    assert tp.recv() == bytes(range(20))


# ------------------------------------------------------------------ ELM327
class FakeSerial:
    """Pretends to be an ELM327 in raw CAN mode."""

    def __init__(self):
        self.out = bytearray()

    def write(self, b):
        cmd = b.decode().strip()
        if cmd.startswith("AT"):
            reply = "ELM327 v1.5" if cmd == "ATZ" else "OK"
        else:
            reply = "7E8 06 41 0C 1A F8 00 00 00"
        self.out += (reply + "\r\r>").encode()

    def read(self, n):
        chunk, self.out[:] = bytes(self.out[:n]), self.out[n:]
        return chunk

    def close(self): ...


def test_elm_parses_frames():
    t = Elm327Transport("fake", serial_factory=FakeSerial)
    t.open()
    t.send(CanFrame(0x7E0, b"\x02\x01\x0C"))
    f = t.recv(0)
    assert f.arb_id == 0x7E8 and f.data[:5] == b"\x06\x41\x0C\x1A\xF8"


# --------------------------------------------------------------- end to end
@pytest.mark.parametrize("platform", ["p3", "p2"])
def test_api_against_simulator(platform):
    c = TestClient(create_app())
    r = c.post("/api/connect", json={"backend": "simulator", "platform": platform})
    assert r.status_code == 200 and r.json()["vin"] == "YV1FW8850B1234567"
    job = c.post("/api/scan", json={"full": False}).json()["job"]
    for _ in range(200):
        j = c.get(f"/api/jobs/{job}").json()
        if j["state"] != "running":
            break
        time.sleep(0.02)
    assert j["state"] == "done", j
    names = {m["name"] for m in j["result"]}
    assert {"ECM", "CEM"} <= names
    dtcs = c.get("/api/dtcs").json()
    assert dtcs["ECM"]
    assert c.post("/api/modules/ECM/clear", json={}).status_code == 400  # needs confirm
    assert c.post("/api/modules/ECM/clear", json={"confirm": True}).status_code == 200
    assert c.get("/api/modules/ECM/dtcs").json() == []
    live = c.post("/api/live", json={"ids": ["rpm", "boost", "voltage"]}).json()
    assert 800 < live["rpm"]["value"] < 2700 and "value" in live["boost"]
    svc = {f["id"]: f for f in c.get("/api/service").json()}
    assert svc["clear_all"]["ready"]
    assert c.post("/api/raw", json={"module": "ECM", "request": "14 FF FF FF"}).status_code == 428
    if platform == "p3":
        assert "59 02" in c.post("/api/raw", json={"module": "ECM", "request": "19 02 FF"}).json()["response"]
    assert c.get("/").status_code == 200


def _wait(c, resp):
    job = resp.json()["job"]
    for _ in range(300):
        j = c.get(f"/api/jobs/{job}").json()
        if j["state"] != "running":
            return j
        time.sleep(0.02)
    raise AssertionError("job never finished")


def test_programming_flow_p3(tmp_path):
    c = TestClient(create_app())
    c.post("/api/connect", json={"backend": "simulator", "platform": "p3"})
    _wait(c, c.post("/api/scan", json={"full": False}))

    # Live write before unlock is refused locally (no security access yet).
    assert c.post("/api/program/config", json={"module": "CEM", "did": "DA01", "data": "01020003",
                                               "dry_run": False, "confirm": True}).status_code == 403
    # Unlock with the simulator key provider + correct PIN.
    r = c.post("/api/program/unlock", json={"module": "CEM", "level": 1, "secret": "12345678", "provider": "sim"})
    assert r.status_code == 200 and r.json()["already_unlocked"] is False
    # A wrong PIN is rejected.
    assert c.post("/api/program/unlock", json={"module": "CEM", "level": 1, "secret": "00", "provider": "sim"}).status_code == 400
    # Dry run shows before/after and writes nothing.
    c.post("/api/program/unlock", json={"module": "CEM", "level": 1, "secret": "12345678", "provider": "sim"})
    dry = c.post("/api/program/config", json={"module": "CEM", "did": "DA01", "data": "01020003", "dry_run": True}).json()
    assert dry["before"] == "01 02 00 1F" and "dry_run" in dry
    # Live write needs confirm, then sticks.
    assert c.post("/api/program/config", json={"module": "CEM", "did": "DA01", "data": "01020003", "dry_run": False}).status_code == 400
    w = c.post("/api/program/config", json={"module": "CEM", "did": "DA01", "data": "01020003",
                                            "dry_run": False, "confirm": True}).json()
    assert w["written"] and w["readback"] == "01 02 00 03"

    # Flash: build a file, plan it, then run it.
    fw = tmp_path / "ecm.bin"
    fw.write_bytes(bytes(range(256)) * 4)
    job = {"module": "ECM", "file": str(fw), "memory_address": 0x8000, "address_len": 4,
           "size_len": 4, "security_level": 1, "erase_routine": 0xFF00, "checksum_routine": 0x0202, "block_size": 0x80}
    plan = c.post("/api/program/flash", json={"job": job, "dry_run": True}).json()
    assert plan["write_size"] == 1024 and any("RequestDownload" in s for s in plan["steps"])
    # No erase/checksum without the opt-out is refused.
    bad = dict(job); bad.pop("checksum_routine")
    assert c.post("/api/program/flash", json={"job": bad, "dry_run": True}).status_code == 400
    # Live flash needs confirm.
    assert c.post("/api/program/flash", json={"job": job, "dry_run": False}).status_code == 400
    c.post("/api/program/unlock", json={"module": "ECM", "level": 1, "secret": "12345678", "provider": "sim"})
    done = _wait(c, c.post("/api/program/flash", json={"job": job, "dry_run": False, "confirm": True}))
    assert done["state"] == "done", done
    assert done["result"]["written_bytes"] == 1024


def test_secret_never_returned():
    c = TestClient(create_app())
    c.post("/api/connect", json={"backend": "simulator", "platform": "p3"})
    _wait(c, c.post("/api/scan", json={"full": False}))
    r = c.post("/api/program/unlock", json={"module": "CEM", "level": 1, "secret": "12345678", "provider": "sim"}).json()
    assert "12345678" not in str(r) and "secret" not in r


def test_dump_helper():
    from ovd import dump
    buf = bytearray(b"\xFF" * 4096)
    buf[0x100:0x111] = b"YV1AS9850B2100001"
    buf[0x200:0x204] = bytes.fromhex("A1B2C3D4")      # PIN copy 1
    buf[0x240:0x244] = bytes.fromhex("A1B2C3D4")      # PIN copy 2, stride 0x40
    data = bytes(buf)

    assert dump.find_vin(data) == [(0x100, "YV1AS9850B2100001")]
    assert dump.info(data)["size"] == 4096
    cands = dump.candidates(data, 4, 0x80)
    assert any(x["value"] == "A1 B2 C3 D4" and x["offsets"] == [0x200, 0x240] for x in cands)
    # padding-straddling windows are filtered out
    assert all("FF FF" not in x["value"] for x in cands)

    good = {"id": "t", "pin": {"offset": 0x200, "length": 4, "encoding": "raw",
                               "copies": 2, "stride": 0x40}}
    res = dump.carve(data, good)
    assert res["consistent"] and res["pin"] == "A1 B2 C3 D4"
    # a template profile returns guidance, not a fabricated PIN
    tmpl = dump.carve(data, {"id": "x", "pin": {"offset": None, "length": 4}})
    assert tmpl["pin"] is None and "message" in tmpl
    # shipped profiles are templates (no offsets)
    profs = dump.load_profiles()
    assert profs and all(p["pin"]["offset"] is None for p in profs.values())
