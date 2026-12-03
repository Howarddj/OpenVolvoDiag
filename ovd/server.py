"""Local web server: FastAPI JSON API + the browser UI in ``web/``."""
from __future__ import annotations

import argparse
import logging
import threading
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__
from .protocols.security import SecurityError
from .protocols.uds import NegativeResponse
from .transport import TransportError, make_transport
from .vehicle import PLATFORMS, Vehicle, parse_hex

log = logging.getLogger("ovd")
WEB = Path(__file__).parent / "web"


class ConnectReq(BaseModel):
    backend: str = "simulator"
    platform: str = "p3"
    port: str | None = None
    baudrate: int | None = None
    dll: str | None = None
    hs_bus: str = "hs"


class ConfirmReq(BaseModel):
    confirm: bool = False


class RawReq(BaseModel):
    module: str
    request: str
    confirm: bool = False


class UnlockReq(BaseModel):
    module: str
    level: int = 1
    secret: str = ""              # hex PIN/CSC; held only for this call, never stored
    provider: str = "constant"    # constant | script | sim
    script_path: str | None = None
    programming: bool = True


class ConfigWriteReq(BaseModel):
    module: str
    did: str
    data: str
    dry_run: bool = True
    confirm: bool = False


class FlashReq(BaseModel):
    job: dict
    dry_run: bool = True
    allow_no_verify: bool = False
    confirm: bool = False


class ScanReq(BaseModel):
    full: bool = False


class DidScanReq(BaseModel):
    module: str
    start: str
    end: str


class LiveReq(BaseModel):
    ids: list[str]


# Read-only UDS / D2 services that the raw console may send without confirmation.
READ_ONLY_PREFIXES = ("22", "19", "3E", "1A", "B9", "A5", "A6", "AE", "01", "09")


class State:
    def __init__(self):
        self.vehicle: Vehicle | None = None
        self.jobs: dict[str, dict] = {}
        self.lock = threading.Lock()

    def need(self) -> Vehicle:
        if self.vehicle is None:
            raise HTTPException(409, "Not connected")
        return self.vehicle


def create_app(data_dir: Path | None = None) -> FastAPI:
    app = FastAPI(title="OpenVolvoDiag", version=__version__)
    st = State()
    app.state.ovd = st

    def guard(fn, *a, **kw):
        try:
            return fn(*a, **kw)
        except NegativeResponse as e:
            raise HTTPException(422, str(e))
        except SecurityError as e:
            raise HTTPException(400, str(e))
        except KeyError as e:
            raise HTTPException(404, str(e))
        except PermissionError as e:
            raise HTTPException(403, str(e))
        except (ValueError,) as e:
            raise HTTPException(400, str(e))
        except TransportError as e:
            raise HTTPException(502, str(e))

    def start_job(fn) -> str:
        jid = uuid.uuid4().hex[:8]
        job = {"id": jid, "state": "running", "progress": "", "result": None, "error": None}
        st.jobs[jid] = job

        def run():
            try:
                job["result"] = fn(lambda msg: job.__setitem__("progress", msg))
                job["state"] = "done"
            except Exception as e:  # report any failure to the UI
                log.exception("job failed")
                job["error"], job["state"] = str(e), "error"

        threading.Thread(target=run, daemon=True).start()
        return jid

    # ---------------------------------------------------------- connection
    @app.get("/api/info")
    def info():
        from .transport.j2534 import list_devices
        try:
            from serial.tools import list_ports
            ports = [{"device": p.device, "description": p.description} for p in list_ports.comports()]
        except Exception:
            ports = []
        return {"version": __version__, "platforms": PLATFORMS, "serial_ports": ports,
                "j2534_devices": list_devices()}

    @app.get("/api/status")
    def status():
        v = st.vehicle
        if v is None:
            return {"connected": False}
        return {"connected": True, "platform": v.platform, "adapter": v.t.description,
                "modules": [m.to_dict() for m in v.modules if m.found]}

    @app.post("/api/connect")
    def connect(req: ConnectReq):
        with st.lock:
            if st.vehicle:
                st.vehicle.t.close()
                st.vehicle = None
            try:
                t = make_transport(req.backend, port=req.port, baudrate=req.baudrate,
                                   dll=req.dll, platform=req.platform)
                v = Vehicle(t, req.platform, hs_bus=req.hs_bus, data_dir=data_dir)
                v._ensure_bus("hs", False)
            except (TransportError, OSError, ValueError, KeyError) as e:
                raise HTTPException(502, f"Could not connect: {e}")
            st.vehicle = v
        return status() | {"vin": v.vin()}

    @app.post("/api/disconnect")
    def disconnect():
        with st.lock:
            if st.vehicle:
                st.vehicle.t.close()
            st.vehicle = None
        return {"connected": False}

    @app.get("/api/jobs/{jid}")
    def job(jid: str):
        if jid not in st.jobs:
            raise HTTPException(404, "No such job")
        return st.jobs[jid]

    # -------------------------------------------------------------- modules
    @app.post("/api/scan")
    def scan(req: ScanReq):
        v = st.need()
        return {"job": start_job(lambda p: [m.to_dict() for m in v.scan(req.full, p)])}

    @app.get("/api/modules")
    def modules():
        v = st.need()
        return [m.to_dict() for m in v.modules]

    @app.get("/api/modules/{name}/info")
    def module_info(name: str):
        return guard(st.need().identify, name)

    @app.get("/api/modules/{name}/dtcs")
    def module_dtcs(name: str):
        return guard(st.need().read_dtcs, name)

    @app.post("/api/modules/{name}/clear")
    def module_clear(name: str, req: ConfirmReq):
        if not req.confirm:
            raise HTTPException(400, "Confirmation required")
        guard(st.need().clear_dtcs, name)
        return {"ok": True}

    @app.get("/api/dtcs")
    def all_dtcs():
        return guard(st.need().read_all_dtcs)

    # ------------------------------------------------------------ live data
    @app.get("/api/live/catalog")
    def live_catalog():
        return guard(st.need().live_catalog)

    @app.post("/api/live")
    def live(req: LiveReq):
        return guard(st.need().read_live, req.ids)

    # -------------------------------------------------------------- service
    @app.get("/api/service")
    def service_list():
        return st.need().service_functions()

    @app.post("/api/service/{fid}")
    def service_run(fid: str, req: ConfirmReq):
        if not req.confirm:
            raise HTTPException(400, "Confirmation required")
        return guard(st.need().run_service, fid)

    # --------------------------------------------------------- config / raw
    @app.get("/api/vin")
    def vin():
        return {"vin": guard(st.need().vin)}

    @app.post("/api/did_scan")
    def did_scan(req: DidScanReq):
        v = st.need()
        start, end = int(req.start, 16), int(req.end, 16)
        if not 0 <= start <= end <= 0xFFFF or end - start > 0x1000:
            raise HTTPException(400, "Range must be within 0000-FFFF and at most 4096 DIDs")
        return {"job": start_job(lambda p: v.did_scan(req.module, start, end, p))}

    @app.post("/api/raw")
    def raw(req: RawReq):
        try:
            data = parse_hex(req.request)
        except ValueError:
            raise HTTPException(400, "Request must be hex bytes")
        if not data:
            raise HTTPException(400, "Empty request")
        if not req.request.replace(" ", "").upper().startswith(READ_ONLY_PREFIXES) and not req.confirm:
            raise HTTPException(428, "This request may change the car - confirm to send it")
        resp = guard(st.need().raw, req.module, data)
        return {"response": resp.hex(" ").upper()}

    # --------------------------------------------------------- programming
    @app.post("/api/program/unlock")
    def program_unlock(req: UnlockReq):
        try:
            secret = parse_hex(req.secret) if req.secret else b""
        except ValueError:
            raise HTTPException(400, "Secret/PIN must be hex")
        spec = {"provider": req.provider, "script_path": req.script_path}
        rep = guard(st.need().unlock, req.module, req.level, secret, spec, req.programming)
        return rep  # contains seed/key, never the secret

    @app.post("/api/program/config")
    def program_config(req: ConfigWriteReq):
        if not req.dry_run and not req.confirm:
            raise HTTPException(400, "Confirmation required for a live write")
        try:
            did, data = int(req.did, 16), parse_hex(req.data)
        except ValueError:
            raise HTTPException(400, "DID and data must be hex")
        return guard(st.need().config_write, req.module, did, data, req.dry_run)

    @app.post("/api/program/flash")
    def program_flash(req: FlashReq):
        if not req.dry_run and not req.confirm:
            raise HTTPException(400, "Confirmation required for a live flash")
        v = st.need()
        if req.dry_run:  # planning is quick and reads the file; do it inline
            return guard(v.flash, req.job, True, req.allow_no_verify)
        return {"job": start_job(lambda p: v.flash(req.job, False, req.allow_no_verify, p))}

    # ------------------------------------------------------------------ UI
    app.mount("/static", StaticFiles(directory=WEB), name="static")

    @app.get("/")
    def index():
        return FileResponse(WEB / "index.html")

    return app


def main() -> None:
    ap = argparse.ArgumentParser(description="OpenVolvoDiag local web UI")
    ap.add_argument("--host", default="127.0.0.1",
                    help="Interface to listen on (use 0.0.0.0 to reach it from a phone on your LAN)")
    ap.add_argument("--port", type=int, default=8642)
    ap.add_argument("--data-dir", type=Path, help="Folder with your own YAML overrides")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO)
    if a.host not in ("127.0.0.1", "localhost"):
        log.warning("Listening on %s - anyone on this network can talk to your car. "
                    "Only do this on a network you trust.", a.host)
    import uvicorn
    print(f"OpenVolvoDiag {__version__}: open http://{a.host}:{a.port}/")
    uvicorn.run(create_app(a.data_dir), host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
