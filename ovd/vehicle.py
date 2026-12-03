"""High-level vehicle session: module scan, DTCs, identification, live data,
service functions. Platform details come from the YAML files in ``data/``."""
from __future__ import annotations

import logging
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

import yaml

from . import formula
from .protocols.d2 import D2Client
from .protocols.uds import NegativeResponse, NoResponse, UdsClient, sae_dtc
from .transport.base import HS_CAN, HS_CAN_250, Transport, TransportError

log = logging.getLogger(__name__)
DATA = Path(__file__).parent / "data"
PLATFORMS = {"p1": "Volvo P1 (2004-2013)", "p2": "Volvo P2 (1999-2014)",
             "p3": "Volvo P3 (2008-2018)"}


def load_yaml(name: str, data_dir: Path | None = None) -> dict:
    for d in filter(None, (data_dir, DATA)):
        p = Path(d) / name
        if p.exists():
            return yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return {}


def parse_hex(text: str) -> bytes:
    return bytes.fromhex(text.replace(" ", "").replace(":", ""))


@dataclass
class Module:
    name: str
    title: str
    bus: str
    tx: int                 # UDS request ID (P3) or D2 module address (P2)
    rx: int | None = None   # UDS response ID (P3 only)
    verified: bool = False
    found: bool = False
    ident: dict = field(default_factory=dict)
    dtc_count: int | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["address"] = f"0x{self.tx:03X}" if self.rx is not None else f"0x{self.tx:02X}"
        return d


class Vehicle:
    def __init__(self, transport: Transport, platform: str, hs_bus: str = HS_CAN,
                 data_dir: Path | None = None):
        if platform not in PLATFORMS:
            raise ValueError(f"Unknown platform {platform}")
        self.t = transport
        self.platform = platform
        self.hs_bus = hs_bus
        self.cfg = load_yaml(f"{platform}.yaml", data_dir)
        self.pids = load_yaml("obd_pids.yaml", data_dir)
        self.dtc_text = load_yaml("dtc_descriptions.yaml", data_dir)
        self.service_cfg = load_yaml("service_functions.yaml", data_dir).get("functions", [])
        self.lock = threading.RLock()
        self._bus: tuple[str, bool] | None = None
        self._supported_pids: set[int] | None = None
        self._sessions: dict = {}  # module name -> active ProgrammingSession
        self.modules: list[Module] = [self._module_from_cfg(m) for m in self.cfg.get("modules", [])]

    # ------------------------------------------------------------- utilities
    @property
    def is_uds(self) -> bool:
        return self.cfg.get("protocol") == "uds"

    def _module_from_cfg(self, m: dict) -> Module:
        if self.is_uds:
            tx = int(m["tx"])
            return Module(m["name"], m.get("title", m["name"]), m.get("bus", "hs"), tx,
                          int(m.get("rx", tx + self.cfg.get("response_offset", 8))),
                          bool(m.get("verified")))
        return Module(m["name"], m.get("title", m["name"]), m.get("bus", "hs"), int(m["addr"]),
                      None, bool(m.get("verified")))

    def _real_bus(self, bus: str) -> str:
        return self.hs_bus if bus == "hs" else bus

    def _ensure_bus(self, bus: str, extended: bool) -> None:
        want = (self._real_bus(bus), extended)
        if self._bus != want:
            self.t.open(*want)
            self._bus = want

    def module(self, name: str) -> Module:
        for m in self.modules:
            if m.name.lower() == name.lower():
                return m
        raise KeyError(f"No module named {name}")

    def _client(self, m: Module):
        if self.is_uds:
            self._ensure_bus(m.bus, False)
            return UdsClient(self.t, m.tx, m.rx, extended=False)
        self._ensure_bus(m.bus, True)
        flt = self.cfg.get("rx_filter")
        return D2Client(self.t, m.tx, int(self.cfg.get("request_id", 0x000FFFFE)),
                        tuple(flt) if flt else None)

    def _svc(self, key: str) -> bytes:
        return parse_hex(self.cfg["services"][key]["request"])

    # ------------------------------------------------------------------ scan
    def scan(self, full: bool = False, progress: Callable[[str], None] | None = None) -> list[Module]:
        with self.lock:
            for m in self.modules:
                m.found = False
            for m in list(self.modules):
                if progress:
                    progress(f"Checking {m.name}")
                m.found = self._ping(m)
                if m.found:
                    m.ident = self._identify(m)
            if full:
                self._probe(progress)
            return [m for m in self.modules if m.found]

    def _ping(self, m: Module) -> bool:
        try:
            c = self._client(m)
        except TransportError as e:
            log.info("Bus %s unavailable: %s", m.bus, e)
            return False
        if self.is_uds:
            if c.tester_present():
                return True
            try:  # some modules only answer real requests
                c.read_did(0xF190)
                return True
            except NegativeResponse:
                return True
            except TransportError:
                return False
        return c.ping(self._svc("identify"))

    def _probe(self, progress) -> None:
        lo, hi = self.cfg.get("probe_range", [0, 0])
        known = {(m.bus, m.tx) for m in self.modules}
        for bus in ("hs", "ms"):
            for addr in range(lo, hi + 1):
                if (bus, addr) in known:
                    continue
                if progress and addr % 16 == 0:
                    progress(f"Probing {bus.upper()}-CAN 0x{addr:03X}")
                rx = addr + self.cfg.get("response_offset", 8) if self.is_uds else None
                m = Module(f"{bus.upper()}_{addr:03X}", "Unknown module", bus, addr, rx)
                try:
                    if self._ping(m):
                        m.found = True
                        m.ident = self._identify(m)
                        self.modules.append(m)
                except TransportError:
                    break  # bus not reachable with this adapter

    def _identify(self, m: Module) -> dict:
        try:
            c = self._client(m)
            if self.is_uds:
                return c.read_identification()
            resp = c.request(self._svc("identify"))
            return {"Identification (raw)": resp[2:].hex(" ").upper()}
        except TransportError as e:
            return {"error": str(e)}

    def identify(self, name: str) -> dict:
        with self.lock:
            m = self.module(name)
            m.ident = self._identify(m)
            return m.ident

    # ------------------------------------------------------------------ DTCs
    def describe(self, code: str) -> str:
        return self.dtc_text.get(code, "")

    def read_dtcs(self, name: str) -> list[dict]:
        with self.lock:
            m = self.module(name)
            c = self._client(m)
            if self.is_uds:
                dtcs = c.read_dtcs()
                for d in dtcs:
                    d["module"] = m.name
                    d["display"] = f"{m.name}-{d['code']}"
                    d["description"] = self.describe(d["code"])
            else:
                svc = self._svc("read_dtcs")
                resp = c.request(svc)
                body = resp[len(svc) + int(self.cfg.get("dtc_skip", 0)):]
                n = int(self.cfg.get("dtc_record_len", 2))
                dtcs = []
                for i in range(0, len(body) - n + 1, n):
                    rec = body[i:i + n]
                    if not any(rec):
                        continue
                    code = rec.hex().upper()
                    dtcs.append({"module": m.name, "code": code, "raw": code,
                                 "display": f"{m.name}-{code}",
                                 "description": "", "active": None, "confirmed": None})
            m.dtc_count = len(dtcs)
            return dtcs

    def clear_dtcs(self, name: str) -> None:
        with self.lock:
            m = self.module(name)
            c = self._client(m)
            if self.is_uds:
                c.clear_dtcs()
            else:
                c.request(self._svc("clear_dtcs"), timeout=3.0)
            m.dtc_count = 0

    def read_all_dtcs(self) -> dict[str, list | str]:
        out = {}
        for m in self.modules:
            if m.found:
                try:
                    out[m.name] = self.read_dtcs(m.name)
                except (TransportError, NegativeResponse) as e:
                    out[m.name] = str(e)
        return out

    def clear_all_dtcs(self) -> dict[str, str]:
        out = {}
        for m in self.modules:
            if m.found:
                try:
                    self.clear_dtcs(m.name)
                    out[m.name] = "cleared"
                except (TransportError, NegativeResponse) as e:
                    out[m.name] = str(e)
        return out

    # ------------------------------------------------------------- OBD-II
    def _obd(self) -> UdsClient:
        self._ensure_bus("hs", False)
        return UdsClient(self.t, 0x7E0, 0x7E8)

    def vin(self) -> str | None:
        with self.lock:
            try:
                resp = self._obd().request(b"\x09\x02")
                return resp[3:].decode("ascii", "replace").strip("\x00 ")
            except (TransportError, NegativeResponse):
                return None

    def supported_pids(self) -> set[int]:
        if self._supported_pids is None:
            sup: set[int] = set()
            c = self._obd()
            base = 0x00
            while base <= 0xC0:
                try:
                    resp = c.request(bytes([0x01, base]), timeout=0.5)
                except (TransportError, NegativeResponse):
                    break
                bits = int.from_bytes(resp[2:6], "big")
                for i in range(32):
                    if bits & (1 << (31 - i)):
                        sup.add(base + i + 1)
                if not bits & 1:
                    break
                base += 0x20
            self._supported_pids = sup
        return self._supported_pids

    def obd_clear(self) -> None:
        with self.lock:
            self._obd().request(b"\x04", timeout=3.0)

    # ----------------------------------------------------------- live data
    def live_catalog(self) -> list[dict]:
        with self.lock:
            try:
                sup = self.supported_pids()
            except TransportError:
                sup = set()
        items = []
        for p in self.pids.get("pids", []):
            items.append({**p, "source": "obd", "supported": p["pid"] in sup if sup else None})
        for d in self.pids.get("derived", []):
            items.append({**d, "source": "derived", "supported": None})
        for d in self.cfg.get("volvo_dids", []) or []:
            items.append({**d, "source": "volvo", "supported": None})
        return items

    def read_live(self, ids: list[str]) -> dict[str, dict]:
        catalog = {p["id"]: p for p in self.pids.get("pids", [])}
        derived = {d["id"]: d for d in self.pids.get("derived", [])}
        volvo = {d["id"]: d for d in (self.cfg.get("volvo_dids") or [])}
        need = set(ids)
        for i in ids:
            if i in derived:
                need.update(derived[i]["needs"])
        values: dict[str, dict] = {}
        with self.lock:
            for i in need:
                try:
                    if i in catalog:
                        p = catalog[i]
                        resp = self._obd().request(bytes([0x01, p["pid"]]), timeout=0.5)
                        values[i] = {"value": round(formula.evaluate(p["formula"], resp[2:]), 2),
                                     "unit": p.get("unit", "")}
                    elif i in volvo:
                        d = volvo[i]
                        raw = self._client(self.module(d["module"])).read_did(int(d["did"]))
                        values[i] = {"value": round(formula.evaluate(d["formula"], raw), 2),
                                     "unit": d.get("unit", "")}
                except (TransportError, NegativeResponse, ValueError, KeyError) as e:
                    values[i] = {"error": str(e)}
        for i in ids:
            if i in derived:
                d = derived[i]
                env = {n: values.get(n, {}).get("value") for n in d["needs"]}
                if None in env.values():
                    values[i] = {"error": "inputs unavailable"}
                    continue
                expr = d["expr"]
                for n in sorted(env, key=len, reverse=True):
                    expr = expr.replace(n, str(env[n]))
                values[i] = {"value": round(formula.evaluate(expr, b""), 2), "unit": d.get("unit", "")}
        return {i: values.get(i, {"error": "unknown"}) for i in ids}

    # ------------------------------------------------------- config / raw
    def read_did(self, name: str, did: int) -> bytes:
        with self.lock:
            if not self.is_uds:
                raise ValueError("DID reads are UDS (P3) only; use the raw console on P2")
            return self._client(self.module(name)).read_did(did)

    def did_scan(self, name: str, start: int, end: int,
                 progress: Callable[[str], None] | None = None) -> list[dict]:
        """Read-only sweep of a DID range. Useful for exploring CEM config."""
        found = []
        with self.lock:
            c = self._client(self.module(name))
            for did in range(start, end + 1):
                if progress and did % 32 == 0:
                    progress(f"DID 0x{did:04X}")
                try:
                    raw = c.read_did(did)
                    found.append({"did": f"0x{did:04X}", "hex": raw.hex(" ").upper(),
                                  "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in raw)})
                except (NegativeResponse, NoResponse):
                    continue
        return found

    def raw(self, name: str, request: bytes) -> bytes:
        with self.lock:
            return self._client(self.module(name)).request(request, timeout=2.0)

    # ------------------------------------------------------ service funcs
    def service_functions(self) -> list[dict]:
        out = []
        for f in self.service_cfg:
            if self.platform not in f.get("platforms", []):
                continue
            ready = f.get("enabled", False)
            if f["kind"] in ("uds_raw", "d2_raw") and not f.get("request"):
                ready = False
            if f["kind"] == "uds_routine" and f.get("routine_id") is None:
                ready = False
            out.append({**f, "ready": ready})
        return out

    def run_service(self, fid: str) -> dict:
        f = next((x for x in self.service_functions() if x["id"] == fid), None)
        if f is None:
            raise KeyError(fid)
        if not f["ready"]:
            raise ValueError("This function is not configured/enabled - see service_functions.yaml")
        if f["kind"] == "builtin":
            if fid == "clear_all":
                return {"result": self.clear_all_dtcs()}
            if fid == "obd_clear":
                self.obd_clear()
                return {"result": "Emission codes cleared"}
            raise KeyError(fid)
        if f["kind"] == "uds_routine":
            with self.lock:
                c = self._client(self.module(f["module"]))
                c.session(0x03)
                resp = c.routine(int(f["routine_id"]), parse_hex(f.get("data", "") or ""))
            return {"result": resp.hex(" ").upper()}
        resp = self.raw(f["module"], parse_hex(f["request"]))
        return {"result": resp.hex(" ").upper()}

    def dtc_code_from_bytes(self, b1: int, b2: int) -> str:  # pragma: no cover - helper
        return sae_dtc(b1, b2)

    # ---------------------------------------------------- programming (P3/UDS)
    def _require_uds(self) -> None:
        if not self.is_uds:
            raise ValueError("On-car programming is implemented for P3 (UDS) only. "
                             "P2 (D2) programming isn't supported yet.")

    def _session(self, name: str):
        from .programming import ProgrammingSession
        return ProgrammingSession(self._client(self.module(name)), name)

    def unlock(self, name: str, level: int, secret: bytes, provider_spec: dict,
               programming: bool = True) -> dict:
        from .protocols.security import make_key_provider
        self._require_uds()
        with self.lock:
            s = self._session(name)
            s.enter_programming_session() if programming else s.enter_extended_session()
            rep = s.unlock(level, secret, make_key_provider(provider_spec))
            self._sessions[name] = s
            return rep

    def config_write(self, name: str, did: int, data: bytes, dry_run: bool = True) -> dict:
        self._require_uds()
        with self.lock:
            s = self._sessions.get(name) if not dry_run else self._session(name)
            if s is None:
                raise PermissionError("Unlock the module before writing (dry run needs no unlock)")
            return s.write_config(did, data, dry_run=dry_run)

    def flash(self, job_dict: dict, dry_run: bool = True, allow_no_verify: bool = False,
              progress=None) -> dict:
        from .programming import FlashJob
        self._require_uds()
        job = FlashJob.from_dict(job_dict)
        with self.lock:
            s = self._sessions.get(job.module) if not dry_run else self._session(job.module)
            if s is None:
                raise PermissionError("Unlock the module before flashing")
            return s.flash(job, dry_run=dry_run, allow_no_verify=allow_no_verify, progress=progress)
