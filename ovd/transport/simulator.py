"""A simulated Volvo for trying the app without a car (and for tests).

Emulates a handful of P3 (UDS) or P2 (D2) modules plus an OBD-II engine
ECU, including multi-frame ISO-TP answers that wait for flow control.
"""
from __future__ import annotations

import collections
import math
import time

from .base import HS_CAN, HS_CAN_250, MS_CAN, CanFrame, Transport, TransportError

D2_REQ = 0x000FFFFE
VIN = b"YV1FW8850B1234567"


# The simulator's pretend security algorithm: key = seed with each byte added
# to the secret (repeating). NOT a real Volvo algorithm - just enough to
# exercise the 0x27 handshake end to end.
SIM_PIN = bytes.fromhex("12345678")


class SimKeyProvider:
    """A key provider that matches the simulator, so you can try the whole
    programming flow with no car. Do not expect it to work on a real Volvo."""
    name = "sim"

    def compute_key(self, level: int, seed: bytes, secret: bytes) -> bytes:
        s = secret or SIM_PIN
        return bytes((b + s[i % len(s)]) & 0xFF for i, b in enumerate(seed))


class _SimUdsModule:
    def __init__(self, name, bus, tx, dtcs, part):
        self.name, self.bus, self.tx, self.rx = name, bus, tx, tx + 8
        self.dtcs = list(dtcs)
        self.part = part
        self.session = 0x01
        self.unlocked = False
        self.seed = bytes([0xA5, 0x11, 0x5A, 0x3C])
        self.config: dict[int, bytes] = {}
        self.download = None


class SimulatorTransport(Transport):
    name = "simulator"

    def __init__(self, platform: str = "p3"):
        self.platform = platform
        self.bus: str | None = None
        self.extended = False
        self._rx: collections.deque[CanFrame] = collections.deque()
        self._pending_cf: list[CanFrame] = []
        self._pending_cf_id = None
        self._rx_asm: dict[int, list] = {}  # tester multi-frame request assembly
        self._t0 = time.monotonic()
        self.uds = [
            _SimUdsModule("ECM", HS_CAN, 0x7E0, [(0x02, 0x99, 0x00, 0x09), (0x24, 0x63, 0x00, 0x08)], "31432316 AA"),
            _SimUdsModule("TCM", HS_CAN, 0x7E1, [], "31367865"),
            _SimUdsModule("CEM", HS_CAN, 0x726, [(0xC1, 0x55, 0x00, 0x08)], "31343210 AB"),
            _SimUdsModule("DIM", HS_CAN, 0x720, [], "31296712"),
            _SimUdsModule("SRS", HS_CAN, 0x737, [], "31360001"),
            _SimUdsModule("XHS", HS_CAN, 0x7B5, [], "31400555"),   # found only by full probe
            _SimUdsModule("CCM", MS_CAN, 0x733, [(0x9A, 0x10, 0x11, 0x08)], "31320987"),
            _SimUdsModule("DDM", MS_CAN, 0x740, [], "31252525"),
        ]
        # P2: address -> (bus, dtc records)
        self.d2 = {0x7A: (HS_CAN, [b"\x63\x00"]), 0x6E: (HS_CAN, []), 0x40: (HS_CAN, [b"\x00\x12"]),
                   0x51: (MS_CAN, [])}

    # ------------------------------------------------------------- transport
    def open(self, bus: str = HS_CAN, extended: bool = False) -> None:
        if bus == HS_CAN_250:
            bus = HS_CAN
        if bus not in (HS_CAN, MS_CAN):
            raise TransportError(f"Unknown bus {bus}")
        self.bus, self.extended = bus, extended
        self._rx.clear()

    def close(self) -> None:
        self.bus = None

    @property
    def description(self) -> str:
        return f"Simulated Volvo {self.platform.upper()}"

    def recv(self, timeout: float) -> CanFrame | None:
        return self._rx.popleft() if self._rx else None

    def flush(self) -> None:
        self._rx.clear()

    def send(self, frame: CanFrame) -> None:
        if self.bus is None:
            raise TransportError("Not open")
        if frame.extended:
            if self.platform == "p2" and frame.arb_id == D2_REQ:
                self._d2(frame.data)
            return
        self._uds_frame(frame)

    # ------------------------------------------------------------------- UDS
    def _uds_frame(self, frame: CanFrame) -> None:
        data = frame.data
        pci = data[0] >> 4
        if pci == 3:  # flow control from tester for a multi-frame answer we're sending
            if self._pending_cf and frame.arb_id + 8 == self._pending_cf_id:
                self._rx.extend(self._pending_cf)
                self._pending_cf = []
            return
        if pci == 0:
            self._dispatch(frame.arb_id, bytes(data[1:1 + (data[0] & 0x0F)]))
            return
        if pci == 1:  # First Frame from tester: start assembly and send flow control
            total = ((data[0] & 0x0F) << 8) | data[1]
            self._rx_asm[frame.arb_id] = [total, bytearray(data[2:8])]
            self._rx.append(CanFrame(frame.arb_id + 8, b"\x30\x00\x00".ljust(8, b"\xAA")))
            return
        if pci == 2:  # Consecutive Frame from tester
            ctx = self._rx_asm.get(frame.arb_id)
            if ctx is None:
                return
            ctx[1].extend(data[1:8])
            if len(ctx[1]) >= ctx[0]:
                self._rx_asm.pop(frame.arb_id)
                self._dispatch(frame.arb_id, bytes(ctx[1][: ctx[0]]))

    def _dispatch(self, arb_id: int, payload: bytes) -> None:
        if not payload:
            return
        if arb_id in (0x7DF, 0x7E0) and payload[:1] in (b"\x01", b"\x09", b"\x04"):
            if self.bus == HS_CAN:
                self._reply(0x7E8, self._obd(payload))
            return
        if self.platform != "p3":
            return
        for m in self.uds:
            if m.tx == arb_id and m.bus == self.bus:
                self._reply(m.rx, self._uds(m, payload))

    def _reply(self, rx: int, resp: bytes | None) -> None:
        if resp is None:
            return
        if len(resp) <= 7:
            self._rx.append(CanFrame(rx, (bytes([len(resp)]) + resp).ljust(8, b"\xAA")))
            return
        n = len(resp)
        self._rx.append(CanFrame(rx, bytes([0x10 | (n >> 8), n & 0xFF]) + resp[:6]))
        cfs, pos, seq = [], 6, 1
        while pos < n:
            cfs.append(CanFrame(rx, (bytes([0x20 | (seq & 0xF)]) + resp[pos:pos + 7]).ljust(8, b"\xAA")))
            pos += 7
            seq += 1
        self._pending_cf, self._pending_cf_id = cfs, rx

    def _uds(self, m: _SimUdsModule, p: bytes) -> bytes:
        sid = p[0]
        if sid == 0x3E:
            return b"\x7E\x00"
        if sid == 0x10:
            m.session, m.unlocked, m.download = p[1], False, None
            return bytes([0x50, p[1], 0x00, 0x32, 0x01, 0xF4])
        if sid == 0x22:
            did = (p[1] << 8) | p[2]
            if did in m.config:
                return bytes([0x62, p[1], p[2]]) + m.config[did]
            table = {0xF190: VIN, 0xF187: m.part.encode(), 0xF18A: b"SIMULATOR",
                     0xF197: m.name.encode(), 0xF18C: b"SN%06d" % m.tx}
            if m.name == "CEM":
                table.update({0xDA01: bytes([0x01, 0x02, 0x00, 0x1F]), 0xDA02: b"\x00\x00\x05"})
            if did in table:
                return bytes([0x62, p[1], p[2]]) + table[did]
            return bytes([0x7F, 0x22, 0x31])
        if sid == 0x27:
            if p[1] % 2 == 1:  # requestSeed
                return bytes([0x67, p[1]]) + (b"\x00\x00\x00\x00" if m.unlocked else m.seed)
            expected = SimKeyProvider().compute_key(p[1] - 1, m.seed, SIM_PIN)
            if bytes(p[2:]) == expected:
                m.unlocked = True
                return bytes([0x67, p[1]])
            return bytes([0x7F, 0x27, 0x35])  # invalidKey
        if sid == 0x2E:
            if not m.unlocked:
                return bytes([0x7F, 0x2E, 0x33])  # securityAccessDenied
            did = (p[1] << 8) | p[2]
            m.config[did] = bytes(p[3:])
            return bytes([0x6E, p[1], p[2]])
        if sid == 0x34:
            if not m.unlocked or m.session != 0x02:
                return bytes([0x7F, 0x34, 0x33])
            m.download = 0
            return bytes([0x74, 0x20, 0x01, 0x02])  # max block length 0x0102
        if sid == 0x36:
            if m.download is None:
                return bytes([0x7F, 0x36, 0x24])  # requestSequenceError
            m.download += len(p) - 2
            return bytes([0x76, p[1]])
        if sid == 0x37:
            m.download = None
            return b"\x77"
        if sid == 0x11:
            m.session, m.unlocked = 0x01, False
            return bytes([0x51, p[1]])
        if sid == 0x19 and p[1] == 0x02:
            body = b"".join(bytes(d) for d in m.dtcs)
            return bytes([0x59, 0x02, 0xFF]) + body
        if sid == 0x14:
            m.dtcs.clear()
            return b"\x54"
        if sid == 0x31:
            if not m.unlocked and p[1:2] == b"\x01" and (p[2] << 8 | p[3]) in (0xFF00,):
                return bytes([0x7F, 0x31, 0x33])
            return bytes([0x71, p[1], p[2], p[3], 0x00])
        return bytes([0x7F, sid, 0x11])

    def _obd(self, p: bytes) -> bytes | None:
        t = time.monotonic() - self._t0
        rpm = 850 + 1800 * (0.5 + 0.5 * math.sin(t / 3))
        vals = {
            0x04: [int(40 + 30 * math.sin(t / 3))], 0x05: [90 + 40], 0x0B: [int(100 + 60 * (rpm - 850) / 1800)],
            0x0C: list(int(rpm * 4).to_bytes(2, "big")), 0x0D: [int(rpm / 40)], 0x0F: [25 + 40],
            0x10: list(int(rpm * 1.2).to_bytes(2, "big")), 0x11: [int(30 + 20 * math.sin(t))],
            0x2F: [170], 0x33: [101], 0x42: list(int(14100 + 50 * math.sin(t)).to_bytes(2, "big")),
            0x46: [12 + 40], 0x5C: [95 + 40], 0x23: list((int(rpm * 1.5)).to_bytes(2, "big")),
        }
        if p[0] == 0x04:
            return b"\x44"
        if p[0] == 0x09 and p[1:2] == b"\x02":
            return b"\x49\x02\x01" + VIN
        if p[0] == 0x01:
            pid = p[1]
            if pid in (0x00, 0x20, 0x40):
                bits = 0
                for k in vals:
                    if pid < k <= pid + 32:
                        bits |= 1 << (32 - (k - pid))
                if pid < 0x40:
                    bits |= 1  # next range supported
                return bytes([0x41, pid]) + bits.to_bytes(4, "big")
            if pid in vals:
                return bytes([0x41, pid] + vals[pid])
        return None

    # -------------------------------------------------------------------- D2
    def _d2(self, data: bytes) -> None:
        ctl = data[0]
        if ctl & 0xC0 != 0xC0:
            return
        body = data[1:1 + (ctl & 0x07)]
        addr, payload = body[0], body[1:]
        if addr not in self.d2 or self.d2[addr][0] != self.bus:
            return
        _bus, dtcs = self.d2[addr]
        svc = payload[:1]
        if svc == b"\xB9":
            resp = b"\xF9\xF0" + b"\x08\x67\x12\x34\x20\x20"
        elif svc == b"\xAE":
            resp = b"\xEE" + payload[1:] + b"".join(dtcs)
        elif svc == b"\xAF":
            dtcs.clear()
            resp = b"\xEF" + payload[1:]
        else:
            resp = b"\x7F" + svc + b"\x11"
        msg = bytes([addr]) + resp
        rid = 0x00800000 | addr
        if len(msg) <= 7:
            self._rx.append(CanFrame(rid, (bytes([0xC8 | len(msg)]) + msg).ljust(8, b"\x00"), True))
            return
        chunks = [msg[i:i + 7] for i in range(0, len(msg), 7)]
        for i, ch in enumerate(chunks):
            if i == 0:
                ctl = 0x88 | len(ch)
            elif i == len(chunks) - 1:
                ctl = 0x48 | len(ch)
            else:
                ctl = 0x08 | (i & 7)
            self._rx.append(CanFrame(rid, (bytes([ctl]) + ch).ljust(8, b"\x00"), True))
