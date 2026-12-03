"""ELM327 / OBDLink (STN11xx/STN2xxx) backend.

The adapter is driven in raw CAN mode (``ATCAF0``): we send complete 8-byte
frames and receive complete frames with headers, so ISO-TP and Volvo's D2
framing are handled in Python exactly as with the other backends.

MS-CAN (125 kbit/s on OBD pins 3/11) needs an adapter that can route those
pins - e.g. the common "HS/MS switch" modified ELM327 sold for Ford/Volvo, or
an OBDLink with MS-CAN support. For those, we use ELM user protocol B at
125 kbit/s; flip the switch to MS before connecting.
"""
from __future__ import annotations

import collections
import logging
import time

from .base import HS_CAN, HS_CAN_250, MS_CAN, CanFrame, Transport, TransportError

log = logging.getLogger(__name__)

PROMPT = b">"
_IGNORED = {"OK", "SEARCHING...", "STOPPED", "BUS INIT: ...OK", ""}
_ERRORS = ("CAN ERROR", "BUS ERROR", "UNABLE TO CONNECT", "LV RESET", "ERR")


class Elm327Transport(Transport):
    name = "elm327"

    def __init__(self, port: str, baudrate: int = 38400, response_timeout_ms: int = 200,
                 serial_factory=None):
        self.port = port
        self.baudrate = baudrate
        self.response_timeout_ms = response_timeout_ms
        self._serial_factory = serial_factory
        self._ser = None
        self._rx: collections.deque[CanFrame] = collections.deque()
        self._extended = False
        self._header: int | None = None
        self.version = ""

    # ------------------------------------------------------------------ setup
    def open(self, bus: str = HS_CAN, extended: bool = False) -> None:
        if self._ser is None:
            if self._serial_factory:
                self._ser = self._serial_factory()
            else:
                import serial  # pyserial
                self._ser = serial.Serial(self.port, self.baudrate, timeout=0.05)
        self._extended = extended
        self._header = None
        self.version = " ".join(self._cmd("ATZ", wait=2.0)) or "unknown"
        for c in ("ATE0", "ATL0", "ATS1", "ATH1", "ATAL", "ATCAF0", "ATCFC0", "ATR1", "ATAT0"):
            self._cmd(c)
        st = max(1, min(255, self.response_timeout_ms // 4))
        self._cmd(f"ATST{st:02X}")
        if bus == HS_CAN:
            self._cmd("ATSP7" if extended else "ATSP6")
        elif bus == HS_CAN_250:
            self._cmd("ATSP9" if extended else "ATSP8")
        elif bus == MS_CAN:
            # User protocol B: bit7 = 11-bit tx ids, bit6 = variable DLC, 500/04 = 125 kbit/s
            self._cmd("ATPB4004" if extended else "ATPBC004")
            self._cmd("ATSPB")
        else:
            raise TransportError(f"Unknown bus {bus!r}")
        log.info("ELM327 ready: %s", self.version)

    def close(self) -> None:
        if self._ser is not None:
            try:
                self._ser.close()
            finally:
                self._ser = None

    @property
    def description(self) -> str:
        return f"ELM327 on {self.port} ({self.version})"

    # --------------------------------------------------------------- serial IO
    def _write(self, text: str) -> None:
        if self._ser is None:
            raise TransportError("Adapter not open")
        self._ser.write(text.encode("ascii") + b"\r")

    def _read_until_prompt(self, wait: float) -> list[str]:
        deadline = time.monotonic() + wait
        buf = bytearray()
        while time.monotonic() < deadline:
            chunk = self._ser.read(256)
            if chunk:
                buf.extend(chunk)
                if PROMPT in chunk:
                    break
        else:
            raise TransportError("Adapter did not answer (no '>' prompt)")
        text = buf.replace(PROMPT, b"").decode("ascii", "replace")
        return [ln.strip() for ln in text.replace("\n", "\r").split("\r") if ln.strip()]

    def _cmd(self, cmd: str, wait: float = 1.0) -> list[str]:
        self._write(cmd)
        lines = self._read_until_prompt(wait)
        if lines and lines[-1] == "?":
            raise TransportError(f"Adapter rejected command {cmd}")
        return lines

    # ------------------------------------------------------------ frame logic
    def _set_header(self, arb_id: int) -> None:
        if self._header == arb_id:
            return
        if self._extended:
            self._cmd(f"ATCP{(arb_id >> 24) & 0x1F:02X}")
            self._cmd(f"ATSH{arb_id & 0xFFFFFF:06X}")
        else:
            self._cmd(f"ATSH{arb_id & 0x7FF:03X}")
        self._header = arb_id

    def set_rx_filter(self, arb_id, mask=None, extended=False) -> None:
        width = 8 if self._extended else 3
        if arb_id is None:
            self._cmd("ATAR")  # automatic receive (no filter)
            return
        if mask is None:
            self._cmd(f"ATCRA{arb_id:0{width}X}")
        else:
            self._cmd(f"ATCF{arb_id:0{width}X}")
            self._cmd(f"ATCM{mask:0{width}X}")

    def _parse(self, lines: list[str]) -> None:
        now = time.monotonic()
        for ln in lines:
            up = ln.upper()
            if up in _IGNORED or up == "NO DATA":
                continue
            if any(up.startswith(e) for e in _ERRORS):
                raise TransportError(f"Adapter reported: {ln}")
            if up == "BUFFER FULL":
                log.warning("ELM buffer full - frames lost; tighten the receive filter")
                continue
            toks = up.split()
            try:
                if self._extended:
                    if len(toks) < 5:
                        continue
                    arb = int("".join(toks[:4]), 16)
                    data = bytes(int(t, 16) for t in toks[4:])
                else:
                    if len(toks) < 2 or len(toks[0]) != 3:
                        continue
                    arb = int(toks[0], 16)
                    data = bytes(int(t, 16) for t in toks[1:])
            except ValueError:
                log.debug("Unparsed adapter line: %r", ln)
                continue
            self._rx.append(CanFrame(arb, data[:8], self._extended, now))

    def send(self, frame: CanFrame) -> None:
        self._set_header(frame.arb_id)
        data = frame.data.ljust(8, b"\x00")
        self._write(data.hex().upper())
        self._parse(self._read_until_prompt(wait=5.0))

    def recv(self, timeout: float) -> CanFrame | None:
        if self._rx:
            return self._rx.popleft()
        if timeout <= 0:
            return None
        # Nothing buffered: listen passively in monitor mode (honours the
        # receive filter) until a frame shows up or we time out.
        self._write("ATMA")
        deadline = time.monotonic() + timeout
        buf = bytearray()
        while time.monotonic() < deadline and b"\r" not in buf:
            buf.extend(self._ser.read(64))
        self._ser.write(b"\r")  # any byte stops monitoring
        try:
            rest = self._read_until_prompt(wait=1.0)
        except TransportError:
            rest = []
        first = buf.decode("ascii", "replace").replace("\n", "\r").split("\r")
        self._parse([ln.strip() for ln in first if ln.strip()] + rest)
        return self._rx.popleft() if self._rx else None

    def flush(self) -> None:
        self._rx.clear()
