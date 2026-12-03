"""Volvo "D2" (KWP2000-style) diagnostics over 29-bit CAN, used by P2 cars.

Framing, as documented by the Volvo hobbyist community (not by Volvo):

* Requests go to one shared ID (default 0x000FFFFE). Byte 0 is a control
  byte, byte 1 the target module address, then the service and its data.
* Control byte: bit 7 = first frame, bit 6 = last frame, bit 3 always set,
  bits 0-2 = number of following payload bytes in this frame (first/last
  frames). A single-frame request is therefore 0xC8 | len.
* Multi-frame answers: 0x8F first frame, 0x08..0x0F middle frames carrying 7
  bytes each, then 0x48 | len for the last frame.
* Positive response service = request service | 0x40; negative = 0x7F.

Every constant here is configurable from data/p2.yaml so it can be corrected
against a real car without code changes.
"""
from __future__ import annotations

import time

from ..transport.base import CanFrame, Transport, TransportError
from .uds import NegativeResponse, NoResponse


def encode_request(module: int, payload: bytes) -> list[bytes]:
    """Split ``[module] + payload`` into D2 CAN frames."""
    body = bytes([module]) + payload
    if len(body) <= 7:
        return [bytes([0xC8 | len(body)]) + body]
    frames = []
    chunks = [body[i:i + 7] for i in range(0, len(body), 7)]
    for i, chunk in enumerate(chunks):
        if i == 0:
            ctl = 0x88 | len(chunk)
        elif i == len(chunks) - 1:
            ctl = 0x48 | len(chunk)
        else:
            ctl = 0x08 | (i & 0x07)
        frames.append(bytes([ctl]) + chunk)
    return frames


class D2Assembler:
    """Re-assemble D2 frames from one module into a message."""

    def __init__(self, module: int):
        self.module = module
        self.buf: bytearray | None = None

    def feed(self, data: bytes) -> bytes | None:
        if not data:
            return None
        ctl = data[0]
        first, last = bool(ctl & 0x80), bool(ctl & 0x40)
        if first:
            n = ctl & 0x07
            chunk = data[1:1 + n]
            if not chunk or chunk[0] != self.module:
                return None
            self.buf = bytearray(chunk)
        elif self.buf is None:
            return None
        elif last:
            self.buf.extend(data[1:1 + (ctl & 0x07)])
        else:
            self.buf.extend(data[1:8])
        if last:
            msg, self.buf = bytes(self.buf), None
            return msg
        return None


class D2Client:
    def __init__(self, transport: Transport, module: int, request_id: int = 0x000FFFFE,
                 rx_filter: tuple[int, int] | None = None, timeout: float = 1.0):
        self.t = transport
        self.module = module
        self.request_id = request_id
        self.rx_filter = rx_filter
        self.timeout = timeout

    def request(self, payload: bytes, timeout: float | None = None) -> bytes:
        """Send ``payload`` (service + data) and return the response without
        the module byte, e.g. ``b"\\xF9\\xF0..."``."""
        timeout = timeout or self.timeout
        if self.rx_filter:
            self.t.set_rx_filter(self.rx_filter[0], self.rx_filter[1], extended=True)
        else:
            self.t.set_rx_filter(None)
        self.t.flush()
        for f in encode_request(self.module, payload):
            self.t.send(CanFrame(self.request_id, f.ljust(8, b"\x00"), True))
        asm = D2Assembler(self.module)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            fr = self.t.recv(deadline - time.monotonic())
            if fr is None:
                break
            if fr.arb_id == self.request_id:
                continue
            msg = asm.feed(fr.data)
            if msg is None:
                continue
            resp = msg[1:]
            if resp[:1] == b"\x7F" and len(resp) >= 3:
                if resp[2] == 0x78:
                    deadline = time.monotonic() + 5.0
                    continue
                raise NegativeResponse(resp[1], resp[2])
            if resp and resp[0] == (payload[0] | 0x40):
                return resp
        raise NoResponse(f"No D2 response from module 0x{self.module:02X}")

    def ping(self, service: bytes) -> bool:
        try:
            self.request(service, timeout=0.3)
            return True
        except (NoResponse, NegativeResponse, TransportError):
            return False
