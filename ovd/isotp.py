"""ISO 15765-2 (ISO-TP) segmentation on top of a raw CAN transport."""
from __future__ import annotations

import time

from .transport.base import CanFrame, Transport, TransportError


class IsoTpError(TransportError):
    pass


class IsoTp:
    def __init__(self, transport: Transport, tx_id: int, rx_id: int, extended: bool = False,
                 pad: int = 0x00):
        self.t = transport
        self.tx_id = tx_id
        self.rx_id = rx_id
        self.extended = extended
        self.pad = pad

    def _frame(self, data: bytes) -> CanFrame:
        return CanFrame(self.tx_id, data.ljust(8, bytes([self.pad])), self.extended)

    def _recv_own(self, timeout: float) -> CanFrame | None:
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            f = self.t.recv(max(left, 0))
            if f is None:
                return None
            if f.arb_id == self.rx_id and f.data:
                return f
            if left <= 0:
                return None

    # ---------------------------------------------------------------- sending
    def send(self, payload: bytes, timeout: float = 1.0) -> None:
        if len(payload) <= 7:
            self.t.send(self._frame(bytes([len(payload)]) + payload))
            return
        if len(payload) > 4095:
            raise IsoTpError("Payload too large for ISO-TP")
        self.t.send(self._frame(bytes([0x10 | (len(payload) >> 8), len(payload) & 0xFF]) + payload[:6]))
        pos, seq = 6, 1
        while pos < len(payload):
            fc = self._recv_own(timeout)
            if fc is None or fc.data[0] >> 4 != 3:
                raise IsoTpError("No flow control from ECU")
            status, bs, st = fc.data[0] & 0x0F, fc.data[1], fc.data[2]
            if status == 1:  # wait
                continue
            if status == 2:
                raise IsoTpError("ECU reported overflow")
            gap = st / 1000 if st <= 0x7F else 0.0001
            sent = 0
            while pos < len(payload) and (bs == 0 or sent < bs):
                self.t.send(self._frame(bytes([0x20 | (seq & 0x0F)]) + payload[pos:pos + 7]))
                pos += 7
                seq += 1
                sent += 1
                if gap:
                    time.sleep(gap)

    # -------------------------------------------------------------- receiving
    def recv(self, timeout: float = 1.0) -> bytes | None:
        f = self._recv_own(timeout)
        if f is None:
            return None
        pci = f.data[0] >> 4
        if pci == 0:
            n = f.data[0] & 0x0F
            return bytes(f.data[1:1 + n])
        if pci != 1:
            raise IsoTpError(f"Unexpected ISO-TP frame {f.data.hex()}")
        total = ((f.data[0] & 0x0F) << 8) | f.data[1]
        buf = bytearray(f.data[2:8])
        # Flow control: continue to send, no block limit, no separation time
        self.t.send(self._frame(bytes([0x30, 0x00, 0x00])))
        expected = 1
        while len(buf) < total:
            cf = self._recv_own(timeout)
            if cf is None:
                raise IsoTpError("Timed out waiting for consecutive frame")
            if cf.data[0] >> 4 != 2:
                continue
            if cf.data[0] & 0x0F != expected & 0x0F:
                raise IsoTpError("ISO-TP sequence error")
            buf.extend(cf.data[1:8])
            expected += 1
        return bytes(buf[:total])
