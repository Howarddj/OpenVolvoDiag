"""UDS (ISO 14229) client - used by P3 (2008-2018) Volvo modules and for OBD-II."""
from __future__ import annotations

import time

from ..isotp import IsoTp
from ..transport.base import Transport, TransportError

NRC_NAMES = {
    0x10: "generalReject", 0x11: "serviceNotSupported", 0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLength", 0x14: "responseTooLong", 0x21: "busyRepeatRequest",
    0x22: "conditionsNotCorrect", 0x24: "requestSequenceError", 0x31: "requestOutOfRange",
    0x33: "securityAccessDenied", 0x35: "invalidKey", 0x36: "exceedNumberOfAttempts",
    0x37: "requiredTimeDelayNotExpired", 0x72: "generalProgrammingFailure",
    0x78: "responsePending", 0x7E: "subFunctionNotSupportedInActiveSession",
    0x7F: "serviceNotSupportedInActiveSession",
}

# Standard ISO 14229 identification DIDs
IDENT_DIDS = {
    0xF187: "Spare part number",
    0xF188: "ECU software number",
    0xF18A: "Supplier",
    0xF18C: "Serial number",
    0xF190: "VIN",
    0xF191: "Hardware number",
    0xF197: "System name",
}


class NegativeResponse(Exception):
    def __init__(self, service: int, code: int):
        self.service, self.code = service, code
        super().__init__(f"Service 0x{service:02X} rejected: 0x{code:02X} "
                         f"{NRC_NAMES.get(code, 'unknown')}")


class NoResponse(TransportError):
    pass


class UdsClient:
    def __init__(self, transport: Transport, tx_id: int, rx_id: int, extended: bool = False,
                 timeout: float = 1.0):
        self.tp = IsoTp(transport, tx_id, rx_id, extended)
        self.transport = transport
        self.timeout = timeout

    def request(self, payload: bytes, timeout: float | None = None) -> bytes:
        timeout = timeout or self.timeout
        self.transport.set_rx_filter(self.tp.rx_id, extended=self.tp.extended)
        self.transport.flush()
        self.tp.send(payload)
        deadline = time.monotonic() + 10.0  # absolute cap incl. responsePending
        while True:
            resp = self.tp.recv(timeout)
            if resp is None:
                raise NoResponse(f"No response from 0x{self.tp.tx_id:X}")
            if resp[0] == 0x7F and len(resp) >= 3 and resp[1] == payload[0]:
                if resp[2] == 0x78 and time.monotonic() < deadline:
                    timeout = 5.0
                    continue
                raise NegativeResponse(resp[1], resp[2])
            if resp[0] == payload[0] + 0x40:
                return resp
            # unrelated frame (e.g. a late answer) - keep listening

    # ---------------------------------------------------------------- helpers
    def tester_present(self) -> bool:
        try:
            self.request(b"\x3E\x00", timeout=0.15)
            return True
        except (NoResponse, NegativeResponse):
            return False
        except TransportError:
            return False

    def session(self, kind: int = 0x03) -> bytes:
        return self.request(bytes([0x10, kind]))

    def read_did(self, did: int) -> bytes:
        resp = self.request(bytes([0x22, did >> 8, did & 0xFF]))
        return resp[3:]

    def read_identification(self) -> dict[str, str]:
        out = {}
        for did, label in IDENT_DIDS.items():
            try:
                raw = self.read_did(did)
            except (NegativeResponse, NoResponse):
                continue
            out[label] = _to_text(raw)
        return out

    def read_dtcs(self, status_mask: int = 0xFF) -> list[dict]:
        resp = self.request(bytes([0x19, 0x02, status_mask]))
        body = resp[3:]
        dtcs = []
        for i in range(0, len(body) - 3, 4):
            b1, b2, ftb, status = body[i:i + 4]
            dtcs.append({
                "code": sae_dtc(b1, b2),
                "failure_type": f"{ftb:02X}",
                "raw": f"{b1:02X}{b2:02X}{ftb:02X}",
                "status": status,
                "active": bool(status & 0x01),
                "confirmed": bool(status & 0x08),
                "mil": bool(status & 0x80),
            })
        return dtcs

    def clear_dtcs(self) -> None:
        self.request(b"\x14\xFF\xFF\xFF", timeout=3.0)

    def routine(self, routine_id: int, data: bytes = b"", sub: int = 0x01) -> bytes:
        return self.request(bytes([0x31, sub, routine_id >> 8, routine_id & 0xFF]) + data,
                            timeout=3.0)

    # ------------------------------------------------------- programming
    def security_request_seed(self, level: int) -> bytes:
        """SecurityAccess requestSeed (odd sub-function). Returns the seed;
        an all-zero seed means the ECU is already unlocked at this level."""
        resp = self.request(bytes([0x27, level]), timeout=2.0)
        return resp[2:]

    def security_send_key(self, level: int, key: bytes) -> None:
        """SecurityAccess sendKey (even sub-function = requestSeed level + 1)."""
        self.request(bytes([0x27, level + 1]) + key, timeout=2.0)

    def write_did(self, did: int, data: bytes) -> None:
        """WriteDataByIdentifier (0x2E). Needs the right session + security."""
        self.request(bytes([0x2E, did >> 8, did & 0xFF]) + data, timeout=3.0)

    def request_download(self, address: bytes, size: bytes, data_format: int = 0x00) -> int:
        """RequestDownload (0x34). Returns the max block length the ECU accepts
        (the whole 0x36 message incl. the service and sequence bytes)."""
        alfid = (len(size) << 4) | len(address)
        resp = self.request(bytes([0x34, data_format, alfid]) + address + size, timeout=3.0)
        nbytes = resp[1] >> 4
        return int.from_bytes(resp[2:2 + nbytes], "big")

    def transfer_data(self, seq: int, data: bytes) -> bytes:
        return self.request(bytes([0x36, seq & 0xFF]) + data, timeout=5.0)

    def request_transfer_exit(self, data: bytes = b"") -> bytes:
        return self.request(bytes([0x37]) + data, timeout=5.0)

    def ecu_reset(self, kind: int = 0x01) -> None:
        try:
            self.request(bytes([0x11, kind]), timeout=2.0)
        except NoResponse:
            pass  # many ECUs reset without answering


def sae_dtc(b1: int, b2: int) -> str:
    """Format the first two DTC bytes as an SAE J2012 code (P0101, U0100 ...)."""
    letter = "PCBU"[b1 >> 6]
    return f"{letter}{(b1 >> 4) & 0x3}{b1 & 0x0F:X}{b2:02X}"


def _to_text(raw: bytes) -> str:
    stripped = raw.rstrip(b"\x00 \xff")
    if stripped and all(32 <= c < 127 for c in stripped):
        return stripped.decode("ascii")
    return raw.hex(" ").upper()
