"""SAE J2534 PassThru backend (Volvo DiCE and clones, other PassThru VCIs).

J2534 drivers are Windows DLLs, so this backend works on Windows (64-bit
Python needs a 64-bit driver DLL; most DiCE drivers are 32-bit, so use a
32-bit Python there). On Linux, use the ELM327 backend instead.

We open the channel in raw CAN mode and run ISO-TP / D2 framing in Python,
so both P2 and P3 cars work through the same code path.
"""
from __future__ import annotations

import ctypes
import sys
import time

from .base import HS_CAN, HS_CAN_250, MS_CAN, CanFrame, Transport, TransportError

# Protocol IDs
CAN = 0x05
CAN_PS = 0x8004          # J2534-2 pin-switched CAN (used for MS-CAN on DiCE)
# Connect / Tx flags
CAN_29BIT_ID = 0x00000100
CAN_ID_BOTH = 0x00000800
# Filter types
PASS_FILTER = 0x01
# IOCTL ids
SET_CONFIG = 0x02
CLEAR_RX_BUFFER = 0x08
# Config parameter ids
DATA_RATE = 0x01
J1962_PINS = 0x8001

STATUS_NOERROR = 0x00
ERR_BUFFER_EMPTY = 0x10
ERR_TIMEOUT = 0x09

_BUS_RATE = {HS_CAN: 500000, HS_CAN_250: 250000, MS_CAN: 125000}


class PASSTHRU_MSG(ctypes.Structure):
    _fields_ = [
        ("ProtocolID", ctypes.c_ulong),
        ("RxStatus", ctypes.c_ulong),
        ("TxFlags", ctypes.c_ulong),
        ("Timestamp", ctypes.c_ulong),
        ("DataSize", ctypes.c_ulong),
        ("ExtraDataIndex", ctypes.c_ulong),
        ("Data", ctypes.c_ubyte * 4128),
    ]


class SCONFIG(ctypes.Structure):
    _fields_ = [("Parameter", ctypes.c_ulong), ("Value", ctypes.c_ulong)]


class SCONFIG_LIST(ctypes.Structure):
    _fields_ = [("NumOfParams", ctypes.c_ulong), ("ConfigPtr", ctypes.POINTER(SCONFIG))]


def list_devices() -> list[dict]:
    """Enumerate J2534 drivers registered in the Windows registry."""
    if sys.platform != "win32":
        return []
    import winreg  # type: ignore

    out = []
    for root in (r"SOFTWARE\PassThruSupport.04.04", r"SOFTWARE\WOW6432Node\PassThruSupport.04.04"):
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root)
        except OSError:
            continue
        i = 0
        while True:
            try:
                sub = winreg.EnumKey(key, i)
            except OSError:
                break
            i += 1
            try:
                k = winreg.OpenKey(key, sub)
                dll = winreg.QueryValueEx(k, "FunctionLibrary")[0]
                name = winreg.QueryValueEx(k, "Name")[0]
                out.append({"name": name, "dll": dll})
            except OSError:
                pass
    return out


class J2534Transport(Transport):
    name = "j2534"

    def __init__(self, dll_path: str):
        self.dll_path = dll_path
        self._dll = None
        self._dev = ctypes.c_ulong(0)
        self._chan = ctypes.c_ulong(0)
        self._proto = CAN
        self._extended = False
        self._filter_ids: list[ctypes.c_ulong] = []

    def _check(self, ret: int, what: str) -> None:
        if ret != STATUS_NOERROR:
            msg = ctypes.create_string_buffer(256)
            try:
                self._dll.PassThruGetLastError(msg)
                detail = msg.value.decode(errors="replace")
            except Exception:  # pragma: no cover
                detail = ""
            raise TransportError(f"{what} failed (0x{ret:02X}) {detail}")

    def open(self, bus: str = HS_CAN, extended: bool = False) -> None:
        if sys.platform != "win32":
            raise TransportError("J2534 drivers are Windows-only; use an ELM327/OBDLink on Linux")
        if self._dll is None:
            self._dll = ctypes.WinDLL(self.dll_path)  # type: ignore[attr-defined]
            self._check(self._dll.PassThruOpen(None, ctypes.byref(self._dev)), "PassThruOpen")
        else:
            self._dll.PassThruDisconnect(self._chan)
        self._extended = extended
        self._proto = CAN_PS if bus == MS_CAN else CAN
        flags = CAN_ID_BOTH
        self._check(self._dll.PassThruConnect(self._dev, self._proto, flags, _BUS_RATE[bus],
                                              ctypes.byref(self._chan)), "PassThruConnect")
        if bus == MS_CAN:
            # Route to OBD pins 3 and 11 (Volvo MS-CAN)
            self._set_config({J1962_PINS: 0x030B, DATA_RATE: 125000})
        self.set_rx_filter(None)

    def _set_config(self, params: dict[int, int]) -> None:
        arr = (SCONFIG * len(params))(*[SCONFIG(k, v) for k, v in params.items()])
        lst = SCONFIG_LIST(len(params), arr)
        self._check(self._dll.PassThruIoctl(self._chan, SET_CONFIG, ctypes.byref(lst), None),
                    "SET_CONFIG")

    def close(self) -> None:
        if self._dll is not None:
            try:
                self._dll.PassThruDisconnect(self._chan)
                self._dll.PassThruClose(self._dev)
            finally:
                self._dll = None

    @property
    def description(self) -> str:
        return f"J2534 {self.dll_path}"

    def _msg(self, arb_id: int, data: bytes, extended: bool) -> PASSTHRU_MSG:
        m = PASSTHRU_MSG()
        m.ProtocolID = self._proto
        m.TxFlags = CAN_29BIT_ID if extended else 0
        payload = arb_id.to_bytes(4, "big") + data
        m.DataSize = len(payload)
        for i, b in enumerate(payload):
            m.Data[i] = b
        return m

    def set_rx_filter(self, arb_id, mask=None, extended=False) -> None:
        for fid in self._filter_ids:
            self._dll.PassThruStopMsgFilter(self._chan, fid)
        self._filter_ids.clear()
        if arb_id is None:
            arb_id, mask = 0, 0  # pass everything
        elif mask is None:
            mask = 0x1FFFFFFF if extended else 0x7FF
        m = self._msg(mask, b"", extended)
        p = self._msg(arb_id, b"", extended)
        fid = ctypes.c_ulong(0)
        self._check(self._dll.PassThruStartMsgFilter(self._chan, PASS_FILTER, ctypes.byref(m),
                                                     ctypes.byref(p), None, ctypes.byref(fid)),
                    "StartMsgFilter")
        self._filter_ids.append(fid)

    def send(self, frame: CanFrame) -> None:
        m = self._msg(frame.arb_id, frame.data.ljust(8, b"\x00"), frame.extended)
        n = ctypes.c_ulong(1)
        self._check(self._dll.PassThruWriteMsgs(self._chan, ctypes.byref(m), ctypes.byref(n), 100),
                    "WriteMsgs")

    def recv(self, timeout: float) -> CanFrame | None:
        deadline = time.monotonic() + timeout
        while True:
            m = PASSTHRU_MSG()
            n = ctypes.c_ulong(1)
            ret = self._dll.PassThruReadMsgs(self._chan, ctypes.byref(m), ctypes.byref(n),
                                             int(max(timeout, 0) * 1000))
            if ret not in (STATUS_NOERROR, ERR_BUFFER_EMPTY, ERR_TIMEOUT):
                self._check(ret, "ReadMsgs")
            if n.value == 1 and m.DataSize >= 4 and not (m.RxStatus & 0x01):  # skip TX echo
                raw = bytes(m.Data[: m.DataSize])
                return CanFrame(int.from_bytes(raw[:4], "big"), raw[4:],
                                bool(m.RxStatus & CAN_29BIT_ID), time.monotonic())
            if time.monotonic() >= deadline:
                return None

    def flush(self) -> None:
        if self._dll is not None:
            self._dll.PassThruIoctl(self._chan, CLEAR_RX_BUFFER, None, None)
