"""UDS SecurityAccess (service 0x27) with a pluggable key algorithm.

Volvo's real seed->key computation is proprietary and is NOT included here.
You supply it yourself as a tiny Python plugin, so nothing about your car's
security is baked into this tool. The secret (PIN/CSC) is passed in at unlock
time and is never written to disk or logged by this code.

A key plugin is any .py file exposing:

    def compute_key(level: int, seed: bytes, secret: bytes) -> bytes:
        # level  = the requestSeed sub-function used (e.g. 1, 3, 5)
        # seed   = the bytes the ECU returned
        # secret = whatever you typed in the "secret / PIN" box (may be empty)
        return ...

Point the app at it (provider "script", path to the file). Keep it out of the
repo. This is the one piece you must obtain/author yourself.
"""
from __future__ import annotations

import runpy
from abc import ABC, abstractmethod

from .uds import NegativeResponse, UdsClient


class SecurityError(Exception):
    pass


class KeyProvider(ABC):
    name = "base"

    @abstractmethod
    def compute_key(self, level: int, seed: bytes, secret: bytes) -> bytes: ...


class ScriptKeyProvider(KeyProvider):
    """Loads compute_key() from a user-supplied .py file."""
    name = "script"

    def __init__(self, path: str):
        self.path = path
        ns = runpy.run_path(path)
        fn = ns.get("compute_key")
        if not callable(fn):
            raise SecurityError(f"{path} must define compute_key(level, seed, secret)")
        self._fn = fn

    def compute_key(self, level: int, seed: bytes, secret: bytes) -> bytes:
        key = self._fn(level, seed, secret)
        if not isinstance(key, (bytes, bytearray)):
            raise SecurityError("compute_key must return bytes")
        return bytes(key)


class ConstantKeyProvider(KeyProvider):
    """Sends a fixed key (some modules/levels have no challenge). The 'secret'
    is used directly as the key."""
    name = "constant"

    def compute_key(self, level: int, seed: bytes, secret: bytes) -> bytes:
        return secret


def make_key_provider(spec: dict) -> KeyProvider:
    kind = (spec or {}).get("provider", "constant")
    if kind == "script":
        return ScriptKeyProvider(spec["script_path"])
    if kind == "constant":
        return ConstantKeyProvider()
    if kind == "sim":  # matches the built-in simulator, for trying the flow out
        from ..transport.simulator import SimKeyProvider
        return SimKeyProvider()
    raise SecurityError(f"Unknown key provider {kind!r}")


def unlock(client: UdsClient, level: int, secret: bytes, provider: KeyProvider) -> dict:
    """Run the full requestSeed/sendKey handshake. Returns a small report.
    ``secret`` is only held for the duration of this call."""
    if level % 2 == 0:
        raise SecurityError("Security level must be the odd requestSeed sub-function (1, 3, ...)")
    seed = client.security_request_seed(level)
    if not any(seed):
        return {"already_unlocked": True, "level": level, "seed": seed.hex(" ").upper()}
    key = provider.compute_key(level, seed, secret)
    try:
        client.security_send_key(level, key)
    except NegativeResponse as e:
        if e.code in (0x35, 0x36):  # invalidKey / exceededAttempts
            raise SecurityError(
                f"ECU rejected the key ({e}). Check the PIN/CSC and the algorithm in your "
                f"key plugin. Repeated wrong keys can trigger a lock-out delay (NRC 0x37).")
        raise
    return {"already_unlocked": False, "level": level, "seed": seed.hex(" ").upper(),
            "key": key.hex(" ").upper()}
