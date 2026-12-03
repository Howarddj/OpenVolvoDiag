"""Common CAN transport interface.

Every backend (ELM327, J2534, simulator) exposes raw CAN frames. Higher
layers (ISO-TP, Volvo D2 framing) are implemented once in Python on top of
this, so all backends behave the same way.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field


class TransportError(Exception):
    """Raised when the adapter misbehaves or the link drops."""


@dataclass
class CanFrame:
    arb_id: int
    data: bytes
    extended: bool = False
    timestamp: float = field(default=0.0, compare=False)

    def __str__(self) -> str:  # pragma: no cover - debug helper
        fmt = "{:08X}" if self.extended else "{:03X}"
        return f"{fmt.format(self.arb_id)} [{len(self.data)}] {self.data.hex(' ').upper()}"


# Bus names used across the code base.
HS_CAN = "hs"   # 500 kbit/s, OBD pins 6/14
HS_CAN_250 = "hs250"  # 250 kbit/s HS-CAN on early (MY1999-2004) P2 cars
MS_CAN = "ms"   # 125 kbit/s, OBD pins 3/11 (Volvo comfort bus)


class Transport(ABC):
    """Raw CAN transport."""

    name = "base"

    @abstractmethod
    def open(self, bus: str = HS_CAN, extended: bool = False) -> None:
        """Connect to the given bus. ``extended`` selects 29-bit addressing."""

    @abstractmethod
    def close(self) -> None: ...

    @abstractmethod
    def send(self, frame: CanFrame) -> None: ...

    @abstractmethod
    def recv(self, timeout: float) -> CanFrame | None:
        """Return the next received frame or ``None`` on timeout."""

    def set_rx_filter(self, arb_id: int | None, mask: int | None = None,
                      extended: bool = False) -> None:
        """Hint the adapter to only pass matching frames (optional)."""

    def flush(self) -> None:
        """Drop any buffered received frames."""
        while self.recv(0) is not None:
            pass

    @property
    def description(self) -> str:
        return self.name
