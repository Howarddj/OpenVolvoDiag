from .base import HS_CAN, HS_CAN_250, MS_CAN, CanFrame, Transport, TransportError


def make_transport(backend: str, **kw) -> Transport:
    """Create a transport by name: ``elm327``, ``j2534`` or ``simulator``."""
    if backend == "elm327":
        from .elm327 import Elm327Transport
        return Elm327Transport(kw["port"], int(kw.get("baudrate") or 38400))
    if backend == "j2534":
        from .j2534 import J2534Transport
        return J2534Transport(kw["dll"])
    if backend == "simulator":
        from .simulator import SimulatorTransport
        return SimulatorTransport(kw.get("platform", "p3"))
    raise ValueError(f"Unknown backend {backend!r}")


__all__ = ["make_transport", "CanFrame", "Transport", "TransportError", "HS_CAN", "HS_CAN_250", "MS_CAN"]
