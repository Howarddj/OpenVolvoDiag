"""Key plugin template for OpenVolvoDiag security access.

Copy this somewhere OUTSIDE the repo, fill in compute_key(), and point the
Program tab at it (Key plugin = "Script plugin", path = this file).

This is the one piece OpenVolvoDiag deliberately does not ship: the seed->key
algorithm your module uses. You provide it yourself, from your own research or
from the car's PIN/CSC. Nothing here is Volvo code.

The ECU gives you a `seed` after a requestSeed (0x27, odd sub-function). You
return the `key` it expects for the matching sendKey. `secret` is whatever you
typed in the "Secret / PIN" box (bytes), e.g. the car's PIN/CSC - or empty if
your algorithm doesn't need one.
"""


def compute_key(level: int, seed: bytes, secret: bytes) -> bytes:
    # --- replace everything below with the real algorithm for your module ---
    #
    # Example shapes people encounter (NONE are Volvo's real algorithm):
    #
    #   # simple additive, 4-byte seed/key, PIN as the addend:
    #   return bytes((b + secret[i % len(secret)]) & 0xFF for i, b in enumerate(seed))
    #
    #   # fixed transform of a 32-bit seed:
    #   s = int.from_bytes(seed, "big")
    #   k = ((s ^ 0xDEADBEEF) + 0x1000) & 0xFFFFFFFF
    #   return k.to_bytes(4, "big")
    #
    raise NotImplementedError(
        "Fill in compute_key() with the algorithm for your module before using live.")
