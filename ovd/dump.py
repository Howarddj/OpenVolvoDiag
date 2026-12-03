"""Offline analysis of a memory dump you made from a module you physically have.

This works on YOUR module, on the bench, off the car — the one place proof of
ownership is real and can't be spoofed over a bus. It does not talk to a car and
does not do anything over OBD.

What it does: inventory a dump, map its entropy, pull printable strings, find the
VIN and other anchors, and surface *candidate* secret regions (short byte runs
stored redundantly, which is how PIN/security data is often kept). What it does
NOT do: hand you the PIN. The exact offset and encoding differ by platform and
chip and are not baked in — this helps you *locate* it; you confirm it against
your own car and record it in a profile.

CLI:
    python -m ovd.dump info      dump.bin
    python -m ovd.dump strings   dump.bin --min 5
    python -m ovd.dump find      dump.bin --vin
    python -m ovd.dump find      dump.bin --hex "31 34 33"
    python -m ovd.dump entropy   dump.bin --block 256
    python -m ovd.dump candidates dump.bin --len 4 --window 128
    python -m ovd.dump carve     dump.bin --profile p2-cem-example
"""
from __future__ import annotations

import argparse
import hashlib
import math
import re
from pathlib import Path

import yaml

DATA = Path(__file__).parent / "data"
VIN_RE = re.compile(rb"Y[VABCD][0-9A-HJ-NPR-Z]{15}")  # Volvo WMIs start YV/ YA.. ; no I,O,Q


# --------------------------------------------------------------------- loading
def load(path: str) -> bytes:
    data = Path(path).read_bytes()
    if not data:
        raise ValueError("Dump is empty")
    return data


# -------------------------------------------------------------------- analysis
def shannon(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def info(data: bytes) -> dict:
    uniform = {b for b in (0x00, 0xFF)}
    blank = sum(1 for b in data if b in uniform)
    return {
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy": round(shannon(data), 3),
        "blank_pct": round(100 * blank / len(data), 1),
    }


def entropy_map(data: bytes, block: int = 256) -> list[tuple[int, float]]:
    return [(off, round(shannon(data[off:off + block]), 2))
            for off in range(0, len(data), block)]


def strings(data: bytes, min_len: int = 4) -> list[tuple[int, str]]:
    out, start, cur = [], None, bytearray()
    for i, b in enumerate(data):
        if 32 <= b < 127:
            if start is None:
                start = i
            cur.append(b)
        else:
            if start is not None and len(cur) >= min_len:
                out.append((start, cur.decode("ascii")))
            start, cur = None, bytearray()
    if start is not None and len(cur) >= min_len:
        out.append((start, cur.decode("ascii")))
    return out


def find_hex(data: bytes, pattern: str) -> list[int]:
    needle = bytes.fromhex(pattern.replace(" ", ""))
    out, i = [], data.find(needle)
    while i != -1:
        out.append(i)
        i = data.find(needle, i + 1)
    return out


def find_vin(data: bytes) -> list[tuple[int, str]]:
    return [(m.start(), m.group().decode("ascii")) for m in VIN_RE.finditer(data)]


def candidates(data: bytes, length: int = 4, window: int = 128,
               max_hits: int = 40) -> list[dict]:
    """Find short byte runs that repeat within ``window`` bytes — the shape of
    redundantly-stored secrets. Skips flat runs of one byte (padding)."""
    seen: dict[bytes, list[int]] = {}
    for off in range(0, len(data) - length + 1):
        chunk = data[off:off + length]
        if len(set(chunk)) == 1:      # 00000000 / FFFFFFFF etc.
            continue
        if sum(1 for b in chunk if b in (0x00, 0xFF)) * 2 >= length:
            continue                  # padding-dominated window straddling real data
        seen.setdefault(chunk, []).append(off)
    out = []
    for chunk, offs in seen.items():
        for a, b in zip(offs, offs[1:]):
            if 0 < b - a <= window:
                out.append({"value": chunk.hex(" ").upper(), "offsets": [a, b],
                            "gap": b - a})
    out.sort(key=lambda d: d["gap"])
    return out[:max_hits]


# ----------------------------------------------------------- profile-based carve
def load_profiles(data_dir: Path | None = None) -> dict:
    for d in filter(None, (data_dir, DATA)):
        p = Path(d) / "dump_profiles.yaml"
        if p.exists():
            return {pr["id"]: pr for pr in (yaml.safe_load(p.read_text()) or {}).get("profiles", [])}
    return {}


def _decode(raw: bytes, encoding: str) -> str:
    if encoding == "ascii":
        return raw.decode("ascii", "replace")
    if encoding == "bcd":
        return "".join(f"{b >> 4}{b & 0xF}" for b in raw)
    return raw.hex(" ").upper()


def carve(data: bytes, profile: dict) -> dict:
    pin = profile.get("pin", {})
    length = int(pin.get("length", 4))
    enc = pin.get("encoding", "raw")
    offset = pin.get("offset")
    result = {"profile": profile.get("id"), "title": profile.get("title"),
              "note": profile.get("note", ""), "verified": profile.get("verified", False)}
    if offset is None:
        result["pin"] = None
        result["message"] = ("No offset set in this profile — it's a template. Use "
                             "'candidates' and 'find --vin' to locate the PIN, then put its "
                             "offset/length/encoding in dump_profiles.yaml and carve again.")
        return result
    offset = int(offset)
    copies = int(pin.get("copies", 1))
    stride = int(pin.get("stride", length)) if pin.get("stride") is not None else length
    reads = [data[offset + i * stride: offset + i * stride + length] for i in range(copies)]
    result["copies_raw"] = [r.hex(" ").upper() for r in reads]
    result["consistent"] = len(set(reads)) == 1
    result["pin"] = _decode(reads[0], enc) if reads and reads[0] else None
    if not result["consistent"]:
        result["message"] = ("Redundant copies disagree — wrong offset/stride, or this isn't "
                             "the PIN. Don't trust this value.")
    return result


# ----------------------------------------------------------------------- CLI
def _p(off: int) -> str:
    return f"0x{off:06X}"


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="ovd.dump", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("info", "strings", "find", "entropy", "candidates", "carve"):
        s = sub.add_parser(name)
        s.add_argument("file")
        if name == "strings":
            s.add_argument("--min", type=int, default=4)
        if name == "find":
            s.add_argument("--vin", action="store_true")
            s.add_argument("--hex")
        if name == "entropy":
            s.add_argument("--block", type=int, default=256)
        if name == "candidates":
            s.add_argument("--len", type=int, default=4, dest="length")
            s.add_argument("--window", type=int, default=128)
        if name == "carve":
            s.add_argument("--profile", required=True)
            s.add_argument("--data-dir")
    a = ap.parse_args(argv)
    data = load(a.file)

    if a.cmd == "info":
        for k, v in info(data).items():
            print(f"{k:10} {v}")
    elif a.cmd == "strings":
        for off, s in strings(data, a.min):
            print(f"{_p(off)}  {s}")
    elif a.cmd == "find":
        if a.vin:
            hits = find_vin(data)
            print("No VIN found." if not hits else
                  "\n".join(f"{_p(o)}  {v}" for o, v in hits))
        if a.hex:
            hits = find_hex(data, a.hex)
            print(f"{len(hits)} hit(s): " + ", ".join(_p(o) for o in hits) if hits else "No match.")
    elif a.cmd == "entropy":
        for off, e in entropy_map(data, a.block):
            bar = "#" * int(e / 8 * 32)
            print(f"{_p(off)}  {e:4.2f}  {bar}")
    elif a.cmd == "candidates":
        rows = candidates(data, a.length, a.window)
        if not rows:
            print("No repeated short runs found — try a larger --window or different --len.")
        for r in rows:
            print(f"{r['value']}   at {_p(r['offsets'][0])} & {_p(r['offsets'][1])}  (gap {r['gap']})")
        print("\nThese are candidates only. Cross-check against your car before trusting any value.")
    elif a.cmd == "carve":
        profs = load_profiles(Path(a.data_dir) if a.data_dir else None)
        if a.profile not in profs:
            ap.error(f"Unknown profile {a.profile!r}. Known: {', '.join(profs) or '(none)'}")
        res = carve(data, profs[a.profile])
        for k, v in res.items():
            print(f"{k:12} {v}")


if __name__ == "__main__":
    main()
