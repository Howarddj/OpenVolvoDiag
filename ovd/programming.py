"""On-car programming: configuration writes (module replacement) and ECU
flashing. Standard ISO 14229 sequences; everything car-specific (addresses,
routine IDs, the firmware image, the security algorithm) is supplied by you.

Safety model
------------
* Everything defaults to **dry run**: the steps are planned and returned, but
  nothing is sent to the car until you pass ``dry_run=False``.
* A live run needs the security unlock to have already succeeded.
* Config writes read the current value first and hand back a before/after so
  you can see exactly what will change.
* Flashing refuses to start without an erase step and a post-flash
  checksum/verify routine, unless you explicitly opt out.

None of this can undo a half-written flash. A wrong image, address or sequence
for your specific module can brick it. Have a known-good backup and a stable
power supply (a charger, not just the battery) before a live flash.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from .protocols.security import KeyProvider, unlock
from .protocols.uds import NegativeResponse, UdsClient


@dataclass
class FlashJob:
    module: str
    file: str                       # path to the raw binary to write
    memory_address: int = 0
    size_bytes: int | None = None   # defaults to the file size
    address_len: int = 4
    size_len: int = 4
    data_format: int = 0x00
    block_size: int | None = None   # payload bytes per TransferData; None = ask the ECU
    security_level: int = 1
    erase_routine: int | None = None
    checksum_routine: int | None = None
    checksum_data: str = ""         # hex appended to the checksum routine call
    reset_after: int = 0x01

    @staticmethod
    def from_dict(d: dict) -> "FlashJob":
        known = set(FlashJob.__dataclass_fields__)
        return FlashJob(**{k: v for k, v in d.items() if k in known})


def _hx(n: int, length: int) -> bytes:
    return n.to_bytes(length, "big")


class ProgrammingSession:
    """Wraps a UDS client for a single module through a programming flow."""

    def __init__(self, client: UdsClient, module_name: str):
        self.c = client
        self.module = module_name
        self.unlocked_level: int | None = None

    # --------------------------------------------------------------- session
    def enter_programming_session(self) -> None:
        self.c.session(0x02)       # programmingSession
        self.unlocked_level = None

    def enter_extended_session(self) -> None:
        self.c.session(0x03)       # extendedDiagnosticSession (enough for config)
        self.unlocked_level = None

    def unlock(self, level: int, secret: bytes, provider: KeyProvider) -> dict:
        rep = unlock(self.c, level, secret, provider)
        self.unlocked_level = level
        return rep

    def _require_unlock(self) -> None:
        if self.unlocked_level is None:
            raise PermissionError("Security access has not been unlocked for this module")

    # --------------------------------------------------- config (module swap)
    def read_config(self, did: int) -> bytes:
        return self.c.read_did(did)

    def plan_config_write(self, did: int, data: bytes) -> dict:
        try:
            before = self.read_config(did).hex(" ").upper()
        except (NegativeResponse, Exception) as e:  # noqa - report, don't fail planning
            before = f"(could not read: {e})"
        return {"module": self.module, "did": f"0x{did:04X}",
                "before": before, "after": data.hex(" ").upper()}

    def write_config(self, did: int, data: bytes, dry_run: bool = True) -> dict:
        plan = self.plan_config_write(did, data)
        plan["dry_run"] = dry_run
        if dry_run:
            plan["note"] = "Dry run - nothing sent. Pass dry_run=false to write."
            return plan
        self._require_unlock()
        self.c.write_did(did, data)
        time.sleep(0.05)
        try:
            plan["readback"] = self.read_config(did).hex(" ").upper()
        except Exception as e:  # noqa
            plan["readback"] = f"(read-back failed: {e})"
        plan["written"] = True
        return plan

    # ------------------------------------------------------------- flashing
    def plan_flash(self, job: FlashJob) -> dict:
        data = Path(job.file).read_bytes()
        size = job.size_bytes if job.size_bytes is not None else len(data)
        steps = ["Enter programming session (10 02)",
                 f"Security access level {job.security_level}"]
        if job.erase_routine is not None:
            steps.append(f"Erase routine 0x{job.erase_routine:04X} (31 01 ...)")
        steps.append(f"RequestDownload @0x{job.memory_address:0{job.address_len*2}X} "
                     f"size {size} (34)")
        steps.append("TransferData blocks (36 ...)")
        steps.append("RequestTransferExit (37)")
        if job.checksum_routine is not None:
            steps.append(f"Checksum/verify routine 0x{job.checksum_routine:04X} (31 01 ...)")
        steps.append(f"ECU reset (11 {job.reset_after:02X})")
        return {"module": job.module, "file": job.file, "file_size": len(data),
                "write_size": size, "steps": steps}

    def flash(self, job: FlashJob, dry_run: bool = True, allow_no_verify: bool = False,
              progress=None) -> dict:
        def say(m):
            if progress:
                progress(m)
        plan = self.plan_flash(job)
        plan["dry_run"] = dry_run
        if not allow_no_verify and (job.erase_routine is None or job.checksum_routine is None):
            raise ValueError("Flash job has no erase and/or checksum routine. Set them, or pass "
                             "allow_no_verify=true to proceed without (not recommended).")
        if dry_run:
            plan["note"] = "Dry run - the file was read and the plan built, but nothing was sent."
            return plan
        self._require_unlock()
        data = Path(job.file).read_bytes()[: (job.size_bytes or None)]
        size = len(data)

        if job.erase_routine is not None:
            say("Erasing")
            self.c.routine(job.erase_routine,
                           _hx(job.memory_address, job.address_len) + _hx(size, job.size_len))

        say("RequestDownload")
        max_block = self.c.request_download(_hx(job.memory_address, job.address_len),
                                            _hx(size, job.size_len), job.data_format)
        payload = job.block_size or max(1, max_block - 2)
        seq = 1
        for pos in range(0, size, payload):
            chunk = data[pos:pos + payload]
            self.c.transfer_data(seq, chunk)
            seq = (seq + 1) & 0xFF
            if progress and (pos // payload) % 8 == 0:
                say(f"Writing {pos + len(chunk)}/{size} bytes")
        say("TransferExit")
        self.c.request_transfer_exit()

        if job.checksum_routine is not None:
            say("Verifying")
            extra = bytes.fromhex(job.checksum_data) if job.checksum_data else \
                _hx(job.memory_address, job.address_len) + _hx(size, job.size_len)
            plan["verify"] = self.c.routine(job.checksum_routine, extra).hex(" ").upper()
        say("Resetting")
        self.c.ecu_reset(job.reset_after)
        plan["written_bytes"] = size
        plan["blocks"] = seq - 1
        return plan
