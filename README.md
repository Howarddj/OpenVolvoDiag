# OpenVolvoDiag

Open-source diagnostics for Volvo **P1** (2004–2013), **P2** (1999–2014) and **P3** (2008–2018)
cars, with a local web interface you open in a browser on your laptop or phone.

> P1 (C30 / S40 II / V50 / C70 II): standard OBD-II (live data, VIN, emission-code clearing) works
> now; the Volvo module table in `p1.yaml` is unverified — run a full probe and help confirm it.

> Not affiliated with Volvo Cars or D5T5. No code, data or protocol tables were taken
> from VIDA, VDASH or any other proprietary tool. Everything here comes from public
> standards (ISO 14229 UDS, ISO 15765, SAE J1979/J2012/J2534) and published community
> reverse-engineering.

## Screenshots

Running against the built-in simulator (no car needed):

| Module scan | Fault codes |
|---|---|
| ![Module scan](docs/screenshots/modules.png) | ![Fault codes](docs/screenshots/faultcodes.png) |
| **Live data** | **Programming** |
| ![Live data](docs/screenshots/livedata.png) | ![Programming](docs/screenshots/program.png) |

## What it does

| Feature | P3 (UDS) | P2 (D2) |
|---|---|---|
| Module scan (known table + full address probe) | ✓ | ✓ |
| Module identification (part numbers, serial, VIN) | ✓ | raw |
| Read / clear fault codes per module or all at once | ✓ | ✓ |
| Live data – standard OBD-II PIDs with gauges and trends | ✓ | ✓ (MY2005+ CAN cars) |
| Live data – Volvo-specific values | add DIDs in `p3.yaml` | add params in `p2.yaml` |
| Service functions | framework + clear codes | framework + clear codes |
| Config: read-only DID sweep (e.g. explore CEM data) | ✓ | – |
| Raw request console | ✓ | ✓ |
| **Programming:** security access, config writes (module replacement), ECU flash | ✓ | – |

### Programming (Program tab)

For replacing modules and reflashing, OpenVolvoDiag implements the standard ISO 14229 (UDS)
machinery: security access (`0x27`), configuration writes (`0x2E`), and the download sequence
(`0x34`/`0x36`/`0x37`) with erase and checksum/verify routines. Everything is dry-run and
confirmation-gated.

Two things are **not** baked in, by design, and you supply them:

* **The seed→key security algorithm.** Volvo's is proprietary and isn't in this repo. You provide it
  as a small key plugin — a `.py` file with `compute_key(level, seed, secret)`. See
  `examples/key_plugin_template.py`. Your PIN/CSC goes in the "Secret" box at unlock time and is never
  saved or logged.
* **Firmware images, addresses and routine IDs.** These are specific to your module. Fill them in from
  your own captures/dumps. A wrong image, address or sequence can brick a module.

**Obtaining the PIN/CSC is out of scope of this tool.** The defensible, non-theft route is to read it
from a CEM you physically have on the bench (dump its memory, locate the PIN) rather than pulling it off
a car you can't otherwise authenticate to. OpenVolvoDiag doesn't implement credential-free PIN extraction.

What stays out entirely: credential-free/over-the-bus PIN cracking and immobiliser-defeat on a locked
car. Those are the same capability a thief needs, so they're not here.

### Dump helper (bench, offline)

`openvolvodiag-dump` analyses a memory image you've read from a module you physically have, off the car.
It never talks to a car. It helps you *locate* security data; it does not decode the PIN for you — the
exact offset and encoding differ by platform/chip and aren't shipped.

```bash
openvolvodiag-dump info       cem.bin          # size, entropy, blank %, sha256
openvolvodiag-dump find       cem.bin --vin    # find the VIN (a useful anchor)
openvolvodiag-dump strings    cem.bin --min 5  # printable strings with offsets
openvolvodiag-dump entropy    cem.bin --block 256
openvolvodiag-dump candidates cem.bin --len 4 --window 128   # short runs stored redundantly
openvolvodiag-dump carve      cem.bin --profile p2-cem-example
```

Typical flow: dump the chip, use `find --vin` / `strings` / `candidates` to spot anchors and candidate
secret regions, confirm which bytes are the PIN against your own car, then record the offset/length/
encoding in `ovd/data/dump_profiles.yaml` (or a `--data-dir` copy) and `carve` to extract it cleanly.
The shipped profiles are empty templates on purpose.

## Interfaces

* **ELM327 / OBDLink** (USB, Bluetooth). Runs on Linux, macOS and Windows. MS-CAN (the comfort bus on pins 3/11) needs an
  adapter that can switch to those pins. Common choices are the "HS/MS switch" modified ELM327 or an OBDLink with MS-CAN.
  Flip the switch before you scan MS modules.
* **J2534 PassThru / Volvo DiCE** (Windows only, because J2534 drivers are Windows DLLs). Most
  DiCE drivers are 32-bit, so run it with a 32-bit Python.
* **Simulator** gives you a fake P2 or P3 car to try everything without hardware.

## Install & run

```bash
# Arch
sudo pacman -S python python-pip
python -m venv ~/.venvs/ovd && source ~/.venvs/ovd/bin/activate
pip install .            # or: pip install -e '.[dev]'
openvolvodiag            # then open http://127.0.0.1:8642/
```

Serial access on Arch: `sudo usermod -aG uucp $USER` (log out/in). For a Bluetooth ELM327:
`sudo rfcomm bind 0 <adapter-MAC>` and use `/dev/rfcomm0`.

To use it from your phone in the car, run `openvolvodiag --host 0.0.0.0` and browse to the laptop's IP.
Only do this on a network you trust, because there is no login.

## ⚠ Read this before plugging into a real car

Standard parts (OBD-II PIDs, UDS services, ISO-TP, ECM/TCM addresses) follow published
standards and are tested against the simulator. **Volvo-specific details are not
verified on real cars yet.** That covers most P3 module addresses, all P2 D2 addresses
and service bytes, and the D2 framing. They are marked `verified: false` and show an
"unverified" badge in the UI.

* Start with **read-only** actions: scan, read codes, live data.
* The full probe and DID sweep only send read requests.
* Anything that writes (clear codes, service functions, non-read console requests)
  asks for confirmation first.
* If a module doesn't show up, run the **full probe**. It finds modules by sweeping addresses,
  so it doesn't depend on the table. Then correct the YAML.

## Adding Volvo-specific data

All car knowledge lives in `ovd/data/*.yaml`. Put edited copies in a folder and point the app at it with
`openvolvodiag --data-dir ~/ovd-data`. Files you put there take precedence.

* `p3.yaml` / `p2.yaml` hold module addresses and buses, D2 service bytes, and Volvo live values
  (`volvo_dids`), for example:
  ```yaml
  volvo_dids:
    - {id: my_value, module: ECM, did: 0xABCD, name: Something, unit: g,
       formula: "(A*256+B)/100", min: 0, max: 60}
  ```
  Formulas use `A, B, C…` for the data bytes, `X`/`S` for the whole value as unsigned/signed.
* `service_functions.yaml` holds service reminder reset, DPF regeneration and so on. Volvo's routine IDs
  aren't public, so these ship **disabled**. Capture the request (for example by logging the bus with a second adapter
  while VIDA runs the function), fill it in and set `enabled: true`.
* `dtc_descriptions.yaml` holds fault code text.

Please send verified addresses and requests back as pull requests. That's how this gets good.

## Layout

```
ovd/transport/   elm327.py, j2534.py, simulator.py – raw CAN backends
ovd/isotp.py     ISO 15765-2 segmentation
ovd/protocols/   uds.py (P3 + OBD-II), d2.py (P2), security.py (0x27 + key plugin)
ovd/programming.py  config writes + flash sequence (dry-run by default)
ovd/dump.py      offline memory-dump analysis (bench; no car)
ovd/vehicle.py   scan, DTCs, live data, service, config, programming
ovd/server.py    FastAPI JSON API
examples/        key_plugin_template.py
ovd/web/         browser UI (plain HTML/CSS/JS, no build step)
tests/           pytest, including end-to-end runs against the simulator
```

## License

MIT, see `LICENSE`.
