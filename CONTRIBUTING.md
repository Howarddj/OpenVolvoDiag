# Contributing to OpenVolvoDiag

Thanks for helping. The code implements standard protocols (UDS, ISO-TP, OBD-II,
Volvo D2); the thing that makes it genuinely useful is **verified, car-specific
data** — module addresses, DIDs, routine IDs, live-value formulas and dump
offsets confirmed on real vehicles. That's where contributions matter most.

## Ground rules

- **Only submit data you've confirmed on a real car**, and say which car (platform,
  model, model year, engine). Mark entries `verified: true` only when you've seen
  them work; leave community guesses `verified: false`.
- **No proprietary material.** Don't paste code, tables or files from VIDA, VDASH or
  any other closed tool. Everything here must come from your own captures, public
  standards, or community reverse-engineering you have the right to share.
- **Keep secrets out of the repo.** Never commit your car's PIN/CSC, firmware dumps,
  or your key plugin. `.gitignore` already excludes `*.bin`, `key_plugin.py` and
  `my-*.yaml` — keep it that way.
- **Don't add credential-free PIN extraction or immobiliser-defeat.** Those get
  declined regardless of framing. The project supports owners who already have their
  PIN (or read it from a module they physically hold); it isn't a theft tool.

## How to contribute data (no coding needed)

All car knowledge lives in `ovd/data/*.yaml`:

- `p3.yaml` / `p2.yaml` — module addresses/buses, D2 service bytes, `volvo_dids`
  (live values). Correct an address, flip `verified` to `true`, or add a value:
  ```yaml
  volvo_dids:
    - {id: dpf_soot, module: ECM, did: 0xDA10, name: DPF soot mass, unit: g,
       formula: "(A*256+B)/100", min: 0, max: 60, verified: true}  # XC60 D5 MY2014
  ```
  Formula variables: `A, B, C…` are the data bytes; `X`/`S` the whole value
  unsigned/signed.
- `service_functions.yaml` — fill in a captured request and set `enabled: true`.
  Note the exact pre-conditions in `warning:`.
- `dtc_descriptions.yaml` — add fault-code text.
- `dump_profiles.yaml` — once you've confirmed a PIN's offset/encoding for a chip,
  add a profile. Include the chip and how you verified it in `note:`.

Please include a bus capture or a short note on how you confirmed it in the PR.

## Code changes

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
pytest                 # must pass
python -m ovd.server   # try it against the simulator
```

- Keep backends behind the `Transport` interface and protocol logic in `ovd/protocols/`.
- New behaviour needs a test. The simulator (`ovd/transport/simulator.py`) is the
  place to model a car's responses so tests run with no hardware.
- Anything that writes to a car must stay behind an explicit confirmation and default
  to a dry run, as the existing config/flash paths do.

## Reporting bugs

Open an issue with the car (platform/model/year/engine), the adapter, what you did,
and what happened — including any raw request/response from the Console tab. For a
wrong or missing module, paste the output of a **full probe**.
