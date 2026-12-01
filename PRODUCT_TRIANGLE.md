# Product Triangle — Open-Engine Parity & Equal-Peer Split

This repository (`S.E.L.I.N.`) is the **public open-source node distribution** in a three-component architecture governed by the **Zero Founder Privilege** invariant.

| Component | Name | Repo | Visibility | Role |
|---|---|---|---|---|
| Open-source sovereign node | **S.E.L.I.N. / ARCHON** (this repo) | `S.E.L.I.N` (`chyren-selin`) | Public | Full open-source blueprint any operator runs locally to mint their own independent **RIYU** peer node |
| Standalone verifier | **MVPC-X** | `MVPC-X` | Public | Independent deterministic claim/proof verifier (runs standalone with zero `S.E.L.I.N.` or `Aeon` installed) |
| Author's private peer deployment | **Aeon / Chyren** | `Aeon` | Private — owner data only | One equal-privilege private `RIYU` instance holding the author's personal memory, corpus, and local configs — **zero** central orchestration authority over any other node |

```text
MVPC-X  ◄── optional local CLI ──  S.E.L.I.N. / RIYU (any operator's peer node)
   ▲
   └── optional local CLI ──  Aeon (author's private peer node #0, equal standing)

MVPC-X also runs standalone with zero S.E.L.I.N. installed.
```

## Naming Clarity

- **Open-source runtime:** `S.E.L.I.N.` / `ARCHON` (`Mega-Therion/S.E.L.I.N`; binary: `selin`)
- **Operator's local instance:** `RIYU` (*Reflect-It-Yourself Unit*) — each operator names, owns, and controls their own instance
- **Author's personal instance:** `Chyren` / `Aeon` — strictly private personal state; never a central server or root authority

## What S.E.L.I.N. Provides

- Local-first `RIYU` runtime: cryptographic identity basepoint, ADCCL drift control loop, three-tier capability gate, encrypted audit log, `Noise XX` transport, and canonical `RYTT` envelopes
- Optional deterministic verification: `selin verify-artifact` → local [MVPC-X](https://github.com/Mega-Therion/MVPC-X)
- Target open-engine parity: core non-personal runtime modules incubated in private staging are upstreamed to `S.E.L.I.N.` so every operator runs an equally capable sovereign node

## Air Gap

Personal data from any private deployment must never enter this public tree. See [docs/AIR_GAP_POLICY.md](docs/AIR_GAP_POLICY.md).
