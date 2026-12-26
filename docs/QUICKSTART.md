# SELIN Quickstart

## 1. Pull latest

```bash
git clone https://github.com/Mega-Therion/S.E.L.I.N.git
cd S.E.L.I.N
# or: git pull origin main
```

See [LOCAL_SYNC.md](./LOCAL_SYNC.md) for dual-repo (SELIN + MVPC-X) sync.

## 2. Build CLI

```bash
cargo build --release -p selin
export SELIN=./target/release/selin
```

## 3. Init RIYU (once)

`SELIN_DB_PASSPHRASE` is the operator passphrase (at least 8 characters). The audit-store key is
derived from it with Argon2id, and it is required on every run (see [DEPENDENCIES.md](../DEPENDENCIES.md)).
Set it before `selin init` and keep it set for later commands.

```bash
export SELIN_DB_PASSPHRASE='choose-a-passphrase-of-at-least-8-chars'
$SELIN init
```

Interactive `selin init` prompts for directives and the model endpoint. Without a terminal
(CI, containers, piped input), or with `--non-interactive`, it does not prompt: directives come
from `--directives`, `--directives-file` or piped stdin (default `sovereignty,verifiable-accuracy,anti-drift`),
the endpoint from `--endpoint` (default `http://localhost:11434`), and the passphrase must be in
`SELIN_DB_PASSPHRASE`.

```bash
$SELIN init --non-interactive --directives "sovereignty,verifiable-accuracy,anti-drift" --endpoint http://127.0.0.1:11434
# or pipe the directives:
printf 'sovereignty,verifiable-accuracy
' | $SELIN init
```

Docker Compose also requires `ARCHON_API_KEY` and `SELIN_DB_PASSPHRASE`; see [.env.example](../.env.example).

## 4. Model preflight

```bash
# Ollama example
export MODEL_ENDPOINT=http://127.0.0.1:11434
$SELIN preflight
```

## 5. Govern a prompt (generative / χ)

```bash
$SELIN run "Explain the ADCCL chiral invariant in one paragraph."
```

## 6. Formal / claim artifacts (mechanical — local MVPC-X)

```bash
# Install MVPC-X separately on this machine first
export MVPC_BIN=mvpc
$SELIN verify-artifact ./path/to/File.lean
$SELIN verify-artifact ./path/to/claims.py --policy strict --json
```

Full contract: [MVPC_INTEGRATION.md](./MVPC_INTEGRATION.md).

## 7. HTTP (local-first)

```bash
$SELIN serve --bind 127.0.0.1 --port 8080
curl -s localhost:8080/health
```

Docker: `docker compose up -d` binds `0.0.0.0:8080` inside the container network only as published.

## 8. Audit a run

```bash
$SELIN audit <run_id>
```
