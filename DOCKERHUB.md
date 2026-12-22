# adw-cli

Internal security scan tool — a standalone headless CLI that runs an autonomous
security assessment engine in-process: local workers, an embedded PostgreSQL
database, the recon/browser toolbox and bundled skills. No external database,
runner, or web UI needed.

> **Authorized testing only.** Use `adw-cli` exclusively against systems you own
> or have explicit written permission to assess, within the scope you declare.

## Image tags

All images are built for **`linux/arm64`** (Apple Silicon / arm64 hosts) on
**Amazon Linux 2023** (`public.ecr.aws/amazonlinux/amazonlinux:2023`).

| Tag | Size (compressed) | Contents |
|---|---|---|
| `latest` | ~1.0 GB | Full standalone image: CLI, local workers, embedded PostgreSQL, skills, wordlists, recon toolbox (`curl`, `wget`, `nmap`, `nuclei` + templates, `httpx`, `subfinder`, `katana`, `ffuf`, `dalfox`, `sqlmap`, `jq`, `git`, `dig`, `nc`, `ping`, `openssl`, `python3` + libs), browser stack (Node 22, Playwright MCP/CLI, Python `playwright`, Chromium + headless shell) and `bbot` with Ansible collections + dependency cache pre-seeded for the executor. |
| `slim` | ~300 MB | Amazon Linux 2023 slim image (`Dockerfile.adw-cli.slim`): no browser stack, no `bbot`. Recon toolbox (`curl`, `wget`, `nmap`, `nuclei` + templates, `httpx`, `subfinder`, `katana`, `ffuf`, `dalfox`, `sqlmap`, `jq`, `git`, `dig`, `nc`, `ping`, `openssl`), `python3.12` + libs, `psql`/`pg_dump`, skills, wordlists and CLI. Good for HTTP-only, unauthenticated targets. |

## Quick start

```bash
# 1. Pull
docker pull yhaccenture/adw-cli:latest

# 2. Run a scan (data + keys persist in named volumes)
docker run --rm \
  -v adw-data:/app/data \
  -v adw-keys:/app/keys \
  yhaccenture/adw-cli:latest \
  scan \
    --target https://app.example.com/ \
    --llm-provider openai-responses \
    --llm-model gpt-6-sol \
    --llm-api-key "$LLM_API_KEY" \
    --out /app/data/report.json
```

The JSON report is written inside the container at the `--out` path (here
`/app/data/report.json`, persisted in the `adw-data` volume). To get it on the
host, mount a host directory instead:

```bash
mkdir -p ./out ./data ./keys
docker run --rm \
  -v "$PWD/data:/app/data" -v "$PWD/keys:/app/keys" -v "$PWD/out:/out" \
  yhaccenture/adw-cli:latest \
  scan --target https://app.example.com/ \
       --llm-provider openai-responses --llm-model gpt-6-sol \
       --llm-api-key "$LLM_API_KEY" --out /out/report.json
```

### Authenticated / JS-rendered targets (login flows)

Pass test accounts with repeatable `--credential domain:username:password[:note]`.
Workers see them as task credentials, and the browser MCP (`playwright-mcp`) is
enabled and bound to the task agents automatically at startup:

```bash
docker run --rm -v adw-data:/app/data -v adw-keys:/app/keys \
  yhaccenture/adw-cli:latest \
  scan --target https://app.example.com/ \
    --credential 'app.example.com:alice:S3cret!Pass23:primary test account' \
    --goal 'Log in with the provided test account using the browser, explore the authenticated area and report exposed private data.' \
    --llm-provider openai-responses --llm-model gpt-6-sol \
    --llm-api-key "$LLM_API_KEY" --out /app/data/report.json
```

### Evidence bundle (default)

`scan` and `report` also write an evidence bundle by default to
`<out base>.bundle` next to the report (e.g. `--out /app/data/report.json` ->
`/app/data/report.bundle/`). Use `--bundle-dir <dir>` to choose another
location or `--no-bundle` to skip it; with `--out -` no bundle is written unless
`--bundle-dir` is given.

The bundle contains `manifest.json` (`adw.bundle/v1`: task info, counts,
warnings, per-file size + SHA-256), `report.json`, `report.md`,
`report.subsets/<host>.{json,md}`, `assets.json` + `assets.csv`, `findings.json`
+ `findings.csv`, `facts.json`, `commands.json` (tool-call history with
outputs), `activity.json`, `transcripts/` (agent/planner/worker JSONL logs),
`workspace/` (task workspace files), `traffic.har` (when traffic was captured),
`audit.json` (when audit entries were recorded), `egress.jsonl`,
`coverage.json` and `outcome.json`. Missing optional artifacts are skipped and
listed in the manifest `warnings`. The bundle is written atomically (temp dir
swapped into place) and is owner-only (`0700` dirs / `0600` files) because it
contains transcripts, command output and test credentials.

### Export an existing task report

```bash
docker run --rm -v adw-data:/app/data -v adw-keys:/app/keys \
  yhaccenture/adw-cli:latest \
  report --task 1 --format md --out /app/data/report.md
# -> /app/data/report.md, /app/data/report.subsets/, /app/data/report.bundle/
```

## Required flags & environment

| Option | Env var | Notes |
|---|---|---|
| `--llm-provider` | `ADW_LLM_PROVIDER` | `anthropic`, `openai`, `openai-responses`, `ollama`, `bedrock-gateway` |
| `--llm-model` | `ADW_LLM_MODEL` | Model id for the provider |
| `--llm-api-key` | `ADW_LLM_API_KEY` (or `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`) | Stored encrypted in the DB after first use; prefer env vars over CLI flags to keep the key out of the process list. `ollama` needs no key. |
| `--llm-base-url` | `ADW_LLM_BASE_URL` | Optional endpoint override |
| `--target` | — | URL or host (scheme optional) |
| `--credential` | — | `domain:username:password[:note]`, repeatable |
| `--scope` | — | Extra scope entry (domain/IP/CIDR), repeatable |

Common flags: `--goal`, `--description`, `--name`, `--company`, `--format json|md`,
`--out <path|->`, `--subsets-dir`, `--bundle-dir <dir>` (default `<out base>.bundle`),
`--no-bundle`, `--traffic-capture` (default true: record HTTP traffic and let
agents bind exchanges to findings; `=false` disables), `--price-input-per-m`,
`--price-output-per-m`, `--price-cache-read-per-m`, `--price-cache-write-per-m`
(USD per 1M tokens, stored on the active LLM profile), `--auto-approve` (default
true), `--task-timeout`, `--poll`, `--stall-after`, `--timeout`, `--quiet`,
`--wait=false`.

The report outcome (`report.json` → `outcome`, bundle `outcome.json`, Markdown
summary) includes token totals and an estimated LLM cost `outcome.cost`
(`currency` USD, `priced`, `fresh_input_tokens`, `input_cost`, `output_cost`,
`cache_read_cost`, `cache_write_cost`, `total`, `prices` per 1M tokens). Fresh
input = input − cache read − cache write; without configured profile prices the
cost is `priced: false` with zero amounts and a note. With traffic capture on,
findings carry bound traffic (`traffic_count > 0`), PoCs cite traffic ids, and
the bundle includes `traffic.har`.

## Volumes & runtime notes

- `/app/data` — embedded PostgreSQL data, task state, reports, executor home
  (`exec-home/`). Mount a volume to keep tasks across runs.
  - The PostgreSQL cluster lives in **`/app/data/embedded-pg/data`**
    (`PG_VERSION`, `base/`, `global/`, ...); binaries/cache/runtime are
    `/app/data/embedded-pg/{bin,cache,run}`. Other run artifacts are
    `/app/data/{tasks,transcripts,traffic,egress-audit}`.
- `/app/keys` — JWT/CA key material (`secret.key`/`jwt.key`). Mount a volume to
  keep keys across runs; a restored DB needs the same keys to decrypt stored
  secrets.
- The agent's tools run as unprivileged uid `10001`.
- Database is embedded (`data/embedded-pg`). Set `ADW_PG_MODE=external` to use
  an external PostgreSQL instead.
- Import before `scan`/`report`: `--import-db <dump.sql|dump.sql.gz>` (plain or
  gzip SQL dump restored with the bundled `psql`), `--import-data-dir <dir>`
  (previous run data dir / `embedded-pg` dir / cluster dir; copies
  `embedded-pg/data` + tasks/transcripts/traffic), `--import-replace` to
  overwrite an existing embedded database.
- Export with `--export-db <file>` on `scan` (after the task settles) or
  `report`: writes a tar.gz archive (mode `0600`) with `manifest.json`
  (`adw.dbexport/v1`), `db.sql.gz` (pg_dump | gzip) and `keys/` (key directory
  copies). Restore by extracting `keys/` to `/app/keys` and running
  `adw-cli report --task <id> --import-db db.sql.gz`.
- Auto-approval enables `target_gate: false` and `turbo: true` on the task; it
  does **not** widen scope — the scope provisioned from `--target` / `--scope` is
  enforced by the sandbox proxy.
- Each scan also writes per-host subset reports under `<out base>.subsets/`.
- The slim tag has no browser MCP/Chromium and no `bbot`; for JS-heavy SPAs,
  login-gated flows, or `bbot` recon use `latest`.
