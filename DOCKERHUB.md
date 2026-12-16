# adw-cli

Standalone headless CLI for [ARTEX](https://github.com/johnnywale/ARTEX) — an AI
autonomous security assessment engine. `adw-cli` runs the full assessment engine
in-process: local workers, an embedded PostgreSQL database, the recon/browser
toolbox and the bundled skills. No external database, runner, or web UI needed.

> **Authorized testing only.** Use `adw-cli` exclusively against systems you own
> or have explicit written permission to assess, within the scope you declare.

## Image tags

All images are built for **`linux/arm64`** (Apple Silicon / arm64 hosts).

| Tag | Size (compressed) | Contents |
|---|---|---|
| `latest` | ~1.0 GB | Full standalone image: CLI, local workers, embedded PostgreSQL, skills, wordlists, recon toolbox (`curl`, `wget`, `nmap`, `nuclei` + templates, `httpx`, `subfinder`, `katana`, `ffuf`, `dalfox`, `sqlmap`, `jq`, `git`, `dig`, `nc`, `ping`, `openssl`, `python3` + libs), browser stack (Node 22, Playwright MCP/CLI, Python `playwright`, Chromium + headless shell) and `bbot` with Ansible collections + dependency cache pre-seeded for the executor. |
| `slim` | ~258 MB | No browser stack, no `bbot`. Recon toolbox + skills + CLI only. Good for HTTP-only, unauthenticated targets. |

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

### Export an existing task report

```bash
docker run --rm -v adw-data:/app/data -v adw-keys:/app/keys \
  yhaccenture/adw-cli:latest \
  report --task 1 --format md --out /app/data/report.md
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
`--out <path|->`, `--subsets-dir`, `--auto-approve` (default true),
`--task-timeout`, `--poll`, `--stall-after`, `--timeout`, `--quiet`, `--wait=false`.

## Volumes & runtime notes

- `/app/data` — embedded PostgreSQL data, task state, reports, executor home
  (`exec-home/`). Mount a volume to keep tasks across runs.
- `/app/keys` — JWT/CA key material (`ARTEX_JWT_KEY_DIR=/app/keys` is preset).
- The agent's tools run as unprivileged uid `10001` (`artex-exec`).
- Database is embedded (`data/embedded-pg`). Set `ADW_PG_MODE=external` with
  `ARTEX_PG_*` / `ARTEX_PG_DSN` to use an external PostgreSQL instead.
- Auto-approval enables `target_gate: false` and `turbo: true` on the task; it
  does **not** widen scope — the scope provisioned from `--target` / `--scope` is
  enforced by the sandbox proxy.
- Each scan also writes per-host subset reports under `<out base>.subsets/`.
- The slim tag has no browser MCP/Chromium and no `bbot`; for JS-heavy SPAs,
  login-gated flows, or `bbot` recon use `latest`.

## Links

- Source, issues, and full documentation: https://github.com/johnnywale/ARTEX
- Dockerfile: `Dockerfile.adw-cli` in the ARTEX repository
