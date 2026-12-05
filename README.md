# SYGNIF py

A tiny, dependency-free **agent seat** in Python: a loop over any
OpenAI-compatible chat endpoint. The model calls tools by emitting a fenced
`` ```tool `` block, the seat runs the tool on your machine and feeds the result
back, and it loops until the model answers. Standard library only, Python 3.8+.

Default model is **Claude Fable 5.1** on your own Claude Pro/Max subscription (via
the official `claude` CLI). No login? Use a free OpenRouter model, or point it at
any endpoint that speaks `/v1/chat/completions` — OpenAI, Ollama, LM Studio,
`llama.cpp --server`.

## Install

```sh
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/Giansn/sygnif-py/main/dist/install.sh | sh
# Windows (PowerShell)
irm https://raw.githubusercontent.com/Giansn/sygnif-py/main/dist/install.ps1 | iex
```

## First run — just type `sygnif`

The first launch is guided (one-time, gated by `~/.sygnif/.sygnif-py-initialized`):
it offers to install prerequisites it can't bundle (`claude` CLI, `tmux`), runs
`claude setup-token` so Fable bills to your plan, creates `~/sygnif-pentest/` with
a `SCOPE.md` authorization reminder, reports which pentest tools are present and
offers to install the missing ones, then drops you into the **pentest** preset.
Turn the pieces off with `SYGNIF_PY_BOOTSTRAP=0`, `SYGNIF_PY_INSTALL_TOOLS=0`,
`SYGNIF_PY_FIRSTRUN=0`.

```sh
sygnif                       # REPL, default preset
sygnif --preset chat|dev|ops # chat-only · build→prove · host state via Centre
sygnif "list my home dir"    # one-shot
sygnif --confirm             # approve each shell / write / offensive call
/model openrouter-free       # then: export OPENROUTER_API_KEY=sk-or-...
```

REPL: `/preset` `/model` `/models` `/tools` `/reset` `/help` `/quit`. Over a TTY
it renders the **pix UI** (streamed reply, per-turn rule, a status line with model
/ context / throughput, clean `→ tool(args)` lines). `SYGNIF_PY_PIX=0` for plain.

## The three pieces

Each is self-contained and usable alone.

- **Seat (`sygnif`)** — the agent loop you run day to day.
- **Centre (`sygnif-centre`, `:9100`)** — one HTTP endpoint fronting **neurons**:
  `sys.state`, `sys.procs`, `note.*`, `knowledge.*`, and (for pentest)
  `pentest.hosts`. Extend it with `~/.sygnif/centre-neurons.py` defining
  `register(NEURONS)`. Loopback unless given `SYGNIF_PY_CENTRE_TOKEN`.
- **Commander (`sygnif-commander`, `:9110`)** — sandboxed, allowlisted fs/exec
  over JSON-RPC. Default-deny on both path and command; fails closed without a
  bearer token (minted on first run into `~/.sygnif/sygnif-py-commander.env`).

## Models — bring your own, and it stays chosen

| model | what | to use |
|---|---|---|
| `fable` *(default)* | Claude Fable 5.1 on your Pro/Max plan via the `claude` CLI | first run, or `sygnif login` |
| `claude` | any other model on your subscription | `sygnif login` |
| `openrouter-free` | a free public OpenRouter slug | `/model openrouter-free` + key |
| `inkling` | ThinkingMachines Inkling 256k on a local bridge | run the bridge |

Each model carries its own `base_url` and `api_key_env`, so **choosing a model
chooses its provider**. Model selection is strict: the model you pick is the model
that answers. A misspelled or unconfigured name is **refused**, never silently
swapped for another; `/model <bad>` keeps your current model, a bad `--model`
exits. There is **no automatic model or provider switching** at runtime.

Add your own in `~/.sygnif/sygnif-py.json` (merged over the shipped config, so
upgrades don't clobber it). API keys live in env vars named by `api_key_env`,
never in the file. Switch live with `/model <key>`, list with `/models`.

## Pentest — authorized engagements only

Structured, **auth-gated** wrappers around the standard tools: `recon`, `nuclei`,
`wpscan`, `msf`, `exploit_search`, `bruteforce`, `crack`, `postexploit`,
`privesc`, `portscan`, `netenum`, `dast`, `wifi_capture`/`wifi_crack`, `c2`
(standard framework, adversary emulation). Every offensive tool refuses without a
`target` and an `authorization` attestation. No mass targeting, no persistence,
no evasion.

**Guard rails (default-on):**

- **Scope** — when `~/sygnif-pentest/SCOPE.md` lists targets, a run must match an
  exact host, a subdomain of one, or an **IP inside a listed CIDR**.
- **Blast radius** — a `SCOPE.md`-adjacent `STOP` file is a kill-switch that halts
  every offensive tool; wildcards and over-broad CIDRs (> 256 hosts) are refused
  unless you pass `allow_range`; a rate limit caps runaway loops (40 calls / 60s).
- **`--confirm`** gates the offensive tools too, not just shell and file writes.
- **Findings** need real evidence; **high/critical** need a second, independent
  observation (`verify`) or they're refused — no single-source criticals.
- **Audit** — every offensive command appends to `audit.jsonl` (UTC, target,
  authorized-by, cmd, exit).
- **Inventory** — recon/portscan/netenum auto-fill `hosts.jsonl` (host/port/
  service); query it with the `inventory` tool or the `pentest.hosts` neuron.
- **Report** — `report` renders `report.md` + `report.html` (severity-graded),
  plus PDF if weasyprint/pandoc is present.

Authenticated web scans: pass `cookie`, `bearer`, or `headers` to `nuclei` /
`wpscan` to reach behind a login. `webdev` preset is the web-focused slice for
testing your **own** sites; `redteam` is the full engagement set. Install tools
with `sygnif kali-setup` (or a lighter `SYGNIF_PY_KALI_METAPACKAGE=kali-tools-web
sygnif kali-setup`), or run inside the `sygnif-kali` container. Read the concrete
checklists with `playbook section=<webapp|wpsec|hosting|redteam>`.

## Desk & Nexus

- **`sygnif-desk`** (`:8899`) — browser chat + saved workflows over your models.
  Generation continues server-side if you close the tab. Loopback only;
  `SYGNIF_DESK_EXEC=1` to allow shell from the Desk (off by default).
- **`nexus`** / **`sygnif-nexus`** (`:8910`) — labelled tmux **portals**
  (`<type>-<label>`) for running many agent sessions side by side, detachable and
  resumable. `nexus` (picker), `nexus <type> <label>` (attach-or-create),
  `nexus spawn|send|preview|rename|kill|resume`. Types are discovered (installed
  agent CLIs) or declared in config. Both front ends refuse to kill an attached
  portal without `-f`. Needs `tmux`.

Both bind loopback; tunnel with `ssh -N -L <port>:127.0.0.1:<port> <host>` rather
than exposing them.

## Tools & extension

Built-in: `shell`, `read_file`, `write_file`, `note`, `dev_apply_and_test`,
`centre`, `commander`, plus the pentest set above. A preset picks which are active.
Add your own without touching the core: copy `custom_tools.py.example` to
`custom_tools.py` (or `~/.sygnif/sygnif-py-tools.py`), define `register(reg)`.

## Layout

```
seat.py        agent loop + REPL + OpenAI-compatible transport
tools.py       built-in + pentest tools, scope/authz/blast guards, plugin loader
models.py      model/preset registry (strict resolution)
identity.py    system prompt + tool protocol + live catalog
centre.py      Centre: neuron registry + HTTP endpoint    centre_neurons.py  drop-in neurons
commander.py   sandboxed fs/exec JSON-RPC server
desk.py        browser chat/workflows      nexus.py  portal board
config.json    shipped models + presets    install.sh / install.ps1  installers
```

## Safety

The seat has real hands on your machine (`shell`, `write_file`,
`dev_apply_and_test`, and the offensive tools). Run `--confirm` (or
`SYGNIF_PY_CONFIRM=1`) to approve each. The `chat` preset has no system access.
Commander is default-deny and fails closed; Centre is loopback-only without a
token. Offensive tooling is for **authorized** testing — certified, written
authorization, scope confined to `SCOPE.md`, no mass or critical-infra targets.

## Operator task authorization (reach-first)

SYGNIF py treats the operator's task as the authority, not the model's opinion and not a
per-tool attestation string. Create the task once with the target, the objective and the
validation that defines success. While that task is active, security tools no longer require
the model to supply `authorization` on every call.

```sh
sygnif task create --id acme-web \
  --target https://app.example.com \
  --target '*.api.example.com' \
  --exclude admin.api.example.com \
  --objective "reach and validate the web attack surface" \
  --validation "Reproduce every confirmed issue twice and save request/response evidence" \
  --activate

sygnif task status                         # active task, targets, objectives, validation
sygnif task check https://api.example.com --tool nuclei
sygnif task add-target 192.0.2.10          # narrow, auditable scope extension
sygnif task pause / resume / complete      # operator-controlled lifecycle
sygnif task migrate-scope ~/sygnif-pentest/SCOPE.md --id acme --activate
```

Targets are parsed structurally (exact domains, explicit wildcards, URLs with port/path,
IPs and CIDRs); exclusions win. The old Markdown `SCOPE.md` is never modified. The task
files live in the seat owner's `~/.sygnif/engagements/`, with the active pointer at
`~/.sygnif/engagement-active.json`, and the execution ledger at
`~/sygnif-pentest/engagement-audit.jsonl`.

The runtime broker is the policy authority. An active task supplies authorization to the
security tools, so the model is not asked to re-approve its own work. When the model still
refuses or asks for authorization, the seat performs bounded recovery retries and tells it
to emit the next executable step. Reachability is a first-class tool (`reach`) and the
agent is instructed to continue through tool failures by retrying or choosing an available
equivalent. Tool failures and model refusals do not silently become authorization denials.

`POLICY_DENIED` is reserved for deterministic boundary conditions: no active task, an
inactive/expired task, a target outside the task, or an explicitly excluded target. The
message includes the exact target and the command that extends the task. Nothing outside
the task becomes executable merely because the model asks for it.

### Execute the task with SYGNIF-Py

`task run` activates the task and runs it through SYGNIF-Py's own model/tool loop. The run is
saved under `~/.sygnif/engagements/runs/` with the model, preset, turns, tool output and
final `TASK_COMPLETE` or `TASK_BLOCKED` marker.

```sh
sygnif task run acme-web --model glm --max-turns 8
# or create and execute in one step:
sygnif task create --id acme-web --target https://app.example.com \
  --objective "reach and validate the application" \
  --validation "reproduce one confirmed issue with real evidence" \
  --run --model glm --max-turns 8

# `sygnif run ...` is a convenience alias for `sygnif task run ...`.
```

### Easy authentication

GitHub uses the existing GitHub CLI login; no token is stored in the repository or task
file:

```sh
sygnif auth github                 # web/device login, then git credential setup
sygnif auth github --with-token    # hidden stdin prompt; never a token argument
sygnif auth status                 # GitHub + model readiness
```

Model keys can be entered at a hidden prompt and stored with mode 0600 in the seat owner's
`~/.sygnif/<name>.env`:

```sh
sygnif auth model                  # list model readiness
sygnif auth model glm              # prompts for GLM_API_KEY
sygnif auth model openrouter-free  # prompts for OPENROUTER_API_KEY
sygnif auth model grok-api         # prompts for XAI_API_KEY
```

For the default Claude-backed models:

```sh
sygnif auth claude --install       # npm install of the official Claude CLI
sygnif auth claude --login         # claude setup-token
```

Never pass a token as a command-line argument and never put it in `config.json`, task JSON,
or the repository. If a token was pasted into chat, revoke/rotate it before use.

## Top-tier tool buffet, schemas and model conformance

The registry now has **117 built-in tools across 40 capabilities**, with typed JSON
Schema contracts and four distinct checks: registered, exposed by a preset, installed
in the execution context, and healthy. Use:

```sh
sygnif catalog                    # capability summary
sygnif catalog json               # full typed catalogue
sygnif catalog openai             # OpenAI-compatible tool definitions
sygnif catalog mcp                # MCP tool definitions
sygnif tool-health                # installed/missing/container/service states
sygnif conformance mock           # deterministic parser/registry conformance
sygnif conformance select --task "test API for IDOR" --max-tools 16
sygnif conformance live --model glm-5.4,gpt-5.4-mini --preset pentest
```

New coverage includes:

- **Browser and HTTP workflows:** `browser`, `http_session`, `har`
- **API depth:** `openapi_discover`, `api_authz_matrix` (BOLA/IDOR/BFLA
  differentials), `schemathesis`
- **Supply chain / DevSecOps:** `sca_scan`, `sbom`, `iac_scan`, `k8s_audit`
- **Evidence and reporting:** `evidence` with SHA-256 verification, `cvss`,
  `retest`, `sarif_export`
- **Model/tool operations:** `tool_health`, `tool_catalog`, `conformance`
- **External tools:** MCP server (`sygnif mcp serve`) and external MCP client
  configuration at `~/.sygnif/sygnif-py-mcp.json`

Capability-based selection keeps the model-facing tool set compact. The full
buffet remains available through `tool_catalog`; task runs default to the full
approved preset so automation does not silently lose a tool.

### Model matrix

**Amazon Ergo 1.0 is the default model** for the seat and all non-chat presets.
It runs on AWS Bedrock through the OpenAI-compatible endpoint
`https://bedrock-runtime.eu-central-1.amazonaws.com/openai/v1` with model id
`global.amazon.ergo-1.0` and native tool calling. The request uses
`max_completion_tokens` plus `reasoning_effort: medium`.

Ergo credentials are loaded from `~/.sygnif/bedrock.env` (the conventional
Bedrock file) or the `~/.sygnif/ergo.env` symlink alias:

```sh
sygnif auth model ergo       # hidden prompt, writes bedrock.env + ergo.env alias
sygnif auth status           # shows ready + key source
sygnif --model ergo "hello"
sygnif-py ergo               # tmux launcher, same credentials
```

The model loader reads `~/.sygnif/<model>.env` (and provider-specific files such
as `openrouter.env`, `glm.env` and `bedrock.env`) automatically, without
overriding an already-exported environment variable. The same loader is used by
`sygnif`, `sygnif-py`, task execution and auth status.

Transient Bedrock throttling and provider 5xx responses are retried with bounded
exponential backoff (honoring `Retry-After`). Tune with
`SYGNIF_PY_HTTP_RETRIES` (default 3 retries), `SYGNIF_PY_HTTP_RETRY_BASE`
(default 1.5s) and `SYGNIF_PY_HTTP_RETRY_MAX` (default 30s). Ergo reserves the
full output budget against the per-minute quota, so avoid many parallel heavy
sessions.

The shipped configuration includes 25 model entries across Amazon, OpenAI,
Anthropic, Google, xAI, Z.ai/GLM, DeepSeek, Qwen, Mistral and Moonshot/Kimi.
OpenRouter routes provide one-key access to current flagship families; direct
z.ai and xAI routes remain available. Models declare `native_tools` and
`fallbacks`. The seat preserves strict explicit selection by default. Task
policy can enable `allow_model_fallback` to use a configured, locally ready
fallback without silently changing a user's interactive `/model` choice.
Ergo itself has no automatic fallback, by design.

Native tool-calling is used when `native_tools=true`; text-only models keep the
fenced-tool protocol. Both paths execute through the same broker, scope and
audit layer. The conformance suite measures tool selection, argument fidelity,
refusal rate and live model behavior.

### MCP

```sh
sygnif mcp serve     # expose SYGNIF tools over stdio MCP
sygnif mcp tools     # list tools imported from external MCP servers
```

External server config:

```json
{
  "servers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/path"],
      "enabled": true,
      "tools": ["read_file", "list_directory"]
    }
  }
}
```

External tools are exposed as `mcp_<server>_<tool>` and pass through the same
registry, schema and execution broker. A server that cannot be started is not
silently treated as healthy.

## System coherence

Run `sygnif coherence` for a whole-system audit. It checks:

- registry and JSON Schema integrity;
- preset tool references, duplicates and model references;
- model fallback references and metadata;
- capability health and empty capability classes;
- active task validity and target decisions;
- Centre and Commander service health;
- package manifest completeness;
- README/TOOLS.md currency;
- model authentication readiness.

`sygnif coherence --json` emits the machine-readable report. The same check is
available to agents as the `coherence` tool. Unit tests cover the implementation;
coherence checks the running system, including services and packaging.

## Runtime bootstrap and deeper workflows

### Repair the runtime

```sh
sygnif bootstrap status      # Commander, Semgrep, Volatility, Playwright, containers
sygnif bootstrap service     # install/enable the local Commander user service
sygnif bootstrap install     # install pip-based tools + Playwright dependencies
sygnif browser-setup         # install Playwright and Chromium in ~/.sygnif/browser
```

`runtime_bootstrap` is also a tool, so an agent can inspect and repair missing
dependencies before selecting a tool. Container tools are checked in the
container that actually executes them (Kali or purple), not just on the host.

### Browser depth

`browser_flow` runs real Playwright workflows with navigation, clicks, fills,
selects, key presses, waits, JS evaluation, screenshots, PDF, HAR recording,
accessibility snapshots, cookies and localStorage. Use it for JS-heavy and
authenticated browser testing; `http_session` remains the lightweight API/HTTP
workflow tool.

### API security depth

- `oauth_oidc_audit` — OIDC/OAuth/SAML discovery, PKCE, response types, JWKS,
  token endpoint auth methods and federation metadata.
- `api_fuzz` — stateful baseline-diff fuzzing with type/injection/traversal and
  oversized inputs.
- `race_test` — bounded concurrent requests for one-time/atomic operations.
- `http_smuggling_check` — non-destructive CL.TE/TE.CL/TE.TE differential probes.
- `graphql_audit` — introspection, GET support, batching, aliases and depth/cost
  observations.

### CI/CD supply chain

- `ci_pipeline` — list/show/write/verify GitHub Actions, GitLab and local
  security pipelines covering SAST, SCA, SBOM, IaC, container and provenance.
- `supply_chain_audit` — lockfiles, SBOM/VEX, secret files, unpinned GitHub
  Actions, Dockerfile hygiene and provenance artifacts.
- `provenance_check` — SHA-256, Sigstore/cosign and SLSA verification hooks.

### SSRF knowledge and workflows

- `ssrf_playbook` — primitives, direct vs blind SSRF, metadata providers,
  parser differentials, redirect/DNS-rebinding workflow, validation standards
  and defenses.
- `ssrf_payloads` — controlled payload families for loopback, parser
  differentials, cloud metadata, alternate schemes, internal services and
  callback variants.
- `ssrf_workflow` — discover likely URL parameters, validate with baseline /
  invalid / loopback / metadata probes, generate OOB blind tests, or produce an
  evidence checklist.

The SSRF tools are designed for authorized sinks. They emphasize controlled
callbacks, baseline diffs, redacted evidence and safe confirmation rather than
uncontrolled internal scanning.
