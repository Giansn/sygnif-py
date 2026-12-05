# SYGNIF py — tool registry

The seat ships **117 built-in tools across 40 capabilities** (the
`BUILTIN_TOOLS` registry in `tools.py`). A running seat exposes a preset's
subset; capability selection can compact the model-facing set further. The full
catalogue is always available through `tool_catalog`.

_Generated 2026-12-06 from the live registry._

## Core and system

- `shell`, `read_file`, `write_file`, `note` — local execution, files and journal
- `dev_apply_and_test` — write files and prove the change with a test
- `task`, `reach`, `phase`, `playbook`, `inventory` — task/engagement control
- `identity` — seat identity and standing instructions
- `centre`, `commander` — control-plane integrations
- `tool_health`, `tool_catalog`, `coherence`, `conformance` — system/tool health,
  typed catalogue, whole-system coherence and model conformance

## Browser and HTTP workflows

- `browser` — local Chromium actions and screenshots
- `browser_flow` — Playwright navigation, clicks, fills, waits, JS, HAR,
  accessibility, cookies and localStorage
- `browser_setup` — install Playwright/Chromium
- `http_session` — stateful HTTP requests, cookies and evidence
- `har` — bounded HAR 1.2 capture
- `web`, `brightdata` — web fetch/search and anti-bot retrieval

## Recon and OSINT

- `recon`, `subenum`, `osint`, `website`, `webshot`, `bounty`, `shodan`, `intel`
- `portscan`, `cidr_scan`, `netenum`, `takeover`, `tls_check`, `headers`, `akamai`

## Web, API and GraphQL

- `nuclei`, `dast`, `wpscan`, `wp_vulnscan`, `vuln_check`
- `api_scan`, `openapi_discover`, `schemathesis`, `api_fuzz`, `api_authz_matrix`
- `oauth_oidc_audit`, `jwt`, `graphql`, `graphql_audit`, `graphw00f`, `clairvoyance`
- `race_test`, `http_smuggling_check`
- `ssrf`, `ssrf_catcher`, `ssrf_playbook`, `ssrf_payloads`, `ssrf_workflow`

## Exploitation and post-exploitation

- `metasploit`, `msf`, `exploit_search`, `privesc`, `postexploit`
- `bruteforce`, `crack`, `c2`, `aitm`, `velociraptor`, `emulate`

## Active Directory, Windows, cloud and Kubernetes

- `ad`, `ad_enum`, `bloodyad`, `coerce`, `winrm`
- `cloud_audit`, `cloudx`, `kube`, `k8s_audit`, `container_scan`

## DevSecOps and supply chain

- `sast`, `secrets_scan`, `trufflehog`, `pw_strength`
- `sca_scan`, `sbom`, `iac_scan`
- `ci_pipeline`, `supply_chain_audit`, `provenance_check`

## Defensive / blue team

- `detect`, `triage`, `netmon`, `memforensics`, `falco`, `wazuh`, `purple`
- `sniff`, `arp`, `wifi_capture`, `wifi_crack`, `cell_info`

## Evidence, validation and reporting

- `finding` — evidence-required finding record
- `evidence` — create/list/show/verify integrity-protected artifacts
- `cvss` — CVSS v3.1 scoring
- `retest` — structured retest outcomes
- `report` — Markdown report
- `sarif_export` — SARIF 2.1.0 export

## Kali bridge

- `kali` — execute a tool in the Kali toolbox
- `kali_tools` — live toolbox inventory

## Runtime operations

- `runtime_bootstrap` — inspect/repair Commander, Semgrep, Volatility and
  Playwright prerequisites

## Presets (live)

| Preset | Model | Tools |
|---|---|---:|
| `pentest` | `glm-5.4` | 97 |
| `redteam` | `glm-5.4` | 107 |
| `webdev` | `glm-5.4` | 75 |
| `field` | `glm-5.4` | 53 |
| `purple` | `fable` | 38 |
| `assistant` | `fable` | 24 |
| `dev` | `fable` | 22 |
| `ops` | `fable` | 16 |
| `chat` | `openrouter-free` | 1 |

The model is a default, not a lock: use `/model <key>`, `--model <key>` or
`sygnif auth model <key>`. Task execution uses the full approved preset by
default; interactive turns may use capability-selected compact subsets.

## Registry integrity

`sygnif coherence` verifies that every registry entry has a callable function
and a valid JSON Schema, every preset tool resolves, every model fallback
exists, and the package/docs match the live registry. `sygnif tool-health`
reports which tools are actually installed and healthy in their execution
context (host, Kali or purple).
