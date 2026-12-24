# ShieldWeb — Open Agentic Web specification compliance & community guide

Reference: *Minimum Viable Specification for a Worldwide Agentic Web — MVP Profile 0.3 (18 Nov 2026)*
https://github.com/cognizant-ai-labs/agentic-web/blob/main/docs/worldwide_agentic_web_mvp_spec.md

## 1. Spec checklist

### §2 — Tenet One: common multi-agent representation

| Requirement | How ShieldWeb does it |
| --- | --- |
| Neuro SAN HOCON data model | `shieldweb.hocon` is the authoring source; the published `shieldweb.network.json` is built from it with the official `agentify-website` builder and the browser runtime's own HOCON parser. |
| Resolved, data-only artifact | No `include` directives, no `${ENV}` substitutions, no publisher paths. `local-engine.js → assertDataOnly()` and the runtime reject both. |
| Identity & metadata | `metadata.description`, `metadata.sample_queries`, `front_man: shieldweb_guardian`. |
| Internal agents + tools | Front agent `shieldweb_guardian`; two build-added toolbox agents for the site actions; three link-slot peer tools (`smishing_guard`, `voice_guard`, `lockdown_playbook`). |
| Invocation schemas | Every agent declares JSON-Schema `parameters.request`. Site actions declare `inputSchema` (`additionalProperties: false`). |
| Model settings | `llm_config.model_name: google/gemma-4-31b-it:free` (a hint only; the visitor's router/model wins). |
| Private context rules | `allow.to_upstream.sly_data: ["pii_quarantine"]` on the front agent only. No `to_downstream` rule → nothing is forwarded to a peer (deny by default). Named fields only (no `"*"`). |
| External capabilities | Link slots resolved through `links.json`; peer origins restricted by `allowed_peers`. No MCP server, no coded-tool bundle (unsupported executable definitions fail validation). |

### §3 — Tenet Two: browser execution and site composition

| Requirement | How ShieldWeb does it |
| --- | --- |
| Parse and validate | `local-engine.js → validateManifest / validateNetwork`; the reference runtime's own `validateNetwork` runs in LLM mode. Malformed networks, duplicate agent names, missing tool references, an invalid front agent and unsupported executable definitions all fail before any run. |
| Run the agent loop | LLM mode: reference runtime (`runtime/`) with streaming, tool calls, delegation, bounded history (24 turns) and a 90 s deadline per message. Local mode: deterministic orchestrator over the same graph. |
| Grounded capability | Two local site actions (`website_get_region_profile`, `website_get_lockdown_status`) registered by `site-actions.js` (read-only). |
| Report outcomes accurately | Local engine marks each peer `ok / declined / blocked / error` with the reason; the reference runtime reports tool failures as failed tool calls. |
| Bound execution | Local engine: 12 s fetch timeout, 512 KB per artifact, ≤ 64 tools, ≤ 1 call per peer. Runtime: `max_steps: 12`, 90 s per message, 4 remote calls, 1 call per peer, depth/cycle checks. |
| Peer protocol (§3.2) | Reference: `fetch-and-run-locally` — URL's last path segment is the network name, sibling folder is the site base, `agent-manifest.json` → exact-match network entry → `hocon` URL. Local engine implements the same steps and **refuses** when the last segment ≠ the link name. |
| Consent | `onConsent` hook → ShieldWeb's consent card shows origin, peer network, purpose and the exact redacted payload; **Allow / Always allow (session) / Decline**. Per-origin session memory only on "always". |
| Result return | Peer answers return through the normal tool-result path. No private-context field returns (`from_downstream` unset). |
| Per-hop policy | Each peer's manifest is `peer_policy.mode: closed` with `allowed_peers: []`, so a peer can never reach another origin. |

### §3.3 — Minimum public files

| File | URL |
| --- | --- |
| Caller manifest | `https://lgchan1992-art.github.io/shieldweb-agentic/agent-manifest.json` |
| Caller network | `https://lgchan1992-art.github.io/shieldweb-agentic/shieldweb.network.json` |
| Link map | `https://lgchan1992-art.github.io/shieldweb-agentic/links.json` |
| Peer A manifest / network | `https://cdn.jsdelivr.net/gh/lgchan1992-art/shieldweb-agentic@main/peers/smishing-guard/agent-manifest.json` · `…/smishing_guard.network.json` |
| Peer B manifest / network | `…/peers/voice-guard/agent-manifest.json` · `…/voice_guard.network.json` |
| Peer C manifest / network | `…/peers/lockdown-playbook/agent-manifest.json` · `…/lockdown_playbook.network.json` |
| Runtime | `https://lgchan1992-art.github.io/shieldweb-agentic/runtime/` (reference runtime, unchanged) |
| Discovery (optional) | `.well-known/nsdeploy.json`, `.well-known/nsdeploy-agent.json`, `agent-mcp.json`, `bridge/` |

GitHub Pages serves every file with `Access-Control-Allow-Origin: *`; jsDelivr (the peer origin)
does too.

### §4 — Tenet Three: pluggable inference

| Requirement | How ShieldWeb does it |
| --- | --- |
| Default inference | The **keyless local engine**: no model, no key, no cost — the network runs deterministically in the browser. |
| Optional BYOK | Settings panel: provider (OpenRouter / OpenAI / custom OpenAI-compatible), model, router base URL, API key (`type=password`). Saved to `localStorage` via the reference `byok.js` store (`nsweb-byok-profiles-v1`). |
| Credential handling | The key is only attached as `Authorization: Bearer` to the chosen router's `…/chat/completions`. Never in URLs, manifests, prompts, peer requests or traces. "Use local engine (no key)" deletes the stored profile. |
| Router-only disclosure | Peers inherit the caller's router; peer manifests carry no funding and cannot override it (`selectPeerRouter`). |
| Static BYOK | Direct browser call to OpenRouter (CORS allowed). Missing key stops the model call with a setup message. |

### §5 — Cross-cutting security & privacy

| Requirement | How ShieldWeb does it |
| --- | --- |
| Untrusted instructions | Peer definitions are treated as data. The local engine never executes them (data only); the runtime validates them before use. |
| Explicit destinations | The consent card names the origin host, the peer network, the purpose and the exact payload. |
| Consent before contact | No peer manifest is fetched before the visitor allows it (both engines). `Always allow` is per origin for the session only. |
| Private context by exception | `pii_quarantine` is kept browser-side only; the peer payload is `{text: redacted, region}`. |
| Destination-scoped policy | Consent is tracked per peer origin; manifest `deny_origins` honored in open mode. |
| Fail closed | Allowlist miss → `blocked` (no consent card, no fetch). Wrong network name → error. Missing analyzer data → error. Timeout/size limits → error. |
| User-owned writes | No write/irreversible actions exist; both site actions are `read`. |
| Observable execution | Firewall audit log, peer ledger (waiting → consent → running → done/declined), per-peer evidence with points, and (LLM mode) tool-call chips. |

### §6 — MVP interoperability checks

* Publish a multi-agent HOCON network + manifest from a plain HTTPS host — ✅ GitHub Pages + jsDelivr.
* Load and run it in a browser with the default (keyless) path, and with a user-selected key — ✅.
* Call an internal agent and a grounded capability — ✅ `website_get_region_profile` + 3 peer networks.
* After approval, load an exact named network from a second origin and run it locally — ✅ `cdn.jsdelivr.net` peers.
* Show the second site never receives the key and cannot change the router — ✅ peers get no `Authorization`; keys only go to the router.
* Show private context is absent at the peer unless explicitly allowed — ✅ `pii_quarantine` has no downstream allow rule.
* Stop an invalid network, a cycle, an over-budget request and a denied origin with visible errors — ✅ validation errors, `deny_origins`, 1-call-per-peer budget, allowlist `blocked` state.

## 2. Peer data contract (`shieldweb_local`)

Each peer network JSON carries a deterministic dataset so the keyless local engine can evaluate
the same peer. The LLM instructions live in `tools[0].instructions`; the dataset lives in
`shieldweb_local`. Both are public, inspectable data.

```jsonc
"shieldweb_local": {
  "protocol": "shieldweb-local-analyzer/1",
  "analyzer": "smishing" | "voice" | "breach",
  "note": "limitations in one line",
  "verdicts": [ {"min": 70, "level": "CRITICAL", "headline": "..."}, ... ],  // descending min
  // smishing only:
  "url": { "shorteners": [], "suspicious_tlds": [], "lure_paths": [],
           "brands": [{"name": "...", "tokens": ["..."], "domains": ["..."]}],
           "weights": {"shortener": 26, "typosquat": 28, ...} },
  // smishing / voice / breach text signals:
  "text": { "groups": [ {"id": "...", "label": "...", "weight": 12, "terms": ["..."]} ] },   // smishing
  "groups": [ {"id": "...", "label": "...", "weight": 18, "terms": ["..."], "triggers": ["breach"]} ], // voice / breach
  "advice": { "do": ["..."], "dont": ["..."] }
}
```

Score = sum of matched signal weights, capped at 100. Level = first verdict whose `min` ≤ score.
Triggers from the breach peer (`breach`, `account`, `network`, `money_sent`, `smishing`, `voice`)
select the official playbook steps from `data/playbooks.js`.

## 3. How to add your own defense peer

1. **Copy** `peers/smishing-guard/` → `peers/<your-peer>/`. Rename the `.hocon`, the network name
   and the front agent name to `<your_peer>` (they must match the last path segment of the URL).
2. **Manifest**: edit `brand`, `networks[0].name/front_man/hocon`, `description`, `sample_queries`.
   Keep `allowed_peers: []`, `peer_policy.mode: "closed"`, `llm_router.mock: false` — a peer runs on
   the caller's router and key.
3. **HOCON**: write `tools[0].instructions` for LLM mode, and a `shieldweb_local` block for the
   keyless local engine (pick `analyzer: "smishing" | "voice" | "breach"`, or extend
   `ANALYZERS` in `local-engine.js` with your own analyzer and a new protocol name).
4. **Host** the folder on any HTTPS host that sends `Access-Control-Allow-Origin: *`.
5. **Bind** it in the caller:
   * `links.json` → `networks.shieldweb.<your_peer> = "https://host/path/<your_peer>"`
   * `shieldweb.hocon` → add `<your_peer>` to `link_slots`, `link_labels` and the front agent's `tools`
   * `agent-manifest.json` → add the host origin to `allowed_peers`
6. **Rebuild**: `AGENTIFY_SKILL_DIR=… node scripts/build.mjs` → `node --test tests/*.test.mjs`.

The official playbook data (`data/playbooks.js`) is also shared through the action bridge
(`bridge/bridge-actions.js`, `get_region_profile`, `callerOrigins: ["*"]`) so **other** agentic
websites can read ShieldWeb's public official-contacts data after loading the network by URL.

## 4. Conformance check results (live site, 2026-12-25 KST)

Command (official checker from `cognizant-ai-labs/agentic-web`, no API key set → the real-model step is the only skipped item):

```shell
node conformance/check_site.mjs https://lgchan1992-art.github.io/shieldweb-agentic/ --scripted-only
```

Result: **PASS** — files and page meet the Stage 1 criteria.

| Check | Result | Note |
| --- | --- | --- |
| S1 site.url, S2 site.https | PASS | GitHub Pages HTTPS, `Access-Control-Allow-Origin: *` |
| M1–M5 manifest.* | PASS | manifest, CORS, networks, BYOK router (`openrouter.ai/api/v1`), peer policy (1 allow-listed origin) |
| L1 links.read | PASS | links.json public JSON |
| N1–N12 network.* | PASS | public, CORS, parses, data-only, unique agents, front agent, instructions, references, peer URLs (3), grounded (2 site actions), private-context rule (`to_upstream: pii_quarantine`), no coded tools |
| F1 files.secrets | PASS | no API key in public files |
| R1 runtime.reference | PASS | the reference runtime loads it and starts at `shieldweb_guardian` |
| P1 page.runs | PASS | 7 model requests to `openrouter.ai` with `shieldweb_guardian` instructions; the scripted model stood in as the model |
| P2 page.model | INFO | skipped (--scripted-only; no real key in the check environment) |
| P3 page.grounded | PASS | `website_get_lockdown_status` offered, called, result returned |
| P4 page.asks | INFO | no irreversible action is offered — none needed a question |
| P5 page.partner | PASS | the page asked before it contacted `lockdown_playbook`; the check declined and the page sent nothing |
| P6 page.key | PASS | the check's key went only to the model router (`openrouter.ai`) |

The same check passed against a localhost copy (`--local-site --scripted-only`) before deployment.

## 5. Known limitations

* Offline signals only: no WHOIS, DNS, reputation lookups or live link checks (privacy by design).
* The local engine is rule-based: novel wording may score lower; the LLM path is available for
  free-form cases.
* Playbook numbers and sites were checked in December 2026 against official sources; always
  confirm on the official site.
* A truly static bundle has no server-side rate limiting or analytics by design ("no cookies,
  no analytics").
