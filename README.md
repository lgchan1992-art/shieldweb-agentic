# 🛡️ ShieldWeb — Privacy-First Scam Defense on the Open Agentic Web

**Open Agentic Web Challenge** entry · *Personal Privacy-First Phishing, Breach & Account-Lockdown Agent Network*

> Check it before you click it. Paste a suspicious text, a call note or a breach notice.
> ShieldWeb hides your personal data **in your browser first**, then asks three peer agents —
> each on its own origin, each only after your consent — to score the scam and return the
> official next steps for your region (🇰🇷 Korea / 🌍 Global).

| | |
| --- | --- |
| **Live site** | https://lgchan1992-art.github.io/shieldweb-agentic/ |
| **Manifest** | https://lgchan1992-art.github.io/shieldweb-agentic/agent-manifest.json |
| **Network** | https://lgchan1992-art.github.io/shieldweb-agentic/shieldweb.network.json |
| **Link map** | https://lgchan1992-art.github.io/shieldweb-agentic/links.json |
| **Peer A** | https://cdn.jsdelivr.net/gh/lgchan1992-art/shieldweb-agentic@main/peers/smishing-guard/smishing_guard |
| **Peer B** | https://cdn.jsdelivr.net/gh/lgchan1992-art/shieldweb-agentic@main/peers/voice-guard/voice_guard |
| **Peer C** | https://cdn.jsdelivr.net/gh/lgchan1992-art/shieldweb-agentic@main/peers/lockdown-playbook/lockdown_playbook |
| **License** | MIT (runtime: Apache-2.0, see `runtime/LICENSE.txt`) |

No API key is needed to try everything: the site ships a **keyless deterministic local engine**
that evaluates the same published agent network. An optional **BYOK LLM panel** (OpenRouter,
OpenAI or any OpenAI-compatible router) runs the same network through the reference browser
runtime with the visitor's own key.

---

## Why ShieldWeb

Phishing is now multi-channel — smishing links, voice-phishing calls that push "safe accounts"
and remote-control apps, and data breaches that turn leaked passwords into account takeovers.
The people hit hardest (and least served in English) are Korean users, who need the exact
official channels: 지급정지, the three 안심차단 blocks, M-Safer, the FSS exposure registry, 118 /
1332 / 1394 / 112, overseas-IP and carrier billing blocks.

At the same time, asking an AI network for help with a leaked message means handing it your
account number, ID number and phone number. ShieldWeb flips that: **the sensitive values never
leave the browser at all**. They are quarantined as private context (`sly_data.pii_quarantine`)
and every peer agent sees only tokenized text like `[REDACTED:ACCOUNT_1]`.

## One-click demo cases

| Case | What it shows |
| --- | --- |
| 📦 **Smishing: fake parcel link** | look-alike domain, risky TLD, plain http, bait path, delivery + unpaid-fee lures, masked phone/account/name |
| 📞 **Voice phishing: impersonation + transfer** | fake investigator, "safe account", secrecy pressure, remote-control app, OTP request |
| 🔐 **Data breach & credential leak** | leak notice + reused password + foreign-IP sign-in; masked email and IP; breach/account/network lockdown steps |
| ✅ **Clean message** | false-positive check: every peer stays `CLEAN` |

## Screenshots (live site)

| | |
| --- | --- |
| ![Initial page](screenshots/01_initial.png) **1. Landing + demo cases** | ![Consent gate](screenshots/02_consent_gate.png) **2. Consent gate — origin, purpose, exact redacted payload** |
| ![Peer findings](screenshots/03_peer_findings.png) **3. Three peer agents answer after consent** | ![Verdict](screenshots/04_verdict_playbook.png) **4. Verdict + official region playbook** |
| ![Dark theme](screenshots/05_dark_theme.png) **5. Dark theme** | |

## Architecture

```
 ┌──────────────────────────── ShieldWeb caller site (GitHub Pages) ───────────────────────────┐
 │  index.html + app.js + styles.css                                                           │
 │                                                                                             │
 │  pasted text ──▶ firewall.js   Local Privacy Firewall                                      │
 │                     │  finds account/card/ID/phone/email/IP/name/secret                     │
 │                     │  → [REDACTED:TYPE_n] tokens in `redacted`                            │
 │                     │  → originals quarantined in sly_data.pii_quarantine (memory only)   │
 │                     ▼                                                                       │
 │  agent-manifest.json ─▶ shieldweb.network.json (resolved Neuro SAN, data only)              │
 │        │ link_slots: smishing_guard · voice_guard · lockdown_playbook                       │
 │        ▼ links.json (peer-network URLs) + peer_policy allowlist (https://cdn.jsdelivr.net) │
 │  consent gate (origin + purpose + exact redacted payload)  ◀── visitor must allow         │
 │        │                                                                                    │
 │        ├── Local engine (no key) ── fetch-and-run each peer, evaluate shieldweb_local data │
 │        └── BYOK LLM ── reference browser runtime (runtime/) → model router (OpenRouter…)  │
 │                                                                                             │
 │  verdict + evidence + official region playbook + localStorage lockdown checklist            │
 └─────────────────────────────────────────────────────────────────────────────────────────────┘
        │ fetch (CORS, after consent)                     │ fetch (CORS, after consent)
        ▼                                                 ▼
  Peer A · smishing_guard                          Peer B · voice_guard              Peer C · lockdown_playbook
  (cdn.jsdelivr.net/gh/…/peers/smishing-guard)      (…/peers/voice-guard)             (…/peers/lockdown-playbook)
  own agent-manifest.json + <network>.network.json  own manifest + network            own manifest + network
```

Each peer is a **separate published agent-network site**: its own folder, its own
`agent-manifest.json`, its own resolved `<network>.network.json`. The caller resolves the
link-slot names in `shieldweb.network.json` through `links.json`, checks the manifest's
`peer_policy` allowlist, asks the visitor's consent, then **fetches the peer definition and runs
it in the caller's browser** — the spec's fetch-and-run model (§3.2).

### Private context (`sly_data`) — deny by default

* The firewall returns `sly_data.pii_quarantine = { items: [{ token, kind, value }], count }`.
* The front agent declares `allow.to_upstream.sly_data: ["pii_quarantine"]` so the browser keeps
  the quarantine for the chat (never in a prompt).
* There is **no `to_downstream` / `from_downstream` allow rule**, so no private-context field is
  ever forwarded to a peer network. The peer request carries only `{ text: redacted, region }`.

### Peer-policy allowlist

`agent-manifest.json` → `"allowed_peers": ["https://cdn.jsdelivr.net"]`, `"peer_policy": {"mode": "closed"}`.
Both the reference runtime and the local engine refuse any peer origin that is not on the
allowlist, before any consent card or fetch.

### Works with zero keys — and with your own LLM

* **Local engine (default)** — `local-engine.js` validates the manifest, the network and
  `links.json`, enforces the allowlist, asks consent per peer origin, fetches and validates each
  peer, then evaluates that peer's published `shieldweb_local` analyzer dataset (signals,
  weights, verdict thresholds, advice, triggers). Same files, same graph, no model, no network
  requests to AI providers.
* **BYOK LLM (optional)** — the page drives the reference browser runtime (`runtime/`) with your
  key: model → OpenRouter (default) / OpenAI / custom OpenAI-compatible router. The key is stored
  in this browser's `localStorage` only and is attached only to requests to your router. Peer
  definitions run locally on your key; peer sites never receive the key.

## Try it locally

```shell
python3 -m http.server 8090 --directory .
# open http://localhost:8090/
```

## Build & test

```shell
# 1) rebuild <network>.network.json + discovery files with the official builder
git clone --depth 1 https://github.com/cognizant-ai-labs/agentic-web /tmp/agentic-web
AGENTIFY_SKILL_DIR=/tmp/agentic-web/skills/agentify-website node scripts/build.mjs

# 2) unit tests (firewall, analyzers, local engine, published files)
node --test tests/*.test.mjs

# 3) the challenge's own conformance check (files + page)
node /tmp/agentic-web/conformance/check_site.mjs https://lgchan1992-art.github.io/shieldweb-agentic/
```

> The official `build_network.mjs` reports a few WARNINGS for this network by design: it prefers
> partner URLs written directly in `tools`, while ShieldWeb uses named **link slots + `links.json`**
> (so the runtime's tool names stay clean and the peer URLs can be re-bound without touching the
> network) and has no CRUSE block (the UI renders a text-first report). Errors: 0.

## Repository layout

| Path | What it is |
| --- | --- |
| `index.html`, `styles.css`, `app.js` | the product UI |
| `firewall.js` | Local Privacy Firewall (PII detection → tokens → `sly_data` quarantine) |
| `local-engine.js` | keyless deterministic runtime of the published agent network |
| `data/playbooks.js` | official region playbooks (contacts + steps), shared by UI, site action and bridge |
| `site-actions.js`, `site-state.js` | read-only site actions (`website_get_region_profile`, `website_get_lockdown_status`) |
| `bridge/` | action bridge: shares the public region playbook with any agentic site |
| `agent-manifest.json` | manifest: network, BYOK router, peer_policy allowlist, actions |
| `shieldweb.hocon` → `shieldweb.network.json` | top network (front agent + 2 site-action toolbox agents + 3 link slots) |
| `links.json` | peer-network link map (the three peer URLs) |
| `peers/smishing-guard/` | Peer A · **smishing_guard** · manifest + network |
| `peers/voice-guard/` | Peer B · **voice_guard** · manifest + network |
| `peers/lockdown-playbook/` | Peer C · **lockdown_playbook** · manifest + network |
| `runtime/` | reference browser runtime (copy of agentify-website runtime, unchanged) |
| `scenarios.js` | the four demo cases |
| `docs/SPEC_COMPLIANCE.md` | spec-by-spec checklist + how to add your own defense peer |
| `tests/` | node:test suite (26 tests) |

## Add your own defense peer (community)

`peers/smishing-guard/` is the template. In short:

1. Copy the folder, rename the network (`<your_peer>.hocon` → `<your_peer>.network.json`,
   `agent-manifest.json`, front agent name = network name).
2. Write the agent instructions for LLM mode **and** a `shieldweb_local` block with your
   analyzer dataset (see `docs/SPEC_COMPLIANCE.md` → "Peer data contract").
3. Publish it on any HTTPS host with CORS (`Access-Control-Allow-Origin: *`).
4. Bind a link slot in `links.json` (`networks.shieldweb.<your_peer> = "<peer folder>/<your_peer>"`),
   add the name to `link_slots` and the front agent's `tools`, add the origin to `allowed_peers`.
5. Rebuild with `node scripts/build.mjs`, add a test, open a PR.

Banks, carriers, or regional regulators can publish a peer that returns their own official
contacts for the visitor's country without changing ShieldWeb's code.

## What ShieldWeb does not do

* It does not freeze accounts, file reports, call anyone, or access your bank.
* It does not fetch remote WHOIS/DNS or visit suspicious links (offline signals only).
* It does not store your pasted message or personal data: quarantine lives in memory, the
  checklist in `localStorage`, the BYOK key in `localStorage`.
* Official phone numbers and sites are public data checked in Dec 2026; verify on the official
  site before acting (the app never asks you to use a number from the suspicious message).

## Credits

Built for the **Open Agentic Web Challenge** (Cognizant AI Lab · MIT NANDA · Mozilla Otari · AWS).
Runtime: nsdeploy browser runtime via the `agentify-website` skill (Apache-2.0).
Spec: Worldwide Agentic Web MVP Profile 0.3 — https://github.com/cognizant-ai-labs/agentic-web
