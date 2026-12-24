// local-engine.js — ShieldWeb's keyless deterministic agent-network runtime.
//
// It runs the same published artifacts as the LLM runtime (agent-manifest.json,
// shieldweb.network.json, links.json and each peer's agent-manifest.json and
// network JSON) in this browser, with no model and no API key:
//
//   1. fetch and validate the caller's manifest and network (fail closed)
//   2. route through the front agent's link slots to the peer-network URLs in links.json
//   3. check the manifest's peer-policy allowlist for every peer origin
//   4. ask the visitor for explicit consent before contacting each peer origin
//   5. fetch-and-run each peer locally: validate its manifest + network and evaluate the
//      peer's published `shieldweb_local` analyzer data on the redacted text only
//   6. synthesize one verdict and the region playbook steps
//
// Private context (sly_data) never leaves the firewall: only `redacted` text is sent.

import { PLAYBOOKS, stepsFor } from "./data/playbooks.js";

export const LEVEL_RANK = { CLEAN: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
export const PEER_PURPOSE = {
  smishing_guard: "scores links, look-alike domains, urgency and credential lures in the message",
  voice_guard: "scores authority impersonation, safe-account stories and transfer demands in the call note",
  lockdown_playbook: "scores exposure signals and returns the lockdown playbook for the region",
};

const MAX_NETWORK_BYTES = 512 * 1024;
const MAX_TOOLS = 64;

export function isPlain(v) {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

/** Reject documents that would rely on build-time includes or substitutions (§2). */
export function assertDataOnly(value, path = "network") {
  if (typeof value === "string") {
    if (/\$\{[^}]+\}/.test(value)) throw new Error(`${path}: unresolved substitution in published data`);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((v, i) => assertDataOnly(v, `${path}[${i}]`));
    return;
  }
  if (isPlain(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (k === "include" || k === "include required") throw new Error(`${path}: include directive is not allowed in published data`);
      assertDataOnly(v, `${path}.${k}`);
    }
  }
}

/** Validate an agent-site manifest (§3.3). Returns the chosen network entry. */
export function validateManifest(manifest, networkName) {
  if (!isPlain(manifest)) throw new Error("agent-manifest.json is not a JSON object");
  if (!Array.isArray(manifest.networks) || !manifest.networks.length) throw new Error("manifest networks must be a non-empty array");
  const names = new Set();
  for (const n of manifest.networks) {
    if (!isPlain(n) || !n.name || !n.front_man || !n.hocon) throw new Error("each manifest network needs name, front_man and hocon");
    if (names.has(n.name)) throw new Error(`duplicate network name in manifest: ${n.name}`);
    names.add(n.name);
  }
  if (!networkName) return manifest.networks[0];
  const entry = manifest.networks.find((n) => n.name === networkName);
  if (!entry) throw new Error(`no published network named '${networkName}'; refusing to pick another one`);
  return entry;
}

/** Validate a resolved Neuro SAN agent-network document (§2.1, §3.1). */
export function validateNetwork(config, { frontMan = null } = {}) {
  if (!isPlain(config)) throw new Error("network is not a JSON object");
  assertDataOnly(config);
  if (!Array.isArray(config.tools) || !config.tools.length) throw new Error("network has no 'tools' array");
  if (config.tools.length > MAX_TOOLS) throw new Error("network lists too many agents");
  const names = new Set();
  for (const agent of config.tools) {
    if (!isPlain(agent) || typeof agent.name !== "string" || !agent.name) throw new Error("every agent needs a name");
    if (names.has(agent.name)) throw new Error(`duplicate agent name: ${agent.name}`);
    names.add(agent.name);
  }
  let front = frontMan;
  if (!front) {
    for (const a of config.tools) if (Array.isArray(a.tools)) { front = a.name; break; }
    front = front || config.tools[0].name;
  }
  if (!names.has(front)) throw new Error(`front agent '${front}' is not an agent in the network`);
  const linkSlots = new Set(Object.keys(config.link_slots || {}));
  for (const agent of config.tools) {
    const refs = agent.tools;
    if (refs === undefined) continue;
    if (!Array.isArray(refs)) throw new Error(`agent ${agent.name}: tools must be an array`);
    for (const ref of refs) {
      if (typeof ref === "string") {
        if (names.has(ref) || linkSlots.has(ref)) continue;
        if (/^https?:\/\//i.test(ref) || ref.startsWith("/")) continue;
        if (ref.startsWith("website_")) continue;
        throw new Error(`agent ${agent.name} references missing tool '${ref}'`);
      }
      if (isPlain(ref) && (ref.url || ref.toolbox)) continue;
      throw new Error(`agent ${agent.name} has an unsupported tool reference`);
    }
  }
  for (const a of config.tools) {
    if (a.class || a.toolbox) {
      if (typeof a.toolbox === "string" && a.toolbox.startsWith("website_")) continue;
      throw new Error(`agent ${a.name} uses an unsupported executable definition`);
    }
  }
  return { frontMan: front, linkSlots: [...linkSlots] };
}

/** The manifest's peer policy: deny unless the origin is allow-listed (§2.1, §3.2). */
export function originAllowed(origin, manifest) {
  let parsed;
  try { parsed = new URL(origin); } catch { return false; }
  if (parsed.protocol !== "https:") return false;
  const policy = manifest.peer_policy || {};
  if (policy.mode === "open") {
    const denied = (policy.deny_origins || []).map((u) => { try { return new URL(u).origin; } catch { return u; } });
    return !denied.includes(parsed.origin);
  }
  const allowed = (manifest.allowed_peers || []).map((u) => { try { return new URL(u).origin; } catch { return null; } }).filter(Boolean);
  return allowed.includes(parsed.origin);
}

/** Every URL in the text: with a scheme, or a bare domain ending in a known TLD. */
export function extractUrls(text) {
  const found = [];
  const seen = new Set();
  const add = (raw) => {
    const cleaned = raw.replace(/[.,;:!?)\]}"'”’]+$/g, "");
    if (!cleaned) return;
    const withScheme = /^https?:\/\//i.test(cleaned) ? cleaned : `http://${cleaned}`;
    let u;
    try { u = new URL(withScheme); } catch { return; }
    if (!u.hostname.includes(".")) return;
    const key = withScheme.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    found.push({ raw: cleaned, url: u });
  };
  const scheme = /https?:\/\/[^\s<>"'“”‘’)\]]+/gi;
  let m;
  while ((m = scheme.exec(text)) !== null) add(m[0]);
  const bare = /(?<![@\w./:-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:co\.kr|go\.kr|or\.kr|ac\.kr|[a-z]{2,6})(?::\d+)?(?:\/[^\s<>"'“”‘’)\]]*)?/gi;
  while ((m = bare.exec(text)) !== null) {
    if (/^https?$/i.test(m[0])) continue;
    add(m[0]);
  }
  return found;
}

function verdictFor(verdicts, score) {
  const sorted = [...(verdicts || [])].sort((a, b) => b.min - a.min);
  return sorted.find((v) => score >= v.min) || { min: 0, level: score > 0 ? "LOW" : "CLEAN", headline: score > 0 ? "Weak signals" : "No signals found" };
}

function termMatch(haystack, terms) {
  const lower = haystack.toLowerCase();
  for (const term of terms || []) {
    const t = String(term).toLowerCase();
    if (t && lower.includes(t)) return term;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Analyzers: evaluate the peer's published `shieldweb_local` data.
// ---------------------------------------------------------------------------

export function analyzeSmishing(local, text, { signals = {} } = {}) {
  const evidence = [];
  const seen = new Set();
  let score = 0;
  const add = (id, label, detail, points) => {
    if (seen.has(id)) return;
    seen.add(id);
    score += points;
    evidence.push({ id, label, detail, points });
  };
  const rules = local.url || {};
  const weights = rules.weights || {};

  const urls = extractUrls(text);
  for (const { url } of urls) {
    const host = url.hostname.toLowerCase();
    const hay = `${url.pathname}${url.search}`.toLowerCase();
    if (rules.shorteners?.some((s) => host === s || host.endsWith(`.${s}`))) {
      add("shortener", "Shortened link", `Host ${host} hides the real destination`, weights.shortener ?? 26);
    }
    if (rules.suspicious_tlds?.some((t) => host.endsWith(t))) {
      const tld = rules.suspicious_tlds.find((t) => host.endsWith(t));
      add("suspicious_tld", "Risky domain ending", `${host} ends with ${tld}, a TLD heavily used by scam sites`, weights.suspicious_tld ?? 16);
    }
    if (url.protocol === "http:") {
      add("insecure_http", "Plain http:// link", `${host} is served without HTTPS encryption`, weights.insecure_http ?? 12);
    }
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
      add("ip_host", "Link uses a raw IP address", `Host ${host} is an IP, not a company domain`, weights.ip_host ?? 24);
    }
    if (url.username || url.password || url.href.split("/").slice(0, 3).join("/").includes("@")) {
      add("at_symbol", "Tricky '@' in the link", "Text before '@' hides the real host", weights.at_symbol ?? 14);
    }
    if (host.includes("xn--")) {
      add("punycode", "Punycode look-alike host", `${host} can imitate another script's letters`, weights.punycode ?? 18);
    }
    const labelParts = host.split(/[.-]/);
    if (labelParts.filter(Boolean).length && (host.match(/-/g) || []).length >= 2) {
      add("hyphen_heavy", "Hyphen-padded host", `${host} is padded with hyphens to look official`, weights.hyphen_heavy ?? 8);
    }
    const lure = (rules.lure_paths || []).find((w) => hay.includes(w));
    if (lure) {
      add("lure_path", "Bait word in the link path", `The path contains “${lure}”`, weights.lure_path ?? 8);
    }
    for (const brand of rules.brands || []) {
      const official = (brand.domains || []).some((d) => host === d || host.endsWith(`.${d}`));
      if (official) continue;
      const hit = (brand.tokens || []).find((token) => {
        if (token.length >= 4) return host.includes(token);
        return labelParts.includes(token) || host.startsWith(`${token}-`) || host.includes(`-${token}-`) || host.endsWith(`-${token}`);
      });
      if (hit) {
        add("typosquat", "Look-alike domain", `${host} uses “${hit}” (${brand.name}) but is not on ${(brand.domains || [])[0]}`, weights.typosquat ?? 28);
        break;
      }
    }
  }
  if (signals.urlUsesRawIp && !seen.has("ip_host")) {
    add("ip_host", "Link uses a raw IP address", "An IP address hidden by the firewall appeared inside a link", weights.ip_host ?? 24);
  }

  for (const group of local.text?.groups || []) {
    const hit = termMatch(text, group.terms);
    if (hit) {
      add(group.id, group.label, `Matched “${hit}”`, group.weight ?? 8);
    }
  }

  if (!evidence.length && !urls.length) {
    // Nothing to say: clean.
  }

  score = Math.min(100, score);
  const v = verdictFor(local.verdicts, score);
  return {
    score,
    level: v.level,
    headline: v.headline,
    evidence: evidence.sort((a, b) => b.points - a.points),
    advice: local.advice || { do: [], dont: [] },
    triggers: v.level === "CLEAN" ? [] : ["smishing"],
    meta: { urls: urls.map((x) => x.raw), note: local.note || "" },
  };
}

export function analyzeVoice(local, text) {
  const evidence = [];
  let score = 0;
  for (const group of local.groups || []) {
    const hit = termMatch(text, group.terms);
    if (hit) {
      score += group.weight ?? 8;
      evidence.push({ id: group.id, label: group.label, detail: `Matched “${hit}”`, points: group.weight ?? 8 });
    }
  }
  score = Math.min(100, score);
  const v = verdictFor(local.verdicts, score);
  return {
    score,
    level: v.level,
    headline: v.headline,
    evidence: evidence.sort((a, b) => b.points - a.points),
    advice: local.advice || { do: [], dont: [] },
    triggers: v.level === "CLEAN" ? [] : ["voice"],
    meta: { note: local.note || "" },
  };
}

export function analyzeBreach(local, text, { signals = {} } = {}) {
  const evidence = [];
  let score = 0;
  const triggers = new Set();
  for (const group of local.groups || []) {
    const hit = termMatch(text, group.terms);
    if (hit) {
      score += group.weight ?? 8;
      evidence.push({ id: group.id, label: group.label, detail: `Matched “${hit}”`, points: group.weight ?? 8 });
      for (const t of group.triggers || []) triggers.add(t);
    }
  }
  if (signals.urlUsesRawIp) {
    // A hidden IP inside a link is itself an exposure hint, but it is already counted by
    // the smishing peer; keep the climb small and value-free.
    triggers.add("network");
  }
  score = Math.min(100, score);
  const v = verdictFor(local.verdicts, score);
  return {
    score,
    level: v.level,
    headline: v.headline,
    evidence: evidence.sort((a, b) => b.points - a.points),
    advice: local.advice || { do: [], dont: [] },
    triggers: v.level === "CLEAN" ? [] : [...triggers],
    meta: { note: local.note || "" },
  };
}

export const ANALYZERS = {
  smishing: analyzeSmishing,
  voice: analyzeVoice,
  breach: analyzeBreach,
};

// ---------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------

export class LocalShieldEngine {
  constructor({ siteBase, fetchImpl = null, networkName = "shieldweb", timeoutMs = 12000 } = {}) {
    this.siteBase = String(siteBase || "./").replace(/\/?$/, "/");
    this.fetchImpl = fetchImpl || ((...a) => fetch(...a));
    this.networkName = networkName;
    this.timeoutMs = timeoutMs;
    this.loaded = false;
  }

  async _json(url) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
    try {
      const resp = await this.fetchImpl(url, { signal: ctrl.signal, credentials: "omit", cache: "no-store" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status} for ${url}`);
      const text = await resp.text();
      if (text.length > MAX_NETWORK_BYTES) throw new Error(`response too large: ${url}`);
      return JSON.parse(text);
    } finally {
      clearTimeout(timer);
    }
  }

  /** Fetch and validate this site's manifest, network and links.json. */
  async load() {
    const manifest = await this._json(this.siteBase + "agent-manifest.json");
    const entry = validateManifest(manifest, this.networkName);
    const hoconUrl = new URL(entry.hocon, this.siteBase).href;
    const network = await this._json(hoconUrl);
    const { frontMan, linkSlots } = validateNetwork(network, { frontMan: entry.front_man });
    let links = {};
    try {
      const doc = await this._json(this.siteBase + "links.json");
      links = (doc.networks && doc.networks[this.networkName]) || {};
    } catch { links = {}; }

    const front = network.tools.find((t) => t.name === frontMan);
    const refs = Array.isArray(front?.tools) ? front.tools : [];
    const agentNames = new Set(network.tools.map((t) => t.name));
    const peers = [];
    for (const ref of refs) {
      if (typeof ref !== "string") continue;
      if (agentNames.has(ref) || ref.startsWith("website_")) continue;
      if (!linkSlots.includes(ref)) continue;
      const url = typeof links[ref] === "string" ? links[ref] : "";
      let origin = "";
      try { origin = url ? new URL(url).origin : ""; } catch { origin = ""; }
      const label = (network.link_labels && network.link_labels[ref]) || ref;
      peers.push({ ref, label, url, origin, purpose: PEER_PURPOSE[ref] || "analyzes the redacted text" });
    }

    this.manifest = manifest;
    this.entry = entry;
    this.network = network;
    this.frontMan = frontMan;
    this.links = links;
    this.peers = peers;
    this.loaded = true;
    return { manifest, network, peers };
  }

  /** Fetch one peer's manifest and network. Exact network name only — fail closed. */
  async fetchPeer(peer) {
    const url = new URL(peer.url);
    const name = decodeURIComponent(url.pathname.split("/").filter(Boolean).pop() || "");
    if (name !== peer.ref) throw new Error(`link ${peer.ref} points at network '${name}'; refusing to run a different network`);
    const folder = peer.url.replace(/\/[^/]*$/, "");
    const manifest = await this._json(`${folder}/agent-manifest.json`);
    const entry = validateManifest(manifest, name);
    const hoconUrl = new URL(entry.hocon, `${folder}/`).href;
    const network = await this._json(hoconUrl);
    validateNetwork(network, { frontMan: entry.front_man });
    const local = network.shieldweb_local;
    if (!isPlain(local) || !ANALYZERS[local.analyzer]) {
      throw new Error(`peer ${name} publishes no deterministic analyzer data`);
    }
    return { manifest, entry, network, local, fetched: { manifest: `${folder}/agent-manifest.json`, network: hoconUrl } };
  }

  /**
   * Run the local agent network over the already-redacted text.
   *
   * :param redacted: text with every secret replaced by [REDACTED:TYPE_n] tokens
   * :param signals: value-free derived signals from the firewall
   * :param region: "korea" | "global"
   * :param requestConsent: async ({peer, origin, payload}) => "allow" | "always" | "decline" | false
   * :param onProgress: (event) => void
   */
  async run({ redacted, signals = {}, region = "korea", requestConsent = null, onProgress = () => {}, sessionAllowed = new Set() }) {
    if (!this.loaded) await this.load();
    const payload = { text: redacted, region };
    const results = [];

    for (const peer of this.peers) {
      onProgress({ type: "peer.start", peer });
      if (!peer.url || !peer.origin) {
        results.push({ peer, status: "blocked", reason: "no published link in links.json", label: peer.label });
        onProgress({ type: "peer.done", peer, status: "blocked" });
        continue;
      }
      if (!originAllowed(peer.origin, this.manifest)) {
        results.push({ peer, status: "blocked", reason: `origin ${peer.origin} is not in the manifest's peer-policy allowlist`, label: peer.label });
        onProgress({ type: "peer.done", peer, status: "blocked" });
        continue;
      }
      if (!sessionAllowed.has(peer.origin)) {
        if (typeof requestConsent !== "function") {
          results.push({ peer, status: "declined", reason: "no consent hook; a peer is never contacted without consent", label: peer.label });
          onProgress({ type: "peer.done", peer, status: "declined" });
          continue;
        }
        const decision = await requestConsent({
          peer: { ref: peer.ref, label: peer.label, origin: peer.origin, url: peer.url },
          origin: peer.origin,
          purpose: peer.purpose,
          payload,
        });
        if (decision === "always") sessionAllowed.add(peer.origin);
        if (decision !== "allow" && decision !== "always") {
          results.push({ peer, status: "declined", reason: "visitor declined the contact", label: peer.label });
          onProgress({ type: "peer.done", peer, status: "declined" });
          continue;
        }
      }
      try {
        const fetched = await this.fetchPeer(peer);
        onProgress({ type: "peer.fetched", peer, fetched: fetched.fetched });
        const analysis = ANALYZERS[fetched.local.analyzer](fetched.local, redacted, { signals, region });
        results.push({
          peer,
          status: "ok",
          label: peer.label,
          analyzer: fetched.local.analyzer,
          fetched: fetched.fetched,
          ...analysis,
        });
        onProgress({ type: "peer.done", peer, status: "ok" });
      } catch (error) {
        results.push({ peer, status: "error", label: peer.label, reason: String(error.message || error) });
        onProgress({ type: "peer.done", peer, status: "error", error });
      }
    }

    return this.synthesize(results, region);
  }

  /** Combine peer findings into one verdict, triggers and the region playbook steps. */
  synthesize(results, region) {
    const ok = results.filter((r) => r.status === "ok");
    const byAnalyzer = {};
    for (const r of ok) byAnalyzer[r.analyzer] = r;

    let level = "CLEAN";
    let score = 0;
    for (const r of ok) {
      if (LEVEL_RANK[r.level] > LEVEL_RANK[level]) level = r.level;
      score = Math.max(score, r.score || 0);
    }

    const types = [];
    if (level !== "CLEAN") {
      // Name the case from the peer(s) that reached the overall level, so a call note is
      // not also labelled a message scam just because it mentions a code.
      const atLevel = (r) => r.level === level && LEVEL_RANK[r.level] >= LEVEL_RANK.MEDIUM;
      if (byAnalyzer.smishing && atLevel(byAnalyzer.smishing)) types.push("Smishing / phishing message");
      if (byAnalyzer.voice && atLevel(byAnalyzer.voice)) types.push("Voice phishing call");
      if (byAnalyzer.breach && atLevel(byAnalyzer.breach)) types.push("Data breach / account exposure");
    }
    if (!types.length && level !== "CLEAN") {
      const anyMid = ok.filter((r) => LEVEL_RANK[r.level] >= LEVEL_RANK.MEDIUM);
      if (anyMid.some((r) => r.analyzer === "voice")) types.push("Voice phishing call");
      if (anyMid.some((r) => r.analyzer === "smishing")) types.push("Smishing / phishing message");
      if (anyMid.some((r) => r.analyzer === "breach")) types.push("Data breach / account exposure");
    }
    const kind = types.length ? types.join(" + ") : (level === "CLEAN" ? "No threat signals found" : "Weak signals — verify before acting");

    const triggers = new Set();
    for (const r of ok) for (const t of r.triggers || []) triggers.add(t);
    const book = PLAYBOOKS[region] || PLAYBOOKS.global;
    const steps = level === "CLEAN" ? [] : stepsFor(region, [...triggers]);

    // Advice comes from the peer(s) that reached the overall level, so a smishing verdict
    // does not lecture about phone calls and a clean peer adds nothing.
    const topPeers = level === "CLEAN" ? [] : ok.filter((r) => r.level === level);
    const advicePeers = topPeers.length ? topPeers : (level === "CLEAN" ? [] : ok.filter((r) => LEVEL_RANK[r.level] >= LEVEL_RANK.MEDIUM));
    const adviceDo = [...new Set(advicePeers.flatMap((r) => (r.advice?.do || [])))];
    const adviceDont = [...new Set(advicePeers.flatMap((r) => (r.advice?.dont || [])))];

    const headline = ok.length
      ? ok.reduce((best, r) => (LEVEL_RANK[r.level] > LEVEL_RANK[best.level] ? r : best), ok[0]).headline
      : "No peer answered";
    const inconclusive = ok.length === 0;

    return {
      verdict: {
        inconclusive,
        level,
        score,
        kind: inconclusive ? "Inconclusive — no peer agent could be contacted" : kind,
        headline,
        region,
        triggers: [...triggers],
        advice: { do: adviceDo, dont: adviceDont },
        steps,
        contacts: level === "CLEAN" ? [] : book.contacts,
        book: { id: book.id, label: book.label, title: book.title, note: book.note },
      },
      peers: results,
    };
  }
}

/** A plain-text report for the Copy button. */
export function buildReport({ verdict, firewall, regionLabel, engineLabel }) {
  const lines = [];
  lines.push("ShieldWeb report");
  lines.push(`Generated: ${new Date().toISOString()} · Region: ${regionLabel} · Engine: ${engineLabel}`);
  lines.push("");
  lines.push(`VERDICT: ${verdict.level} (risk score ${verdict.score}/100) — ${verdict.kind}`);
  lines.push(`${verdict.headline}`);
  lines.push("");
  lines.push(`PRIVACY FIREWALL: ${firewall.items.length} item(s) quarantined locally — none were sent to any peer.`);
  for (const it of firewall.items) lines.push(`  - ${it.label}: ${it.preview} → ${it.token}`);
  if (!firewall.items.length) lines.push("  - no personal data found");
  lines.push("");
  if (verdict.advice.do.length) {
    lines.push("WHAT TO DO NOW");
    verdict.advice.do.forEach((a, i) => lines.push(`${i + 1}. ${a}`));
    lines.push("");
  }
  if (verdict.advice.dont.length) {
    lines.push("DO NOT");
    verdict.advice.dont.forEach((a) => lines.push(`- ${a}`));
    lines.push("");
  }
  if (verdict.steps.length) {
    lines.push(`OFFICIAL PLAYBOOK — ${verdict.book.title}`);
    verdict.steps.slice(0, 8).forEach((s, i) => {
      lines.push(`${i + 1}. [${s.severity.toUpperCase()}] ${s.title}`);
      lines.push(`   ${s.how}`);
      if (s.contact) lines.push(`   Contact: ${s.contact}`);
      if (s.url) lines.push(`   ${s.url}`);
    });
    lines.push("");
    lines.push("OFFICIAL CONTACTS");
    for (const c of verdict.contacts) lines.push(`- ${c.name}${c.tel ? ` · ${c.tel}` : ""}${c.url ? ` · ${c.url}` : ""}`);
  }
  return lines.join("\n");
}
