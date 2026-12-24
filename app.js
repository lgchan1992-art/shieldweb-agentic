// app.js — ShieldWeb's page controller.
//
// Two engines run the same published agent network:
//   • Local engine (default, no key): ./local-engine.js — deterministic, keyless, private.
//   • BYOK LLM engine: the reference browser runtime (./runtime/index.js), driven from this
//     page, with the visitor's own key sent only to the visitor's chosen router.
// The Local Privacy Firewall (./firewall.js) always runs first, before either engine.

import { SCENARIOS } from "./scenarios.js";
import { scanPii, QUARANTINE_KEY } from "./firewall.js";
import { LocalShieldEngine, buildReport, LEVEL_RANK, PEER_PURPOSE } from "./local-engine.js";
import { PLAYBOOKS, stepsFor, SEVERITY_ORDER } from "./data/playbooks.js";
import { readRegion, writeRegion, readChecklist, writeChecklist } from "./site-state.js";
import {
  loadByokStore, getSelectedByokProfile, upsertByokProfile, deleteByokProfile, saveTabByokSetup, loadTabByokSetup,
} from "./runtime/byok.js";

const $ = (sel) => document.querySelector(sel);
const siteBase = new URL("./", import.meta.url).href;

const PROVIDERS = {
  openrouter: { label: "OpenRouter", router: "https://openrouter.ai/api/v1", model: "google/gemma-4-31b-it:free" },
  openai: { label: "OpenAI", router: "https://api.openai.com/v1", model: "gpt-4o-mini" },
  custom: { label: "Custom router", router: "", model: "" },
};

const REGION_LABEL = { korea: "🇰🇷 Korea", global: "🌍 Global" };
const ENGINE_KEY = "shieldweb.engine";
const THEME_KEY = "shieldweb.theme";

const state = {
  region: readRegion(),
  engineMode: "local",
  running: false,
  sessionConsent: new Set(),
  localEngine: null,
  llm: { engine: null, trace: null },
  ledger: [],          // [{ ref, label, origin, status }]
  lastFw: null,
  lastResult: null,
  lastTriggers: [],
};

// ---------------------------------------------------------------------------
// small DOM helpers
// ---------------------------------------------------------------------------
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k === "html") el.innerHTML = v;
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(el.dataset, v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/** Tiny, safe Markdown → HTML for the LLM answer (escapes everything first). */
function renderMarkdown(md) {
  const lines = escapeHtml(md).split(/\r?\n/);
  const out = [];
  let inList = null;
  let inCode = false;
  const inline = (t) => t
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/(^|\s)\*([^*\s][^*]*)\*/g, "$1<em>$2</em>")
    .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
  const closeList = () => { if (inList) { out.push(`</${inList}>`); inList = null; } };
  for (const raw of lines) {
    if (/^\s*```/.test(raw)) { closeList(); inCode = !inCode; out.push(inCode ? "<pre>" : "</pre>"); continue; }
    if (inCode) { out.push(raw); continue; }
    const line = raw.trimEnd();
    if (!line.trim()) { closeList(); continue; }
    let m;
    if ((m = /^(#{1,4})\s+(.*)$/.exec(line))) { closeList(); out.push(`<h${m[1].length + 1}>${inline(m[2])}</h${m[1].length + 1}>`); continue; }
    if ((m = /^\s*[-*•]\s+(.*)$/.exec(line))) { if (inList !== "ul") { closeList(); out.push("<ul>"); inList = "ul"; } out.push(`<li>${inline(m[1])}</li>`); continue; }
    if ((m = /^\s*\d+[.)]\s+(.*)$/.exec(line))) { if (inList !== "ol") { closeList(); out.push("<ol>"); inList = "ol"; } out.push(`<li>${inline(m[1])}</li>`); continue; }
    closeList();
    out.push(`<p>${inline(line)}</p>`);
  }
  closeList();
  if (inCode) out.push("</pre>");
  return out.join("\n");
}

let toastTimer = null;
function toast(msg) {
  const t = $("#sw-toast");
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 3200);
}

// ---------------------------------------------------------------------------
// theme + region
// ---------------------------------------------------------------------------
function initTheme() {
  let theme = null;
  try { theme = localStorage.getItem(THEME_KEY); } catch {}
  if (theme !== "light" && theme !== "dark") {
    theme = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }
  document.documentElement.dataset.theme = theme;
  $("#sw-theme-toggle").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem(THEME_KEY, next); } catch {}
  });
}

function applyRegion(region) {
  state.region = region === "global" ? "global" : "korea";
  writeRegion(state.region);
  for (const btn of document.querySelectorAll(".seg-btn")) {
    btn.setAttribute("aria-pressed", String(btn.dataset.region === state.region));
  }
  $("#sw-region-note").textContent = `Region: ${REGION_LABEL[state.region]}`;
  $("#checklist-region").textContent = REGION_LABEL[state.region];
  $("#contacts-region-label").textContent = state.region === "korea" ? "Korea" : "Global";
  // Re-synthesize the last local verdict for the newly chosen region.
  if (state.lastResult && state.localEngine && state.engineMode === "local" && state.lastFw) {
    try {
      const res = state.localEngine.synthesize(state.lastResult.peers, state.region);
      state.lastResult = res;
      state.lastTriggers = res.verdict.triggers || [];
      renderVerdict(res.verdict, state.lastFw);
    } catch (err) {
      console.error("Could not re-synthesize the verdict for the region:", err);
    }
  }
  renderChecklist(state.lastTriggers);
}

// ---------------------------------------------------------------------------
// the Local Privacy Firewall panel
// ---------------------------------------------------------------------------
function renderFirewall(fw) {
  const stateBadge = $("#sw-firewall-state");
  stateBadge.className = "badge " + (fw.items.length ? "ok" : "clean");
  stateBadge.textContent = fw.items.length ? `${fw.items.length} masked` : "clear";

  $("#stat-quarantined").textContent = String(fw.items.length);
  $("#stat-raw-sent").textContent = "0";
  $("#stat-sly").textContent = fw.items.length ? "1" : "0";

  const list = $("#audit-list");
  list.replaceChildren();
  if (!fw.items.length) {
    list.append(h("p", { class: "audit-empty", text: "✓ No personal data found — nothing needed to be hidden." }));
  } else {
    for (const it of fw.items) {
      list.append(h("div", { class: "audit-row" },
        h("span", { class: "audit-kind", text: it.label }),
        h("span", { class: "audit-main" },
          h("div", { class: "audit-preview", text: it.preview }),
          h("div", { class: "audit-token", text: `${it.token} · kept in sly_data.pii_quarantine (browser only)` }),
        ),
      ));
    }
  }
  renderPayloadPreview(fw);
}

function renderPayloadPreview(fw) {
  const payload = {
    peer_payload: { text: fw.redacted, region: state.region },
    sly_data_withheld: { [QUARANTINE_KEY]: `${fw.quarantine.count} item(s) stay in this browser — no to_downstream allow rule` },
  };
  $("#payload-json").textContent = JSON.stringify(payload, null, 2);
}

// ---------------------------------------------------------------------------
// consent gate (shared by the local engine and the reference runtime hook)
// ---------------------------------------------------------------------------
let consentResolver = null;
function showConsent({ title, origin, peer, purpose, payloadText }) {
  return new Promise((resolve) => {
    if (consentResolver) { const prev = consentResolver; consentResolver = null; prev("decline"); }
    consentResolver = resolve;
    $("#consent-title").textContent = title;
    $("#consent-origin").textContent = origin;
    $("#consent-peer").textContent = peer;
    $("#consent-purpose").textContent = purpose;
    $("#consent-payload").textContent = payloadText;
    const layer = $("#consent-layer");
    layer.hidden = false;
    $("#consent-allow").focus();
  });
}
function answerConsent(decision) {
  if (!consentResolver) return;
  const resolve = consentResolver;
  consentResolver = null;
  $("#consent-layer").hidden = true;
  resolve(decision);
}
function initConsent() {
  $("#consent-allow").addEventListener("click", () => answerConsent("allow"));
  $("#consent-always").addEventListener("click", () => answerConsent("always"));
  $("#consent-decline").addEventListener("click", () => answerConsent("decline"));
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("#consent-layer").hidden) answerConsent("decline");
  });
}

// ---------------------------------------------------------------------------
// peer ledger (consent gates list)
// ---------------------------------------------------------------------------
function initLedger(peers) {
  state.ledger = peers.map((p) => ({ ...p, status: "pending" }));
  renderLedger();
}
function setLedgerStatus(ref, status) {
  const row = state.ledger.find((r) => r.ref === ref);
  if (row) row.status = status;
  renderLedger();
}
function renderLedger() {
  const box = $("#peer-ledger");
  box.replaceChildren();
  if (!state.ledger.length) {
    box.append(h("p", { class: "muted small", text: "Loading the peer list from links.json…" }));
    return;
  }
  const icons = { smishing_guard: "🔗", voice_guard: "📞", lockdown_playbook: "🔐" };
  const words = {
    pending: "waiting", asking: "consent requested…", running: "contacted · fetching & validating",
    ok: "approved · answered locally", declined: "declined — peer not contacted",
    blocked: "blocked by peer-policy allowlist", error: "failed — see card",
  };
  for (const row of state.ledger) {
    box.append(h("div", { class: "ledger-row", dataset: { status: row.status, ref: row.ref } },
      h("span", { class: "ledger-icon", text: icons[row.ref] || "🤖" }),
      h("div", { class: "ledger-main" },
        h("div", { class: "ledger-name", text: row.label }),
        h("div", { class: "ledger-origin", text: `${row.origin || "—"} / ${row.ref}` }),
        h("div", { class: "ledger-state", text: words[row.status] || row.status }),
      ),
    ));
  }
  const approved = state.ledger.filter((r) => ["ok", "running"].includes(r.status)).length;
  $("#consent-summary").textContent = `${approved} of ${state.ledger.length} contacts approved`;
}

// ---------------------------------------------------------------------------
// local engine run
// ---------------------------------------------------------------------------
async function getLocalEngine() {
  if (!state.localEngine) {
    state.localEngine = new LocalShieldEngine({ siteBase });
    await state.localEngine.load();
  }
  return state.localEngine;
}

async function runLocal(fw) {
  $("#llm-panel").hidden = true;
  const engine = await getLocalEngine();
  initLedger(engine.peers);
  const cardsBox = $("#peer-cards");
  cardsBox.replaceChildren();
  const verdictPanel = $("#verdict-panel");
  verdictPanel.hidden = true;

  const res = await engine.run({
    redacted: fw.redacted,
    signals: fw.signals,
    region: state.region,
    sessionAllowed: state.sessionConsent,
    requestConsent: async (info) => {
      setLedgerStatus(info.peer.ref, "asking");
      const answer = await showConsent({
        title: `Contact ${info.peer.label}?`,
        origin: info.origin,
        peer: info.peer.ref,
        purpose: `ShieldWeb will fetch this peer's published agent definition and run it in your browser to ${info.purpose}. Only the redacted text below is sent — no private vault data.`,
        payloadText: JSON.stringify(info.payload, null, 2),
      });
      if (answer === "allow" || answer === "always") setLedgerStatus(info.peer.ref, "running");
      else setLedgerStatus(info.peer.ref, "declined");
      return answer;
    },
    onProgress: (ev) => {
      if (ev.type === "peer.fetched") setLedgerStatus(ev.peer.ref, "running");
      else if (ev.type === "peer.done") {
        setLedgerStatus(ev.peer.ref, ev.status === "ok" ? "ok" : ev.status);
      }
    },
  });

  state.lastResult = res;
  renderPeerCards(res.peers);
  renderVerdict(res.verdict, fw);
  state.lastTriggers = res.verdict.triggers || [];
  renderChecklist(state.lastTriggers);
}

function renderPeerCards(peers) {
  const box = $("#peer-cards");
  box.replaceChildren();
  const icons = { smishing: "🔗", voice: "📞", breach: "🔐" };
  for (const r of peers) {
    const card = h("article", { class: "peer-card", dataset: { level: r.level || "", ref: r.peer.ref } });
    if (r.status !== "ok") {
      card.classList.add("skipped");
      card.append(
        h("div", { class: "peer-card-head" },
          h("div", { class: "peer-card-title" }, icons[r.analyzer] || "🤖", " ", r.label),
          h("span", { class: `badge ${r.status === "declined" ? "" : r.status}`, text: r.status }),
        ),
        h("div", { class: "peer-card-sub", text: `${r.peer.origin} / ${r.peer.ref}` }),
        h("p", { class: "peer-headline", text: r.reason || "Not contacted." }),
      );
      box.append(card);
      continue;
    }
    const level = String(r.level || "").toUpperCase();
    card.append(
      h("div", { class: "peer-card-head" },
        h("div", { class: "peer-card-title" }, icons[r.analyzer] || "🤖", " ", r.label),
        h("span", { class: `badge ${level.toLowerCase()}`, text: level }),
      ),
      h("div", { class: "peer-card-sub", text: `${r.peer.origin} / ${r.peer.ref}` }),
      h("p", { class: "peer-headline", text: r.headline }),
      h("div", { class: "score-row" },
        h("div", { class: "score-bar" }, h("div", { class: "score-bar-fill", style: `width:${Math.max(3, Math.min(100, r.score))}%` })),
        h("span", { class: "score-num", text: `${r.score}` }),
      ),
    );
    if (r.evidence?.length) {
      card.append(h("ul", { class: "evidence-list" }, r.evidence.slice(0, 5).map((e) =>
        h("li", {},
          h("span", { class: "evidence-label", text: e.label }),
          h("span", { class: "evidence-points", text: `+${e.points}` }),
          h("span", { class: "evidence-detail", text: e.detail }),
        ),
      )));
    } else {
      card.append(h("p", { class: "peer-advice", text: "No signals matched on this peer." }));
    }
    if (r.advice?.do?.length && level !== "CLEAN") {
      card.append(h("p", { class: "peer-advice", text: r.advice.do[0] }));
    }
    card.append(h("div", { class: "peer-meta", text: `analyzer: ${r.analyzer} · local dataset: shieldweb_local · ${r.meta?.note || ""}` }));
    box.append(card);
  }
}

function sevLabel(sev) {
  return h("span", { class: `sev ${sev}`, text: sev });
}

function renderVerdict(v, fw) {
  const panel = $("#verdict-panel");
  panel.hidden = false;
  const level = String(v.level || "CLEAN").toUpperCase();
  const levelEl = $("#verdict-level");
  levelEl.textContent = v.inconclusive ? "NO VERDICT" : level;
  levelEl.dataset.level = v.inconclusive ? "" : level;
  $("#verdict-kind").textContent = v.kind;
  $("#verdict-score").textContent = String(v.score);
  $("#risk-bar-fill").style.width = `${Math.max(2, Math.min(100, v.score))}%`;
  $("#verdict-headline").textContent = v.inconclusive ? "No peer agent answered — no verdict yet." : v.headline;

  const doList = $("#verdict-do");
  const dontList = $("#verdict-dont");
  doList.replaceChildren();
  dontList.replaceChildren();

  const doItems = v.inconclusive
    ? ["No peer was contacted (you declined, or the peer could not be reached). Nothing was sent anywhere.",
       "Run the analysis again and allow the consent card, or check your connection to the peer origin (cdn.jsdelivr.net)."]
    : (level === "CLEAN"
      ? ["Nothing to do — no smishing, voice-phishing or breach signals were found in this message.",
         "Still open links and phone numbers from the company's official app or website, never from a message."]
      : [...(v.advice?.do || [])]);
  for (const item of doItems) doList.append(h("li", { text: item }));
  if (v.inconclusive) {
    // no do-not list
  } else if (level === "CLEAN") {
    dontList.append(h("li", { text: "Never share passwords, card numbers or one-time codes with anyone." }));
  } else {
    for (const item of v.advice?.dont || []) dontList.append(h("li", { text: item }));
  }

  $("#verdict-playbook-title").textContent = (v.inconclusive || level === "CLEAN") ? "Official playbook" : `Official playbook — ${v.book?.title || ""}`;
  const stepList = $("#verdict-steps");
  stepList.replaceChildren();
  const steps = (v.steps || []).slice(0, 6);
  if (!steps.length) {
    stepList.append(h("li", { text: v.inconclusive ? "No playbook step — the verdict is inconclusive." : (level === "CLEAN" ? "No lockdown step is needed for this message." : "No playbook step matched.") }));
  }
  for (const s of steps) {
    stepList.append(h("li", {},
      sevLabel(s.severity), h("b", { text: s.title }),
      h("div", { class: "step-how", text: s.how }),
      (s.contact || s.url) ? h("div", { class: "step-meta", text: [s.contact, s.url].filter(Boolean).join(" · ") }) : null,
    ));
  }
  $("#copy-status").textContent = "";
}

async function copyReport() {
  if (!state.lastResult || !state.lastFw) return;
  const report = buildReport({
    verdict: state.lastResult.verdict,
    firewall: state.lastFw,
    regionLabel: REGION_LABEL[state.region],
    engineLabel: state.engineMode === "llm" ? "BYOK LLM (reference runtime)" : "Local deterministic engine (no key)",
  });
  try {
    await navigator.clipboard.writeText(report);
    $("#copy-status").textContent = "Copied to clipboard ✓";
  } catch {
    const ta = document.createElement("textarea");
    ta.value = report;
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); $("#copy-status").textContent = "Copied to clipboard ✓"; }
    catch { $("#copy-status").textContent = "Copy failed — select the text manually."; }
    ta.remove();
  }
  toast("Report copied. It contains only masked previews, never raw personal data.");
}

// ---------------------------------------------------------------------------
// BYOK LLM engine (reference browser runtime)
// ---------------------------------------------------------------------------
function peerLabelOf(ref) {
  const fromLedger = state.ledger.find((r) => r.ref === ref);
  if (fromLedger) return fromLedger.label;
  const map = { smishing_guard: "Smishing & URL Analyzer", voice_guard: "Voice Phishing Analyst", lockdown_playbook: "Breach & Lockdown Playbook" };
  return map[ref] || ref;
}

async function ensureLlmEngine() {
  if (state.llm.engine) return state.llm.engine;
  const { Engine, TraceBus } = await import("./runtime/index.js");
  const setup = loadTabByokSetup();
  if (!setup.key) throw new Error("No API key saved. Add one in AI model settings, or use the local engine (no key needed).");
  const trace = new TraceBus();
  const engine = new Engine({
    originUrl: siteBase,
    trace,
    sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
    byokKey: setup.key,
    routerOverride: setup.router || "",
    modelOverride: setup.model || "",
  });
  await engine.loadTop();
  engine.onConsent = (info) => {
    // info: { kind, peerLabel, peerOrigin, requestText, est }
    const ref = info.peerLabel;
    if (state.ledger.some((r) => r.ref === ref)) setLedgerStatus(ref, "asking");
    const label = peerLabelOf(ref);
    return showConsent({
      title: `Contact ${label}?`,
      origin: info.peerOrigin,
      peer: ref,
      purpose: `The reference runtime wants to fetch and run the ${label} peer in this browser for the request below. Only the redacted request text is sent — your API key goes only to your model router, never to the peer.`,
      payloadText: info.requestText || "",
    }).then((answer) => {
      const applied = answer === "always" ? "always" : answer === "allow" ? "allow" : "decline";
      if (state.ledger.some((r) => r.ref === ref)) setLedgerStatus(ref, applied === "decline" ? "declined" : "running");
      return applied;
    });
  };
  engine.onActionConfirm = async () => false; // site actions here are read-only; nothing irreversible exists
  state.llm.engine = engine;
  state.llm.trace = trace;
  window.__shieldweb = { engine, trace };
  return engine;
}

function buildLlmPrompt(redacted, region) {
  return [
    "ShieldWeb case — the visitor pasted the text between the quotes. The local Privacy Firewall replaced personal data with [REDACTED:TYPE_n] tokens; never ask for the hidden values.",
    "",
    '"""',
    redacted,
    '"""',
    "",
    `Region: ${region}`,
    "Run the ShieldWeb network for this case: call website_get_region_profile for the region, then smishing_guard, voice_guard and lockdown_playbook once each with this redacted text and the region, then give the ShieldWeb verdict and next steps.",
  ].join("\n");
}

function toolLabel(name) {
  if (name === "website_get_region_profile") return "site action · region playbook";
  if (name === "website_get_lockdown_status") return "site action · checklist status";
  if (name === "render_cruse") return "presentation";
  return peerLabelOf(name);
}

async function runLlm(fw) {
  $("#llm-panel").hidden = false;
  const cardsBox = $("#peer-cards");
  cardsBox.replaceChildren();
  $("#verdict-panel").hidden = true;

  const statusEl = $("#llm-status");
  statusEl.textContent = "starting…";
  statusEl.className = "tag";
  const progress = $("#llm-progress");
  progress.replaceChildren();
  const answer = $("#llm-answer");
  answer.innerHTML = '<p class="placeholder">Running the published agent network on your model…</p>';

  let engine;
  try {
    engine = await ensureLlmEngine();
  } catch (err) {
    statusEl.textContent = "setup error";
    answer.innerHTML = `<p class="placeholder">⚠️ ${escapeHtml(err.message)}</p>`;
    return;
  }

  // If the ledger wasn't filled yet (first run before local load finished), fill it now.
  if (!state.ledger.length) {
    try { await getLocalEngine(); initLedger(state.localEngine.peers); } catch { /* no ledger is fine */ }
  } else {
    for (const row of state.ledger) row.status = "pending";
    renderLedger();
  }

  const chips = new Map();
  const addChip = (callId, name, stateCls) => {
    let chip = chips.get(callId);
    if (!chip) {
      chip = h("span", { class: "llm-step-chip", text: `… ${toolLabel(name)}` });
      chips.set(callId, chip);
      progress.append(chip);
    }
    chip.className = `llm-step-chip ${stateCls}`;
    return chip;
  };

  let result = null;
  try {
    const stream = engine.streamTurn(buildLlmPrompt(fw.redacted, state.region), {
      slyData: { [QUARANTINE_KEY]: fw.quarantine },
    });
    statusEl.textContent = "running…";
    for await (const ev of stream) {
      if (ev.type === "tool.started") {
        addChip(ev.tool?.callId || ev.id, ev.tool?.name || "tool", "run");
        const name = ev.tool?.name;
        if (state.ledger.some((r) => r.ref === name)) setLedgerStatus(name, "running");
      } else if (ev.type === "tool.completed" || ev.type === "tool.failed") {
        const chip = addChip(ev.tool?.callId || ev.id, ev.tool?.name || "tool", ev.type === "tool.failed" ? "fail" : "ok");
        chip.textContent = `${ev.type === "tool.failed" ? "✕" : "✓"} ${toolLabel(ev.tool?.name || "tool")}`;
        const name = ev.tool?.name;
        if (state.ledger.some((r) => r.ref === name)) setLedgerStatus(name, ev.type === "tool.failed" ? "error" : "ok");
      } else if (ev.type === "turn.completed") {
        result = ev.result;
      } else if (ev.type === "turn.failed") {
        throw new Error(ev.error || "The agent turn failed.");
      }
    }
    const clean = result?.text || "";
    answer.innerHTML = clean ? renderMarkdown(clean) : '<p class="placeholder">(the agent returned no text)</p>';
    statusEl.textContent = "done";
    for (const row of state.ledger) {
      if (row.status === "running") row.status = "ok";
    }
    renderLedger();
  } catch (err) {
    console.error(err);
    statusEl.textContent = "failed";
    answer.innerHTML = `<p class="placeholder">⚠️ ${escapeHtml(err.message || String(err))}</p>`;
  }
}

// ---------------------------------------------------------------------------
// checklist
// ---------------------------------------------------------------------------
function renderChecklist(relevantTriggers = []) {
  const book = PLAYBOOKS[state.region];
  const checks = readChecklist();
  const relevant = new Set(relevantTriggers?.length ? stepsFor(state.region, relevantTriggers).map((s) => s.id) : []);
  const list = $("#checklist");
  list.replaceChildren();

  const steps = [...book.steps].sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));
  let done = 0;
  for (const step of steps) {
    const isDone = !!checks[step.id];
    if (isDone) done += 1;
    const cb = h("input", { type: "checkbox", id: `chk-${step.id}`, checked: isDone });
    cb.addEventListener("change", () => {
      const cur = readChecklist();
      if (cb.checked) cur[step.id] = true; else delete cur[step.id];
      writeChecklist(cur);
      item.classList.toggle("done", cb.checked);
      updateChecklistProgress();
    });
    const moreBtn = h("button", { type: "button", class: "check-more", text: "How →" });
    moreBtn.addEventListener("click", () => {
      item.classList.toggle("expanded");
      moreBtn.textContent = item.classList.contains("expanded") ? "Hide" : "How →";
    });
    const item = h("li", { class: `check-item${isDone ? " done" : ""}${relevant.has(step.id) ? " relevant" : ""}`, dataset: { id: step.id } },
      cb,
      h("div", { class: "check-body" },
        h("label", { class: "check-title", for: `chk-${step.id}`, text: step.title }),
        h("div", { class: "check-meta" },
          sevLabel(step.severity),
          relevant.has(step.id) ? h("span", { class: "check-for-case", text: "for this case" }) : null,
          moreBtn,
        ),
        h("div", { class: "check-how", text: step.how + (step.contact ? ` · ${step.contact}` : "") + (step.url ? ` · ${step.url}` : "") }),
      ),
    );
    list.append(item);
  }
  updateChecklistProgress(steps.length);
  renderContacts(book);
}

function updateChecklistProgress(total = null) {
  const book = PLAYBOOKS[state.region];
  const checks = readChecklist();
  const all = total ?? book.steps.length;
  const done = book.steps.filter((s) => checks[s.id]).length;
  $("#checklist-progress-text").textContent = `${done} of ${all} done`;
  $("#checklist-progress-bar").style.width = `${all ? Math.round((done / all) * 100) : 0}%`;
}

function renderContacts(book) {
  const box = $("#contacts");
  box.replaceChildren();
  for (const c of book.contacts) {
    box.append(h("li", {},
      h("span", { class: "contact-name", text: c.name }),
      h("span", { class: "contact-line" },
        c.tel ? h("span", { class: "contact-tel", text: c.tel }) : null,
        c.url ? h("a", { href: c.url, target: "_blank", rel: "noopener noreferrer", text: c.url.replace(/^https:\/\//, "") }) : null,
      ),
    ));
  }
}

// ---------------------------------------------------------------------------
// settings (BYOK)
// ---------------------------------------------------------------------------
function updateEngineChip() {
  const chip = $("#sw-engine-chip");
  const badge = $("#sw-mode-badge");
  if (state.engineMode === "llm") {
    const setup = loadTabByokSetup();
    let host = "router";
    try { host = new URL(setup.router || "https://openrouter.ai/api/v1").host; } catch {}
    const model = setup.model || "model";
    chip.textContent = `● BYOK LLM · ${model} @ ${host}`;
    chip.className = "chip engine-chip llm";
    badge.textContent = "BYOK LLM";
    badge.className = "badge run";
    $("#sw-settings-status").textContent = `Using the saved key with ${model} at ${host}. The key stays in this browser.`;
  } else {
    chip.textContent = "● Local engine · no key needed";
    chip.className = "chip engine-chip local";
    badge.textContent = "Local engine";
    badge.className = "badge ok";
    $("#sw-settings-status").textContent = "Using the local engine — no key needed.";
  }
}

function initSettings() {
  const providerSel = $("#sw-provider");
  const modelInput = $("#sw-model");
  const keyInput = $("#sw-key");
  const routerRow = $("#sw-router-row");
  const routerInput = $("#sw-router");

  const profile = getSelectedByokProfile();
  if (profile) {
    const matched = Object.entries(PROVIDERS).find(([, p]) => p.router && p.router === profile.router);
    providerSel.value = matched ? matched[0] : "custom";
    modelInput.value = profile.model || "";
    if (providerSel.value === "custom") routerInput.value = profile.router || "";
    // Never re-fill the saved key into the field: it stays in localStorage only.
    keyInput.placeholder = "a key is saved in this browser — enter a new one to replace it";
  } else {
    modelInput.value = PROVIDERS.openrouter.model;
  }
  const syncProvider = (force = false) => {
    const p = PROVIDERS[providerSel.value];
    routerRow.hidden = providerSel.value !== "custom";
    if (providerSel.value !== "custom" && (force || !modelInput.value.trim())) modelInput.value = p.model;
  };
  providerSel.addEventListener("change", () => syncProvider(true));
  syncProvider(false);

  $("#sw-key-save").addEventListener("click", () => {
    const key = keyInput.value.trim();
    if (!key) {
      $("#sw-settings-status").textContent = "Paste your API key first (or keep using the local engine — no key needed).";
      keyInput.focus();
      return;
    }
    const providerId = providerSel.value;
    const p = PROVIDERS[providerId];
    let router = providerId === "custom" ? routerInput.value.trim() : p.router;
    if (providerId === "custom" && !/^https?:\/\//.test(router)) {
      $("#sw-settings-status").textContent = "Enter a full router URL (https://…).";
      routerInput.focus();
      return;
    }
    const model = modelInput.value.trim() || p.model;
    const res = upsertByokProfile({ name: p.label, key, model, router, runner: false }, { select: true });
    if (!res.profile) {
      $("#sw-settings-status").textContent = "Could not save the key in this browser.";
      return;
    }
    saveTabByokSetup(res.profile);
    try { localStorage.setItem(ENGINE_KEY, "llm"); } catch {}
    $("#sw-settings-status").textContent = "Saved. Reloading with the LLM engine…";
    location.reload();
  });

  $("#sw-key-clear").addEventListener("click", () => {
    const cur = getSelectedByokProfile();
    const store = loadByokStore();
    if (cur?.id) deleteByokProfile(cur.id);
    else if (store.profiles?.length) for (const pr of store.profiles) deleteByokProfile(pr.id);
    try { localStorage.setItem(ENGINE_KEY, "local"); } catch {}
    saveTabByokSetup(null);
    $("#sw-settings-status").textContent = "Using the local engine — no key needed.";
    location.reload();
  });
}

// ---------------------------------------------------------------------------
// scenarios + analysis
// ---------------------------------------------------------------------------
function initScenarios() {
  const grid = $("#scenario-grid");
  grid.replaceChildren();
  for (const sc of SCENARIOS) {
    const btn = h("button", { type: "button", class: "scenario-btn", dataset: { scenario: sc.id } },
      h("span", { class: "sc-icon", text: sc.icon }),
      h("span", { class: "sc-title", text: sc.title }),
      h("span", { class: "sc-hint", text: sc.hint }),
    );
    btn.addEventListener("click", () => {
      for (const b of grid.querySelectorAll(".scenario-btn")) b.classList.toggle("active", b === btn);
      const input = $("#sw-input");
      input.value = sc.text;
      $("#sw-charcount").textContent = String(sc.text.length);
      runAnalysis();
    });
    grid.append(btn);
  }
}

function resetPanels() {
  $("#pipeline").hidden = true;
  $("#peer-cards").replaceChildren();
  $("#verdict-panel").hidden = true;
  $("#llm-panel").hidden = true;
  $("#llm-answer").replaceChildren();
  $("#llm-progress").replaceChildren();
  $("#peer-ledger").replaceChildren();
  state.ledger = [];
  state.lastResult = null;
  state.lastTriggers = [];
  renderChecklist([]);
}

async function runAnalysis() {
  if (state.running) return;
  const input = $("#sw-input");
  const text = input.value.trim();
  if (!text) {
    toast("Paste a message or pick a demo case first.");
    input.focus();
    return;
  }
  state.running = true;
  const runBtn = $("#sw-run");
  runBtn.disabled = true;
  runBtn.textContent = "🛡 Analyzing…";
  try {
    const fw = scanPii(text);
    state.lastFw = fw;
    renderFirewall(fw);
    $("#pipeline").hidden = false;
    if (state.engineMode === "llm") await runLlm(fw);
    else await runLocal(fw);
    const target = $("#pipeline");
    if (target && !target.hidden) target.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    console.error(err);
    toast("Analysis failed: " + (err?.message || err));
  } finally {
    state.running = false;
    runBtn.disabled = false;
    runBtn.textContent = "🛡 Run ShieldWeb analysis";
  }
}

// ---------------------------------------------------------------------------
// boot
// ---------------------------------------------------------------------------
async function init() {
  initTheme();
  initConsent();
  initScenarios();
  initSettings();

  // region
  for (const btn of document.querySelectorAll(".seg-btn")) {
    btn.addEventListener("click", () => applyRegion(btn.dataset.region));
  }
  applyRegion(state.region);

  // engine mode from saved BYOK setup
  let savedMode = null;
  try { savedMode = localStorage.getItem(ENGINE_KEY); } catch {}
  const setup = loadTabByokSetup();
  const hasKey = !!(setup.key && setup.key !== "demo");
  state.engineMode = hasKey && savedMode !== "local" ? "llm" : "local";
  updateEngineChip();

  // checklist buttons
  $("#checklist-reset").addEventListener("click", () => {
    writeChecklist({});
    renderChecklist(state.lastTriggers);
    toast("Checklist reset.");
  });

  // input events
  const input = $("#sw-input");
  input.addEventListener("input", () => { $("#sw-charcount").textContent = String(input.value.length); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      runAnalysis();
    }
  });
  $("#sw-run").addEventListener("click", runAnalysis);
  $("#sw-clear").addEventListener("click", () => {
    input.value = "";
    $("#sw-charcount").textContent = "0";
    for (const b of document.querySelectorAll(".scenario-btn")) b.classList.remove("active");
    $("#audit-list").replaceChildren(h("p", { class: "muted", text: "Paste a message and run the analysis to see exactly what the firewall hides." }));
    $("#sw-firewall-state").className = "badge";
    $("#sw-firewall-state").textContent = "idle";
    $("#stat-quarantined").textContent = "0";
    $("#stat-sly").textContent = "0";
    $("#payload-json").textContent = "—";
    resetPanels();
    if (state.llm.engine) state.llm.engine.resetHistory();
    input.focus();
  });
  $("#copy-report").addEventListener("click", copyReport);

  // load the published network (manifest → network → links) for the peer list
  try {
    const engine = await getLocalEngine();
    initLedger(engine.peers);
  } catch (err) {
    console.error("Could not load the published network:", err);
    toast("Could not load the published agent manifest: " + err.message);
  }

  if (state.engineMode === "llm") {
    // warm up the reference runtime in the background
    ensureLlmEngine().catch((err) => {
      console.error("LLM engine warm-up failed:", err);
      $("#sw-settings-status").textContent = "LLM engine error: " + err.message;
    });
  }
}

init();
