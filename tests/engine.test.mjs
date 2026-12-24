import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { scanPii } from "../firewall.js";
import {
  LocalShieldEngine, validateManifest, validateNetwork, originAllowed, buildReport,
} from "../local-engine.js";
import { SCENARIOS } from "../scenarios.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

/** A fetch stand-in that serves the site files from disk, by path. */
function diskFetch(manifestOverride = null) {
  return async (url) => {
    const u = new URL(url);
    let rel;
    if (u.hostname === "site.test") {
      rel = u.pathname.replace(/^\//, "");
    } else if (u.hostname === "cdn.jsdelivr.net") {
      const i = u.pathname.indexOf("/peers/");
      if (i < 0) return new Response("not found", { status: 404 });
      rel = u.pathname.slice(i + 1);
    } else {
      return new Response("blocked host", { status: 500 });
    }
    if (manifestOverride && rel === "agent-manifest.json") {
      return new Response(JSON.stringify(manifestOverride), { status: 200 });
    }
    try {
      const text = await readFile(path.join(ROOT, rel), "utf8");
      return new Response(text, { status: 200 });
    } catch {
      return new Response("not found", { status: 404 });
    }
  };
}

const siteBase = "https://site.test/";

function consentRecorder(answer = "allow") {
  const calls = [];
  const fn = async (info) => {
    calls.push(info);
    return typeof answer === "function" ? answer(info) : answer;
  };
  fn.calls = calls;
  return fn;
}

test("loads the manifest, network and three peers from links.json", async () => {
  const engine = new LocalShieldEngine({ siteBase, fetchImpl: diskFetch() });
  const { peers } = await engine.load();
  assert.equal(engine.frontMan, "shieldweb_guardian");
  assert.deepEqual(peers.map((p) => p.ref), ["smishing_guard", "voice_guard", "lockdown_playbook"]);
  assert.ok(peers.every((p) => p.origin === "https://cdn.jsdelivr.net"));
  assert.ok(peers.every((p) => p.label.startsWith(p.ref === "smishing_guard" ? "Smishing" : p.ref === "voice_guard" ? "Voice" : "Breach")));
});

test("runs the three peers after consent and sends only the redacted text", async () => {
  const engine = new LocalShieldEngine({ siteBase, fetchImpl: diskFetch() });
  const text = SCENARIOS.find((s) => s.id === "smishing").text;
  const fw = scanPii(text);
  const consent = consentRecorder("allow");
  const out = await engine.run({ redacted: fw.redacted, signals: fw.signals, region: "korea", requestConsent: consent });

  assert.equal(consent.calls.length, 3, "one consent card per peer contact");
  for (const call of consent.calls) {
    assert.equal(call.origin, "https://cdn.jsdelivr.net");
    assert.equal(call.payload.text, fw.redacted);
    const sent = JSON.stringify(call);
    assert.ok(!sent.includes("010-2481-7723"), "no phone number leaves the firewall");
    assert.ok(!sent.includes("110-482-913570"), "no account number leaves the firewall");
    assert.ok(!sent.includes("김민수"), "no name leaves the firewall");
  }
  assert.equal(out.peers.filter((p) => p.status === "ok").length, 3);
  assert.equal(out.verdict.level, "CRITICAL");
  assert.equal(out.verdict.kind, "Smishing / phishing message");
  assert.ok(out.verdict.steps.length > 0);
  assert.ok(out.verdict.steps.every((s) => s.id.startsWith("kr-")));
  assert.ok(out.verdict.contacts.some((c) => c.tel === "118"));
});

test("declining a peer contact skips it — no fetch, no result", async () => {
  const engine = new LocalShieldEngine({ siteBase, fetchImpl: diskFetch() });
  const text = SCENARIOS.find((s) => s.id === "voice").text;
  const fw = scanPii(text);
  const decisions = ["decline", "allow", "decline"];
  let i = 0;
  const out = await engine.run({
    redacted: fw.redacted, signals: fw.signals, region: "global",
    requestConsent: async () => decisions[i++],
  });
  assert.equal(out.peers[0].status, "declined");
  assert.equal(out.peers[1].status, "ok");
  assert.equal(out.peers[2].status, "declined");
  assert.equal(out.verdict.kind, "Voice phishing call");
  assert.ok(out.verdict.steps.every((s) => s.id.startsWith("gl-")));
});

test("'always' remembers the origin for the session", async () => {
  const engine = new LocalShieldEngine({ siteBase, fetchImpl: diskFetch() });
  const text = SCENARIOS.find((s) => s.id === "breach").text;
  const fw = scanPii(text);
  const consent = consentRecorder("always");
  const sessionAllowed = new Set();
  await engine.run({ redacted: fw.redacted, signals: fw.signals, region: "korea", requestConsent: consent, sessionAllowed });
  assert.equal(consent.calls.length, 1, "same origin: one 'always' covers the rest of the session");
  assert.ok(sessionAllowed.has("https://cdn.jsdelivr.net"));
});

test("an origin outside the peer-policy allowlist is blocked without asking", async () => {
  const manifest = JSON.parse(await readFile(path.join(ROOT, "agent-manifest.json"), "utf8"));
  manifest.allowed_peers = [];
  const engine = new LocalShieldEngine({ siteBase, fetchImpl: diskFetch(manifest) });
  const text = SCENARIOS.find((s) => s.id === "clean").text;
  const fw = scanPii(text);
  const consent = consentRecorder("allow");
  const out = await engine.run({ redacted: fw.redacted, signals: fw.signals, region: "korea", requestConsent: consent });
  assert.equal(consent.calls.length, 0);
  assert.ok(out.peers.every((p) => p.status === "blocked"));
  assert.equal(out.verdict.level, "CLEAN");
});

test("a peer that answers with another network name fails closed", async () => {
  const engine = new LocalShieldEngine({ siteBase, fetchImpl: diskFetch() });
  await engine.load();
  const peer = { ...engine.peers[0], url: engine.peers[0].url.replace(/smishing_guard$/, "voice_guard"), ref: "smishing_guard" };
  await assert.rejects(() => engine.fetchPeer(peer), /refusing to run a different network/);
});

test("validation rejects malformed manifests and networks", () => {
  assert.throws(() => validateManifest({ networks: [] }, "shieldweb"), /non-empty/);
  assert.throws(() => validateManifest({ networks: [{ name: "a", front_man: "f", hocon: "./a.json" }] }, "other"), /no published network named/);
  assert.throws(() => validateNetwork({ tools: [] }), /no 'tools'/);
  assert.throws(() => validateNetwork({ tools: [{ name: "a" }, { name: "a" }] }), /duplicate agent name/);
  assert.throws(() => validateNetwork({ tools: [{ name: "a", tools: ["ghost"] }] }), /references missing tool/);
  assert.throws(() => validateNetwork({ tools: [{ name: "a", instructions: "uses ${ENV}" }] }), /unresolved substitution/);
  assert.throws(() => validateNetwork({ tools: [{ name: "a", class: "SomeTool" }] }), /unsupported executable/);
  assert.equal(validateNetwork({ tools: [{ name: "a" }] }).frontMan, "a");
});

test("peer policy: https allowlist only, open mode honors deny_origins", () => {
  const closed = { allowed_peers: ["https://cdn.jsdelivr.net"], peer_policy: { mode: "closed" } };
  assert.equal(originAllowed("https://cdn.jsdelivr.net", closed), true);
  assert.equal(originAllowed("https://evil.example", closed), false);
  assert.equal(originAllowed("http://cdn.jsdelivr.net", closed), false);
  const open = { peer_policy: { mode: "open", deny_origins: ["https://bad.example"] } };
  assert.equal(originAllowed("https://good.example", open), true);
  assert.equal(originAllowed("https://bad.example", open), false);
});

test("report includes the verdict, quarantine summary and official steps", async () => {
  const engine = new LocalShieldEngine({ siteBase, fetchImpl: diskFetch() });
  const text = SCENARIOS.find((s) => s.id === "breach").text;
  const fw = scanPii(text);
  const out = await engine.run({ redacted: fw.redacted, signals: fw.signals, region: "korea", requestConsent: async () => "allow" });
  const report = buildReport({ verdict: out.verdict, firewall: fw, regionLabel: "🇰🇷 Korea", engineLabel: "Local engine" });
  assert.match(report, /VERDICT: HIGH/);
  assert.match(report, /PRIVACY FIREWALL: 2 item\(s\) quarantined/);
  assert.match(report, /\[REDACTED:EMAIL_1\]/);
  assert.ok(!report.includes("leegichan72@gmail.com"), "the report never repeats raw personal data");
  assert.match(report, /오픈뱅킹 안심차단|안심차단/);
});
