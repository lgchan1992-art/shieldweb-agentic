import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { scanPii } from "../firewall.js";
import { ANALYZERS } from "../local-engine.js";
import { SCENARIOS } from "../scenarios.js";

async function peerLocal(file) {
  const network = JSON.parse(await readFile(new URL(file, import.meta.url), "utf8"));
  return network.shieldweb_local;
}

const smishing = await peerLocal("../peers/smishing-guard/smishing_guard.network.json");
const voice = await peerLocal("../peers/voice-guard/voice_guard.network.json");
const breach = await peerLocal("../peers/lockdown-playbook/lockdown_playbook.network.json");

function runAll(id) {
  const text = SCENARIOS.find((s) => s.id === id).text;
  const fw = scanPii(text);
  const opts = { signals: fw.signals, region: "korea" };
  return {
    fw,
    smishing: ANALYZERS.smishing(smishing, fw.redacted, opts),
    voice: ANALYZERS.voice(voice, fw.redacted, opts),
    breach: ANALYZERS.breach(breach, fw.redacted, opts),
  };
}

test("smishing scenario → CRITICAL with evidence from the URL and text", () => {
  const r = runAll("smishing");
  assert.equal(r.smishing.level, "CRITICAL");
  const ids = r.smishing.evidence.map((e) => e.id);
  for (const id of ["typosquat", "suspicious_tld", "insecure_http", "delivery_lure", "lure_path"]) {
    assert.ok(ids.includes(id), id);
  }
  assert.notEqual(r.breach.level, "HIGH");
});

test("voice phishing scenario → CRITICAL from the voice peer", () => {
  const r = runAll("voice");
  assert.equal(r.voice.level, "CRITICAL");
  assert.equal(r.voice.score, 100);
  const ids = r.voice.evidence.map((e) => e.id);
  for (const id of ["safe_account", "remote_control", "code_request", "transfer_demand", "secrecy", "authority_claim"]) {
    assert.ok(ids.includes(id), id);
  }
});

test("breach scenario → HIGH from the breach peer with triggers", () => {
  const r = runAll("breach");
  assert.equal(r.breach.level, "HIGH");
  assert.deepEqual([...r.breach.triggers].sort(), ["account", "breach", "network"]);
  assert.equal(r.smishing.level, "CLEAN", "a password-change notice is not a smishing text");
  assert.equal(r.voice.level, "CLEAN");
});

test("clean message stays CLEAN on every peer", () => {
  const r = runAll("clean");
  for (const k of ["smishing", "voice", "breach"]) {
    assert.equal(r[k].level, "CLEAN", k);
    assert.equal(r[k].score, 0, k);
    assert.deepEqual(r[k].evidence, []);
    assert.deepEqual(r[k].triggers, []);
  }
});

test("an IP-host link is still flagged after the firewall hides the IP value", () => {
  const fw = scanPii("Verify here: http://203.0.113.9/login");
  assert.equal(fw.counts.ip, 1);
  assert.equal(fw.signals.urlUsesRawIp, true);
  const r = ANALYZERS.smishing(smishing, fw.redacted, { signals: fw.signals });
  assert.ok(r.evidence.some((e) => e.id === "ip_host"));
  assert.ok(!JSON.stringify(r).includes("203.0.113.9"), "analyzer output never repeats the quarantined value");
});
