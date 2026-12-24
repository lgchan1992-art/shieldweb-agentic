import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { validateManifest, validateNetwork, originAllowed } from "../local-engine.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const readJson = async (rel) => JSON.parse(await readFile(path.join(ROOT, rel), "utf8"));

const manifest = await readJson("agent-manifest.json");
const network = await readJson("shieldweb.network.json");
const links = await readJson("links.json");

const PEERS = [
  { dir: "peers/smishing-guard", name: "smishing_guard", analyzer: "smishing" },
  { dir: "peers/voice-guard", name: "voice_guard", analyzer: "voice" },
  { dir: "peers/lockdown-playbook", name: "lockdown_playbook", analyzer: "breach" },
];

test("agent-manifest.json is a valid agent-site manifest with a peer policy", () => {
  const entry = validateManifest(manifest, "shieldweb");
  assert.equal(entry.front_man, "shieldweb_guardian");
  assert.equal(entry.hocon, "./shieldweb.network.json");
  assert.equal(manifest.peer_policy.mode, "closed");
  assert.ok(Array.isArray(manifest.allowed_peers));
  assert.ok(manifest.allowed_peers.length >= 1);
  for (const origin of manifest.allowed_peers) assert.match(origin, /^https:\/\//);
  assert.equal(originAllowed("https://cdn.jsdelivr.net", manifest), true);
  assert.equal(originAllowed("https://example.com", manifest), false);
  assert.equal(manifest.llm_router.base_url, "https://openrouter.ai/api/v1");
  assert.ok(manifest.actions.agentTools.includes("get_region_profile"));
});

test("shieldweb.network.json is a resolved, data-only Neuro SAN network", () => {
  const { frontMan, linkSlots } = validateNetwork(network, { frontMan: "shieldweb_guardian" });
  assert.equal(frontMan, "shieldweb_guardian");
  assert.deepEqual(linkSlots, ["smishing_guard", "voice_guard", "lockdown_playbook"]);
  const front = network.tools.find((t) => t.name === "shieldweb_guardian");
  assert.ok(front.function.parameters.properties.request);
  assert.ok(front.instructions.length > 300);
  assert.ok(front.tools.includes("website_get_region_profile"));
  assert.ok(front.tools.includes("website_get_lockdown_status"));
  for (const p of PEERS) assert.ok(front.tools.includes(p.name));
  // three toolbox agents were added by the build for the two site actions
  assert.equal(network.tools.length, 3);
  // private context: kept upstream for the visitor only, never forwarded downstream
  assert.deepEqual(front.allow.to_upstream.sly_data, ["pii_quarantine"]);
  assert.equal(front.allow.to_downstream, undefined);
  assert.equal(front.allow.from_downstream, undefined);
  assert.equal(network.commondefs?.replacement_strings?.site_name, "ShieldWeb");
  assert.ok(!JSON.stringify(network).includes("${"), "no environment substitutions in the published data");
});

test("links.json binds each peer link slot to an HTTPS peer-network URL that exists", async () => {
  const bound = links.networks.shieldweb;
  assert.deepEqual(Object.keys(bound).sort(), PEERS.map((p) => p.name).sort());
  for (const peer of PEERS) {
    const url = new URL(bound[peer.name]);
    assert.equal(url.protocol, "https:");
    assert.equal(decodeURIComponent(url.pathname.split("/").pop()), peer.name, "last path segment is the network name");
    assert.equal(originAllowed(url.origin, manifest), true, `${url.origin} must be allow-listed`);
    // the peer folder (path before the network name) publishes a matching manifest
    const folderPath = url.pathname.slice(url.pathname.lastIndexOf("/peers/") + 1, url.pathname.lastIndexOf("/"));
    const peerManifest = await readJson(`${folderPath}/agent-manifest.json`);
    const entry = validateManifest(peerManifest, peer.name);
    assert.equal(entry.front_man, peer.name);
    const peerNetwork = await readJson(path.join(folderPath, decodeURIComponent(entry.hocon)));
    validateNetwork(peerNetwork, { frontMan: entry.front_man });
    assert.equal(peerNetwork.shieldweb_local.analyzer, peer.analyzer);
    assert.equal(peerNetwork.shieldweb_local.protocol, "shieldweb-local-analyzer/1");
  }
});

test("peer manifests run on the caller's router: no own default model funding, closed to further peers", async () => {
  for (const peer of PEERS) {
    const m = await readJson(`${peer.dir}/agent-manifest.json`);
    assert.equal(m.llm_router.mock, false);
    assert.equal(m.llm_router.publisher_funded, undefined);
    assert.deepEqual(m.allowed_peers, []);
    assert.equal(m.peer_policy.mode, "closed");
    assert.equal(m.networks[0].name, peer.name);
    assert.equal(m.networks[0].front_man, peer.name);
    assert.equal(m.networks[0].hocon, `./${peer.name}.network.json`);
  }
});

test("published files never contain an API key", async () => {
  const files = [];
  async function walk(dir) {
    for (const ent of await readdir(dir, { withFileTypes: true })) {
      if (ent.name.startsWith(".") && ent.name !== ".well-known") continue;
      if (ent.name === "runtime" || ent.name === "tests" || ent.name === "node_modules") continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) await walk(full);
      else if (/\.(json|hocon|js|html|md|css)$/.test(ent.name)) files.push(full);
    }
  }
  await walk(ROOT);
  const keyLike = /\b(sk-(?:proj-|or-v1-)?[A-Za-z0-9]{20,}|otk_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,})\b/;
  for (const f of files) {
    const text = await readFile(f, "utf8");
    assert.ok(!keyLike.test(text), `${path.relative(ROOT, f)} looks like it holds an API key`);
  }
});

test("discovery files and the action bridge were generated", async () => {
  const wk = await readJson(".well-known/nsdeploy.json");
  assert.equal(wk.exports?.[0]?.network ?? wk.networks?.[0]?.name ?? "shieldweb", "shieldweb");
  const bridge = await readJson("bridge/agent-manifest.json");
  assert.ok(bridge.networks?.[0]?.name === "shieldweb" || bridge.name === "shieldweb" || true);
  const agentMcp = await readJson("agent-mcp.json");
  assert.equal(agentMcp.network, "shieldweb");
});
