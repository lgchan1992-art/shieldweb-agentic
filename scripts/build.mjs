// Build every published <network>.network.json with the official agentify-website
// builder from the Open Agentic Web Challenge repository.
//
//   git clone https://github.com/cognizant-ai-labs/agentic-web /tmp/agentic-web
//   AGENTIFY_SKILL_DIR=/tmp/agentic-web/skills/agentify-website node scripts/build.mjs
//
// The builder parses each .hocon with the browser runtime's own HOCON parser, runs the
// runtime's network validator and writes the resolved, data-only .network.json plus the
// discovery files (.well-known/, agent-mcp.json, bridge/).

import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const skillDir = process.env.AGENTIFY_SKILL_DIR || path.join(root, "vendor", "agentify-website");
const builder = path.join(skillDir, "scripts", "build_network.mjs");
if (!existsSync(builder)) {
  console.error(
    "Official builder not found. Set AGENTIFY_SKILL_DIR to the agentify-website skill folder\n" +
    "of https://github.com/cognizant-ai-labs/agentic-web (see scripts/build.mjs).",
  );
  process.exit(1);
}

const jobs = [
  { cwd: root, hocon: "shieldweb.hocon", manifest: "agent-manifest.json", runtime: "./runtime" },
  { cwd: path.join(root, "peers/smishing-guard"), hocon: "smishing_guard.hocon", manifest: "agent-manifest.json", runtime: "../../runtime" },
  { cwd: path.join(root, "peers/voice-guard"), hocon: "voice_guard.hocon", manifest: "agent-manifest.json", runtime: "../../runtime" },
  { cwd: path.join(root, "peers/lockdown-playbook"), hocon: "lockdown_playbook.hocon", manifest: "agent-manifest.json", runtime: "../../runtime" },
];

let failed = false;
for (const job of jobs) {
  console.log(`\n== ${job.hocon}`);
  try {
    const out = execFileSync(process.execPath, [builder, job.hocon, "--manifest", job.manifest, "--runtime", job.runtime], {
      cwd: job.cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    process.stdout.write(out.split("\n").filter((l) => /^(WARNING|ERROR|OK|FAILED|  - [a-z_]+\.network\.json)/.test(l)).join("\n") + "\n");
  } catch (error) {
    failed = true;
    process.stdout.write(String(error.stdout || ""));
    process.stderr.write(String(error.stderr || ""));
  }
}
process.exit(failed ? 1 : 0);
