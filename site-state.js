// ShieldWeb — tiny shared page state for the site actions.
// Everything here stays in this browser: no network, no cookies.

const REGION_KEY = "shieldweb.region";
const CHECK_KEY = "shieldweb.checklist.v1";

function store() {
  try { return window.localStorage; } catch { return null; }
}

export function readRegion() {
  const s = store();
  const raw = s ? s.getItem(REGION_KEY) : null;
  return raw === "global" ? "global" : "korea";
}

export function writeRegion(region) {
  const s = store();
  if (s) s.setItem(REGION_KEY, region === "global" ? "global" : "korea");
}

/** The ticked checklist step ids, as a plain object: { "kr-passwords": true }. */
export function readChecklist() {
  const s = store();
  if (!s) return {};
  try {
    const parsed = JSON.parse(s.getItem(CHECK_KEY) || "{}");
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

export function writeChecklist(state) {
  const s = store();
  if (!s) return;
  s.setItem(CHECK_KEY, JSON.stringify(state || {}));
}
