// ShieldWeb — the page's own read-only operations, registered with the agent runtime.
// agent-manifest.json loads this module through "actions.module". Only the names in
// "actions.agentTools" become model tools, called website_<name>.
//
// Both actions only read public playbook data and this browser's local storage.
// They change nothing on any server and can be called without a confirmation dialog.

import { PLAYBOOKS } from "./data/playbooks.js";
import { readRegion, readChecklist } from "./site-state.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.regionProfileAction());
    actions.register(SiteActions.lockdownStatusAction());
  }

  /** Read the official response playbook of a region (steps, phone numbers, sites). */
  static regionProfileAction() {
    return {
      name: "get_region_profile",
      description:
        "Read the official ShieldWeb response playbook for a region: its emergency phone numbers, official sites and ordered steps, with severity and the case type each step applies to. Call it before answering what the visitor should do. Pass the region; omit it to use the region selected on this page. Changes nothing.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          region: {
            type: "string",
            enum: ["korea", "global"],
            description: "Region whose official playbook to read: korea or global. Omit to use the region selected on the page.",
          },
        },
      },
      execute: SiteActions.regionProfile,
    };
  }

  /** Return the playbook of the chosen region (default: the page's current region). */
  static regionProfile(args = {}) {
    const region = args.region === "korea" || args.region === "global" ? args.region : readRegion();
    const book = PLAYBOOKS[region];
    if (!book) return { ok: false, reason: `No playbook for region ${region}.` };
    return {
      ok: true,
      region,
      title: book.title,
      note: book.note,
      contacts: book.contacts,
      steps: book.steps.map((s) => ({
        id: s.id,
        triggers: s.triggers,
        severity: s.severity,
        title: s.title,
        how: s.how,
        contact: s.contact || "",
        url: s.url || "",
      })),
    };
  }

  /** Read which checklist steps the visitor has ticked on this page (this browser only). */
  static lockdownStatusAction() {
    return {
      name: "get_lockdown_status",
      description:
        "Read the visitor's lockdown checklist progress saved in this browser: the region and the steps already ticked. Call it when the visitor asks what is left on their checklist. Changes nothing.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {},
      },
      execute: SiteActions.lockdownStatus,
    };
  }

  static lockdownStatus() {
    const region = readRegion();
    const book = PLAYBOOKS[region];
    const done = readChecklist();
    const steps = book.steps.map((s) => ({ id: s.id, title: s.title, severity: s.severity, done: !!done[s.id] }));
    return {
      ok: true,
      region,
      done: steps.filter((s) => s.done).map((s) => s.id),
      remaining: steps.filter((s) => !s.done).map((s) => ({ id: s.id, title: s.title, severity: s.severity })),
      total: steps.length,
    };
  }
}

export const registerActions = SiteActions.registerActions;
