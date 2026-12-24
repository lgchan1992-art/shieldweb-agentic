// The actions ShieldWeb shares with other agent sites, through its action bridge.
// bridge/agent-manifest.json loads this module in the bridge frame. It shares only
// the public region playbook (official phone numbers and sites) with any caller:
// the data is public page content, so callerOrigins is "*".
//
// The read keeps the same name as the page's own action (site-actions.js), so the
// network's instructions fit both.

import { PLAYBOOKS } from "../data/playbooks.js";

class BridgeActions {
  static registerActions(actions) {
    actions.register(BridgeActions.regionProfileAction());
  }

  static regionProfileAction() {
    return {
      name: "get_region_profile",
      description:
        "Read ShieldWeb's public official response playbook for a region (korea or global): emergency phone numbers, official sites and ordered response steps with severity. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: ["*"],
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          region: {
            type: "string",
            enum: ["korea", "global"],
            description: "Region whose official playbook to read.",
          },
        },
      },
      execute: BridgeActions.regionProfile,
    };
  }

  static regionProfile(args = {}) {
    const region = args.region === "global" ? "global" : "korea";
    const book = PLAYBOOKS[region];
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
}

export const registerActions = BridgeActions.registerActions;
