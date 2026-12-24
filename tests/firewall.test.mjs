import assert from "node:assert/strict";
import { test } from "node:test";
import {
  scanPii, KIND_LABEL,
} from "../firewall.js";
import { SCENARIOS } from "../scenarios.js";

test("smishing scenario: phone, account and names are quarantined, the link stays", () => {
  const text = SCENARIOS.find((s) => s.id === "smishing").text;
  const scan = scanPii(text);
  assert.equal(scan.counts.phone, 1);
  assert.equal(scan.counts.account, 1);
  assert.equal(scan.counts.name, 2);
  assert.ok(!scan.redacted.includes("010-2481-7723"));
  assert.ok(!scan.redacted.includes("110-482-913570"));
  assert.ok(!scan.redacted.includes("김민수"));
  assert.ok(scan.redacted.includes("http://cj-parcel-lookup.xyz/verify?id=4821"), "URL must survive so it can be analyzed");
  assert.equal(scan.items.length, 4);
  // quarantine holds the original values, keyed by token
  assert.equal(scan.quarantine.items.find((i) => i.token === "[REDACTED:PHONE_1]").value, "010-2481-7723");
  for (const item of scan.items) assert.ok(KIND_LABEL[item.kind]);
});

test("breach scenario: email and IP are quarantined; the IP is flagged as inside text", () => {
  const text = SCENARIOS.find((s) => s.id === "breach").text;
  const scan = scanPii(text);
  assert.equal(scan.counts.email, 1);
  assert.equal(scan.counts.ip, 1);
  assert.ok(!scan.redacted.includes("leegichan72@gmail.com"));
  assert.ok(!scan.redacted.includes("203.0.113.47"));
  assert.ok(scan.redacted.includes("[REDACTED:EMAIL_1]"));
  assert.ok(scan.redacted.includes("[REDACTED:IP_1]"));
});

test("voice and clean scenarios contain no personal data", () => {
  for (const id of ["voice", "clean"]) {
    const scan = scanPii(SCENARIOS.find((s) => s.id === id).text);
    assert.equal(scan.items.length, 0, id);
    assert.equal(scan.redacted, SCENARIOS.find((s) => s.id === id).text);
  }
});

test("cards pass Luhn, RRN, password and API keys are caught", () => {
  assert.equal(scanPii("card 4539 1488 0343 6467").counts.card, 1);
  assert.equal(scanPii("card 4539 1488 0343 6468").counts.card ?? 0, 0, "fails Luhn, not a card");
  assert.equal(scanPii("주민등록번호 900101-1234567").counts.rrn, 1);
  assert.equal(scanPii("비밀번호: hunter22").counts.password, 1);
  assert.equal(scanPii("key sk-proj-abcdefghijklmnopqrstuvwxyz123456").counts.secret, 1);
  assert.equal(scanPii("IP 10.0.0.7 logged in").counts.ip, 1);
  assert.equal(scanPii("account no: 110-482-913570").counts.account, 1);
  assert.equal(scanPii("mail me at a.b@example.co.kr").counts.email, 1);
});

test("reused tokens are stable and numbering follows the text", () => {
  const scan = scanPii("010-1111-2222 then 010-3333-4444");
  const tokens = scan.items.map((i) => i.token);
  assert.deepEqual(tokens, ["[REDACTED:PHONE_1]", "[REDACTED:PHONE_2]"]);
  assert.match(scan.redacted, /^\[REDACTED:PHONE_1\] then \[REDACTED:PHONE_2\]$/);
});

test("ordinary prose is not over-masked", () => {
  const scan = scanPii("오늘 18시까지 정상 운영합니다. 고객님께 안내드립니다.");
  assert.equal(scan.items.length, 0);
});
