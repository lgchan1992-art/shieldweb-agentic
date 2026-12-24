// firewall.js — ShieldWeb's Local Privacy Firewall.
//
// Runs entirely in this browser, before any text is sent anywhere. It finds
// personal data in the pasted message, replaces each value with a stable token
// such as [REDACTED:ACCOUNT_1], and quarantines the original values in
// `sly_data.pii_quarantine` — private context that is never forwarded to a peer
// agent network (deny-by-default, spec §5).

export const QUARANTINE_KEY = "pii_quarantine";

/** The short token names used inside [REDACTED:NAME_n]. */
export const KIND_TOKEN = {
  secret: "SECRET",
  password: "PASSWORD",
  rrn: "ID",
  card: "CARD",
  account: "ACCOUNT",
  phone: "PHONE",
  email: "EMAIL",
  ip: "IP",
  birthdate: "DOB",
  name: "NAME",
  address: "ADDRESS",
  wallet: "WALLET",
};

export const KIND_LABEL = {
  secret: "API key / secret token",
  password: "Password",
  rrn: "National ID number",
  card: "Card number",
  account: "Bank account number",
  phone: "Phone number",
  email: "Email address",
  ip: "IP address",
  birthdate: "Date of birth",
  name: "Personal name",
  address: "Address",
  wallet: "Crypto wallet address",
};

// Priority: when two matches overlap, the higher priority wins.
const PRIORITY = {
  secret: 100, password: 95, rrn: 92, card: 88, wallet: 86, phone: 84,
  account: 80, email: 78, ip: 76, birthdate: 74, name: 70, address: 68,
};

const NAME_BLACKLIST = new Set([
  "고객", "회원", "선생", "사장", "대표", "담당", "기사", "부모", "어머니", "아버지",
  "아들", "딸", "친구", "여보", "자기", "사랑", "관리자", "운영자", "수신", "발신",
]);

function luhnOk(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function validIpv4(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

/** Find every regex match; optionally mask only one capture group. */
function matches(regex, text, kind, group = 0, validate = null) {
  const out = [];
  const re = new RegExp(regex.source, regex.flags.includes("g") ? regex.flags : regex.flags + "g");
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m[0] === "") {
      re.lastIndex += 1;
      continue;
    }
    let raw = group > 0 ? m[group] : m[0];
    if (raw === undefined || raw === null || raw === "") continue;
    let start = group > 0 ? m.index + m[0].indexOf(raw) : m.index;
    if (group > 0) raw = raw.replace(/\s+$/, "");
    const end = start + raw.length;
    if (!raw) continue;
    if (validate && !validate(raw)) continue;
    out.push({ start, end, kind, raw });
  }
  return out;
}

function maskDigits(raw, keep) {
  const s = String(raw);
  const total = (s.match(/\d/g) || []).length;
  let seen = 0;
  return s.replace(/\d/g, (d) => {
    seen += 1;
    return seen > total - keep ? d : "•";
  });
}

function previewOf(kind, raw) {
  const s = String(raw);
  switch (kind) {
    case "phone": return maskDigits(s, 4);
    case "account": return maskDigits(s, 2);
    case "card": return maskDigits(s, 4);
    case "rrn": return s.slice(0, 6) + " •••••••";
    case "email": {
      const [user, domain] = s.split("@");
      return (user ? user[0] : "") + "•••@" + (domain || "");
    }
    case "ip": {
      const parts = s.split(".");
      return parts.length === 4 ? `${parts[0]}.${parts[1]}.•.•` : "•••";
    }
    case "name": return s[0] + "○".repeat(Math.max(1, s.length - 1));
    case "address": return s.slice(0, 4) + " •••••";
    case "secret":
    case "password": return "••••••••";
    default: return maskDigits(s, 2);
  }
}

function urlSpans(text) {
  const spans = [];
  const re = /https?:\/\/[^\s<>"'“”‘’)\]]+/gi;
  let m;
  while ((m = re.exec(text)) !== null) spans.push([m.index, m.index + m[0].length]);
  return spans;
}

/**
 * Scan text for personal data.
 *
 * :param text: The raw pasted message.
 * :return: { redacted, items, quarantine, counts, rawLength, signals }
 *   items: [{ token, kind, label, preview, value, start, end }] (value stays local)
 */
export function scanPii(text) {
  const source = String(text ?? "");
  const candidates = [];
  const push = (list) => candidates.push(...list);

  // --- secrets, cards, ids -------------------------------------------------
  push(matches(/\b(?:sk-[A-Za-z0-9_-]{16,}|sk-or-v1-[a-fA-F0-9]{16,}|otk_[A-Za-z0-9_]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g, source, "secret"));
  push(matches(/\bBearer\s+([A-Za-z0-9._~+/-]{16,})=*/g, source, "secret", 1));
  push(matches(/(?:api[\s_-]?key|access[\s_-]?token|secret[\s_-]?key)\s*[:=：]\s*([A-Za-z0-9._~+/-]{12,})/gi, source, "secret", 1));
  push(matches(/(?:비밀번호|패스워드|password|passcode|pwd?)\s*[:=：]\s*(\S{4,})/gi, source, "password", 1));

  // Korean resident registration number, US SSN.
  push(matches(/\b\d{6}\s?[-–]?\s?[1-8]\d{6}\b/g, source, "rrn"));
  push(matches(/\b\d{3}-\d{2}-\d{4}\b/g, source, "rrn"));

  // Payment card numbers (Luhn checked).
  push(matches(/\b(?:\d[ -]?){13,19}\b/g, source, "card", 0, (raw) => {
    const digits = raw.replace(/\D/g, "");
    return digits.length >= 13 && digits.length <= 19 && luhnOk(digits);
  }));

  // Crypto wallets.
  push(matches(/\b(?:0x[a-fA-F0-9]{40}|bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g, source, "wallet"));

  // Phones first (they overlap account-shaped numbers).
  push(matches(/(?:\+?82[-\s.]?)?0?1[016789][-\s.]?\d{3,4}[-\s.]?\d{4}\b/g, source, "phone"));
  push(matches(/\b0\d{1,2}[-\s.]\d{3,4}[-\s.]\d{4}\b/g, source, "phone"));
  push(matches(/\+\d{1,3}[-\s.]?\(?\d{1,4}\)?[-\s.]?\d{3,4}[-\s.]?\d{3,4}\b/g, source, "phone"));
  push(matches(/\(?\b\d{3}\)?[-\s.]\d{3}[-\s.]\d{4}\b/g, source, "phone"));

  // Bank accounts: 3-part hyphenated digits that are not phones, or a labelled number.
  push(matches(/\b\d{2,6}[-–]\d{2,6}[-–]\d{2,8}\b/g, source, "account", 0, (raw) => {
    const head = raw.split(/[-–]/)[0];
    return !/^0?1[016789]$/.test(head);
  }));
  push(matches(/(?:계좌(?:번호)?|입금\s?계좌|송금\s?계좌|account(?:\s*(?:no|number|#))?)\s*[:：]?\s*(\d[\d\s-]{6,})/gi, source, "account", 1));

  // Email, IP.
  push(matches(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, source, "email"));
  push(matches(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, source, "ip", 0, validIpv4));
  push(matches(/\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b/g, source, "ip", 0, (raw) => !/^(\d+:)+$/.test(raw)));

  // Dates of birth (contextual).
  push(matches(/(?:생년월일|생일|birth\s?day|birth\s?date|dob)\s*[:：]?\s*(\d{4}[-./년]\s?\d{1,2}[-./월]\s?\d{1,2}일?)/gi, source, "birthdate", 1));

  // Names (contextual) and addresses.
  push(matches(/(?:성명|이름|예금주|수취인|받는\s?분|보내는\s?분|가입자|담당자|담당)\s*(?:[:：]\s*|\s+)([가-힣]{2,4})/g, source, "name", 1, (raw) => !NAME_BLACKLIST.has(raw)));
  push(matches(/([가-힣]{2,4})\s*(?:님|고객님)/g, source, "name", 1, (raw) => !NAME_BLACKLIST.has(raw) && !/(고객|회원|선생|사장|대표|담당|기사|안내|직원|관계자|은행|카드|택배|배송)$/.test(raw)));
  push(matches(/(?:name|from|sender|customer|account\s?holder)\s*[:：]\s*([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})/gi, source, "name", 1));
  push(matches(/\b(?:Mr|Ms|Mrs|Dr)\.?\s+([A-Z][a-z]+)\b/g, source, "name", 1));
  push(matches(/(?:주소|address)\s*[:：]\s*([^\n]+)/gi, source, "address", 1));

  // --- resolve overlaps ----------------------------------------------------
  candidates.sort((a, b) => {
    if (PRIORITY[b.kind] !== PRIORITY[a.kind]) return PRIORITY[b.kind] - PRIORITY[a.kind];
    return (b.end - b.start) - (a.end - a.start);
  });
  const chosen = [];
  for (const c of candidates) {
    const overlap = chosen.some((o) => c.start < o.end && o.start < c.end);
    if (!overlap) chosen.push(c);
  }
  chosen.sort((a, b) => a.start - b.start);

  // --- tokens and redaction ------------------------------------------------
  const counters = {};
  const items = [];
  const spans = urlSpans(source);
  let redacted = "";
  let cursor = 0;
  for (const c of chosen) {
    const tokenName = KIND_TOKEN[c.kind] || "DATA";
    counters[tokenName] = (counters[tokenName] || 0) + 1;
    const token = `[REDACTED:${tokenName}_${counters[tokenName]}]`;
    redacted += source.slice(cursor, c.start) + token;
    cursor = c.end;
    const inUrl = c.kind === "ip" && spans.some(([s, e]) => c.start >= s && c.end <= e);
    items.push({
      token,
      kind: c.kind,
      label: KIND_LABEL[c.kind] || "Personal data",
      preview: previewOf(c.kind, c.raw),
      value: c.raw,
      start: c.start,
      end: c.end,
      inUrl,
    });
  }
  redacted += source.slice(cursor);

  // --- quarantine (sly_data: private context, local only) -----------------
  const quarantineItems = items.map((it) => ({ token: it.token, kind: it.kind, value: it.value }));
  const quarantine = {
    kind: "pii_quarantine",
    createdAt: new Date().toISOString(),
    count: quarantineItems.length,
    items: quarantineItems,
  };

  const counts = {};
  for (const it of items) counts[it.kind] = (counts[it.kind] || 0) + 1;

  // Derived, value-free signals the firewall can legitimately hand on.
  const signals = {
    redactedCount: items.length,
    urlUsesRawIp: items.some((it) => it.inUrl),
  };

  return {
    rawLength: source.length,
    redacted,
    items: items.map(({ inUrl, ...rest }) => ({ ...rest, inUrl })),
    quarantine,
    counts,
    signals,
  };
}

/** The plain-object form used for security checks in tests: no raw values. */
export function auditEntries(scan) {
  return scan.items.map((it) => ({
    token: it.token,
    kind: it.kind,
    label: it.label,
    preview: it.preview,
  }));
}
