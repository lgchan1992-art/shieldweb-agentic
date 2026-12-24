// ShieldWeb — region playbooks (public data, shared by the page UI, the
// `website_get_region_profile` site action and the action bridge).
//
// Every phone number and site here is an official public channel. Do not add a
// number or link taken from a suspicious message: the playbooks exist to give
// the visitor a trusted path they look up themselves.
//
// severity: critical | high | medium | low
// triggers: money_sent | smishing | voice | breach | account | network | always

export const PLAYBOOKS = {
  korea: {
    id: "korea",
    label: "🇰🇷 Korea",
    title: "Korea — official response playbook",
    note:
      "These are official public channels (checked 2026-12). Never use a number or link that came inside the suspicious message itself.",
    contacts: [
      { name: "Police — phishing report (경찰청)", tel: "112", url: "https://ecrm.police.go.kr" },
      { name: "Police phishing hotline — 피싱안심SOS (전기통신금융사기 통합신고)", tel: "1394", url: "https://www.counterscam112.go.kr" },
      { name: "Financial Supervisory Service — 지급정지 & 상담 (금융감독원)", tel: "1332", url: "https://www.fss.or.kr" },
      { name: "KISA — 스미싱·해킹 신고 (한국인터넷진흥원)", tel: "118", url: "https://www.boho.or.kr" },
      { name: "Account Info — 어카운트인포 (금융결제원)", url: "https://www.payinfo.or.kr" },
      { name: "M-Safer — 엠세이퍼 명의도용방지서비스", url: "https://www.msafer.or.kr" },
      { name: "FSS personal-data exposure registry — 개인정보 노출자 사고예방시스템", url: "https://pd.fss.or.kr" },
      { name: "Credit4U — 크레딧포유 (한국신용정보원)", url: "https://www.credit4u.or.kr" }
    ],
    steps: [
      {
        id: "kr-stop-transfer",
        triggers: ["money_sent"],
        severity: "critical",
        title: "Ask your bank to freeze the transfer immediately (지급정지)",
        how:
          "Call your bank's official call center — the number on your card or in the bank app — and ask for an all-account payment suspension (일괄 지급정지). Calling 112 or 1332 connects you too. The faster the freeze, the better the chance the money comes back.",
        contact: "112 · 1332 · your bank's official number"
      },
      {
        id: "kr-report-112",
        triggers: ["money_sent", "voice", "smishing"],
        severity: "critical",
        title: "Report to police 112 or 1394 (피싱안심SOS)",
        how:
          "Dial 112 or the integrated phishing hotline 1394, or file online at ecrm.police.go.kr. Keep the message, call log and transfer receipt as evidence.",
        url: "https://ecrm.police.go.kr",
        contact: "112 · 1394"
      },
      {
        id: "kr-kisa-118",
        triggers: ["smishing"],
        severity: "high",
        title: "Report the smishing message to KISA 118",
        how:
          "Report the text to KISA (국번없이 118, boho.or.kr). You can also send the message to the KakaoTalk channel '보호나라' for a smishing check, then delete the message.",
        url: "https://www.boho.or.kr",
        contact: "118"
      },
      {
        id: "kr-malware-clean",
        triggers: ["smishing"],
        severity: "critical",
        title: "If you opened the link or installed an app: disconnect the phone first",
        how:
          "Switch the phone to airplane mode, delete the downloaded .apk from My Files, and factory-reset the phone if it will not uninstall. Then change passwords from a different device. Malicious apps can read SMS codes and control the phone remotely.",
        contact: "118"
      },
      {
        id: "kr-remote-app",
        triggers: ["voice", "smishing"],
        severity: "critical",
        title: "Uninstall any remote-control app you were asked to install",
        how:
          "Remove apps you did not install yourself — QuickSupport, TeamViewer, AnyDesk, RustDesk and the like — and end the call. No bank, prosecutor or government office asks you to install a remote app.",
        contact: "112 · 1332"
      },
      {
        id: "kr-hangup",
        triggers: ["voice"],
        severity: "high",
        title: "Hang up and call the organization's official number",
        how:
          "Never call the number you were given. Look the number up yourself and confirm whether any case or account issue exists in your name. Government agencies never ask for transfers, gift cards or codes by phone.",
        contact: "112 · 1332"
      },
      {
        id: "kr-safeguard-loan",
        triggers: ["breach", "account"],
        severity: "high",
        title: "Turn on the loan & card safety block (여신거래 안심차단)",
        how:
          "Apply at your bank branch, in the bank app or through Account Info (어카운트인포). It blocks new loans, card loans and credit cards in your name. Releasing it needs a branch visit in person.",
        url: "https://www.payinfo.or.kr"
      },
      {
        id: "kr-safeguard-account",
        triggers: ["breach", "account"],
        severity: "high",
        title: "Turn on the remote account-opening block (비대면 계좌개설 안심차단)",
        how:
          "Apply at your bank, in the bank app or in the Account Info (어카운트인포) app. It stops new accounts being opened in your name without a branch visit.",
        url: "https://www.payinfo.or.kr"
      },
      {
        id: "kr-safeguard-openbanking",
        triggers: ["breach", "account"],
        severity: "high",
        title: "Turn on the Open Banking safety block (오픈뱅킹 안심차단)",
        how:
          "Apply in the Account Info (어카운트인포) app or at a bank branch. It blocks open-banking registration, balance lookups and withdrawals from your accounts.",
        url: "https://www.payinfo.or.kr"
      },
      {
        id: "kr-exposure-registry",
        triggers: ["breach"],
        severity: "high",
        title: "Register your exposed data with the FSS exposure registry (개인정보 노출자 사고예방시스템)",
        how:
          "Open pd.fss.or.kr from another device, verify your identity and register the exposed information. This restricts new accounts and cards opened in your name.",
        url: "https://pd.fss.or.kr"
      },
      {
        id: "kr-msafer",
        triggers: ["breach", "network"],
        severity: "high",
        title: "Check phone lines in your name at M-Safer (엠세이퍼)",
        how:
          "Open msafer.or.kr, sign in, run 가입사실현황조회 and turn on 가입제한 to block new phone lines in your name. If you find a line you did not open, report it to the carrier and close it.",
        url: "https://www.msafer.or.kr"
      },
      {
        id: "kr-account-freeze-self",
        triggers: ["breach", "account"],
        severity: "high",
        title: "Freeze your own accounts through Account Info (어카운트인포)",
        how:
          "At payinfo.or.kr → 본인계좌 지급정지 you can block withdrawals from your bank, savings-bank and brokerage accounts. Use another device and two-factor verification.",
        url: "https://www.payinfo.or.kr"
      },
      {
        id: "kr-credit-watch",
        triggers: ["breach", "account"],
        severity: "medium",
        title: "Check your credit report at Credit4U (크레딧포유)",
        how:
          "Open credit4u.or.kr and review your credit information and the status of your safety blocks.",
        url: "https://www.credit4u.or.kr"
      },
      {
        id: "kr-foreign-ip",
        triggers: ["network", "account"],
        severity: "medium",
        title: "Block overseas logins and carrier charges",
        how:
          "In each bank and card app, turn on 해외 IP 차단 (block foreign-IP logins) and block overseas card use. With your mobile carrier, ask for 해외 사용 차단 / 로밍 차단 and block 소액결제 (carrier billing).",
        contact: "your bank & carrier apps"
      },
      {
        id: "kr-sim-protect",
        triggers: ["network"],
        severity: "medium",
        title: "Protect your SIM and phone number",
        how:
          "Ask your carrier for SIM protection and check your lines at M-Safer. A swapped SIM lets a scammer receive your SMS codes.",
        url: "https://www.msafer.or.kr"
      },
      {
        id: "kr-router",
        triggers: ["network"],
        severity: "medium",
        title: "Secure your home router",
        how:
          "Change the router admin password, turn off remote management (원격 관리) and UPnP, and install firmware updates.",
        contact: "router admin page"
      },
      {
        id: "kr-passwords",
        triggers: ["account", "breach", "always"],
        severity: "high",
        title: "Change the leaked password everywhere it was reused",
        how:
          "Start with email and banking. Use a unique password per site with a password manager, and turn on passkeys or two-factor authentication.",
        contact: "your password manager"
      },
      {
        id: "kr-sessions",
        triggers: ["account"],
        severity: "medium",
        title: "Sign out of all devices and check recovery settings",
        how:
          "In email and banking apps, sign out of all sessions, remove unknown devices and app passwords, and confirm that the recovery email and phone are still yours.",
        contact: "account security settings"
      }
    ]
  },

  global: {
    id: "global",
    label: "🌍 Global",
    title: "Global — official response playbook",
    note:
      "Use the official number on your card or the organization's website — never a number or link taken from the suspicious message.",
    contacts: [
      { name: "US — FTC fraud report", url: "https://reportfraud.ftc.gov" },
      { name: "US — IdentityTheft.gov", url: "https://www.identitytheft.gov" },
      { name: "UK — Action Fraud", tel: "0300 123 2040", url: "https://www.actionfraud.police.uk" },
      { name: "Have I Been Pwned — breach check", url: "https://haveibeenpwned.com" },
      { name: "US credit bureaus — Equifax", tel: "1-800-685-1111", url: "https://www.equifax.com/personal/credit-report-services/" },
      { name: "US credit bureaus — Experian", tel: "1-888-397-3742", url: "https://www.experian.com/freeze/center.html" },
      { name: "US credit bureaus — TransUnion", tel: "1-800-916-8800", url: "https://www.transunion.com/credit-freeze" }
    ],
    steps: [
      {
        id: "gl-stop-transfer",
        triggers: ["money_sent"],
        severity: "critical",
        title: "Call your bank's fraud line now and ask for a payment hold",
        how:
          "Use the number on the back of your card or in the bank's app. Ask for a recall of the transfer and report any unauthorized transactions.",
        contact: "the number on your card"
      },
      {
        id: "gl-report",
        triggers: ["money_sent", "voice", "smishing"],
        severity: "critical",
        title: "Report the fraud to police and your national fraud line",
        how:
          "In the US use reportfraud.ftc.gov and identitytheft.gov; in the UK call Action Fraud on 0300 123 2040; elsewhere contact your local cybercrime unit. Keep screenshots, the message and receipts.",
        url: "https://www.identitytheft.gov"
      },
      {
        id: "gl-hangup",
        triggers: ["voice"],
        severity: "high",
        title: "Hang up and call the organization back on its official number",
        how:
          "Look the number up on the organization's official website. Government agencies and banks never ask for gift cards, wire transfers or one-time codes by phone.",
        contact: "the organization's official website"
      },
      {
        id: "gl-remote-app",
        triggers: ["voice", "smishing"],
        severity: "critical",
        title: "Remove any remote-control app you were asked to install",
        how:
          "Uninstall TeamViewer, AnyDesk, QuickSupport, RustDesk or similar apps you did not install yourself, and disconnect the device from Wi-Fi.",
        contact: "device settings"
      },
      {
        id: "gl-malware-clean",
        triggers: ["smishing"],
        severity: "critical",
        title: "If you opened the link or installed something, clean the device",
        how:
          "Disconnect from Wi-Fi, remove the downloaded file or app, run a security scan, and change passwords from a clean device.",
        contact: "device settings"
      },
      {
        id: "gl-credit-freeze",
        triggers: ["breach"],
        severity: "critical",
        title: "Freeze your credit with the credit bureaus",
        how:
          "In the US, place a security freeze at Equifax, Experian and TransUnion (free). In the UK, contact CIFAS. A freeze stops new credit being opened in your name.",
        contact: "Equifax · Experian · TransUnion"
      },
      {
        id: "gl-identity-watch",
        triggers: ["breach", "account"],
        severity: "high",
        title: "Review statements and turn on transaction alerts",
        how:
          "Check recent bank and card statements for charges you do not recognize, turn on transaction alerts and review your credit report.",
        contact: "bank & card apps"
      },
      {
        id: "gl-passwords-2fa",
        triggers: ["account", "breach", "always"],
        severity: "high",
        title: "Change the leaked password everywhere it was reused and turn on 2FA / passkeys",
        how:
          "Use a unique password per site with a password manager. Prefer a security key or authenticator app over SMS codes.",
        contact: "password manager"
      },
      {
        id: "gl-sessions",
        triggers: ["account"],
        severity: "medium",
        title: "Sign out of all sessions and check recovery settings",
        how:
          "Sign out of all devices, remove unknown devices and app passwords, and confirm that the recovery email and phone are still yours.",
        contact: "account security settings"
      },
      {
        id: "gl-sim-lock",
        triggers: ["network"],
        severity: "high",
        title: "Ask your carrier for a port-out PIN or SIM lock",
        how:
          "A port-out PIN stops anyone porting your number to a new SIM to receive your one-time codes.",
        contact: "your carrier"
      },
      {
        id: "gl-foreign-login",
        triggers: ["network", "account"],
        severity: "medium",
        title: "Restrict foreign logins and review active sessions",
        how:
          "If the service allows it, limit logins to your country, sign out other sessions and remove connected third-party apps you do not recognize.",
        contact: "account security settings"
      },
      {
        id: "gl-router",
        triggers: ["network"],
        severity: "medium",
        title: "Secure your home router",
        how:
          "Update the firmware, change the admin password and turn off remote management (WAN access) and UPnP.",
        contact: "router admin page"
      },
      {
        id: "gl-breach-check",
        triggers: ["always"],
        severity: "medium",
        title: "Check your email for known breaches",
        how:
          "Enter your email at haveibeenpwned.com to see which breaches it appears in. Never type your password there.",
        url: "https://haveibeenpwned.com"
      }
    ]
  }
};

export const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

/** Steps for a region whose trigger matches, sorted by severity. No triggers → none. */
export function stepsFor(region, triggers) {
  const wanted = new Set(triggers || []);
  if (!wanted.size) return [];
  const book = PLAYBOOKS[region] || PLAYBOOKS.global;
  return book.steps
    .filter((step) => step.triggers.some((t) => wanted.has(t)))
    .sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));
}
