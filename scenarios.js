// ShieldWeb — one-click demo scenarios. All names, numbers, accounts and IPs below are
// synthetic examples written for the demo.

export const SCENARIOS = [
  {
    id: "smishing",
    icon: "📦",
    title: "Smishing: fake parcel link",
    hint: "Delivery notice with a look-alike link, a phone number and an account",
    text:
      "[택배] 고객님의 주소가 불일치하여 반송 예정입니다.\n" +
      "운송장 조회·주소 수정: http://cj-parcel-lookup.xyz/verify?id=4821\n" +
      "문의: 010-2481-7723 (배송담당: 김민수)\n" +
      "미납 요금 입금 계좌: 110-482-913570 (예금주: 김민수)",
  },
  {
    id: "voice",
    icon: "📞",
    title: "Voice phishing: impersonation + transfer",
    hint: "Fake investigator, “safe account”, secrecy and a remote-control app",
    text:
      "전화 메모: “○○지방검찰청 수사관입니다. 고객님 계좌가 대포통장 사건에 연루되어 있습니다. " +
      "지금 바로 통화를 끊지 말고, 안전계좌로 자산을 이체하셔야 합니다. 가족에게는 말하지 마세요. " +
      "원격 확인을 위해 ‘퀵서포트’ 앱을 설치하고 인증번호를 알려주세요.”",
  },
  {
    id: "breach",
    icon: "🔐",
    title: "Data breach & credential leak",
    hint: "Leak notice with a reused password and a foreign-IP sign-in",
    text:
      "유출 알림: 이메일 주소 leegichan72@gmail.com과 비밀번호가 해커 포럼에서 발견되었습니다. " +
      "같은 비밀번호를 다른 사이트에서도 쓰고 있다면 즉시 변경하세요. " +
      "최근 해외 IP 203.0.113.47 에서 새 기기로 로그인한 기록이 있습니다.",
  },
  {
    id: "clean",
    icon: "✅",
    title: "Clean safe message",
    hint: "An ordinary notice — checks for false positives",
    text:
      "[버드내도서관] 오늘 18시까지 정상 운영합니다. 프로그램 신청은 도서관 공식 홈페이지에서 하세요. " +
      "문의는 도서관 안내데스크로 연락 주세요.",
  },
];

export function scenarioById(id) {
  return SCENARIOS.find((s) => s.id === id) || null;
}
