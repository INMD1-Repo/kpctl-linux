// 호스트의 MOK 보고와 활성 서명 키를 대조해 등록 단계와 가능한 조작을 계산합니다.
const REQUEST_LABELS = {
  awaiting_agent: "에이전트 예약 결과 대기",
  pending: "펌웨어 콘솔 승인 대기",
  pending_existing: "기존 예약의 콘솔 승인 대기",
  pending_uncertain: "예약 결과 확인 필요",
  failed: "등록 예약 실패",
  unsupported: "호스트가 MOK 자동 등록을 지원하지 않습니다.",
  enrolled: "등록 확인 보고 대기",
};

const REPLACEABLE_STATES = ["pending", "pending_existing", "pending_uncertain", "enrolled"];
const RETRYABLE_STATES = ["failed", "unsupported"];

function enrollmentPhase(enrolled, canReplace, result, pending) {
  if (enrolled) return "인증서 등록 완료";
  if (canReplace) return "MOK 등록을 다시 예약할 수 있습니다";
  if (REQUEST_LABELS[result]) return REQUEST_LABELS[result];
  return pending ? "기존 예약의 콘솔 승인 대기" : "등록 예약 전";
}

export function enrollmentState(host, signing) {
  const security = host.status;
  const hostRequest = host.mok_request;
  const active = signing.keys?.find(key => key.active);
  const pending = Boolean(security.mok_pending);
  const useRequestedKey = hostRequest && (pending || hostRequest.status === "awaiting_agent");
  const keyID = useRequestedKey ? hostRequest.key_id : active?.id;
  const key = signing.keys?.find(item => item.id === keyID);
  const request = hostRequest?.key_id === keyID ? hostRequest : null;
  const result = request?.status;
  const certState = security.enrolled_certs?.[keyID];
  const enrolled = certState === "enrolled";
  const sameReport = security.mok_import?.id === request?.id && security.mok_import?.key_id === keyID;

  const canReplace = request?.id && sameReport && security.mok_list_empty && !pending &&
    certState === "not_enrolled" && REPLACEABLE_STATES.includes(result);
  const canSchedule = security.firmware === "uefi" && active?.id === keyID && key?.cert_sha256 &&
    !enrolled && !pending && signing.mode !== "never" && (!request || RETRYABLE_STATES.includes(result) || canReplace);
  const showCredential = request?.id && !enrolled && (pending || !security.mok_list_empty) &&
    (["pending", "pending_uncertain"].includes(result) || (result === "failed" && pending));

  return {
    keyID, key, request, result, enrolled, pending, sameReport, canReplace, canSchedule, showCredential,
    phase: enrollmentPhase(enrolled, canReplace, result, pending),
  };
}
