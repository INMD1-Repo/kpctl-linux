// MOK 예약 승인과 키 지문, 펌웨어 콘솔에서 필요한 등록 절차를 보여 줍니다.
import { Button, useMutation } from "../ui.jsx";
import ConsoleCredential from "./ConsoleCredential.jsx";
import { enrollmentState } from "./enrollmentState.js";

export default function Enrollment({ host, signing }) {
  const action = useMutation({ close: false });
  const security = host.status;
  const {
    keyID, key, request, result, enrolled, pending, sameReport, canReplace, canSchedule, showCredential, phase,
  } = enrollmentState(host, signing);

  function approve() {
    return action.execute(async api => {
      let path = "/api/signing/" + encodeURIComponent(keyID) + "/hosts/" + encodeURIComponent(host.id) + "/rollout-cert";
      if (canReplace) path += "?replace_request=" + encodeURIComponent(request.id);
      const response = await api("POST", path);
      const warnings = response.warnings?.join(" · ");
      if (warnings) return { message: warnings };
      const message = response.scheduled_hosts === 1
        ? host.hostname + "의 MOK 등록 예약을 승인했습니다."
        : "호스트의 최신 등록 상태를 확인하세요.";
      return { message };
    });
  }
  return <>
    <p><strong>{phase}</strong></p>
    {keyID && <p>서명 키 <code>{keyID}</code></p>}
    {key?.cert_sha1 && <p className="small-note wrap">MokManager SHA-1 지문 <code>{key.cert_sha1}</code></p>}
    {key?.cert_sha256 && <p className="small-note wrap">DER SHA-256 <code>{key.cert_sha256}</code></p>}
    {canSchedule && <>
      <p>승인하면 {host.hostname}의 에이전트가 이 인증서의 등록을 예약합니다. 재부팅 시점은 별도로 선택합니다.</p>
      <Button kind="primary" disabled={action.busy} onClick={approve}>MOK 등록 예약 승인</Button>
    </>}
    {action.error && <p role="alert" className="error">{action.error}</p>}
    {security.mok_import?.detail && !enrolled && sameReport && <p className="hint">{security.mok_import.detail}</p>}
    {!enrolled && !key?.cert_sha256 && !pending && <p className="hint">설정에서 활성 서명 키와 공개 인증서를 확인하세요.</p>}
    {!enrolled && (pending || showCredential) && <>
      <p>계획된 재부팅 전에 펌웨어 웹 콘솔을 여세요. 부팅 중 MokManager에서 <strong>Enroll MOK → View key</strong>로 지문을 대조한 뒤 Continue → Yes를 선택하고 콘솔 비밀번호를 입력하세요.</p>
      {showCredential ? <ConsoleCredential key={host.id + "/" + request.id + "/" + result} host={host} request={request} /> :
        (!request || result === "pending_existing") && <p className="hint">기존 예약자가 설정한 콘솔 비밀번호가 필요합니다.</p>}
    </>}
  </>;
}
