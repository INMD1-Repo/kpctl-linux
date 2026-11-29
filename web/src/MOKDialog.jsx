import { useEffect, useState } from "react";
import { hostPath } from "./api.js";
import { localTime } from "./selectors.js";
import { useApp, usePolling, useResource } from "./store.jsx";
import { Button, DialogFrame, Resource, useMutation } from "./ui.jsx";

const requestLabels = {
  awaiting_agent: "에이전트 예약 결과 대기",
  pending: "펌웨어 콘솔 승인 대기",
  pending_existing: "기존 예약의 콘솔 승인 대기",
  pending_uncertain: "예약 결과 확인 필요",
  failed: "등록 예약 실패",
  unsupported: "호스트가 MOK 자동 등록을 지원하지 않습니다.",
  enrolled: "등록 확인 보고 대기",
};

function ConsoleAddress({ host }) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState("");
  const action = useMutation({ close: false });
  let url;
  try { url = new URL(host.console_url); } catch { /* No configured console. */ }
  const configured = url?.protocol === "https:" && !url.username && !url.password;
  async function save(event) {
    event.preventDefault();
    await action.execute(async api => {
      await api("POST", hostPath(host), { console_url: draft.trim() });
      setEditing(false);
    }, "호스트의 웹 콘솔 설정을 저장했습니다.");
  }
  if (editing) return <form onSubmit={save}>
    <label htmlFor="mok-console-url">웹 콘솔 주소</label>
    <input id="mok-console-url" type="url" value={draft} onChange={e => setDraft(e.target.value)}
      placeholder="https://" disabled={action.busy} autoFocus />
    <p className="hint">이 호스트의 펌웨어 화면을 여는 고정 HTTPS 주소를 입력하세요. 콘솔 로그인은 해당 관리 서버에서 진행합니다.</p>
    {action.error && <p role="alert" className="error">{action.error}</p>}
    <div className="actions"><button className="btn" type="submit" disabled={action.busy}>주소 저장</button>
      <Button disabled={action.busy} onClick={() => setEditing(false)}>취소</Button></div>
  </form>;
  return <div className="actions">
    {configured && <a href={url.href} target="_blank" rel="noopener noreferrer">펌웨어 웹 콘솔 열기</a>}
    <Button onClick={() => { setDraft(host.console_url || ""); setEditing(true); }}>
      {configured ? "웹 콘솔 주소 변경" : "웹 콘솔 주소 설정"}
    </Button>
  </div>;
}

function Credential({ host, request }) {
  const [visible, setVisible] = useState(false);
  const result = useResource(visible ? hostPath(host) + "/mok-password" : null);
  return <div>
    <Button onClick={() => setVisible(!visible)}>{visible ? "비밀번호 숨기기" : "콘솔 비밀번호 보기"}</Button>
    {visible && <Resource resource={result}>{data => {
      if (data.request_id !== request.id || data.key_id !== request.key_id)
        return <p role="alert" className="warning">등록 요청이 변경되었습니다. 최신 요청을 확인하세요.</p>;
      const candidate = ["failed", "pending_uncertain"].includes(data.status);
      const password = data.status === "pending" ? data.password : candidate ? data.candidate_password : "";
      return <>
        {data.warning && <p className="hint">{data.warning}</p>}
        {password && <p>{candidate ? "출처 미확인 후보 비밀번호" : "이 요청의 콘솔 비밀번호"} <code>{password}</code></p>}
      </>;
    }}</Resource>}
  </div>;
}

function Enrollment({ host, signing }) {
  const action = useMutation({ close: false });
  const security = host.status;
  const req = host.mok_request;
  const active = signing.keys?.find(key => key.active);
  const keyID = req && (security.mok_pending || req.status === "awaiting_agent") ? req.key_id : active?.id;
  const key = signing.keys?.find(item => item.id === keyID);
  const request = req?.key_id === keyID ? req : null;
  const enrolled = security.enrolled_certs?.[keyID] === "enrolled";
  const pending = Boolean(security.mok_pending);
  const result = request?.status;
  const sameReport = security.mok_import?.id === request?.id && security.mok_import?.key_id === keyID;
  const canReplace = request?.id && sameReport && security.mok_list_empty && !pending &&
    security.enrolled_certs?.[keyID] === "not_enrolled" &&
    ["pending", "pending_existing", "pending_uncertain", "enrolled"].includes(result);
  const canSchedule = security.firmware === "uefi" && active?.id === keyID && key?.cert_sha256 && !enrolled && !pending &&
    signing.mode !== "never" && (!request || ["failed", "unsupported"].includes(result) || canReplace);
  const showCredential = request?.id && !enrolled && (pending || !security.mok_list_empty) &&
    (["pending", "pending_uncertain"].includes(result) || (result === "failed" && pending));
  const phase = enrolled ? "인증서 등록 완료" : canReplace ? "MOK 등록을 다시 예약할 수 있습니다" :
    requestLabels[result] || (pending ? "기존 예약의 콘솔 승인 대기" : "등록 예약 전");
  const approve = () => action.execute(async api => {
    const path = "/api/signing/" + encodeURIComponent(keyID) + "/hosts/" + encodeURIComponent(host.id) + "/rollout-cert";
    const response = await api("POST", canReplace ? path + "?replace_request=" + encodeURIComponent(request.id) : path);
    return { message: response.warnings?.join(" · ") || (response.scheduled_hosts === 1
      ? host.hostname + "의 MOK 등록 예약을 승인했습니다." : "호스트의 최신 등록 상태를 확인하세요.") };
  });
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
      {showCredential ? <Credential key={host.id + "/" + request.id + "/" + result} host={host} request={request} /> :
        (!request || result === "pending_existing") && <p className="hint">기존 예약자가 설정한 콘솔 비밀번호가 필요합니다.</p>}
    </>}
  </>;
}

export default function MOKDialog({ hostID }) {
  const { status, refresh } = useApp();
  const { revision } = usePolling(10000);
  const signing = useResource("/api/signing", revision);
  useEffect(() => { void refresh(); }, [refresh, revision]);
  const host = status.hosts.find(h => h.id === hostID);
  return <DialogFrame title={host ? host.hostname + " · MOK 등록 관리" : "MOK 등록 관리"}>
    {host ? <>
      <Resource resource={signing}>{data => <Enrollment host={host} signing={data} />}</Resource>
      <ConsoleAddress host={host} />
      <p className="muted small-note">최근 호스트 보고 {localTime(host.last_seen)}</p>
    </> : <p>호스트 등록 정보를 찾을 수 없습니다.</p>}
  </DialogFrame>;
}
