// 호스트의 펌웨어 웹 콘솔 주소를 표시하고 수정 요청을 처리합니다.
import { useState } from "react";
import { hostPath } from "../api.js";
import { Button, useMutation } from "../ui.jsx";

function consoleLink(address) {
  try {
    const url = new URL(address);
    if (url.protocol === "https:" && !url.username && !url.password) return url.href;
  } catch {
    // 주소가 없거나 형식이 잘못된 경우 설정 버튼만 표시합니다.
  }
  return null;
}

export default function ConsoleAddress({ host }) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState("");
  const action = useMutation({ close: false });
  const link = consoleLink(host.console_url);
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
    {link && <a href={link} target="_blank" rel="noopener noreferrer">펌웨어 웹 콘솔 열기</a>}
    <Button onClick={() => { setDraft(host.console_url || ""); setEditing(true); }}>
      {link ? "웹 콘솔 주소 변경" : "웹 콘솔 주소 설정"}
    </Button>
  </div>;
}
