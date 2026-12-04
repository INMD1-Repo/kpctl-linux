// 사용자가 선택한 등록 요청과 키가 일치할 때만 콘솔 비밀번호를 표시합니다.
import { useState } from "react";
import { hostPath } from "../api.js";
import { useResource } from "../store.jsx";
import { Button, Resource } from "../ui.jsx";

function PasswordResult({ data, request }) {
  if (data.request_id !== request.id || data.key_id !== request.key_id) {
    return <p role="alert" className="warning">등록 요청이 변경되었습니다. 최신 요청을 확인하세요.</p>;
  }
  const candidate = ["failed", "pending_uncertain"].includes(data.status);
  let password;
  if (data.status === "pending") password = data.password;
  else if (candidate) password = data.candidate_password;
  return <>
    {data.warning && <p className="hint">{data.warning}</p>}
    {password && <p>{candidate ? "출처 미확인 후보 비밀번호" : "이 요청의 콘솔 비밀번호"} <code>{password}</code></p>}
  </>;
}

export default function ConsoleCredential({ host, request }) {
  const [visible, setVisible] = useState(false);
  const result = useResource(visible ? hostPath(host) + "/mok-password" : null);
  return <div>
    <Button onClick={() => setVisible(!visible)}>{visible ? "비밀번호 숨기기" : "콘솔 비밀번호 보기"}</Button>
    {visible && <Resource resource={result}>{data => <PasswordResult data={data} request={request} />}</Resource>}
  </div>;
}
