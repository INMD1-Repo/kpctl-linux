// 빌드 불가 또는 관리자 제외 판정을 받은 커밋과 제외 취소 절차를 표시합니다.
import { kernelPath } from "../../api.js";
import { localTime, shortCommit } from "../../selectors.js";
import { Button, Confirm, Table, useDialog } from "../../ui.jsx";

function ExclusionDecision({ decision }) {
  const input = decision.input;
  return <>
    <strong>미해결 · 관리자 제외</strong>
    <div>{decision.by} · {localTime(decision.at)}</div>
    <div>기준 {input.base_tag} · {input.build_tool} · {input.image || input.profile || "호스트 도구"}</div>
  </>;
}

export default function ExcludedPatches({ kernel, patches }) {
  const { open } = useDialog();
  if (!patches.length) return null;

  function confirmRetry(commit) {
    const path = kernelPath(kernel) + "/commits/" + encodeURIComponent(commit) + "/exclude";
    open(
      <Confirm title="관리자 제외 취소" label="취소하고 재시험"
        message="제외를 취소하고 재시험을 요청했습니다." onConfirm={api => api("DELETE", path)}>
        {shortCommit(commit)}를 다음 수집에서 다시 시험합니다. 자동 배포는 재개하지 않습니다.
      </Confirm>
    );
  }
  return (
    <section>
      <h2>미해결 CVE — 관리자 제외·이전 불가 판정</h2>
      <Table headers={["CVE", "커밋", "제목", "이유·결정", "조작"]}>
        {patches.map((patch, index) => (
          <tr key={patch.commit || index}>
            <td className="mono">{(patch.cves || []).join(", ")}</td>
            <td className="mono">{shortCommit(patch.commit)}</td>
            <td className="title">{patch.title}</td>
            <td className="wrap">{patch.decision && <ExclusionDecision decision={patch.decision} />}{patch.reason}</td>
            <td>{patch.decision && <Button onClick={() => confirmRetry(patch.commit)}>제외 취소</Button>}</td>
          </tr>
        ))}
      </Table>
    </section>
  );
}
