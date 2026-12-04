// 드레인, 재부팅 승인 취소, 호스트 등록 삭제 조작을 제공합니다.
import { hostPath } from "../../api.js";
import { isSet } from "../../selectors.js";
import { ConfirmButton, MutationButton } from "../../ui.jsx";

export default function HostActions({ host }) {
  const dispatched = isSet(host.reboot_approval?.dispatched_at);
  return (
    <div className="actions">
      {host.cordoned ? (
        <MutationButton
          path={hostPath(host) + "/cordon"}
          body={{ on: false }}
          disabled={dispatched}
          message={host.hostname + ": 배치 차단을 풀었습니다."}
        >
          차단 해제
        </MutationButton>
      ) : (
        <ConfirmButton
          trigger="드레인"
          title="드레인 시작"
          label="드레인"
          onConfirm={(api) =>
            api("POST", hostPath(host) + "/cordon", { on: true })
          }
          message={host.hostname + ": 신규 VM 배치를 막았습니다."}
        >
          {host.hostname}에 신규 VM 배치를 막습니다.
        </ConfirmButton>
      )}
      {host.reboot_approval && !dispatched && (
        <MutationButton
          path={hostPath(host) + "/reboot"}
          body={{ cancel: true }}
          message="재부팅 승인을 취소했습니다."
        >
          승인 취소
        </MutationButton>
      )}
      {dispatched && (
        <span className="muted small-note">
          재부팅 실행 전달됨 · 실제 부팅 결과 대기
        </span>
      )}
      <ConfirmButton
        kind="danger"
        trigger="등록 삭제"
        title="호스트 등록 삭제"
        label="등록 삭제"
        danger
        onConfirm={(api) => api("DELETE", hostPath(host))}
        message={host.hostname + " 등록을 삭제했습니다."}
      >
        {host.hostname}의 등록을 지웁니다. 서버를 폐기할 때만 쓰세요.
        호스트의 패치와 에이전트는 그대로 남습니다.
      </ConfirmButton>
    </div>
  );
}
