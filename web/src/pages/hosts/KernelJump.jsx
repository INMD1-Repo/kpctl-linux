// 준비된 커널로 재부팅할 조건을 확인하고 드레인과 재부팅 승인을 요청합니다.
import { hostPath } from "../../api.js";
import { isHWE } from "../../selectors.js";
import { useApp } from "../../store.jsx";
import { ConfirmButton } from "../../ui.jsx";
import KernelPrepare from "./KernelPrepare.jsx";

const MAX_REPORT_AGE_MS = 2 * 60 * 1000;

// 준비된 새 GA 커널로 바로 점프(재부팅)할 수 있는지와, 막혔다면 그 이유.
// 서버(rebootProblem)와 같은 조건이며 승인·실행 직전에 서버가 다시 검사합니다.
function jumpBlocker(status, host) {
  if (host.reboot_policy !== "drain") return "재부팅 정책이 drain 이 아님 (kpctl host set -policy drain)";
  if (host.vm_count < 0) return "VM 수 미확인";
  if (host.vm_count > 0) return `VM ${host.vm_count}대 남음 · 옮긴 뒤 가능`;
  if (host.status.kernel_prepare?.state === "preparing") return "디스크 커널 준비 중";
  if (host.status.error) return "호스트 오류 확인 필요";
  if (!host.status.boot_id) return "부팅 ID 를 보고하는 새 에이전트 필요";
  const age = new Date(status.now) - new Date(host.last_seen);
  if (!(age <= MAX_REPORT_AGE_MS)) return "호스트 보고가 2분 넘게 없음";
  return "";
}

export default function KernelJump({ host }) {
  const { status } = useApp();
  const target = host.status.boot_target;
  if (!target?.id) return <KernelPrepare host={host} />;
  if (isHWE(host) || host.reboot_approval || host.reboot_request_id) return null;
  const blocker = jumpBlocker(status, host);
  if (blocker)
    return (
      <span className="muted small-note">
        {target.kernel} 점프 불가: {blocker}
      </span>
    );
  const jump = async (api) => {
    if (!host.cordoned) await api("POST", hostPath(host) + "/cordon", { on: true });
    try {
      return await api("POST", hostPath(host) + "/reboot", { target_id: target.id });
    } catch (err) {
      if (!host.cordoned) err.message = "신규 VM 배치 차단은 적용됐습니다(필요하면 차단 해제). 재부팅 승인 실패: " + err.message;
      throw err;
    }
  };
  return (
    <ConfirmButton
      kind="danger"
      trigger={<>커널 점프 → {target.kernel}</>}
      title="커널 점프"
      label="이 커널로 재부팅 승인"
      danger
      onConfirm={jump}
      message={host.hostname + " 커널 점프(재부팅)를 승인했습니다."}
    >
      <strong>
        {host.hostname}: {host.status.kernel} → {target.kernel}
      </strong>
      <p>
        {!host.cordoned && "먼저 신규 VM 배치를 막고(드레인), "}
        준비된 커널로 5분 내 한 번만 재부팅합니다. 실행 중인 서비스가
        중단됩니다. 실행 직전에 VM·현재 부팅·파일·승인 유효성을 다시
        검사합니다.
      </p>
      {host.drain_profile === "drain-only" && (
        <p>수동 드레인 대상입니다. GPU·IB 작업 종료 또는 서비스 인계를 별도로 확인하세요.</p>
      )}
    </ConfirmButton>
  );
}
