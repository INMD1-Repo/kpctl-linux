// 커널 빌드 요청과 빌드 서버 자료 삭제 요청을 확인받습니다.
import { kernelPath } from "../../api.js";
import { hostTrack, isSet } from "../../selectors.js";
import { useApp } from "../../store.jsx";
import { ConfirmButton, MutationButton } from "../../ui.jsx";

const NATIVE_BUILD_BLOCKERS = ["blocked_unverified", "pending_kernel_jump", "pending_reboot"];

export function BuildButton({ host, children, kind }) {
  const { status } = useApp();
  const native = host.status.distribution;
  if (native && NATIVE_BUILD_BLOCKERS.includes(host.rollout_eligibility?.status)) return null;
  if (native && !status.native_auto_pin) return <span className="muted small-note">해당 배포판 빌더에서 후보를 검토하고 collect를 실행하세요.</span>;
  return (
    <ConfirmButton
      kind={kind}
      trigger={children}
      title="최신 수정 빌드"
      label="빌드 요청"
      onConfirm={(api) =>
        api("POST", kernelPath(hostTrack(host)) + "/refresh")
      }
    >
      {native ? "배포판 빌더가 공식 서명 릴리스에서 수정 후보를 수집하고 시험 컴파일합니다. 승인된 누적 모듈을 이 트랙에 배포할 수 있습니다." : <>
      {host.status.kernel} 호스트에 적용할 CVE 수정을 수집합니다. 자동
      모드에서는 APT 색인으로 확인한 Ubuntu 정식 배포 버전까지 빌드합니다.
      적용 가능한 선택 수정만 라이브패치로 만들며 전체 커널 업그레이드와
      같은 의미는 아닙니다. 빌드가 끝나면 검토·승인 뒤 업데이트할 수
      있습니다.</>}
    </ConfirmButton>
  );
}
export function PurgeAction({ host, upstream }) {
  const path = kernelPath(hostTrack(host)) + "/purge";
  if (isSet(upstream.purge_requested_at))
    return (
      <>
        <span className="muted small-note">
          빌드 서버 자료 삭제 요청됨 · 빌더의 다음 작업 확인 때 처리
        </span>
        <MutationButton path={path} body={{ cancel: true }}>
          삭제 요청 취소
        </MutationButton>
      </>
    );
  return (
    <ConfirmButton
      trigger="빌드 서버 자료 삭제"
      title="빌드 서버 자료 삭제"
      label="삭제 요청"
      danger
      onConfirm={(api) => api("POST", path)}
    >
      {host.status.kernel} 의 빌드 서버 자료(격리 빌드 캐시, 디버그 심볼·커널
      패키지, 남은 시험 기록)를 지웁니다. 빌드 서버가 최근 커널 범위 밖인지 다시
      확인한 뒤 지우며, 실행 중인 커널은 지우지 않습니다. 컨트롤러의 패치·빌드
      기록과 호스트에 적용된 라이브패치는 그대로 남습니다.
    </ConfirmButton>
  );
}
