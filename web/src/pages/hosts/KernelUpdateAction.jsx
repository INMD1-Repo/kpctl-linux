// 배포 목표와 빌드 진행 상황에 따라 가능한 다음 업데이트 조작을 선택합니다.
import { hostPath } from "../../api.js";
import { ReviewDialog } from "../../dialogs.jsx";
import { cmpVer, hostTrack, isSet, tagVersion, ver } from "../../selectors.js";
import { Button, ConfirmButton, useDialog } from "../../ui.jsx";
import { BuildButton, PurgeAction } from "./KernelBuildActions.jsx";

const COLLECTION_ACTIVE_MS = 15 * 60 * 1000;

export default function KernelUpdateAction({ host, update, now }) {
  const { open } = useDialog();
  const { target, job, release, ring, upstream, behind, latest } = update;
  if (target < 0) return <span className="warning small-note">출시 전 배포 중 — 변경은 링 배포·롤백에서 진행하세요.</span>;
  if (job?.status === "built" && job.version > Math.max(release, target, host.status.version))
    return (
      <Button kind="primary" onClick={() => open(<ReviewDialog job={job} />)}>
        최신 누적 v{job.version} 검토·승인
      </Button>
    );
  if (release > Math.max(target, host.status.version))
    return (
      <ConfirmButton
        kind="primary"
        trigger={`최신 누적 v${release} 적용`}
        title="최신 누적본으로 바로 업데이트"
        label={`v${release} 적용`}
        onConfirm={(api) => api("POST", hostPath(host) + "/update-now", { kernel: hostTrack(host), version: release })}
      >
        <strong>{host.hostname}: v{host.status.version} → 최신 누적 v{release}</strong>
        <p>중간 버전을 설치하지 않고, 빌드·승인된 누적 모듈 하나로 바로 적용합니다.</p>
        링 {host.ring}의 목표({ver(ring)})와 관찰 시간을
        건너뜁니다. 재부팅하지 않으며 다음 보고 때 적용을 시작합니다.
      </ConfirmButton>
    );
  if (host.status.version < target)
    return (
      <span className="muted small-note">
        v{target} 적용 대기 (다음 보고 때)
      </span>
    );
  if (upstream?.outside)
    return <PurgeAction host={host} upstream={upstream} />;
  if (job)
    return (
      <span className="muted small-note">
        빌드 {job.status === "running" ? "중" : "대기"} (작업 {job.id})
      </span>
    );
  if (upstream?.problem)
    return <BuildButton host={host}>다시 시도</BuildButton>;
  if (isSet(upstream?.refresh_requested_at))
    return (
      <span className="muted small-note">
        빌드 요청됨 · 빌더의 다음 작업 확인 때 처리
      </span>
    );
  if (
    isSet(upstream?.refresh_taken_at) &&
    new Date(now) - new Date(upstream.refresh_taken_at) < COLLECTION_ACTIVE_MS
  )
    return (
      <span className="muted small-note">
        {upstream.refresh_taken_by || "빌더"}가 수집 중
      </span>
    );
  if (
    behind &&
    upstream?.collected_tag &&
    cmpVer(tagVersion(upstream.collected_tag), latest) >= 0
  )
    return (
      <>
        <span className="muted small-note">
          선택 경로의 수집 완료 · 제외·미수집 수정은 별도 검토와 커널 업데이트
          필요
        </span>
        <BuildButton host={host}>다시 빌드</BuildButton>
      </>
    );
  if (behind || !latest)
    return (
      <BuildButton host={host} kind={behind ? "primary" : ""}>
        {behind ? "최신까지 빌드" : "확인·빌드"}
      </BuildButton>
    );
  return null;
}
