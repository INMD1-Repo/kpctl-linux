// 호스트의 설치 버전, 라이브패치 반영 범위와 다음 업데이트 조작을 표시합니다.
import { hostPath } from "../../api.js";
import CollectionProblem from "../../CollectionProblem.jsx";
import { ago, builderNote, forcedVersion, isHWE, isSet } from "../../selectors.js";
import { useApp } from "../../store.jsx";
import { Badge, MutationButton } from "../../ui.jsx";
import KernelUpdateAction from "./KernelUpdateAction.jsx";
import { kernelUpdateState } from "./kernelUpdateState.js";

function VersionSummary({ host, update }) {
  const { installed, latest, behind, effective, patched, excluded, installedLabel, latestLabel } = update;
  const native = Boolean(host.status.distribution);
  if (!installed) return <span className="muted">버전 모름</span>;
  const eligibility = host.rollout_eligibility;
  const pendingNote = host.status.distribution && eligibility?.status?.startsWith("pending_") && eligibility.reason
    ? <span className="muted small-note">{eligibility.reason}</span>
    : null;
  if (!latest) {
    return <>
      <span className="mono">{installedLabel}</span>
      {!host.status.distribution && <span className="muted small-note">최신 확인 전</span>}
      {pendingNote}
    </>;
  }
  if (behind) return <>
    <span className="mono">{native ? installedLabel : effective} → {latestLabel}</span>
    <Badge value={["뒤처짐", "warn"]} />
    {pendingNote}
  </>;
  return <>
    <span className="mono">{native ? installedLabel : latest}</span>
    <Badge value={[patched ? "선택 CVE 반영" : "설치 커널 최신", excluded ? "warn" : "ok"]} />
    {pendingNote}
  </>;
}

export default function KernelUpdate({ host }) {
  const { status } = useApp();
  if (host.rollout_eligibility?.status === "blocked_unsupported") return <span className="warning small-note">{host.rollout_eligibility.reason}</span>;
  if (isHWE(host)) return <span className="muted">-</span>;
  const update = kernelUpdateState(status, host);
  const { track, upstream, installed, covered, latest, excluded, patched, ring } = update;
  return (
    <div className="kup">
      <VersionSummary host={host} update={update} />
      {patched && (
        <span className="muted small-note">
          커널 {installed} + 라이브패치 v{host.status.version} ({covered}까지 수집한
          선택 CVE)
        </span>
      )}
      {excluded > 0 && (
        <span className="error small-note">
          라이브패치 제외 수정 {excluded}건 · 별도 검토·완화 조치 또는 커널
          업데이트 필요
        </span>
      )}
      <CollectionProblem kernel={track} upstream={upstream} />
      {upstream?.outside && (
        <span className="muted small-note">빌드 서버: {upstream.outside}</span>
      )}
      {upstream?.outside && isSet(upstream.purged_at) && (
        <span className="muted small-note">
          빌드 서버 자료 삭제 {ago(upstream.purged_at, status.now)}: {upstream.purge_result}
        </span>
      )}
      {!host.status.distribution && !latest && !upstream?.problem && !upstream?.outside && (
        <span className="error small-note">
          {builderNote(status, track)}
        </span>
      )}
      <KernelUpdateAction host={host} update={update} now={status.now} />
      {forcedVersion(host) > ring && <MutationButton path={hostPath(host) + "/update-now"} body={{ cancel: true }}>
        즉시 업데이트 취소
      </MutationButton>}
    </div>
  );
}
