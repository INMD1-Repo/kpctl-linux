// Keep the fix, dependency order and release provenance visible independently.
import { shortCommit } from "../../selectors.js";
import { Badge } from "../../ui.jsx";

const channels = {
  release: ["정식", "ok"], prerelease: ["출시 전", "warn"],
  trial: ["시험 전용", "warn"], review: ["검토 필요", "warn"], skip: ["제외", ""],
};

export function CommitDetails({ patch }) {
  const proof = patch.debian_commit;
  if (!proof) return null;
  return (
    <details style={{ overflowWrap: "anywhere" }}>
      <summary>수정 <span className="mono">{shortCommit(proof.fix)}</span> · {proof.stable_tag}</summary>
      <div>적용 순서</div>
      <ol>{proof.units.map(unit => <li className="mono" key={unit.sha}>{unit.sha}</li>)}</ol>
      {proof.mainline && <div>상류 커밋 {proof.mainline}</div>}
      <div>stable 서명 키 {proof.stable_signer}</div>
      <div>기준 트리 {proof.base_tree}</div>
      <div>대상 트리 {proof.target_tree}</div>
      <div>CNA 자동 연결에 사용한 커밋 {proof.feed}</div>
      <div>Debian 트래커 SHA256 {proof.tracker}</div>
      {Object.entries(proof.parents || {}).map(([file, id]) => <div key={file}>{file} 선행 후보 {id}</div>)}
      {proof.required?.map(id => <div key={id}>필수 활성 후보 {id}</div>)}
    </details>
  );
}

export function TrialEvidence({ trial }) {
  const counts = trial.counts;
  const channel = channels[trial.channel];
  return (
    <>
      {trial.comparison && <Badge value={["비교 모드", ""]} />}
      {channel && <Badge value={channel} />}
      {trial.cached && <Badge value={["캐시 사용", ""]} />}
      {counts && <>
        <div>{counts.files != null && <>파일 후보 {counts.files}건 · </>}커밋 후보 {counts.candidates}건</div>
        <div>CVE 연결 {counts.mapped}건 · 누락 {counts.missing}건 · 정식 배포 후보 {counts.eligible}건</div>
        <div>제외 {counts.skipped || 0}건 · 검토 {counts.review || 0}건 · 단독 통과 {counts.single_passed || 0}건 · 최종 통과 {counts.passed || 0}건</div>
      </>}
      {trial.cves?.length > 0 && <div className="mono">{counts && "미연결 "}{trial.cves.join(", ")}</div>}
      {trial.fix && <div className="mono" title={trial.fix}>수정 {shortCommit(trial.fix)}</div>}
      {trial.commits?.length > 1 && <div>적용 순서 {trial.commits.map(id => shortCommit(id)).join(" → ")}</div>}
      {trial.reason && <div className="muted small-note">{trial.reason}</div>}
      {trial.conflicts?.length > 0 && <details><summary>충돌 재현에 사용한 후보 {trial.conflicts.length}건</summary>
        <div className="mono" style={{ overflowWrap: "anywhere" }}>{trial.conflicts.join(" · ")}</div>
      </details>}
    </>
  );
}
