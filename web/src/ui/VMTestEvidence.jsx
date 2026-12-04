// VM 시험 결과와 서명 산출물, 단계별 증거를 보여 줍니다.
import { Badge } from "./controls.jsx";

const VM_STATES = {
  passed: ["통과", "ok"],
  failed: ["실패", "bad"],
  skipped: ["생략", ""],
  running: ["진행 중", "warn"],
};
const VM_STEPS = {
  boot: "부팅·서명 강제 확인",
  negative_signature: "미서명 모듈 거부",
  load_previous: "이전 누적본 적용",
  load_new: "새 누적본 적용·전환",
  replace: "이전 누적본 교체",
  rollback: "이전 누적본 롤백",
  smoke: "Smoke 명령",
  cleanup: "시험 상태 정리",
  kernel_log: "새 커널 로그 검사",
};

function stateBadge(status) {
  return VM_STATES[status] || [status || "미확인", "warn"];
}

function TestSteps({ steps }) {
  if (!steps?.length) return <p className="muted small-note">단계별 기록이 없는 이전 시험 결과입니다.</p>;
  return (
    <ol className="vm-steps">
      {steps.map((step, index) => (
        <li key={index}>
          <div><strong>{VM_STEPS[step.name] || step.name}</strong> <Badge value={stateBadge(step.status)} /></div>
          <div className="mono small-note">{step.mode || "모드 미확인"}{step.key_id && " · 키 " + step.key_id}</div>
          {step.detail && <div className="small-note wrap">{step.detail}</div>}
        </li>
      ))}
    </ol>
  );
}

export function VMTestEvidence({ result, label = "VM 시험", artifacts, activeKey }) {
  if (!result) return <span className="muted small-note">VM 시험 기록 없음</span>;
  return (
    <details className="vm-evidence">
      <summary>{label} <Badge value={stateBadge(result.status)} /></summary>
      <div className="small-note">시험 모드: {(result.modes || []).join(", ") || "미확인"}</div>
      {result.sha256 && <div className="mono small-note artifact-sha">시험 산출물 SHA256: {result.sha256}</div>}
      {Object.entries(artifacts || {}).map(([key, artifact]) => (
        <div className="mono small-note artifact-sha" key={key}>
          키 {key}{key === activeKey ? " (활성)" : ""} · SHA256 {artifact.sha256 || "미확인"}{" "}
          <Badge value={VM_STATES[artifact.vm_test?.status] || ["시험 미확인", "warn"]} />
        </div>
      ))}
      {result.error && <div className="error small-note">{result.error}</div>}
      <TestSteps steps={result.steps} />
    </details>
  );
}
