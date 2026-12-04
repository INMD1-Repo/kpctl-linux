// 검증 환경의 단계, 갱신 지연, 마지막 조작과 링별 목표를 표시합니다.
import { localTime } from "../selectors.js";

const REPORT_LATE_MS = 2 * 60 * 1000;
const VALIDATION_PHASES = {
  soaking: "24시간 부하 관찰 중",
  promoting: "2차 배포 검증 중",
  rollback_test: "되돌리기·복원 검증 중",
  complete: "검증 완료",
  failed: "검증 중단 · 원인 확인 필요",
};

export function ValidationBanner({ validation }) {
  if (!validation) return null;
  return (
    <div className={validation.phase === "failed" ? "danger-note" : "warning"}>
      전용 테스트 환경: {VALIDATION_PHASES[validation.phase] || validation.phase} · 관찰 기한{" "}
      {localTime(validation.eligible_after)} · 마지막 확인 {localTime(validation.updated_at)}
      {validation.phase === "soaking" &&
        Date.now() - new Date(validation.updated_at) > REPORT_LATE_MS &&
        " · 검증기 보고가 늦습니다."}
      {validation.error && " · " + validation.error}
      {validation.last_action && (
        <div className="mono">
          {validation.last_action.path} · {validation.last_action.state}
        </div>
      )}
      {(validation.targets || []).map((t) => (
        <div className="mono" key={t.kernel}>
          {t.kernel} ·{" "}
          {Object.entries(t.ring_versions || {})
            .map(([ring, version]) => `링 ${ring} v${version}`)
            .join(", ")}
        </div>
      ))}
    </div>
  );
}
