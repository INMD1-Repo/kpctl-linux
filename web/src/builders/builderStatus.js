// 빌더의 연결 상태와 활동 단계, 실행 환경 및 자원 수치를 화면용 값으로 바꿉니다.
import { isSet } from "../selectors.js";

const PHASES = {
  polling: ['작업 조회 중', ''], idle: ['대기', 'ok'], discovering: ['CVE 수집', 'warn'], trial: ['CVE 시험 빌드', 'warn'],
  building: ['누적 빌드', 'warn'], failed: ['오류 · 로그 확인', 'bad'], stopped: ['종료됨', ''],
};
const BYTES_PER_GIB = 1024 ** 3;
const DISK_RESERVE_BYTES = 20 * BYTES_PER_GIB;
const HEARTBEAT_MAX_AGE_MS = 30_000;
const WAITING_MAX_AGE_MS = 2 * 60_000;
const LAST_SEEN_MAX_AGE_MS = 5 * 60_000;

export function gib(bytes) {
  return Number.isFinite(bytes) ? (bytes / BYTES_PER_GIB).toFixed(1) + " GiB" : "-";
}

export function diskSpaceLow(resources) {
  return resources?.disk_minimum > 0 && resources.disk_available <= resources.disk_minimum + DISK_RESERVE_BYTES;
}

// 상태 보고·작업 조회·접속 중 가장 최근 연락 시각 (없으면 null).
function lastContact(builder) {
  const times = [builder.heartbeat_at, builder.last_polled_at, builder.last_seen].filter(isSet).map((t) => new Date(t).getTime());
  return times.length ? Math.max(...times) : null;
}

export function builderHealth(builder, now, native) {
  const phase = builder.activity?.phase;
  if (phase === "stopped") return ["종료됨", "warn"];
  // Go 빌더는 5초마다, 네이티브 빌더는 1분마다 연락합니다. 5분 넘게 아무 연락이 없으면
  // 보고가 늦는 것이 아니라 연결이 끊긴 것이므로 "상태 보고 지연"으로 남겨 두지 않습니다.
  const contact = lastContact(builder);
  if (contact !== null && new Date(now) - contact > LAST_SEEN_MAX_AGE_MS) return ["연결 끊김", "bad"];
  const waiting = native && ["idle", "failed"].includes(phase);
  const heartbeatAge = new Date(now) - new Date(builder.heartbeat_at);
  const pollAge = new Date(now) - new Date(builder.last_polled_at);
  if (waiting && isSet(builder.last_polled_at) && heartbeatAge > WAITING_MAX_AGE_MS && pollAge <= WAITING_MAX_AGE_MS) {
    return ["작업 조회 확인", "warn"];
  }
  if (isSet(builder.heartbeat_at)) {
    const limit = waiting ? WAITING_MAX_AGE_MS : HEARTBEAT_MAX_AGE_MS;
    return heartbeatAge > limit ? ["상태 보고 지연", "bad"] : ["연결됨", "ok"];
  }
  return native ? ["작업 조회 확인", "ok"] : ["실시간 보고 미지원", "warn"];
}

export function phaseBadge(phase, native) {
  if (native && phase === "discovering") return ["후보 수집", "warn"];
  if (native && phase === "trial") return ["후보 시험 빌드", "warn"];
  return PHASES[phase] || [phase, ""];
}

export function versionBadge(builder, native) {
  if (native) return builder.sha256 && !builder.up_to_date ? ["모듈 검증 도구 갱신 필요", "warn"] : ["설치 묶음으로 관리", ""];
  return builder.up_to_date ? ["최신 빌더", "ok"] : ["빌더 업데이트 대기", "warn"];
}

export function environmentLabel(environment, native) {
  if (native) return "배포판 네이티브 빌더";
  if (environment === "isolated") return "일회용 격리 환경";
  if (environment === "host") return "호스트 빌드 환경";
  return "환경 정보 대기";
}

export function cacheSummary(cache) {
  if (!cache.enabled) return "캐시 비활성";
  const hitRate = cache.hit_rate == null ? "측정 불가" : (cache.hit_rate * 100).toFixed(1) + "% 적중";
  return `${hitRate} · hit ${cache.hits} / miss ${cache.misses}`;
}
