// 빌더의 작업 진행, 자원 사용량, 캐시와 최근 보고 시각을 표시합니다.
import { ago, isSet, shortCommit, ver } from "../selectors.js";
import { Badge } from "../ui.jsx";
import { builderHealth, cacheSummary, diskSpaceLow, environmentLabel, gib, phaseBadge, versionBadge } from "./builderStatus.js";

function BuilderActivity({ activity, native, now }) {
  if (!activity) return (
    <p className="hint">{native ? "네이티브 빌더의 첫 상태 보고 대기 중입니다. 작업 조회만 계속되면 최신 묶음으로 빌더를 다시 설치하세요."
      : "빌더가 업데이트되면 진행 단계와 실행 로그를 보고합니다."}</p>
  );
  return (
    <div className="builder-activity">
      {activity.kernel && <div className="mono wrap">{activity.kernel}{activity.job_id > 0 && ` · 작업 ${activity.job_id} ${ver(activity.version)}`}</div>}
      {activity.cves?.length > 0 && <div className="mono wrap">{activity.cves.join(', ')}{activity.commit && ` · ${shortCommit(activity.commit)}`}</div>}
      {activity.current > 0 && <div>이번 수집의 시험 대상 {activity.current} / {activity.total}</div>}
      <div className={activity.phase === 'failed' ? 'error wrap' : 'wrap'}>{activity.message}</div>
      {activity.step && <strong className="wrap">{activity.step}</strong>}
      {isSet(activity.started_at) && activity.phase !== 'idle' && <div className="muted small-note">시작 {ago(activity.started_at, now)}</div>}
    </div>
  );
}

export default function BuilderStatus({ builder, now }) {
  const { activity, resources, cache } = builder;
  const native = builder.environment === 'distribution' || builder.kernels?.some(k => k.startsWith('native__'));
  return <>
    <div className="actions builder-state">
      <Badge value={builderHealth(builder, now, native)} />
      {activity && <Badge value={phaseBadge(activity.phase, native)} />}
      <Badge value={versionBadge(builder, native)} />
    </div>
    <BuilderActivity activity={activity} native={native} now={now} />
    {resources && <dl className="builder-metrics">
      <div><dt>CPU · 병렬 빌드</dt><dd>{resources.cpus}개 · {resources.jobs || '자동'}</dd></div>
      <div><dt>서버 부하 (1분)</dt><dd>{Number(resources.load1).toFixed(2)}</dd></div>
      <div><dt>서버 메모리 여유</dt><dd>{gib(resources.memory_available)} / {gib(resources.memory_total)}</dd></div>
      <div><dt>디스크 여유</dt><dd>{gib(resources.disk_available)} / {gib(resources.disk_total)}</dd></div>
    </dl>}
    {diskSpaceLow(resources) && <p role="status"><Badge value={['디스크 여유 확인', 'warn']} /> 빌드 시작 기준 {gib(resources.disk_minimum)} + 예방 여유 20 GiB 이하입니다.</p>}
    {builder.maintenance && <p className="muted small-note wrap">최근 환경 정리 · {builder.maintenance}</p>}
    {cache && <div className="builder-cache">
      <div>최근 빌드 ccache · {cacheSummary(cache)}</div>
      <div className="muted small-note">{cache.kernel} · 빌드 {Math.round(cache.build_seconds || 0)}초{cache.baseline_seconds > 0 && ` · 기준 빌드 ${Math.round(cache.baseline_seconds)}초`}</div>
      {cache.warning && <p role="status"><Badge value={['캐시 성능 확인', 'warn']} /> {cache.warning}</p>}
    </div>}
    <div className="muted small-note">
      {environmentLabel(builder.environment, native)}
      {' · '}{builder.series || '시리즈 미지정'} · {builder.addr || '주소 대기'}
    </div>
    <div className="muted small-note">마지막 상태 보고 {ago(isSet(builder.heartbeat_at) ? builder.heartbeat_at : builder.last_seen, now)}</div>
  </>;
}
