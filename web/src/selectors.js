// 여러 관리자 화면에서 함께 쓰는 버전, 호스트 상태, 배포 목표와 표시 값을 계산합니다.
const COMMIT_PREFIX_LENGTH = 12;
const SECONDS_PER_MINUTE = 60;
const SECONDS_PER_HOUR = 60 * SECONDS_PER_MINUTE;
const SECONDS_PER_DAY = 24 * SECONDS_PER_HOUR;
const DEFAULT_HOST_STALE_MINUTES = 10;
const BUILDER_RECENT_MS = 5 * 60_000;
const UBUNTU_SERIES = [
  ['5.15.0-', 'jammy'],
  ['6.8.0-', 'noble'],
  ['7.0.0-', 'resolute'],
];

export function shortCommit(commit) {
  return commit?.slice(0, COMMIT_PREFIX_LENGTH);
}

export function ver(value) {
  if (value < 0) return '출시 전 pre' + Math.abs(value);
  return value ? 'v' + value : '-';
}

export const isSet = value => Boolean(value && !value.startsWith('0001'));
export function tagVersion(tag) {
  const value = tag || '';
  if (value.startsWith('debian/')) return value.slice('debian/'.length).replaceAll('_', '~');
  return value.replace(/^Ubuntu-/, '');
}
export const localTime = value => isSet(value) ? new Date(value).toLocaleString('ko-KR') : '-';
export const JOB_STATUS = { queued: ['대기', ''], running: ['빌드중', 'warn'], built: ['승인대기', 'warn'], failed: ['실패', 'bad'], released: ['배포됨', 'ok'], superseded: ['폐기', ''] };
export const PATCH_STATE = { active: ['활성', 'ok'], rejected: ['제외 · 검토 필요', 'bad'], disabled: ['끔', ''] };
export const COVERAGE_STATE = {
  admin_excluded: ['미해결 · 관리자 제외', 'bad'],
  included: ['실행 모듈에 포함', ''], pending: ['수집됨 · 적용 대기', 'warn'], partial: ['일부 포함 · 추가 조치 필요', 'bad'],
  vendor_fix_unknown: ['공식 수정버전 미확인', 'warn'], not_collected: ['미수집', 'bad'], disabled: ['제외 · 검토 필요', 'warn'],
  unpatchable: ['빌드 불가 판정 있음', 'bad'], base_fixed: ['기준 커널에 수정본 포함', ''], outside_range: ['공식 영향 범위 밖', ''], unknown: ['공식 정보 부족', 'warn'],
};
export const DEBIAN_COVERAGE_STATE = {
  update_available: ['새 공식 릴리스에서 수정', 'warn'],
  open: ['Debian 미수정', 'warn'],
  undetermined: ['판단 보류', ''],
  base_fixed: ['기준 패키지에 수정 포함', 'ok'],
  not_affected: ['영향 없음', ''],
};
export function ago(time, now) {
  if (!isSet(time)) return '-';
  const seconds = Math.max(0, (new Date(now) - new Date(time)) / 1000);
  if (seconds < SECONDS_PER_MINUTE) return Math.round(seconds) + '초 전';
  if (seconds < SECONDS_PER_HOUR) return Math.round(seconds / SECONDS_PER_MINUTE) + '분 전';
  if (seconds < 2 * SECONDS_PER_DAY) return Math.round(seconds / SECONDS_PER_HOUR) + '시간 전';
  return Math.round(seconds / SECONDS_PER_DAY) + '일 전';
}

export const trackTarget = (track, ring) => track?.prerelease_ring_versions?.[ring] || track?.ring_versions?.[ring] || 0;

export function hostTrack(host) {
  if (host.status.identity_error) return '';
  if (host.track_key) return host.track_key;
  return host.status.distribution ? '' : host.status.kernel;
}

export function ringTarget(status, host) {
  const key = hostTrack(host);
  const track = status.tracks.find(track => track.kernel === key);
  return trackTarget(track, host.ring);
}

export const forcedVersion = host => host.update_now_kernel === hostTrack(host) ? host.update_now_version || 0 : 0;

export function hostTarget(status, host) {
  const target = ringTarget(status, host);
  if (target < 0) return target;
  return Math.max(target, forcedVersion(host));
}

export const latestFor = (status, host) => status.latest_released?.[hostTrack(host)] || 0;
export function isHWE(host) {
  const pkg = (host.status.kernel_signature || '').split(/\s+/)[1] || '';
  return pkg.includes('~') && /^(5\.15\.0|6\.8\.0|7\.0\.0)-.*-generic$/.test(host.status.kernel);
}
export function hostState(status, host) {
  const reportAgeSeconds = (new Date(status.now) - new Date(host.last_seen)) / 1000;
  const staleMinutes = status.host_stale_minutes || DEFAULT_HOST_STALE_MINUTES;
  if (reportAgeSeconds > staleMinutes * SECONDS_PER_MINUTE) return ['연락끊김', 'bad'];
  if (host.status.error) return ['오류', 'bad'];
  if (isHWE(host)) return ['HWE 미지원', ''];
  if (host.rollout_eligibility?.status?.startsWith('blocked_')) return ['배포 제외', 'warn'];
  if (host.rollout_eligibility?.status === 'pending_reboot') return ['재부팅 승인 대기', 'warn'];
  if (host.rollout_eligibility?.status === 'pending_kernel_jump') return ['커널 점프 가능', 'warn'];
  if (host.rollout_eligibility?.status === 'pending_release') return ['패치 배포 대기', ''];
  if (host.status.version !== hostTarget(status, host)) return ['적용대기', 'warn'];
  if ((host.status.loaded || []).some(p => p.transition)) return ['전환중', 'warn'];
  return ['정상', 'ok'];
}
// 화면의 이전 보고 fallback도 미확인 신호를 안전하게 표시합니다. 실제 배포 판단은 컨트롤러가 합니다.
export function hostSecurity(host) {
  const status = host.status || {};
  const signals = [
    ['secure_boot', ['on', 'off']],
    ['lockdown', ['none', 'integrity', 'confidentiality']],
    ['sig_enforce', ['on', 'off']],
  ];
  const missing = signals.filter(([field, known]) => !known.includes(status[field])).map(([field]) => field);
  const required = status.signature_required || status.secure_boot === 'on' ||
    ['integrity', 'confidentiality'].includes(status.lockdown) || status.sig_enforce === 'on' || missing.length > 0;
  const fallbackWarning = missing.length ? missing.join(', ') + ' 상태 미확인: 서명이 필요한 것으로 표시합니다.' : '';
  return { required, warning: status.security_warning || fallbackWarning };
}

export function pkgVersion(host) {
  if (host.status.distribution) return host.status.distribution.version;
  const fields = (host.status.kernel_signature || '').split(/\s+/);
  return fields[0] === 'Ubuntu' && fields[1]?.includes('-') ? fields[1].slice(0, fields[1].lastIndexOf('-')) : '';
}
export function cmpVer(a, b) {
  const x = a.split(/[.\-~+]/), y = b.split(/[.\-~+]/);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const first = Number(x[i] || 0) || 0, second = Number(y[i] || 0) || 0;
    if (first !== second) return first < second ? -1 : 1;
  }
  return 0;
}
export const openJob = (status, kernel) => status.jobs.find(j => j.kernel === kernel && !j.prerelease && ['queued', 'running', 'built'].includes(j.status));
export const coveredTag = (status, host) => status.released_tags?.[hostTrack(host)]?.[host.status.version] || '';
export function knownKernels(status) {
  const kernels = [
    ...status.tracks.map(track => track.kernel),
    ...status.hosts.map(hostTrack),
    ...status.unpatchable.map(patch => patch.kernel),
  ];
  return [...new Set(kernels.filter(Boolean))].sort();
}

export function builderNote(status, kernel) {
  const series = UBUNTU_SERIES.find(([prefix]) => kernel.startsWith(prefix) && kernel.endsWith('-generic'))?.[1] || '';
  const recent = Object.values(status.builders || {}).filter(builder => {
    const supportsKernel = builder.series === series || builder.kernels?.includes(kernel) || !builder.series;
    return supportsKernel && new Date(status.now) - new Date(builder.last_seen) < BUILDER_RECENT_MS;
  });
  if (!recent.length) return (series || kernel) + ' 빌드 서버의 최근 조회가 없습니다. 긴 빌드 중이면 조회가 지연될 수 있으므로 로그를 확인하세요.';
  if (!recent.some(b => b.can_refresh)) return recent.map(b => b.name).join(', ') + ' 가 수집 요청을 지원하지 않습니다. 빌더 업데이트가 필요합니다.';
  return '';
}
