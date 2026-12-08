// 현재 커널과 라이브패치가 반영한 버전을 비교해 업데이트 판단에 쓰는 값을 구합니다.
import {
  cmpVer, coveredTag, hostTarget, hostTrack, latestFor, openJob, pkgVersion, ringTarget, tagVersion,
} from "../../selectors.js";

export function kernelUpdateState(status, host) {
  const track = hostTrack(host);
  const upstream = status.upstream?.[track];
  const installed = pkgVersion(host);
  const covered = tagVersion(coveredTag(status, host));
  const native = Boolean(host.status.distribution);
  const latest = native
    ? (host.native_latest_version && (host.native_kernel_state === 'latest' || host.native_kernel_state === 'behind') ? host.native_latest_version : '')
    : tagVersion(upstream?.latest_tag);
  const patched = native ? false : Boolean(covered && (!installed || cmpVer(covered, installed) > 0));
  const effective = patched ? covered : installed;
  const behind = native
    ? Boolean(latest && host.native_kernel_state === 'behind')
    : Boolean(effective && latest && cmpVer(effective, latest) < 0);

  return {
    track, upstream, installed, covered, latest, patched, effective, behind,
    excluded: status.unpatchable.filter(entry => entry.kernel === track).length,
    release: latestFor(status, host),
    target: hostTarget(status, host),
    ring: ringTarget(status, host),
    job: openJob(status, track),
  };
}
