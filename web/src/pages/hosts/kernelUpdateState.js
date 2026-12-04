// 현재 커널과 라이브패치가 반영한 버전을 비교해 업데이트 판단에 쓰는 값을 구합니다.
import {
  cmpVer, coveredTag, hostTarget, hostTrack, latestFor, openJob, pkgVersion, ringTarget, tagVersion,
} from "../../selectors.js";

export function kernelUpdateState(status, host) {
  const track = hostTrack(host);
  const upstream = status.upstream?.[track];
  const installed = pkgVersion(host);
  const covered = tagVersion(coveredTag(status, host));
  const latest = tagVersion(upstream?.latest_tag);
  const patched = Boolean(covered && (!installed || cmpVer(covered, installed) > 0));
  const effective = patched ? covered : installed;

  return {
    track, upstream, installed, covered, latest, patched, effective,
    behind: Boolean(effective && latest && cmpVer(effective, latest) < 0),
    excluded: status.unpatchable.filter(entry => entry.kernel === track).length,
    release: latestFor(status, host),
    target: hostTarget(status, host),
    ring: ringTarget(status, host),
    job: openJob(status, track),
  };
}
