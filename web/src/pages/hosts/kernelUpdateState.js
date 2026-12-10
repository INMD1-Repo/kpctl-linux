// 현재 커널과 라이브패치가 반영한 버전을 비교해 업데이트 판단에 쓰는 값을 구합니다.
import {
  cmpVer, coveredTag, hostTarget, hostTrack, isSet, latestFor, openJob, pkgVersion, ringTarget, tagVersion,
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

  // Debian은 패키지 버전만으로 커널을 구분하기 어려워 ABI 이름(예: 6.1.0-58-amd64)을 함께 표시합니다.
  const installedLabel = native ? kernelLabel(host.status.distribution.abi, installed) : installed;
  const latestLabel = native ? kernelLabel(host.native_latest_abi, latest) : latest;

  return {
    track, upstream, installed, covered, latest, patched, effective, behind, installedLabel, latestLabel,
    excluded: status.unpatchable.filter(entry => entry.kernel === track).length,
    release: latestFor(status, host),
    target: hostTarget(status, host),
    ring: ringTarget(status, host),
    job: openJob(status, track),
  };
}

function kernelLabel(abi, version) {
  if (!version) return '';
  return abi ? `${abi} (${version})` : version;
}

const COLLECTION_ACTIVE_MS = 15 * 60 * 1000;

export function nextKernelAction(version, { target, job, release, upstream, behind, latest }, now) {
  if (target < 0) return "prerelease";
  if (job?.status === "built" && job.version > Math.max(release, target, version)) return "review";
  if (release > Math.max(target, version)) return "apply";
  if (version < target) return "await-apply";
  if (upstream?.outside) return "purge";
  if (job) return "await-job";
  if (upstream?.problem) return "retry";
  if (isSet(upstream?.refresh_requested_at)) return "requested";
  if (isSet(upstream?.refresh_taken_at) && new Date(now) - new Date(upstream.refresh_taken_at) < COLLECTION_ACTIVE_MS) {
    return "collecting";
  }
  if (behind && upstream?.collected_tag && cmpVer(tagVersion(upstream.collected_tag), latest) >= 0) {
    return "rebuild";
  }
  if (behind || !latest) return "build";
  return null;
}
