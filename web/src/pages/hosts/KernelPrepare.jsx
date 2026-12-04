// 다음 커널의 설치 가능 여부를 확인하고 준비 요청과 취소를 처리합니다.
import { hostPath } from "../../api.js";
import { hostTrack, isHWE } from "../../selectors.js";
import { useApp } from "../../store.jsx";
import { ConfirmButton, MutationButton } from "../../ui.jsx";

function gaKernelFromTag(tag) {
  const m = /^Ubuntu-((?:5\.15\.0|6\.8\.0|7\.0\.0)-(\d+))\.\d+$/.exec(tag || "");
  return m ? { kernel: m[1] + "-generic", abi: Number(m[2]) } : null;
}

const NATIVE_TRACK_KERNEL_INDEX = 4;

function nextKernel(host, upstream, targetTrack) {
  if (host.status.distribution) {
    if (!targetTrack) return null;
    return { kernel: targetTrack.split("__")[NATIVE_TRACK_KERNEL_INDEX] };
  }
  const kernel = host.status.kernel || "";
  const current = /^(?:5\.15\.0|6\.8\.0|7\.0\.0)-(\d+)-generic$/.exec(kernel);
  const next = gaKernelFromTag(upstream?.[kernel]?.latest_tag);
  if (!current || !next || isHWE(host)) return null;
  const sameSeries = next.kernel.startsWith(kernel.split("-")[0]);
  return sameSeries && next.abi > Number(current[1]) ? next : null;
}

export default function KernelPrepare({ host }) {
  const { status } = useApp();
  if (host.status.identity_error) return null;
  const native = host.status.distribution;
  const kernel = host.status.kernel || "";
  const targetTrack = host.kernel_prepare_request?.target_track || host.native_jump_track;
  const latest = nextKernel(host, status.upstream, targetTrack);
  if (!latest) return null;
  if (host.reboot_approval || host.reboot_request_id || host.status.kernel_prepare?.state === "preparing") return null;
  if (native && !host.status.can_prepare_native) return <span className="muted small-note">{latest.kernel} 점프 준비를 위해 에이전트를 갱신하세요.</span>;
  if (host.reboot_policy !== "drain")
    return <span className="muted small-note">{latest.kernel} 점프 불가: 재부팅 정책이 drain 이 아님 (kpctl host set -policy drain)</span>;
  const path = hostPath(host) + "/prepare-kernel";
  // 실패한 뒤에는 원인을 고치고 바로 다시 요청할 수 있게 요청 버튼을 보여 줍니다 (재시도 대기 건너뜀)
  const failed = host.status.kernel_prepare?.state === "failed" && host.status.kernel_prepare.kernel === kernel;
  if (host.kernel_prepare_request?.kernel === kernel && !failed)
    return (
      <>
        <span className="muted small-note">
          {latest.kernel} 설치 요청됨 · 에이전트 다음 보고 때 시작 (끝나면 커널 점프 버튼이 생김)
        </span>
        <MutationButton path={path} body={{ cancel: true }}>
          준비 요청 취소
        </MutationButton>
      </>
    );
  const requestBody = native ? { kernel, from_track: hostTrack(host), target_track: targetTrack } : { kernel };
  return (
    <ConfirmButton
      kind="primary"
      trigger={<>{failed ? "원인 해결 후 다시 준비" : "새 커널 준비"} → {latest.kernel}</>}
      title="커널 점프 1단계: 새 커널 준비"
      label="설치 요청"
      onConfirm={(api) => api("POST", path, requestBody)}
    >
      <strong>
        {host.hostname}: {kernel} → {latest.kernel}
      </strong>
      <p>
        공식 {native ? "Debian" : "Ubuntu"} 저장소의 서명 검증된 {latest.kernel} 커널을 현재
        커널 옆에 설치하고 부팅 항목을 준비합니다. 재부팅하지 않으며 VM
        은 그대로입니다. 준비가 끝나면 이 자리에 커널 점프(재부팅 승인)
        버튼이 나타납니다.
      </p>
    </ConfirmButton>
  );
}
