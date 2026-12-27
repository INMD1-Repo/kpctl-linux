// 호스트 한 대의 상태와 커널, 보안, 재부팅, 운영 정보를 표의 각 열에 연결합니다.
import { hostPath } from "../../api.js";
import { ago, forcedVersion, hostState, hostTarget, isSet, ringTarget, ver } from "../../selectors.js";
import { useApp } from "../../store.jsx";
import { Badge, useMutation } from "../../ui.jsx";
import HostSecurity from "./HostSecurity.jsx";
import KernelUpdate from "./KernelUpdate.jsx";
import KernelJump from "./KernelJump.jsx";
import HostActions from "./HostActions.jsx";
import DeviceRoles from "./DeviceRoles.jsx";

function HostIdentity({ host, status }) {
  const info = host.info;
  const os = info?.pretty_name || [info?.os, info?.os_version].filter(Boolean).join(" ");
  const platform = [os, info?.arch].filter(Boolean).join(" · ");
  const action = useMutation({ close: false });
  function changeRing(event) {
    const ring = Number(event.target.value);
    void action.execute(
      (api) => api("POST", hostPath(host), { ring }),
      host.hostname + "를 링 " + ring + "로 옮겼습니다.",
    );
  }
  return (
    <div className="host-cell">
      <span className="mono host-name">{host.hostname}</span>
      {host.addr && <span className="mono muted small-note">{host.addr}</span>}
      {platform && <span className="small-note">{platform}</span>}
      {info?.agent_version && <span className="muted small-note">에이전트 {info.agent_version}</span>}
      <div className="host-meta">
        <Badge value={hostState(status, host)} />
        <select
          className="small"
          aria-label={host.hostname + " 링"}
          value={host.ring}
          disabled={action.busy}
          onChange={changeRing}
        >
          {status.rings.map((ring) => (
            <option key={ring} value={ring}>
              링 {ring}
            </option>
          ))}
        </select>
      </div>
      {host.status.error && (
        <div className="error small-note">{host.status.error}</div>
      )}
    </div>
  );
}

function RebootStatus({ host }) {
  return (
    <td className="col-reboot">
      {host.status.kernel_prepare?.state === "preparing" && (
        <div className="small-note">공식 커널 자동 준비 중</div>
      )}
      {host.status.kernel_prepare?.state === "failed" && (
        <div className="error small-note">
          공식 커널 준비 실패: {host.status.kernel_prepare.error}
          {isSet(host.status.kernel_prepare.next_attempt_at) && (
            <div>다음 시도: {new Date(host.status.kernel_prepare.next_attempt_at).toLocaleString()}</div>
          )}
        </div>
      )}
      {host.status.boot_target
        ? host.status.boot_target.kernel + " · 관리자 승인 대기"
        : host.status.boot_problem || "준비 정보 없음"}
      {host.reboot_result && (
        <div
          className={
            host.reboot_result.status === "booted" ? "muted" : "error"
          }
        >
          {host.reboot_result.status}: {host.reboot_result.detail}
        </div>
      )}
    </td>
  );
}

export default function HostRow({ host }) {
  const { status } = useApp();
  const ring = ringTarget(status, host);
  const vmCount = host.vm_count < 0 ? "?" : host.vm_count;
  return (
    <tr>
      <td><HostIdentity host={host} status={status} /></td>
      <td className="col-kernel">
        <div className="mono muted small-note">
          {host.status.kernel || "-"}
        </div>
        <KernelUpdate host={host} />
        <KernelJump host={host} />
      </td>
      <td className="mono">
        {ver(host.status.version)} / {ver(hostTarget(status, host))}
        {ring >= 0 && forcedVersion(host) > ring && (
          <div className="muted small-note">
            즉시 업데이트 (링 목표 {ver(ring)})
          </div>
        )}
      </td>
      <td className="col-security"><HostSecurity host={host} /></td>
      <RebootStatus host={host} />
      <td>
        <div className="host-ops">
          <span>
            정책 <strong>{host.reboot_policy}</strong>
          </span>
          <span className={host.cordoned ? "" : "muted"}>
            {host.cordoned
              ? "드레인 중 · VM " + vmCount
              : "드레인 안 함"}
          </span>
          <span className="muted">{ago(host.last_seen, status.now)} 보고</span>
          <DeviceRoles host={host} />
        </div>
      </td>
      <td>
        <HostActions host={host} />
      </td>
    </tr>
  );
}
