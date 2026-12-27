// 에이전트가 보고한 PCI 주소별로 커널 점프에 사용할 장치 용도를 지정합니다.
import { useState } from "react";
import { hostPath } from "../../api.js";
import { Badge, Button, DialogFrame, Field, useDialog, useMutation } from "../../ui.jsx";

function DeviceRole({ device, role, onChange, disabled }) {
  const { address, interfaces, driver, vfio, rdma } = device;
  const name = interfaces?.join(", ") || (device.class?.startsWith("0x02") ? "네트워크 장치" : "PCI 장치");
  const conflict = role === "host" && (vfio || rdma || !driver || !interfaces?.length || !device.class?.startsWith("0x0200"));
  return (
    <Field
      label={<span className="host-meta">
        <span className="mono">{name}</span>
        {vfio && <Badge value={["VFIO", "warn"]} />}
        {rdma && <Badge value={["RDMA", "warn"]} />}
      </span>}
      help={<>
        <span className="mono">{address} · {driver || "드라이버 미확인"} · {device.class}</span>
        {conflict && <span className="error block">호스트용으로 지정해도 자동 점프가 차단됩니다.</span>}
      </>}
    >
      {(id) => (
        <select id={id} aria-label={name + " " + address + " 용도"} aria-describedby={id + "-help"}
          value={role} disabled={disabled} onChange={(event) => onChange(event.target.value)}>
          <option value="">미지정</option>
          <option value="host">호스트 · 브리지</option>
          <option value="passthrough">VM 패스스루</option>
          <option value="rdma">InfiniBand · RDMA</option>
        </select>
      )}
    </Field>
  );
}

function DeviceDialog({ host }) {
  const action = useMutation();
  const devices = host.status.pci_devices || [];
  const saved = host.device_roles || {};
  const [roles, setRoles] = useState(saved);
  const [removeStale, setRemoveStale] = useState(false);
  const missing = Object.keys(saved).filter((address) => !devices.some((d) => d.address === address));
  const locked = !host.status.pci_scan_ok || !!(host.reboot_approval || host.reboot_request_id);
  const changed = removeStale || devices.some(({ address }) => roles[address] !== saved[address]);
  const save = () => {
    const selected = Object.fromEntries(devices.filter((d) => roles[d.address]).map((d) => [d.address, roles[d.address]]));
    void action.execute(
      (api) => api("POST", hostPath(host), { device_roles: selected }),
      host.hostname + "의 장치별 용도를 저장했습니다.",
    );
  };
  return (
    <DialogFrame title={host.hostname + " · NIC·PCI 장치 용도"} busy={action.busy}
      actions={!locked && <Button kind="primary" onClick={save}
        disabled={action.busy || !changed || (missing.length > 0 && !removeStale)}>
        {action.busy ? "저장 중…" : "용도 저장"}
      </Button>}>
      <p>커널 점프 정책에 사용할 용도를 PCI 주소별로 선택하세요. 드라이버 연결이나 VM 배치는 바뀌지 않습니다.</p>
      {!host.status.pci_scan_ok ? (
        <p className="warning">PCI 장치 정보를 확인할 수 없습니다. 에이전트 버전과 최근 보고를 확인하세요.</p>
      ) : locked ? (
        <p className="warning">재부팅 승인 처리 중에는 장치 용도를 변경할 수 없습니다.</p>
      ) : null}
      {devices.length > 0 ? (
        <div className="settings device-roles">
          {devices.map((device) => (
            <DeviceRole key={device.address} device={device} role={roles[device.address] || ""}
              disabled={locked || action.busy}
              onChange={(role) => setRoles({ ...roles, [device.address]: role || undefined })} />
          ))}
        </div>
      ) : host.status.pci_scan_ok && <p className="hint">보고된 NIC·VFIO 장치가 없습니다.</p>}
      {missing.length > 0 && !locked && (
        <label className="warning flex items-center gap-2">
          <input type="checkbox" className="shrink-0" checked={removeStale} disabled={action.busy}
            onChange={(event) => setRemoveStale(event.target.checked)} />
          이번 보고에서 사라진 장치의 저장된 용도를 지웁니다. {missing.join(", ")}
        </label>
      )}
      <p className="hint">미지정 장치나 패스스루, VFIO, RDMA가 있으면 수동 드레인이 필요합니다. GPU·IB 작업은 종료하거나 다른 서버로 인계한 뒤 재부팅을 승인하세요.</p>
      {action.error && <p className="error" role="alert">{action.error}</p>}
    </DialogFrame>
  );
}

export default function DeviceRoles({ host }) {
  const { open } = useDialog();
  const scanned = host.status.pci_scan_ok;
  const count = host.status.pci_devices?.length || 0;
  return (
    <div className="device-policy">
      <span>{!scanned ? "장치 미확인" : host.drain_profile === "migratable" ? "이동 후보" : "수동 드레인"}</span>
      <Button aria-label={host.hostname + " NIC·PCI 설정"} onClick={() => open(<DeviceDialog host={host} />)}>
        NIC·PCI 설정{scanned && " · " + count}
      </Button>
    </div>
  );
}
