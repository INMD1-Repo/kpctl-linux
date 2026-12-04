// 호스트가 보고한 보안 신호와 인증서 등록 상태, 배포 경고를 표시합니다.
import MOKDialog from "../../MOKDialog.jsx";
import { hostSecurity } from "../../selectors.js";
import { Badge, Button, useDialog } from "../../ui.jsx";

const ENROLLMENT_BADGES = {
  enrolled: ["등록됨", "ok"],
  not_enrolled: ["미등록", "warn"],
  unknown: ["미확인", "warn"],
};

const SECURITY_SIGNALS = [
  ["Firmware", "firmware"],
  ["Secure Boot", "secure_boot"],
  ["Lockdown", "lockdown"],
  ["sig_enforce", "sig_enforce"],
];

export default function HostSecurity({ host }) {
  const { open } = useDialog();
  const security = host.status || {};
  const { required, warning } = hostSecurity(host);
  const eligibility = host.rollout_eligibility;
  const certs = Object.entries(security.enrolled_certs || {}).sort(([a], [b]) => a.localeCompare(b));
  const canManageMOK = security.firmware === "uefi" && (required || security.mok_pending || host.mok_request);
  return <div className="host-security">
    <div><Badge value={required ? ["서명 필요", "warn"] : ["서명 불필요", ""]} /></div>
    <dl className="security-signals">
      {SECURITY_SIGNALS.map(([label, field]) => (
        <div key={field}><dt>{label}</dt><dd>{security[field] && security[field] !== "unknown" ? security[field] : "미확인"}</dd></div>
      ))}
    </dl>
    {certs.length ? (
      <ul className="cert-enrollments">
        {certs.map(([key, state]) => (
          <li key={key}><span className="mono">{key}</span> <Badge value={ENROLLMENT_BADGES[state] || ENROLLMENT_BADGES.unknown} /></li>
        ))}
      </ul>
    ) : <div className="muted small-note">인증서 등록 상태 미확인</div>}
    {security.mok_pending && <div className="small-note">MOK 등록 예약됨 · 다음 계획된 재부팅의 콘솔 승인 대기</div>}
    {canManageMOK && <Button onClick={() => open(<MOKDialog hostID={host.id} />)}>MOK 등록 관리</Button>}
    {eligibility?.key_id && <div className="small-note">배포 서명 키: <span className="mono">{eligibility.key_id}</span></div>}
    {eligibility?.status?.startsWith("blocked_") && <div className="warning small-note">배포 제외: {eligibility.reason || "서명 자격 확인 필요"}</div>}
    {warning && <div className="security-warning small-note">보안 경고: {warning}</div>}
    {eligibility?.warning && eligibility.warning !== warning && <div className="security-warning small-note">배포 경고: {eligibility.warning}</div>}
  </div>;
}
