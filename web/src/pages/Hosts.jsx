// 등록된 호스트의 배포 상태를 요약하고 호스트별 상세 행을 표시합니다.
import { useApp } from "../store.jsx";
import { Empty, Table } from "../ui.jsx";
import HostRow from "./hosts/HostRow.jsx";

export default function Hosts() {
  const { status } = useApp();
  const excluded = status.hosts.filter((host) => host.rollout_eligibility?.status?.startsWith("blocked_"));
  if (!status.hosts.length)
    return (
      <Empty>
        등록된 호스트가 없습니다. bootstrap 또는 kpctl install로 등록하세요.
      </Empty>
    );
  return (
    <section>
      <h2>호스트 {status.hosts.length}대</h2>
      {excluded.length > 0 && <p className="warning">배포 제외 {excluded.length}대 · 호스트별 보안·서명 열에서 사유를 확인하세요. 제외된 호스트는 다른 호스트의 링 승급을 막지 않습니다.</p>}
      <p className="hint">누적 패치는 중간 버전 설치 없이 최신 승인 버전으로 바로 적용할 수 있습니다.</p>
      <div className="hosts-table">
        <Table
          headers={[
            "호스트",
            "커널",
            "적용/목표",
            "보안·서명",
            "다음 재부팅 커널",
            "운영",
            "호스트 조작",
          ]}
        >
          {status.hosts.map((host) => (
            <HostRow key={host.id} host={host} />
          ))}
        </Table>
      </div>
    </section>
  );
}
