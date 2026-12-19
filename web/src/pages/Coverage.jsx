// CVE 대조 조건을 결과 목록에 연결하고 조회 상태를 표시합니다.
import { useApp } from "../store.jsx";
import { Empty, Resource } from "../ui.jsx";
import CoverageFilters from "./coverage/CoverageFilters.jsx";
import CoverageResults from "./coverage/CoverageResults.jsx";
import { useCoverageFilters } from "./coverage/useCoverageFilters.js";

export default function Coverage() {
  const { status, revision } = useApp();
  const filters = useCoverageFilters(status.hosts, revision);
  if (!filters.host) return <Empty>등록된 호스트가 없습니다.</Empty>;
  return (
    <section>
      <h2>호스트별 CVE 현황</h2>
      <p className="mb-4 text-sm text-muted-foreground">
        {filters.isDebian
          ? "Debian 트래커 판정입니다. 실행 중인 커널의 공식 패키지 버전을 해당 릴리스의 linux 소스 패키지 기록과 대조합니다."
          : "Canonical 공식 Ubuntu CVE 목록과 기준 커널·수집 패치·현재 실행 모듈을 대조합니다. 모듈에 포함됐다는 표시는 해당 CVE의 모든 수정과 공격 차단이 검증됐다는 뜻이 아닙니다."}
      </p>
      <CoverageFilters filters={filters} />
      <Resource resource={filters.resource}>
        {data => <CoverageResults data={data} pageSize={filters.limit}
          onOffsetChange={filters.changeOffset} onPageSizeChange={filters.changeLimit} />}
      </Resource>
    </section>
  );
}
