// CVE 목록 출처와 집계, 검증 정보, 페이지 단위의 대조 결과를 표시합니다.
import { DataTable } from "@/components/data-table";
import { Badge } from "@/components/ui/badge";
import { COVERAGE_STATE, localTime } from "../../selectors.js";
import { ValidationBanner } from "../../ui.jsx";
import { coverageColumns } from "./coverageColumns.jsx";

// 서버(coverage.go 의 coveragePageSize)와 같은 한 페이지 행 수
const PAGE_SIZE = 15;

export default function CoverageResults({ data, onOffsetChange }) {
  return (
    <div className="grid gap-4">
      <div className="grid gap-1 rounded-xl border bg-card p-4 text-sm shadow-xs">
        <p className="font-mono font-medium">
          {data.kernel} / 기준 패키지 {data.base_version}
        </p>
        <p className={data.source_stale ? "error" : "text-muted-foreground"}>
          <a
            href="https://documentation.ubuntu.com/security/security-updates/osv/"
            target="_blank"
            rel="noopener noreferrer"
            className="text-primary underline-offset-4 hover:underline"
          >
            Canonical 공식 OSV
          </a>{" "}
          · 목록 {data.inventory_count}건 · 받은 시각{" "}
          {localTime(data.fetched_at)}
          {data.source_stale &&
            " · 목록이 오래됐거나 시각이 잘못되어 최신 대조가 필요합니다."}
        </p>
        <p className="text-muted-foreground">{data.license}</p>
      </div>
      <ValidationBanner validation={data.validation} />
      <div className="flex flex-wrap gap-1.5">
        {Object.entries(COVERAGE_STATE).map(([id, value]) => (
          <Badge variant="outline" key={id} className="h-6 bg-card px-2.5">
            {value[0]} {data.counts?.[id] || 0}
          </Badge>
        ))}
      </div>
      <p className="text-sm text-muted-foreground">
        공식 릴리스 정보가 없는 CVE는 ‘정보 부족’으로 남깁니다. 수정버전
        미확인과 미수집을 구분하며 구성별 영향 여부·여러 커밋의 완전성·APT
        배포 여부는 별도 검토가 필요합니다.
      </p>
      <DataTable
        columns={coverageColumns}
        data={data.rows || []}
        getRowId={(row) => row.cve}
        empty="조건에 맞는 CVE가 없습니다."
        pagination={{
          offset: data.offset,
          total: data.total,
          pageSize: PAGE_SIZE,
          onOffsetChange,
        }}
      />
    </div>
  );
}
