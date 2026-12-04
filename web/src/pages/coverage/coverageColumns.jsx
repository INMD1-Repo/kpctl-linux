// CVE 결과 표의 열과 셀별 표시 방법을 정의합니다.
import { COVERAGE_STATE, DEBIAN_COVERAGE_STATE } from "../../selectors.js";
import { Badge } from "@/components/ui/badge";

// 상태 톤(ok/warn/bad)을 shadcn Badge 색으로 옮깁니다. 색은 style.css 의 상태 토큰을 씁니다.
const TONE = {
  ok: "bg-[var(--ok-bg)] text-[var(--ok)]",
  warn: "bg-[var(--warn-bg)] text-[var(--warn)]",
  bad: "bg-[var(--bad-bg)] text-[var(--bad)]",
  "": "bg-muted text-muted-foreground",
};
function StatusBadge({ value }) {
  const [label, tone] = value || ["-", ""];
  return <Badge className={TONE[tone] ?? TONE[""]}>{label}</Badge>;
}

const cveColumn = {
  accessorKey: "cve",
  header: "CVE",
  meta: { className: "whitespace-nowrap font-mono text-[13px]" },
  cell: ({ row }) => (
    <a
      href={row.original.tracker_url || "https://ubuntu.com/security/" + encodeURIComponent(row.original.cve)}
      target="_blank"
      rel="noopener noreferrer"
      className="font-medium text-primary underline-offset-4 hover:underline"
    >
      {row.original.cve}
    </a>
  ),
};

const fixColumn = {
  accessorKey: "vendor_fix_versions",
  header: "공식 수정버전",
  meta: { className: "whitespace-nowrap font-mono text-[13px]" },
  cell: ({ getValue, row }) =>
    (getValue() || []).join(", ") || (
      <span className="text-muted-foreground">{row.original.status === "not_affected" ? "해당 없음" : "미확인"}</span>
    ),
};

export const coverageColumns = [
  cveColumn,
  {
    accessorKey: "priority",
    header: "중요도",
    cell: ({ getValue }) => (
      <Badge variant={getValue() === "high" || getValue() === "critical" ? "destructive" : "outline"}>
        {getValue() || "-"}
      </Badge>
    ),
  },
  {
    accessorKey: "base_status",
    header: "기준 커널",
    cell: ({ getValue }) =>
      getValue() === "affected"
        ? "공식 영향 범위에 해당"
        : COVERAGE_STATE[getValue()]?.[0] || getValue(),
  },
  fixColumn,
  {
    accessorKey: "status",
    header: "처리 상태",
    cell: ({ getValue }) => (
      <StatusBadge value={COVERAGE_STATE[getValue()] || [getValue(), ""]} />
    ),
  },
  {
    id: "records",
    header: "기록",
    meta: { className: "min-w-[220px] whitespace-normal break-words text-[13px]" },
    cell: ({ row }) => {
      const record = row.original;
      return (
        <div className="grid gap-0.5">
          {(record.patch_ids || []).length > 0 && (
            <span className="font-mono">{record.patch_ids.join(", ")}</span>
          )}
          {record.included_patch_ids?.length > 0 && (
            <div>실행 포함: {record.included_patch_ids.join(", ")}</div>
          )}
          {(record.details || []).map((text, i) => (
            <div key={i} className="text-muted-foreground">
              {text}
            </div>
          ))}
        </div>
      );
    },
  },
];

const noDSALabel = {
  ignored: "수정하지 않을 예정",
  postponed: "다음 보안 공지로 연기",
  "end-of-life": "보안 지원 종료",
};

export const debianCoverageColumns = [
  cveColumn,
  {
    accessorKey: "status",
    header: "Debian 트래커 판정",
    cell: ({ getValue }) => <StatusBadge value={DEBIAN_COVERAGE_STATE[getValue()]} />,
  },
  fixColumn,
  { accessorKey: "priority", header: "심각도", cell: () => "Debian 미분류" },
  { accessorKey: "urgency", header: "Debian urgency", cell: ({ getValue }) => getValue() || "—" },
  {
    id: "tracker_notes",
    header: "트래커 비고",
    meta: { className: "min-w-[220px] whitespace-normal break-words text-[13px]" },
    cell: ({ row: { original: r } }) => (
      <div>
        {(r.nodsa || r.nodsa_reason) && <div>no-dsa · {[r.nodsa_reason, noDSALabel[r.nodsa_reason], r.nodsa].filter(Boolean).join(" · ")}</div>}
        {r.candidate_release_version && <div>라이브패치 후보 포함 가능 · 수정 릴리스 {r.candidate_release_version}</div>}
        {!r.nodsa && !r.nodsa_reason && !r.candidate_release_version && "—"}
      </div>
    ),
  },
];
