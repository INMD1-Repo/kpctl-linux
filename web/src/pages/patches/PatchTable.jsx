// 수집한 패치의 출처와 최근 VM 시험을 표시하고 diff 조회와 활성 상태 변경을 제공합니다.
// 최신 패치부터 Data Table 한 페이지에 10건씩 보여 주고, 나머지는 표 아래 다음·이전 버튼으로 넘깁니다.
import { useMemo } from "react";
import { DataTable, useClientPagination } from "@/components/data-table";
import { PATCH_STATE, shortCommit } from "../../selectors.js";
import { Badge, Button, Empty, MutationButton, TextDialog, useDialog, VMTestEvidence } from "../../ui.jsx";

import { CommitDetails } from "./CommitDetails.jsx";

const SOURCE_NAMES = { ubuntu: "Ubuntu", debian: "Debian" };
const CVE_PREVIEW = 5;
const TRACKERS = {
  debian: "https://security-tracker.debian.org/tracker/",
  ubuntu: "https://ubuntu.com/security/",
};

function CVELink({ id, source }) {
  const tracker = TRACKERS[source];
  if (!tracker) return id;
  return <a href={tracker + encodeURIComponent(id)} target="_blank" rel="noopener noreferrer">{id}</a>;
}

function CVEList({ ids, source }) {
  const links = list => list.map((id, i) => <span key={id}>{i > 0 && ", "}<CVELink id={id} source={source} /></span>);
  return (
    <div className="mono" style={{ whiteSpace: "normal", overflowWrap: "anywhere" }}>
      {links(ids.slice(0, CVE_PREVIEW))}
      {ids.length > CVE_PREVIEW && <details>
        <summary>외 {ids.length - CVE_PREVIEW}건</summary>
        {links(ids.slice(CVE_PREVIEW))}
      </details>}
    </div>
  );
}

// 파일 단위 Debian 패치는 CVE 없이 등록되므로 컨트롤러가 붙인 트래커 기준 목록(release_cves)을 참고로 보여 줍니다.
function PatchCVEs({ patch }) {
  if (patch.cves?.length) return <CVEList ids={patch.cves} source={patch.source} />;
  if (patch.release_cves?.length) return (
    <>
      <div className="muted small-note" title="Debian 트래커가 기준 패키지 다음부터 이 수정 릴리스까지 고쳤다고 한 CVE입니다. 이 파일 패치에 각 수정이 들어 있는지는 확인하지 않았습니다.">
        릴리스 {patch.fixed_release?.version} 수정 CVE (참고)
      </div>
      <CVEList ids={patch.release_cves} source={patch.source} />
    </>
  );
  return <span className="muted">연결된 CVE 없음</span>;
}

function PatchVMTest({ patch, jobs }) {
  const tested = jobs.find((job) => job.vm_test && job.patch_ids?.includes(patch.id));
  return <VMTestEvidence result={tested?.vm_test} artifacts={tested?.signing_artifacts}
    activeKey={tested?.active_signing_key} label={tested ? `작업 ${tested.id} VM 시험` : "VM 시험"} />;
}

function PatchActions({ patch }) {
  const { open } = useDialog();
  const path = "/api/patches/" + encodeURIComponent(patch.id);
  const active = patch.state === "active";
  return (
    <div className="actions">
      <Button onClick={() => open(<TextDialog title={patch.id + " " + patch.title} path={path + "/diff"} diff />)}>
        diff
      </Button>
      <MutationButton path={path + "/state"} body={{ state: active ? "disabled" : "active" }}
        message={patch.id + "를 바꿨습니다. 반영하려면 다시 빌드하세요."}>
        {active ? "끄기" : "켜기"}
      </MutationButton>
    </div>
  );
}

function PatchSource({ patch }) {
  return (
    <>
      {SOURCE_NAMES[patch.source] || "수동"} {patch.fixed_release?.version}{" "}
      {patch.prerelease && <Badge value={["출시 전", "warn"]} />}
      <div className="mono muted" style={{ overflowWrap: "anywhere" }}>{patch.candidate_id || shortCommit(patch.commit)}</div>
      <CommitDetails patch={patch} />
      {patch.candidate_id && <small>
        {patch.paths?.join(", ")} {patch.fixed_release && <>· 서명 키 {patch.fixed_release.signer}</>}
        {patch.parent_candidate && <div>선행 후보 {patch.parent_candidate}</div>}
      </small>}
    </>
  );
}

// 긴 글자가 표를 옆으로 늘리지 않도록 줄바꿈을 허용하는 칸입니다.
const WRAP = "min-w-[200px] whitespace-normal break-words";

// 최근 VM 시험 칸은 빌드 작업 목록(jobs)에서 찾으므로 jobs 를 받아 열을 만듭니다.
function patchColumns(jobs) {
  return [
    { id: "id", header: "ID", meta: { className: "mono" }, cell: ({ row }) => row.original.id },
    {
      id: "state",
      header: "상태",
      cell: ({ row }) => <Badge value={PATCH_STATE[row.original.state] || [row.original.state, ""]} />,
    },
    { id: "source", header: "출처", meta: { className: WRAP }, cell: ({ row }) => <PatchSource patch={row.original} /> },
    { id: "cves", header: "CVE", meta: { className: WRAP }, cell: ({ row }) => <PatchCVEs patch={row.original} /> },
    { id: "title", header: "제목", meta: { className: "min-w-[220px] whitespace-normal break-words" }, cell: ({ row }) => row.original.title },
    { id: "reason", header: "비고", meta: { className: WRAP }, cell: ({ row }) => row.original.reason },
    {
      id: "vm_test",
      header: "최근 VM 시험",
      meta: { className: "whitespace-normal" },
      cell: ({ row }) => <PatchVMTest patch={row.original} jobs={jobs} />,
    },
    { id: "actions", header: "패치 조작", cell: ({ row }) => <PatchActions patch={row.original} /> },
  ];
}

export default function PatchTable({ patches, jobs }) {
  const columns = useMemo(() => patchColumns(jobs), [jobs]);
  const newest = useMemo(() => [...patches].reverse(), [patches]);
  const { rows, pagination } = useClientPagination(newest, { resizable: false });
  if (!patches.length) return <Empty>이 커널에는 패치가 없습니다.</Empty>;
  return <DataTable columns={columns} data={rows} getRowId={patch => patch.id} pagination={pagination} />;
}
