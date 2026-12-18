// 수집한 패치의 출처와 최근 VM 시험을 표시하고 diff 조회와 활성 상태 변경을 제공합니다.
import { PATCH_STATE, shortCommit } from "../../selectors.js";
import { Badge, Button, Empty, MutationButton, Table, TextDialog, useDialog, VMTestEvidence } from "../../ui.jsx";

import { CommitDetails } from "./CommitDetails.jsx";

const SOURCE_NAMES = { ubuntu: "Ubuntu", debian: "Debian" };
const HEADERS = ["ID", "상태", "출처", "CVE", "제목", "비고", "최근 VM 시험", "패치 조작"];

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

function PatchRow({ patch, jobs }) {
  return (
    <tr>
      <td className="mono">{patch.id}</td>
      <td>
        <Badge value={PATCH_STATE[patch.state] || [patch.state, ""]} />
      </td>
      <td>
        {SOURCE_NAMES[patch.source] || "수동"} {patch.fixed_release?.version}{" "}
        {patch.prerelease && <Badge value={["출시 전", "warn"]} />}
        <div className="mono muted" style={{ overflowWrap: "anywhere" }}>{patch.candidate_id || shortCommit(patch.commit)}</div>
        <CommitDetails patch={patch} />
        {patch.candidate_id && <small>
          {patch.paths?.join(", ")} {patch.fixed_release && <>· 서명 키 {patch.fixed_release.signer}</>}
          {patch.parent_candidate && <div>선행 후보 {patch.parent_candidate}</div>}
        </small>}
      </td>
      <td className="mono">{(patch.cves || []).join(", ")}</td>
      <td className="title">{patch.title}</td>
      <td className="wrap">{patch.reason}</td>
      <td><PatchVMTest patch={patch} jobs={jobs} /></td>
      <td><PatchActions patch={patch} /></td>
    </tr>
  );
}

export default function PatchTable({ patches, jobs }) {
  if (!patches.length) return <Empty>이 커널에는 패치가 없습니다.</Empty>;
  return (
    <Table headers={HEADERS}>
      {[...patches].reverse().map(patch => <PatchRow key={patch.id} patch={patch} jobs={jobs} />)}
    </Table>
  );
}
