// 커널별 패치 목록, 누적 빌드 요청과 제외된 커밋을 연결합니다.
import { useState } from "react";
import { kernelPath } from "../api.js";
import { useApp, useResource } from "../store.jsx";
import { hostTrack, knownKernels } from "../selectors.js";
import { ConfirmButton, Empty, Resource } from "../ui.jsx";
import PatchTable from "./patches/PatchTable.jsx";
import ExcludedPatches from "./patches/ExcludedPatches.jsx";
import BuildHistory from "./patches/BuildHistory.jsx";

function RebuildButton({ kernel, inventoryOnly }) {
  if (inventoryOnly) return <span className="warning">{inventoryOnly.rollout_eligibility?.reason}</span>;
  return (
    <ConfirmButton trigger="활성 패치로 다시 빌드" title="다시 빌드" label="빌드 요청"
      message="빌드 작업을 만들었습니다." onConfirm={api => api("POST", kernelPath(kernel) + "/build", { urgent: false })}>
      {kernel}의 활성 패치로 새 누적 빌드를 만듭니다. 패치를
      켜거나 끈 뒤에 실행하세요.
    </ConfirmButton>
  );
}

export default function Patches() {
  const { status, revision } = useApp();
  const kernels = knownKernels(status);
  const [selection, setSelection] = useState("");
  const kernel = kernels.includes(selection) ? selection : kernels[0] || "";
  const resource = useResource(
    kernel ? kernelPath(kernel) + "/patches" : null,
    revision,
  );
  const trials = useResource(
    kernel ? kernelPath(kernel) + "/trials" : null,
    revision,
  );
  const inventoryOnly = status.hosts.find(h => hostTrack(h) === kernel &&
    h.status.distribution?.distro === "debian" && h.status.distribution.release === "13");
  const unpatchable = status.unpatchable.filter((p) => p.kernel === kernel);
  if (!kernels.length) return <Empty>아직 패치가 없습니다.</Empty>;
  return (
    <>
      <section>
        <div className="toolbar">
          <label htmlFor="patch-kernel">커널</label>
          <select
            id="patch-kernel"
            value={kernel}
            onChange={(event) => setSelection(event.target.value)}
          >
            {kernels.map((k) => (
              <option key={k}>{k}</option>
            ))}
          </select>
          <div className="actions">
            <RebuildButton kernel={kernel} inventoryOnly={inventoryOnly} />
          </div>
        </div>
        <Resource resource={resource}>
          {patches => <PatchTable key={kernel} patches={patches} jobs={status.jobs} />}
        </Resource>
      </section>
      <Resource resource={trials}>
        {list => <BuildHistory key={kernel} kernel={kernel} trials={list} jobs={status.jobs} now={status.now} />}
      </Resource>
      <ExcludedPatches kernel={kernel} patches={unpatchable} />
    </>
  );
}
