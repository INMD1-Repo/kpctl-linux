// 선택한 호스트의 MOK 등록 정보와 콘솔 설정을 주기적으로 갱신해 보여 줍니다.
import { useEffect } from "react";
import { localTime } from "./selectors.js";
import { useApp, usePolling, useResource } from "./store.jsx";
import { DialogFrame, Resource } from "./ui.jsx";
import Enrollment from "./mok/Enrollment.jsx";
import ConsoleAddress from "./mok/ConsoleAddress.jsx";

const MOK_REFRESH_MS = 10_000;

export default function MOKDialog({ hostID }) {
  const { status, refresh } = useApp();
  const { revision } = usePolling(MOK_REFRESH_MS);
  const signing = useResource("/api/signing", revision);
  useEffect(() => { void refresh(); }, [refresh, revision]);
  const host = status.hosts.find(h => h.id === hostID);
  return <DialogFrame title={host ? host.hostname + " · MOK 등록 관리" : "MOK 등록 관리"}>
    {host ? <>
      <Resource resource={signing}>{data => <Enrollment host={host} signing={data} />}</Resource>
      <ConsoleAddress host={host} />
      <p className="muted small-note">최근 호스트 보고 {localTime(host.last_seen)}</p>
    </> : <p>호스트 등록 정보를 찾을 수 없습니다.</p>}
  </DialogFrame>;
}
